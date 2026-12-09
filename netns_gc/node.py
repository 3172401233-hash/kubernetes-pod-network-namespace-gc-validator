"""Deterministic in-process model of netns files, inodes, paths and handles."""

from __future__ import annotations

import threading
import uuid
from dataclasses import dataclass, field
from typing import Dict, List, Optional

from .clock import Clock
from .models import NetnsError


@dataclass
class ProcessInfo:
    process_id: str
    alive: bool = True


@dataclass
class NamespaceObject:
    netns_id: str
    inode: int
    created_at: float
    paths: List[str] = field(default_factory=list)


@dataclass
class RuntimeHandle:
    handle_id: str
    netns_id: str
    fd: int
    process_id: Optional[str]
    created_at: float
    open: bool = True
    ref_id: Optional[str] = None


class VirtualNode:
    """Models the subset of Linux netns state relevant to ownership GC.

    A namespace has one immutable ``netns_id`` and inode.  Logical paths are
    bindings to that object and may be renamed or rebound without changing the
    namespace identity.  Open handles are kernel references and are closed when
    the owning simulated process crashes.
    """

    def __init__(self, clock: Optional[Clock] = None, root: str = "/var/run/netns") -> None:
        self.clock = clock or Clock()
        self.root = root.rstrip("/")
        self.objects: Dict[str, NamespaceObject] = {}
        self.paths: Dict[str, str] = {}
        self.handles: Dict[str, RuntimeHandle] = {}
        self.processes: Dict[str, ProcessInfo] = {}
        self.events: List[Dict[str, object]] = []
        self.destroy_count = 0
        self.path_remove_count = 0
        self.open_handle_count = 0
        self.peak_open_handles = 0
        self._next_inode = 10_000
        self._next_fd = 10
        self._lock = threading.RLock()

    def _event(self, kind: str, **details: object) -> None:
        event = {"time": self.clock.now(), "kind": kind}
        event.update(details)
        self.events.append(event)

    def register_process(self, process_id: str, alive: bool = True) -> None:
        with self._lock:
            self.processes[process_id] = ProcessInfo(process_id, alive)

    def is_process_alive(self, process_id: Optional[str]) -> bool:
        if process_id is None:
            return True
        with self._lock:
            process = self.processes.get(process_id)
            return True if process is None else process.alive

    def kill_process(self, process_id: str) -> None:
        with self._lock:
            self.processes[process_id] = ProcessInfo(process_id, False)
            for handle in self.handles.values():
                if handle.process_id == process_id and handle.open:
                    handle.open = False
                    self.open_handle_count -= 1
            self._event("process_killed", process_id=process_id)

    def create_namespace(
        self,
        netns_id: str,
        physical_path: str,
        logical_path: Optional[str] = None,
        created_at: Optional[float] = None,
    ) -> NamespaceObject:
        with self._lock:
            if netns_id in self.objects:
                raise NetnsError("namespace already exists: %s" % netns_id)
            self._next_inode += 1
            timestamp = self.clock.now() if created_at is None else created_at
            obj = NamespaceObject(
                netns_id=netns_id,
                inode=self._next_inode,
                created_at=timestamp,
                paths=[physical_path],
            )
            self.objects[netns_id] = obj
            self.paths[physical_path] = netns_id
            if logical_path is not None and logical_path != physical_path:
                if logical_path in self.paths and self.paths[logical_path] != netns_id:
                    raise NetnsError("path already bound: %s" % logical_path)
                self.paths[logical_path] = netns_id
                obj.paths.append(logical_path)
            self._event(
                "namespace_created",
                netns_id=netns_id,
                inode=obj.inode,
                paths=list(obj.paths),
            )
            return obj

    def add_path(self, netns_id: str, path: str) -> None:
        with self._lock:
            obj = self.objects.get(netns_id)
            if obj is None:
                raise NetnsError("unknown namespace: %s" % netns_id)
            current = self.paths.get(path)
            if current is not None and current != netns_id:
                raise NetnsError("path already bound: %s" % path)
            self.paths[path] = netns_id
            if path not in obj.paths:
                obj.paths.append(path)

    def remove_path(self, path: str) -> Optional[str]:
        with self._lock:
            netns_id = self.paths.pop(path, None)
            if netns_id is None:
                return None
            obj = self.objects.get(netns_id)
            if obj is not None and path in obj.paths:
                obj.paths.remove(path)
            self.path_remove_count += 1
            self._event("path_removed", path=path, netns_id=netns_id)
            return netns_id

    def rename_path(self, old_path: str, new_path: str) -> str:
        with self._lock:
            netns_id = self.paths.get(old_path)
            if netns_id is None:
                raise NetnsError("missing path: %s" % old_path)
            if new_path in self.paths and self.paths[new_path] != netns_id:
                raise NetnsError("destination path is occupied: %s" % new_path)
            self.paths.pop(old_path)
            self.paths[new_path] = netns_id
            obj = self.objects.get(netns_id)
            if obj is not None:
                if old_path in obj.paths:
                    obj.paths[obj.paths.index(old_path)] = new_path
                elif new_path not in obj.paths:
                    obj.paths.append(new_path)
            self._event("path_renamed", old_path=old_path, new_path=new_path, netns_id=netns_id)
            return netns_id

    def destroy_namespace(self, netns_id: str) -> bool:
        with self._lock:
            open_handles = self.open_handles_for(netns_id)
            if open_handles:
                raise NetnsError(
                    "namespace %s still has %d open handles" % (netns_id, len(open_handles))
                )
            obj = self.objects.pop(netns_id, None)
            if obj is None:
                return False
            for path in list(obj.paths):
                if self.paths.get(path) == netns_id:
                    self.paths.pop(path)
                    self.path_remove_count += 1
            self.destroy_count += 1
            self._event("namespace_destroyed", netns_id=netns_id, inode=obj.inode)
            return True

    def open_handle(
        self,
        netns_id: str,
        process_id: Optional[str] = None,
        ref_id: Optional[str] = None,
    ) -> RuntimeHandle:
        with self._lock:
            if netns_id not in self.objects:
                raise NetnsError("cannot open handle to missing namespace: %s" % netns_id)
            if process_id is not None and process_id not in self.processes:
                self.processes[process_id] = ProcessInfo(process_id, True)
            self._next_fd += 1
            handle = RuntimeHandle(
                handle_id="handle-%s" % uuid.uuid4().hex[:12],
                netns_id=netns_id,
                fd=self._next_fd,
                process_id=process_id,
                created_at=self.clock.now(),
                ref_id=ref_id,
            )
            self.handles[handle.handle_id] = handle
            self.open_handle_count += 1
            self.peak_open_handles = max(self.peak_open_handles, self.open_handle_count)
            self._event(
                "handle_opened",
                handle_id=handle.handle_id,
                netns_id=netns_id,
                process_id=process_id,
            )
            return handle

    def close_handle(self, handle_id: Optional[str]) -> bool:
        if not handle_id:
            return False
        with self._lock:
            handle = self.handles.get(handle_id)
            if handle is None or not handle.open:
                return False
            handle.open = False
            self.open_handle_count -= 1
            self._event("handle_closed", handle_id=handle_id, netns_id=handle.netns_id)
            return True

    def handles_for(self, netns_id: str, open_only: bool = True) -> List[RuntimeHandle]:
        with self._lock:
            return [
                handle
                for handle in self.handles.values()
                if handle.netns_id == netns_id and (not open_only or handle.open)
            ]

    def open_handles_for(self, netns_id: str) -> List[RuntimeHandle]:
        return self.handles_for(netns_id, open_only=True)

    def path_owner(self, path: str) -> Optional[str]:
        with self._lock:
            return self.paths.get(path)

    def object(self, netns_id: str) -> Optional[NamespaceObject]:
        with self._lock:
            return self.objects.get(netns_id)

    def counts(self) -> Dict[str, int]:
        with self._lock:
            return {
                "namespaces": len(self.objects),
                "paths": len(self.paths),
                "handles": len(self.handles),
                "open_handles": self.open_handle_count,
                "peak_open_handles": self.peak_open_handles,
                "destroy_count": self.destroy_count,
                "path_remove_count": self.path_remove_count,
            }
