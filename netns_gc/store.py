"""In-memory and atomic JSON-backed ownership ledger."""

from __future__ import annotations

import json
import os
import threading
from pathlib import Path
from typing import Dict, Optional

from .models import (
    NamespaceReference,
    NetnsRecord,
    OperationRecord,
    RuntimeMetrics,
)


class Store:
    """Thread-safe ledger shared by the manager and coordinator."""

    def __init__(self) -> None:
        self.records: Dict[str, NetnsRecord] = {}
        self.references: Dict[str, NamespaceReference] = {}
        self.operations: Dict[str, OperationRecord] = {}
        self.metrics = RuntimeMetrics()
        self.lock = threading.RLock()

    def save(self) -> None:
        """Persist current state.  The in-memory store has no backing file."""


class JsonStore(Store):
    """Atomic JSON ledger used by restart and persistence tests.

    Each state transition is serialized to a temporary file and atomically
    renamed.  The file is an audit-friendly durable approximation of the
    ownership manifest; production implementations should use a transactional
    store or per-resource manifest with ``fsync`` and ``flock``.
    """

    def __init__(self, directory: str) -> None:
        super().__init__()
        self.directory = Path(directory)
        self.directory.mkdir(parents=True, exist_ok=True)
        self.state_path = self.directory / "netns-gc-state.json"
        self._load()

    def _state(self) -> Dict[str, object]:
        return {
            "version": 1,
            "records": {key: record.to_dict() for key, record in self.records.items()},
            "references": {
                key: reference.to_dict() for key, reference in self.references.items()
            },
            "operations": {
                key: operation.to_dict() for key, operation in self.operations.items()
            },
            "metrics": self.metrics.to_dict(),
        }

    def _load(self) -> None:
        if not self.state_path.exists():
            return
        with self.state_path.open("r", encoding="utf-8") as handle:
            data = json.load(handle)
        self.records = {
            key: NetnsRecord.from_dict(value)
            for key, value in data.get("records", {}).items()
        }
        self.references = {
            key: NamespaceReference.from_dict(value)
            for key, value in data.get("references", {}).items()
        }
        self.operations = {
            key: OperationRecord.from_dict(value)
            for key, value in data.get("operations", {}).items()
        }
        metrics_data = data.get("metrics", {})
        self.metrics = RuntimeMetrics(**{
            key: value
            for key, value in metrics_data.items()
            if key in RuntimeMetrics.__dataclass_fields__
        })

    def save(self) -> None:
        with self.lock:
            payload = json.dumps(self._state(), sort_keys=True, indent=2)
            temporary = self.state_path.with_name(
                ".%s.%s.%s.tmp"
                % (self.state_path.name, os.getpid(), threading.get_ident())
            )
            with temporary.open("w", encoding="utf-8") as handle:
                handle.write(payload)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(temporary, self.state_path)
            try:
                directory_fd = os.open(str(self.directory), os.O_RDONLY | os.O_DIRECTORY)
                try:
                    os.fsync(directory_fd)
                finally:
                    os.close(directory_fd)
            except OSError:
                pass
