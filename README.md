# kubernetes-pod-network-namespace-gc-validator

Pod 网络命名空间所有权、引用计数和崩溃恢复的**可运行校验器 + 安全参考内核**。

它用 Python 标准库实现一个确定性的节点模型：不可变 `netns_id`/inode、可复用逻辑名、运行时句柄、进程生死、持久化账本、fence、删除租约、引用门控、扫描器和有界清理协程。测试会真实运行线程池、`threading.Barrier`、原子 JSON 文件和独立子进程重启；虚拟时钟用于稳定验证 30 秒收敛预算。

本项目不直接修改 kubelet/CNI，也不执行真实 `unshare(2)`；它把事故中的状态竞争抽象成可重复验收的权威内核，并给出可映射到生产 kubelet/CNI/CRI 的实现规则。

## 要消灭的事故

- Sandbox 初始化在创建 netns、绑定路径或打开运行时句柄的中途失败，留下部分文件和句柄。
- 旧 Pod 的迟到清理请求只按逻辑名 `/var/run/netns/<name>` 删除；名称被新 Pod 复用时，请求落到新 netns。
- kubelet 或 CNI 重启后，同一个残留资源被多个扫描/清理任务重复处理。
- 仍有容器或 CNI 操作引用的 netns 被提前回收。
- 清理请求和扫描任务随重试次数增长，句柄、线程和扫描任务数量失控。

## 核心不变量

1. **身份与名称分离**：每个 netns 有不可变 `netns_id` 和 inode；逻辑名只是可重绑的路径绑定。复用名称不会复用所有权。
2. **请求带 fence**：创建时生成 `owner_uid + generation + fence_token`。删除时必须匹配目标记录；旧 fence 不能授权当前 owner。
3. **旧请求路由到旧资源**：即使逻辑名当前指向新 Pod，管理器也会按旧 `pod_uid/fence` 找到旧不可变记录并清理旧残留；找不到旧记录时拒绝当前资源，绝不按名字盲删。
4. **引用优先于回收**：活动容器引用、CNI 操作租约和打开的 netns 句柄任一存活，删除只进入 `delete_pending` 并重试。
5. **崩溃可接管**：创建租约、删除 claim、引用租约都有超时；重启后旧 claim 可被新 manager 接管，删除步骤幂等。
6. **重复请求合并**：相同 `request_id` 返回同一操作结果；同一 `netns_id` 的并发删除共享单飞任务；终态 tombstone 保证重复清理无副作用。
7. **有界并发**：固定大小清理线程池、每资源 claim、单扫描锁、批次大小和句柄关闭路径；重复请求不会创建无限任务。
8. **收敛预算**：默认创建租约 5s、扫描步长 1s、删除 claim TTL 5s、未知路径宽限 2s；确定性验收中最坏恢复为 5s，严格小于 30s。

## 目录结构

- `netns_gc/models.py`：状态机、请求/记录/引用/操作模型、限制和故障注入。
- `netns_gc/node.py`：`VirtualNode`，模拟 netns 对象、inode、路径重绑、句柄、进程崩溃和计数。
- `netns_gc/store.py`：线程安全账本与原子 JSON `JsonStore`。
- `netns_gc/manager.py`：`NetnsManager`，实现创建、fence 解析、引用门控、claim、删除和候选发现。
- `netns_gc/coordinator.py`：`CleanupCoordinator` 固定线程池/单飞；`ReconciliationScanner` 单扫描并发和分批。
- `netns_gc/acceptance.py`：端到端混沌场景、30 秒 SLO、并发上限和 P95 基准，输出 JSON 报告。
- `tests/test_ownership.py`：生命周期、旧 UID 撞名、引用保护、崩溃接管和并发测试。
- `tests/test_multiprocess_restart.py`：两个独立 Python 进程通过 JSON 账本恢复删除 claim。
- `tests/test_acceptance.py`：验收报告必须全绿。
- `artifacts/netns-gc-acceptance-report.json`：最近一次本地验收结果。

## 快速运行

```bash
# 全部 15 个测试
python3 -m unittest discover -s tests -v

# 运行完整验收并写入报告
python3 -m netns_gc acceptance --seed 72938 --samples 300

# 或一键执行编译、测试和验收
chmod +x run_checks.sh
./run_checks.sh
```

仅使用 Python 3.10+ 标准库，无第三方依赖。

## 关键调用方式

```python
from netns_gc import (
    CreateRequest, DeleteRequest, FakeClock, NetnsManager, Store, VirtualNode,
)

clock = FakeClock(1_700_000_000.0)
node = VirtualNode(clock=clock)
manager = NetnsManager(Store(), node, clock)

old = manager.create_sandbox(CreateRequest(
    request_id="create-old", name="web",
    pod_uid="uid-old", pod_name="web", now=clock.now(),
))

# 旧 Pod 失败后，新 Pod 复用逻辑名。
clock.advance(6)
new = manager.create_sandbox(CreateRequest(
    request_id="create-new", name="web",
    pod_uid="uid-new", pod_name="web", now=clock.now(),
))

# 晚到的旧清理携带旧 fence：只清理 old.netns_id。
result = manager.delete_sandbox(DeleteRequest(
    request_id="delete-old-late", name="web",
    pod_uid="uid-old", generation=1, fence_token=old.fence_token,
    now=clock.now(),
))
assert result.netns_id == old.netns_id
assert manager.store.records[new.netns_id].state == "active"
```

## 验收场景与需求映射

| 需求 | 验证位置 |
| --- | --- |
| 初始化中途失败留下部分资源 | `tests/test_ownership.py::RecoveryAndPersistenceTest`、`acceptance._scenario_recovery_slo` |
| 旧 UID/旧 fence 撞上复用名称 | `test_late_old_uid_and_reused_name_cannot_delete_new_namespace`、`_scenario_late_old_uid` |
| 重复创建/删除幂等 | `test_duplicate_create_request_returns_same_namespace`、`test_create_delete_is_idempotent_and_removes_all_paths` |
| 容器/CNI 引用保护 | `test_live_container_and_cni_references_block_deletion`、`test_dead_process_and_expired_lease_reference_is_reaped`、`_scenario_references` |
| kubelet/CNI 重启后接管 | `test_deleting_claim_crash_is_taken_over_after_restart`、`test_json_store_reload_preserves_ownership_and_tombstone`、`tests/test_multiprocess_restart.py` |
| 30 秒收敛 | `test_expired_creating_residual_converges_within_30_seconds`、验收 `recovery.max_recovery_s` |
| 并发清理不产生无限任务/句柄 | `ConcurrencyTest`、`_scenario_concurrency`；断言 worker peak ≤ 12、扫描并发 ≤ 1、最终 open handles = 0 |
| 正常创建 P95 受控 | `acceptance._scenario_performance`；后台扫描下内核决策 P95 门限 5ms |

## 生产落地映射

1. **持久化所有权清单**：每个 netns 一个 `<netns-id>.json` 或事务表行，记录 owner Pod UID、sandbox ID、generation、fence、inode、状态、claim 和引用；原子 `rename` + `fsync`，状态切换用 `flock` 或数据库 CAS。
2. **不要以 Pod 名作为唯一键**：逻辑路径可包含稳定 sandbox/netns ID，或保留 `/var/run/netns/<name>` 别名；删除请求必须带 owner identity 和 fence，并核对 `st_ino`/`readlink("/proc/self/fd/<fd>")`。
3. **创建采用 intent → namespace → publish → active**：先持久化 `creating` intent，再创建 netns 和路径，最后原子发布 active 清单；崩溃后扫描器按租约回收。
4. **删除采用 fence → claim → recheck refs → remove → tombstone**：claim 有 TTL 和 owner/process 心跳；删除步骤必须幂等，崩溃后可重放。
5. **引用来源**：CRI 容器状态、CNI ADD/DEL operation lease、`/proc/<pid>/ns/net` 或 `pidfd`/`stat` 句柄；进程死亡后内核关闭句柄，恢复时重新校验。
6. **GC 调度**：节点级单扫描锁或 leader lease，周期 1s；分页扫描；候选进入固定 worker pool 和 per-resource singleflight；临时句柄用信号量限制，`finally` 关闭。
7. **SLO 配置**：创建租约和 claim TTL 应明显小于 30s（本验收取 5s），并为扫描相位、重试和一次失败预留时间；真实环境应把虚拟时钟替换为 monotonic clock，并采集真实 kubelet/CNI 端到端 P95。

## 边界说明

`VirtualNode` 是资源语义模型，不是 Linux netns 后端；它精确验证所有权和并发协议，但不替代真实环境中的 `unshare`、bind mount、CNI 插件和 kubelet 集成测试。生产修复应把 `NetnsManager` 的状态机和 fence 规则移植到 kubelet sandbox/CRI/CNI 清理路径，并用真实节点故障注入复核 30 秒收敛和 P95。
