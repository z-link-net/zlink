# 11 外部集成指南

[← 返回 Wiki 首页](Home.md)

> 面向把 zlink 接入自有 I/O 后端（AF_XDP/TUN/TAP/DPDK/pcap）的项目。
> 本仓库既有详细版：[docs/12_external_integration.md](../12_external_integration.md)；
> 体系级边界约束：[docs/cross-project-alignment.md](../../../docs/cross-project-alignment.md)。
> 本章为源码核查后的要点浓缩。

## 1. 依赖引入

`build.zig.zon` 声明零外部依赖，两种方式：

```zig
// 方式 A：路径依赖
const zlink_dep = b.dependency("zlink", .{ .target = target, .optimize = optimize });
exe.root_module.addImport("zlink", zlink_dep.module("zlink"));

// 方式 B（体系内惯例）：同级源码直引
const zlink_mod = b.createModule(.{ .root_source_file = b.path("../zlink/src/lib.zig") });
```

zlstack 实际采用工作区同级引用；zlcore/zlquic 经 zlstack 间接消费，不直接 import zlink。

## 2. 调用方必须提供的五要素

| 要素 | zlink 侧接口 | 说明 |
|------|--------------|------|
| RX 帧来源 | `engine.ingestBatch(frames, now_ns)` | 完整以太网帧放入 `PacketBuf`（可从 `pool.allocBatch` 或 UMEM 包装） |
| TX 下发 | `engine.flushTx(out)` → 后端写出 → `pool.free` | 或兼容路径 `peekTx/writeNextTx` |
| 时间推进 | `engine.advance(now_ns)` / `nextDeadline()` | 主循环每轮调用；`nextDeadline` 计算阻塞超时避免忙轮询 |
| 事件循环 | `engine.pollEvents(out)` | accept/recv/send/close/reset/err 分发 |
| 平台适配 | `traits.Platform{ random, get_time_ns, log }` | 默认实现基于 Linux `getrandom` 与 vDSO `clock_gettime(MONOTONIC)`；跨环境用 `initWithFull` 注入自有实现 |

## 3. Ownership 与零拷贝契约

- **喂入即移交**：`ingestBatch` 后帧由引擎按引用计数管理；未消费帧用
  `cleanupUnprocessedBatch` 归还，不要自行 free；
- **`zero_copy=false`（默认）**：接收数据被 clone 到池缓冲，`recvPacket` 返回的缓冲
  必须 `releaseRxPacket` 归还——生命周期与后端完全切断，最安全；
- **`zero_copy=true`**：直接引用 UMEM 缓冲，应用持有期间池水位下降，需配合
  `free_cb`/`lease_*` 租约机制（zlstack 的 Lend Pool 即建在此上），并保守设置
  `max_rx_frames_per_conn`；
- **TX**：`flushTx` 弹出后所有权归调用方，写完立即 `pool.free`；
- **句柄**：`ConnHandle{slot,generation}` 代数校验防悬垂——收到 `closed/reset`
  事件后不得再使用该句柄（复用会安全失败，但语义上应尽早清理映射）。

## 4. TX 帧排队收口：`zlink.setPendingTx`

下游需要直接向引擎排队待发 TX 帧时（如 zlstack 的用户态发送捷径），
**必须引用顶层收口符号** [zlink.setPendingTx](../../src/lib.zig)
（re-export 自 engine_session_api），并按 `[FROZEN]` 的 `TxFrameMeta` 构造。
lib.zig 注释明文：不要按内部模块名 `engine_session_api` 引用，否则内部文件重命名
会破坏跨仓契约。

## 5. zlstack 共享引擎接缝（Phase 2+）

多 Worker 场景每 shard 一个 Engine，经
`initWithFullIntoFromShared(...)` 注入：

- `shared_net_view / shared_flow_view / shared_session_view`：全局网络/流/会话视图句柄；
- `SharedFlowLookupFn / SharedSessionLookupFn`：本 shard 查不到时回查全局表，
  返回 `SharedFlowResult{ conn, shard_idx }`；
- `shard_idx`：随事件/句柄回传，供驱动层把包路由回报文归属 worker；
- `getTcpRxQueueId(conn)`：连接 → 驱动 RX queue 映射（队列亲和）。

契约细节与验证矩阵见体系文档
[docs/p0-zlcore-dual-backend-contract.md](../../../docs/p0-zlcore-dual-backend-contract.md)
（zlcore 层双后端语义）与 zlstack 侧共享引擎设计文档。

## 6. 与 zlbench / 压测体系的衔接

zlbench 作为发压端面向应用层（zlwebserver/zlcore），zlink 是其吞吐上限的协议层变量；
回归时以 zlink direct benchmark（[10](10-build-testing.md)）先锁定协议层基线，
再做全链路对比，方法论见
[docs/pressure_testing_methodology.md](../../../docs/pressure_testing_methodology.md)。

## 7. 集成自检清单

1. `Config` 通过 `validateConfig`（2 的幂、ring 容量关系）；
2. 主循环顺序固定：`ingestBatch → advance → pollEvents → flushTx`
   （顺序错放的后果见 [19](19-dataflow-diagrams.md) §1）；
3. 每个 `recvPacket` 都有配对 `releaseRxPacket`；
4. TX 帧写完立即归还池，监控 `pool_available_*` 不回零；
5. 丢弃计数单调性检查：`stats.dropped_frames` 与各分项归因能对齐
   （stage_* 诊断计数器定位第一丢弃级）；
6. `nextDeadline()` 接入后端等待超时，空闲 CPU 应接近 0。

---

**上一章**：[10 构建、测试与基准](10-build-testing.md) ｜ **下一章**：[12 限制与路线图](12-limitations-roadmap.md) ｜ **返回**：[Wiki 首页](Home.md)
