# 02 架构设计

[← 返回 Wiki 首页](Home.md)

## 1. 分层与模块依赖

zlink 内部严格按"协议纯函数层 / 引擎状态层 / 对外门面层"组织，依赖方向单向向下：

```
┌────────────────────────────────────────────────────────────┐
│ 门面层  src/lib.zig + src/core/engine.zig (Engine Facade)  │
│   - 唯一 [FROZEN] 边界：Engine / Event / ConnHandle / ...  │
├────────────────────────────────────────────────────────────┤
│ 引擎状态层  src/core/{rx,tx,tcp}/、engine_session_api、    │
│   engine_event、engine_timer、engine_flow_cache、          │
│   dos_protection、flow_ctrl、resource                      │
│   - 通过 `self: anytype` 参数接收 Engine，不反向 import    │
├────────────────────────────────────────────────────────────┤
│ 协议纯函数层  src/l2/、src/l3/、src/l4/、src/cc/           │
│   - parse/write/checksum 无 Engine 依赖，可独立测试        │
├────────────────────────────────────────────────────────────┤
│ 基础子系统  src/session/（表）、src/mem/（池/缓冲/环）、   │
│   src/timer/（时间轮）                                      │
└────────────────────────────────────────────────────────────┘
```

关键依赖纪律（源码注释中明文约定，见
[src/core/rx/engine_rx.zig](../../src/core/rx/engine_rx.zig)、
[src/core/tcp/engine_tcp.zig](../../src/core/tcp/engine_tcp.zig) 头部）：

- `engine_rx*` / `engine_tx` / `engine_tcp` **不直接引用 Engine 类型**——
  以 `anytype` 引擎参数或"拆散的字段参数"（`TcpCtx`）传入，避免循环依赖；
- `engine_tcp.zig` 不持有任何状态，所有状态归 `engine.zig` 管理；
- TCP 状态迁移必须统一走 [src/l4/tcp/tcp_state.zig](../../src/l4/tcp/tcp_state.zig) 的
  `transition(...)`（README「扩展准入条件」第 2 条）。

## 2. Engine 门面结构

[src/core/engine.zig](../../src/core/engine.zig) 中 `Engine` 是一个**主边界聚合器**，
运行时状态按职责收进内部子系统（不再是顶层平铺字段）：

| 子系统 | 类型 | 内容 |
|--------|------|------|
| `sessions` | `SessionTable` | TCP/UDP 会话双表 + 三层索引（见 [05](05-session-table.md)） |
| `rx` | `RxRuntime` | `conn_rx_queues`（每连接软件 RX 队列）、`rx_rings`（SpscRing）、`partial_rx`、TCP/UDP 流缓存、IPv4 重组缓冲、GRO 瞬态状态 |
| `tx` | `TxRuntime` | `pending_tx`（单帧元数据 + 1500B 内联负载）、`tx_ring`（SpscRing）、`tx_buf_cache`（128 项缓冲回收集） |
| `events` | `EventRuntime` | 环形事件队列 `pending_events` + `recv_ready`/`send_ready` 快速索引数组 |
| `timer` | `Timer` | wheel + deadline-heap 混合定时器（见 [09](09-memory-timer.md)） |
| `pool` | `Pool` | 2048/512/256 三级 slab 内存池 |
| `cc` | `CongestionControl` | 注入的拥塞控制 vtable（见 [07](07-congestion-control.md)） |
| `platform` | `traits.Platform` | 平台抽象层（时钟等），构造时注入 |
| 其他 | — | `arp_cache`、`ndp_cache`、`routes`、`dos_protector`、`flow_ctrl`、`syn_cookie_key`、`stats`、`perf_probe` |

`Engine.init*` 家族全部转发到
[src/core/engine_init.zig](../../src/core/engine_init.zig)：

- `init(allocator, cfg)` → noop CC + defaultPlatform
- `initWithCc(allocator, cfg, cc)`
- `initInto(out, ...)` / `initWithFull(...)` / `initWithFullInto(out, ...)`（支持 out 参数就地初始化，服务 zlstack 共享引擎的内存布局控制）
- `initWithFullIntoFromShared(...)`：额外注入 `shared_net_view` / `shared_flow_view` /
  `shared_session_view`、`shard_idx` 及 `SharedFlowLookupFn` / `SharedSessionLookupFn` 回调——
  这是 zlstack Phase 2+ 多 shard 共享引擎的接缝，跨 shard 会话未命中时经回调回查全局表。

## 3. RX 路径（收帧 → 事件）

```
调用方喂帧
  engine.ingestBatch(frames: []*PacketBuf, now_ns)      ← src/core/rx/engine_rx.zig
    │ 边界校验（data_off/data_len vs buf_len），非法帧计入 rx_dropped_invalid_frame
    │ 软件预取 frames[i+2]
    ▼
  processFrameBatch (engine_rx_batch.zig)  ── 每轮 BATCH_SEGMENT_LIMIT（= 64）帧向量化路径；
                                             BATCH_SIZE 只控制 ingestBatch 的组批深度
    │ FastParser (engine_rx_parser.zig)    ── SIMD/硬件卸载加速的以太网+IPv4+TCP 一次解析
    │ last_flow 四元组快速匹配              ── 命中即跳过查表（RxRuntime.last_flow_*）
    │ Tcp/UdpRxFlowCache                   ── 8 路组相联四元组→ConnHandle 缓存
    │ ARP/ICMP 本地交付分支                 ── handleIcmpv4Rx / handleIcmpv6Rx / arp 处理
    │ IPv4 分片 → ReassemblyBuffer 重组后再入协议分发
    ▼
  handleTcpRx (src/core/tcp/engine_tcp.zig) / handleUdp (engine_rx.zig)
    │ 序列号窗口校验、状态机 transition、ACK/SACK 处理、cc.on_ack/on_loss
    │ 有序数据 → session/deliver 队列（零拷贝 ref 或 clonePayloadToStableBuffer）
    │ 乱序数据 → tcp_ooo（三模式），SACK → tcp_scoreboard
    ▼
  pushEvent(recv_ready/accept_ready/...)  +  TX 侧自动回 ACK（Delayed ACK 聚合）→ tx_ring
```

单帧兼容入口 `processFrame(buf)`（[engine_rx_frame.zig](../../src/core/rx/engine_rx_frame.zig)）
保留给非批处理场景。`cleanupUnprocessedBatch` 用于归还 ingest 后未消费的缓冲。

## 4. TX 路径（发送 → 取帧）

两条通路并存：

1. **真实驱动通路（推荐）**：协议逻辑将完整帧推入 `tx.tx_ring`（SpscRing，容量
   `tables.max_pending_tx`）；调用方 `flushTx(out_array)` 批量 pop 出 `*PacketBuf`，
   发送完毕 `pool.free` 归还。ARP 未解析时帧挂 `ArpEntry.pending_queue`，
   解析成功后 `replayArpPending()` 重放。
2. **兼容性序列化通路**：`peekTx()` 读 `pending_tx` 逻辑帧元数据（`TxFrameMeta`），
   `writeNextTx(out)` 由 [src/core/tx/engine_tx_compat.zig](../../src/core/tx/engine_tx_compat.zig)
   → [engine_tx.zig](../../src/core/tx/engine_tx.zig) 按元数据序列化 L4/L3/L2 头到调用方字节缓冲。
   适合测试和简单集成；复杂发送路径应直接消费 tx_ring（README「当前限制」）。

发送侧流控叠加三层约束：拥塞窗口 `cc.cwnd()`、对端接收窗口（`tcp.rx_window`，
含 `rcv_wscale` 缩放）、`FlowCtrlState.global_scale` 全局背压
（[src/core/flow_ctrl.zig](../../src/core/flow_ctrl.zig)：`scaleCtrl`/`scaleWindowBytes`）。
`sendExternal()` 提供免内部池分配的序列化直出接口。

## 5. 事件模型

事件定义于 [src/session/types.zig](../../src/session/types.zig)（经
[core/event.zig](../../src/core/event.zig) re-export 为稳定边界）：

| EventType | 触发条件 | 后续动作 |
|-----------|----------|----------|
| `accept_ready` | RX 收到 SYN 且匹配监听器 | `accept(listener)` |
| `connected` | 三次握手完成 | 可 recv/send |
| `recv_ready` | 收到匹配连接的数据 | `recvPacket` / `recvBatch` |
| `send_ready` | TX 帧序列化完成（窗口释放等） | `writeNextTx` 或消费 tx_ring |
| `closed` | FIN 交换完成或 `close()` | 句柄失效 |
| `reset` | 收到 RST | 句柄失效 |
| `err` | 解析失败/校验和错误等 | 读 `event.err` |

事件队列为固定容量环形数组（容量 `min(max_events, MAX_PENDING_EVENTS=1<<20)`），
**满队列时关键事件抢占**：`closed`/`reset`/`err` 等关键事件可覆盖被丢弃的普通事件，
`lib.zig` 内有专门回归测试（"critical close event is preserved when queue is full"）锁定该契约。
丢弃计数归 `stats.event_queue_dropped`。

## 6. 时间推进与协议时序

调用方周期性执行 `advance(now_ns)`：

- `advance` = `advanceBounded(_, 16)`；`advanceWithTimeBudget` 支持墙钟时间预算截断，
  防止定时器风暴拖垮主循环（[src/core/engine_timer.zig](../../src/core/engine_timer.zig)）；
- `Timer.pollBatch` 批量拉取到期事件，映射为两类：
  - 引擎事件（直接 `pushEvent`）；
  - 原始协议事件（`handleRawTimerEvent`，
    [engine_session_api.zig](../../src/core/engine_session_api.zig)）：
    `tcp_retransmit`（RTO 重传）、`tcp_close_timeout`、`tcp_persist`（零窗探测）、
    `tcp_keepalive`、`tcp_tlp`（尾丢弃探测）、`arp_timeout`、`custom`；
- `nextDeadline()` 返回下一个最近到期时间，供驱动层做 epoll/XDP 超时睡眠调度；
- UDP 会话空闲 GC（`udp_idle_timeout_ns`，默认 30s）同样挂在 advance 周期上
  （`gc_udp_index`/`last_udp_gc_ns` 游标增量扫描）。

## 7. DoS 防护与资源限额

> 本节只讲结构与接线状态；默认参数、公式与调参见 [14](14-dos-flowcontrol.md)。

- [src/core/dos_protection.zig](../../src/core/dos_protection.zig)：`DosProtector` 定义
  连接/SYN/UDP/ICMP 四类窗口速率限制、每 IP 连接计数与半开连接计数；`allowSyn`、
  `allowUdp`、`allowIcmp`、`max_connections_per_ip` 均已接入热路径，`allowConnection`
  仍为导出 API（详见 [14](14-dos-flowcontrol.md) §2.5）。
- SYN Cookie：服务端 accept 路径**恒为无状态**——不为 SYN 分配会话，用 SipHash(1,3)
  覆盖四元组+时间槽生成 ISN，第三个 ACK 回来时验证（`generate/verify` 与 v6 变体），
  时间槽默认 64s、可接受深度 2 槽（`syn_cookie_slot_seconds`/`syn_cookie_accepted_slots`）；
  `enable_syn_cookie` 已接线（关闭时监听器拒绝新 SYN）；`isNearExhaustion()` 仍未接线。详见 [06](06-tcp-stack.md)。
- [src/core/resource.zig](../../src/core/resource.zig)：`ResourceManager` 提供
  连接/会话/监听器/定时器/缓冲/事件/TX 挂起量的独立限额检查原语（`canCreateXxx` +
  `increment/decrement`）。**仅导出 API，引擎未接线**；真实上限由 `Config.tables` + 池容量决定。
- ICMP Echo 回复独立限速：每 `icmp_rate_window_frames`（默认 1024）帧窗口内预算
  `icmp_rate_budget_frames`（默认 512）帧，超出直接不回（`engine_icmp.shouldRateLimitIcmp`）。

## 8. 批处理与性能工程惯例

- 批大小编译期注入：`zig build -Dbatch_size=N`（默认 64，
  经 `build_options` 传入 [core/batch.zig](../../src/core/batch.zig)）。
  ⚠️ 它只决定 `ingestBatch` 的**组批深度**（`engine_rx.zig:302` 的
  `valid_frames: [BATCH_SIZE]` 缓冲，收齐即刷一次）；
  `processFrameBatch` 的向量化段宽是另一个符号 `BATCH_SEGMENT_LIMIT = 64`（`count = @min(frames.len, BATCH_SEGMENT_LIMIT)`，
  尾段递归处理），因此 `-Dbatch_size=128` **不会**把单轮向量化组大小拉到 128。
- 热/冷数据分离：`PacketBufHot` 严格 64 字节 cache line 对齐（见 [09](09-memory-timer.md)）；
  TCP 会话热字段前置消除 cache miss（git 历史 `af461b4`）。
- 快速路径三件套：last-flow 单-entry 缓存 → 8 路组相联 flow cache → SessionTable 索引。
- 校验和 SIMD：[src/l4/checksum.zig](../../src/l4/checksum.zig) 提供 AVX2 优化路径 +
  通用折叠回退；RX 优先信任硬件 `OL_RX_CSUM_OK` 标志（`OffloadConfig.rx_checksum`）。
- `single_threaded=true`（默认）时 `SpscRing.initWithOpt` 移除原子操作，
  吞吐敏感部署保持 Engine 与 App 同线程。

更多数字与默认值见 [04 配置参考](04-config.md)；性能验证方法见 [10 构建测试与基准](10-build-testing.md)；
端到端流程图见 [19 数据流图解](19-dataflow-diagrams.md)。

---

**上一章**：[01 项目总览](01-overview.md) ｜ **下一章**：[03 Engine API 参考](03-engine-api.md) ｜ **返回**：[Wiki 首页](Home.md)
