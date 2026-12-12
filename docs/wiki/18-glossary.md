# 18 术语表

[← 返回 Wiki 首页](Home.md)

> 按领域分组；括号内为源码符号，便于在代码中检索。
> 术语与 zlstack 体系其它仓库共用时，以本章为准。

## 1. 架构与边界

| 术语 | 英文/符号 | 含义 |
|------|-----------|------|
| 引擎门面 | `Engine` | zlink 的唯一对外主体，聚合全部运行时子系统；持有者只能是调用方 |
| 运行时子系统 | `RxRuntime`/`TxRuntime`/`EventRuntime` | 收/发/事件的内部状态容器，**不在 Engine 顶层平铺** |
| 分片 | shard | 多核部署时每核一个 Engine，会话/池/环均按核独立 |
| 平台抽象 | `Platform`（traits.zig） | `random`/`get_time_ns`/`log` 注入点，决定可移植性 |
| 稳定性级别 | `[FROZEN]` / `[STABLE]` / `[INTERNAL]` | 见 [03](03-engine-api.md) §"稳定性分级"；跨仓契约只能依赖前两级 |
| 顶层收口符号 | `zlink.setPendingTx` | 跨仓引用必须走 `lib.zig` 的 re-export，禁止按内部模块名引用 |

## 2. 会话与句柄

| 术语 | 符号 | 含义 |
|------|------|------|
| 句柄 | `ConnHandle{slot, generation}` | 8 字节定位符；`generation` 代数校验防悬垂 |
| 槽位 | slot | 会话在 slab 中的索引，可被复用 |
| 代数 | generation | 槽位每次复用递增；旧句柄因代数不匹配而安全失败 |
| 监听句柄 | `ListenerHandle` | 与 `ConnHandle` 同构 |
| 热/冷分离 | hot / cold | 会话字段按访问频率拆两区，热区命中 cache line |
| 惰性高水位 | `next_free` | 只为已用槽位分配，避免满容量预分配（P0-TASK10） |
| 组相联 | `SessionGroup`（8 路） | 每桶 8 槽 + `control[8]` SIMD 批量匹配 |
| 端口直映射 | `PortMap` | 单端口监听/单会话的 O(1) 直达索引 |
| 方式缓存 | `WayCache`（8 项） | 记录上次命中的 way，减少重复扫描 |

## 3. 查找与缓存

| 术语 | 含义 |
|------|------|
| 精确查找 | 四元组（src/dst IP + port）命中 `ConnHandle` |
| `*Unified` | 引擎内部统一查找入口（含监听器回退与协议族分支） |
| `*6` | IPv6 变体；当前部分场景以本地端口回退为主（[12](12-limitations-roadmap.md) §1） |
| last-flow | 单条"上次命中流"快路径，命中即跳过哈希 |
| 流缓存 | `flow cache`，四元组 → 会话的小型哈希缓存（`enable_rx_flow_cache`） |
| 命中/未命中 | `*_flow_cache_hits/misses`、`*_last_flow_hits`（[13](13-observability.md) §2.1） |

## 4. 内存

| 术语 | 符号 | 含义 |
|------|------|------|
| 包缓冲 | `PacketBuf` / `Buffer` | 引用计数的报文容器 |
| 热区 | `PacketBufHot`（64 字节） | 恰好一个 cache line：关键头字段 + 引用计数 |
| 冷区 | `PacketBufCold` | 时间戳、回调、租约等低频字段 |
| 三级池 | `slab_2048/512/256` | 按报文尺寸分级的独立 slab，减少内部碎片 |
| 池水位 | `pool_available_2048/512/256` | 剩余可分配缓冲数（[13](13-observability.md) §2.5) |
| 头部预留 | `packet_headroom` | 构帧时为各层头预留的空间（默认 128） |
| 租约 | `lease_id`/`lease_generation`/`lease_queue` | 零拷贝模式下缓冲借用凭据，归还时校验 |
| 零拷贝 | `zero_copy` | 直接引用后端 UMEM 缓冲，不 clone |
| SPSC 环 | `SpscRing` | 单生产者单消费者无锁环（RX/TX 各一） |
| RX 队列 | `conn_rx_queue` | 每连接接收队列，容量 `max_rx_frames_per_conn` |

## 5. TCP 协议

| 术语 | 符号 | 含义 |
|------|------|------|
| 11 态 | `TcpState`（0..10） | 含 `listening`/`syn_sent`/`syn_received`/…/`time_wait`/`closed` |
| 唯一迁移入口 | `transition(...)` | 所有状态变更必须走 `tcp_state.zig`，便于审计 |
| 乱序重组 | `ooo` | 三模式：`list` / `fast_slots` / `bitmap_segmented`（默认） |
| 记分板 | `scoreboard` | RFC 6675 SACK 空洞检索结构 |
| SACK / DSACK | — | 选择性确认 / 重复 SACK（RFC 2018 / 2883） |
| 快速重传 | fast retransmit | 3 个重复 ACK 触发（配合 Early Retransmit RFC 5827） |
| RTO / PTO | — | 重传超时 / 探测超时（TLP 用 PTO） |
| TLP | Tail Loss Probe | 尾丢失提前探测，默认关（[16](16-protocol-compliance.md) §4） |
| PRR | Proportional Rate Reduction | 恢复期发送节奏控制（RFC 6937），默认关 |
| 挑战 ACK | challenge ACK | RFC 5961 盲攻击缓解手段，默认关 |
| 拥塞窗口 | `cwnd` / `ssthresh` | 发送速率控制核心变量 |
| 通告窗口 | `rcv_wnd` / `rwnd` | 接收方剩余缓冲，受 `flow_ctrl` 缩放 |
| 窗口缩放 | `rcv_wscale` | 窗口扩大因子（≤14） |
| 延迟 ACK | delayed ACK | ACK 聚合/捎带，`enable_delayed_ack` |
| SYN Cookie | `syn_cookie` | 无状态握手，SipHash + 时间槽 |
| 半开连接 | half-open | 已收 SYN、未完成三次握手的连接 |
| PAWS | — | 防止序号回绕的时间戳校验 |

## 6. 拥塞控制

| 术语 | 符号 | 含义 |
|------|------|------|
| CC vtable | `CongestionControl` | `init/on_ack/on_loss/cwnd` 四必需钩子 + 4 可选 |
| NewReno | `cc_newreno.zig` | RFC 5681 默认算法 |
| BBRv1 / BBRv2 | `cc/bbr.zig`、`cc/bbr2.zig` | 基于带宽/时延模型的算法 |
| BBRv2 模式 | `Bbr2Mode` | `startup` / `drain` / `probe_bw` / `probe_rtt` / `recover`（仅 5 个） |
| Pacer | `pacer.zig` | 令牌桶发送整形 |
| 估计器 | `estimator.zig` | 带宽/最小 RTT 采样窗口 |
| ECN | RFC 3168 | 显式拥塞通知（ECE/CWR 标志） |

## 7. 时间与事件

| 术语 | 符号 | 含义 |
|------|------|------|
| 时间推进 | `advance(now_ns)` | 驱动全部定时器到期检查 |
| 预算推进 | `advanceBounded` / `advanceWithTimeBudget` | 限制单次处理的定时器数/时长 |
| 截止时间 | `Deadline` | `nextDeadline()` 返回，供后端计算阻塞超时 |
| 时间轮 | `TimerWheel` | 层级轮，`add/remove/advance/fastForward` |
| 到期堆 | `deadline_heap` | 与时间轮混合，保证最近到期精确 |
| 定时器 ID | `TimerId` | 直接数组映射（`id_to_slot`/`id_gen`），11ns 级操作 |
| 事件队列 | `EventQueueCtx` | 定长环，2 的幂取模 |
| 临界事件 | critical event | `closed`/`reset`/`err`，队列满时优先覆盖 `recv_ready` |

## 8. 观测与工程

| 术语 | 含义 |
|------|------|
| `stage_*` | 流水线阶段计数器，用于定位"第一丢弃级"（[13](13-observability.md) §2.3） |
| `PerfProbe` | 纳秒级分段计时结构，配 `*_calls` 求均值 |
| direct benchmark | `bench-*-direct` 系列，真实路径压测，作为性能基线口径 |
| `zig test` 型基准 | `tests/perf_test.zig`，仅作兼容回归参考 |
| fail-closed 门禁 | `script/ci_gate.sh`，任一阶段失败即整体失败 |
| 批处理 | `ingestBatch` 按 `BATCH_SIZE`（`-Dbatch_size`，默认 64）收齐即刷；`processFrameBatch` 自身的向量化段宽是另一符号 `BATCH_SEGMENT_LIMIT`（固定 64） |

## 9. 相关章节

- 全部章节索引：[Home](Home.md)、[docs/INDEX.md](../INDEX.md)
- 架构总览：[02](02-architecture.md)
- 端到端图解：[19](19-dataflow-diagrams.md)

---

**上一章**：[17 故障排查 FAQ](17-troubleshooting.md) ｜ **下一章**：[19 端到端数据流图解](19-dataflow-diagrams.md) ｜ **返回**：[Wiki 首页](Home.md)
