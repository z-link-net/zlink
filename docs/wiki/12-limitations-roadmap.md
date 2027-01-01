# 12 限制与路线图

[← 返回 Wiki 首页](Home.md)

## 1. 当前实现边界（README「当前限制」源码核查版）

| # | 限制 | 现状与证据 |
|---|------|-----------|
| 1 | ICMP 差错生成 | ✅ 已修复（2026-10-31，见 §1.1 F-15）：UDP 未命中会话时回 IP Port Unreachable（v4 Type 3/Code 3、v6 Type 1/Code 4），带 RFC 不应答过滤与限速，4 条 RX 路径（单帧快/慢路径 v4、v6、批量 v4）全覆盖。**保留边界**：Time Exceeded 不生成（引擎不转发、无 TTL/Hop-Limit 递减路径，非缺陷）|
| 2 | `writeNextTx()` 是兼容性序列化接口 | 适合测试/简单集成；真实驱动路径应直接消费 `tx_ring`（`flushTx`），见 [02 架构](02-architecture.md) §4 |
| 3 | TCP ACK 策略未定型 | Delayed ACK 与拥塞控制联动仍在收敛（README 原文），RFC 5961/PRR/TLP/GRO 均以默认关闭开关形式存在，待 A/B（门控默认值与 RFC 对应见 [16](16-protocol-compliance.md)） |
| 4 | IPv6 会话查找以本地端口回退为主 | 双栈精确索引语义未完全收敛（[src/session/table.zig](../../src/session/table.zig) 的 `*Unified/*6` 函数族），见 [05](05-session-table.md) §4 |
| 5 | 性能基线口径 | 以 direct benchmark 为准，`zig test` 型基准仅作回归参考，见 [10](10-build-testing.md) §2 |
| 6 | 单线程 | Engine 无内部锁；跨线程仅 SPSC 环一种原语；多核靠每核一个 Engine（session/pool/ring 均 per-core 设计） |
| 7 | 拥塞控制可插拔但基础 | README：当前实现仍以基础能力为主；BBRv2 等高级算法默认不启用 |
| 8 | 不做 VLAN | [src/l2/ethernet.zig](../../src/l2/ethernet.zig) 注释明示仅处理 14 字节基础头 |
| 9 | IPv6 扩展头与分片 | ✅ 已接入 RX（2026-10-31，见 §1.1 F-11）：`parseWithExtensions` 跳过 {0,43,51,60}，分片交 `ipv6_reassembly` 重组后交付；`reassembly.ipv6_*` 两字段随之转正 |
| 10 | 配置字段存在“能通过校验但不生效” | ✅ 已清零（2026-10-31，见 §1.1 F-16/F-20）：`timers.arp_cache_timeout_ms`、`timers.ndp_cache_timeout_ms`、`tcp.init_cwnd_segments` 已接线；剩余 5 个字段全部落地——`memory.max_buffers`/`prealloc_buffers` 成为 `validate()` 硬约束、`memory.buffer_size` 定位为校验基准、`tcp.enable_nagle=true` 显式 `NotSupported`、`enable_stats` 删除。74 个字段中**没有**“完全无读取点”的字段，清单见 [04](04-config.md) §9 与 [fix-plan 附录 A/附录 C](../fix-plan.md) |
| 11 | TCP MSS / 窗口缩放是“半接线” | ✅ 已修复（2026-10-31，见 §1.1 F-12/F-13）：`engine_helpers.synOptionLayout` 成为 SYN/SYN-ACK 选项与本地缩放状态的单一来源；MSS 按 `mtu-40/60` 与 `tx_inline_payload_cap` 计算，对端 MSS 进入 `snd_mss` 并约束发送分段。**残留边界**：无状态 SYN Cookie（32 位纯 SipHash）无法保存对端 WS/MSS，被动打开按未知处理（`snd_wscale=0`、`peer_mss=0`，只会低估窗口，不会超发），见 [06](06-tcp-stack.md) §9.4 |
| 12 | 监听器容量语义与配置不符 | ✅ 已修复 2026-10-31（见 §1.1 F-18/F-19）：监听器仍占 TCP 槽位（可建连接 = `nextPow2(max_tcp_conn)` − 监听器数），这是设计而非缺陷；`max_listeners` 是真实配额（`listen()` 前置 `countActiveListeners >= max_listeners` 拒绝），两个从未写入的 `listener_buckets`/`listener_groups` 数组已删除，`calculateMemorySize()` 的 `handle_slots` 也去掉了该项；accept backlog 按 `max_pending_accepts` 定容，见 [04](04-config.md) §3.1 |

### 1.1 已修复项（2026-10-30 P0~P2 轮次）

| # | 原限制 | 修复内容 | 详节 |
|---|--------|----------|------|
| F-1 | ARP pending_queue PacketBuf 泄漏 | 四条退出路径均调用 `freePendingQueue`，由 `setPendingFreeFn` 注入池释放回调 | [20](20-arp-memory-safety.md) §2 |
| F-2 | ARP pending_queue 无界增长 | `MAX_PENDING_PACKETS=64` 上限，超限丢弃尾部最旧包 | [20](20-arp-memory-safety.md) §3 |
| F-3 | `max_rx_frames_per_conn` u16 溢出 | `validate()` 补充 ≤ 32768 检查 | [04](04-config.md) §3.1 |
| F-4 | `timer_capacity` 无上限校验 | `validate()` 补充 ≤ `MAX_TIMERS=65536` 检查 | [04](04-config.md) §3.1 |
| F-5 | 热路径 `warn` 日志风暴 | RX/TCP/SYN Cookie/事件 8+ 处 `warn` 降级为 `debug` | [22](22-log-derating-hotpath.md) §2-§3 |
| F-6 | SLOW 日志 ReleaseFast 开销 | `builtin.mode != .Debug` 前置守卫 | [22](22-log-derating-hotpath.md) §4 |
| F-7 | Timer lagging 日志风暴 | 每 256 次仅输出 1 次 | [22](22-log-derating-hotpath.md) §7 |
| F-8 | `conn.zig` `staged_kind` `unreachable` 崩溃 | 替换为 `std.log.err + return` 安全回退 | — |
| F-9 | accept backlog 每监听器固定 65536 项（≈4.25 MiB） | `TcpSession.backlog_capacity` 按 `max_pending_accepts` 定容（默认 ≈17 KiB），环取模同步切换 | [04](04-config.md) §3.1 |
| F-10 | IPv4 分片重组包被丢弃（重组成功但零交付） | `reassemble()` 只重建裸 L3 包，而 `processFrame` 按 L2 帧解析 → 新增 `resealL2Header()` 补回 14 B 以太网头；IPv4/IPv6 重组共用 | [08](08-udp-l2l3.md) §9 |
| F-11 | IPv6 扩展头与分片未接入 RX | 新增 `ipv6.parseWithExtensions()`（复用 `parseExtHeaders` 单一实现，扩展 `frag_pos`）；`Engine.rx.ipv6_reassembly` 按 `cfg.reassembly.ipv6_*` 初始化 + `deinit` + tick `gc`；RX 分支跳扩展头/走重组；262 个测试通过（2026-10-31） | [08](08-udp-l2l3.md) §5、§9 |
| F-12 | SYN/SYN-ACK 的 WS 选项与本地缩放状态各自漂移（`enable_sack=false` 时不发 WS 却仍按 `rcv_wscale` 缩放） | `helpers.synOptionLayout()` / `writeSynOptions()` 统一线上字节与会话状态；主动打开仅在本地确实发了 WS 时接受对端 WS；被动打开保守不缩放 | [06](06-tcp-stack.md) §9.4 |
| F-13 | SYN 的 MSS 选项写死 1460，对端 MSS 无消费点 | `helpers.localMss()` = min(mtu−40/60, `tx_inline_payload_cap`)；新增 `peer_mss`/`snd_mss`（热镜像同步），普通/TSO/外部缓冲发送统一按 `snd_mss` 收敛；`TxFrameMeta` 只带 `tcp_opt_len`，选项字节由 `serializeTx` 按同一份 cfg 生成 | [06](06-tcp-stack.md) §9.4 |
| F-14 | fast parser 不解析 MSS/WS，主动打开读不到对端参数 | `ParsedTcpOptions`/`TcpParsedMeta` 增 `mss`/`wscale` 并在合成 `TcpView` 时透传（否则 SYN-ACK 选项永远为 null） | [06](06-tcp-stack.md) §9.4 |
| F-15 | UDP 无监听会话不回 ICMP 差错（ZL-05） | 新增 `engine.sendIcmpPortUnreachable`：限速（复用 `cfg.tcp.icmp_rate_*`）→ RFC 1122/4443 不应答过滤 → `buildUdpPortUnreachableV4/V6` → `tx_ring`；回填上限 v4 548 B / v6 1232 B；`Stats` 增 `icmp_errors_sent/suppressed/dropped`；4 条 RX 路径共用；顺带补回 Phase 1 缺失的 IPv6 HBH+UDP e2e | [08](08-udp-l2l3.md) §6、[16](16-protocol-compliance.md) §3 |
| F-16 | `arp_cache_timeout_ms` / `ndp_cache_timeout_ms` / `init_cwnd_segments` 改值无效（ZL-06） | `ArpCache.timeout_ns`（3 处 `expires_at_ns`）与 `NeighborCache.reachable_time_ns`（7 处 `expires_ns`）由 `engine_init` 注入；`initCc(..., init_cwnd_segments)` → `Bbr/Bbr2/NewReno.initWithCwnd`，`ccInit` 重置时复用；`validate()` 补 `ndp_cache_timeout_ms == 0` 拒绝 | [04](04-config.md) §4/§5/§9、[06](06-tcp-stack.md) §9.1/§9.2、[08](08-udp-l2l3.md) §3/§7 |
| F-17 | `ProtocolTable.bucketStatsAll()` 的碰撞统计恒为 0（Phase 4 新发现，**2026-10-31 已修**） | 插入走 `shard.level1_groups`/`level2_groups`，而统计只遍历从未被写入的 `shard.buckets`。现在把两类承载结构都当作“承载槽”统一计数：主桶链计**链长**、组相联组计**占用路数**（≤ 8）；拆出 `chainDepth()` 与 `groupOccupancy()`（后者用 `@Vector(8,u8)` 一次比较 8 路 + `@popCount`）。`max_chain > 8` 才意味着主桶链溢出，那才是真实碰撞退化 | [05](05-session-table.md) §3、[fix-plan 附录 B](../fix-plan.md) |
| F-18 | 监听器碰撞统计读两个从未写入的数组（ZL-07） | `SessionTable` 删除 `listener_buckets`/`listener_groups` 字段及 alloc/memset/free；`listenerBucketStats()` 改为复用 `bucketStats(self.tcp)`——监听器本就在 TCP 表里。旧实现返回值恒为 0 | [05](05-session-table.md) §3、[04](04-config.md) §3.1 |
| F-19 | 内存预算与实现不同源（ZL-08/ZL-09/ZL-11） | `handle_slots` 去掉 `max_listeners`（监听器从 TCP 槽位池分配，旧公式高估）；`session_mem` 从 `max_tcp_conn × 1024` 改为真实 `@sizeOf(TcpSessionEntry)+@sizeOf(TcpSession)`（实测 2488 B，旧公式低估）并补齐 UDP 侧；新增 `backlog_mem`（`max_listeners × min(max_pending_accepts, 65536) × 68 B`）；`route.zig` 注释 16MB → 64 MiB | [04](04-config.md) §8 |
| F-20 | 5 个“能通过校验但不生效”的字段（ZL-16） | `max_buffers`/`prealloc_buffers` 改为 `validate()` 硬约束（= 三级池之和 / = `max_buffers`）；`buffer_size` 明确定位为 `packet_headroom` 校验基准（slab 尺寸固定 2048）；`tcp.enable_nagle=true` → `Error.NotSupported`（Nagle 未实现，静默无效改为显式失败）；`TableConfig.enable_stats` 删除 | [04](04-config.md) §2/§7/§9 |
| F-21 | `core/validation.zig` 是预留库（ZL-10） | 删除 326 行文件 + `lib.zig` 导出 + `engine_test` 的 `@embedFile`；全仓无残留。RX 真实防线在 `engine_rx_frame`/`engine_rx_batch` 的内联检查里。代价：随文件删除 4 条自带单测 | [01](01-overview.md) §2、[14](14-dos-flowcontrol.md) §6 |
| F-22 | 批量 RX 段宽与 `-Dbatch_size` 语义混淆（ZL-15） | 新增 `batch.BATCH_SEGMENT_LIMIT = 64`，`processFrameBatch` 的 `@min(frames.len, 64)` 与 5 个栈上分阶段数组全部改为引用该符号；`BATCH_SIZE` 明确为 `ingestBatch` 组批深度（可配置），段宽固定 | [02](02-architecture.md) §8、[19](19-dataflow-diagrams.md) §4 |
| F-23 | 下游映射层无上限钳制（ZL-14） | zlstack 两处映射对 `max_rx_frames_per_conn` 钳制到 32768（与 `validate()` 上限一致）并 warn；`tcp_enable_nagle = true` 同样 warn（内核侧会被 `NotSupported` 拒绝） | [fix-plan 附录 B](../fix-plan.md) |

> 完整的待修清单、优先级与验收门禁见 [docs/fix-plan.md](../fix-plan.md)。
> 测试基线：当前 **286** 个测试全通过（`zig build test --summary all`）。口径：HEAD 250 → Phase 0 251 → Phase 1 262 → Phase 2 270 → Phase 3 **284** → Phase 4 **285** → F-17 修复 **286**。
> Phase 3 新增 14 条（ZL-05 8 条 + ZL-06 6 条），其中含 Phase 1 重建后未恢复的 IPv6 HBH+UDP e2e（已补回，缺口清零）。
> Phase 4 删除 `validation.zig`（自带 4 条）后为 280，新增 5 条（`config` 2、`engine` 2、`batch` 1）→ **285**。
> F-17 修复新增 1 条（`ProtocolTable.bucketStatsAll counts groups and the main bucket chain`），并强化了既有的 `listener collision stats reflect the shared tcp table`（原断言“两边相等”在双 0 时也成立，现先断言空表 0、`listen()` 后必须为 1）→ **286**。

## 2. 扩展准入条件（README 原文约束，作为仓库纪律）

在继续扩 IPv6 双栈、ICMPv6、ACK 策略或更复杂 TX 抽象前，必须满足：

1. `Engine` 保持主边界聚合器角色，新增运行时状态收进内部子系统，**不回到顶层平铺字段**；
2. TCP 状态迁移统一走 `src/l4/tcp/tcp_state.zig` 的 `transition(...)`；
3. direct benchmark 输出必须能解释热路径结果，至少覆盖 queue/ring/event/pool/reassembly
   真实统计（`Stats.stage_*` 诊断计数器体系即为此准备）；
4. `README.md` 与本 Wiki（尤其本章 §1 实现边界）对当前实现边界保持一致
   ——本 Wiki 同步维护（见首页核查声明）。

## 3. 已知文档/路径漂移点（编写本 Wiki 时发现；README 三处已于 2026-10-30 修正）

| 位置 | 问题 | 状态 |
|------|------|------|
| README 快速开始 | 曾写 `./scripts/ci_gate.sh` | ✅ 已修复（2026-10-30）：现为真实路径 `./script/ci_gate.sh`（`scripts` 软链仍存在，但不建议引用） |
| README 项目结构 | 曾提到顶层 `src/tcp/`、`src/udp/` | ✅ 已修复（2026-10-30）：现为 `src/l4/` 下的 `tcp/`、`udp/`，并同步补全 `l4/checksum.zig` 与 `cc/` 目录 |
| README 项目结构 | 曾写 `src/core/engine_rx.zig`、`src/core/engine_tx.zig` | ✅ 已修复（2026-10-30）：实际位于 `src/core/rx/`、`src/core/tx/` 子目录（含 `engine_rx_batch/frame/parser`、`engine_tx_compat`） |
| `.claude/roadmap.md` | 阶段 2 引用的 `src/netif/netif.zig`、`src/core/loop.zig`、`src/tcp/*` 均不存在 | ⚠️ 未修正：早期规划稿；runtime/backend 已降级为过渡兼容层并被移除，当前结构以 [01](01-overview.md) §6 为准 |
| `docs/02_architecture.md`、`docs/02_architecture_en.md` | 小节标题仍写 `src/core/engine_rx.zig` / `engine_tx.zig`（顶层） | ✅ 已解决（2026-10-31）：整套旧编号文档（中英 30 篇）已删除，以本 Wiki 为唯一事实来源 |

### 3.1 Wiki 自身的事实修正（2026-10-30 逐条回源码复核）

以下均为本 Wiki 早期版本的描述与源码不符之处，已全部修正（保留记录以防回滚）；
前 8 条来自第一次全量复核，中间 10 条来自第二次“协议层与 CC 层”暨参数接线专项，
最后 8 条来自后续“全量字段接线 + IPv6 接收路径 + TcpConfig 半接线 + TableConfig 容量语义”复核：

| 章节 | 原描述 | 源码事实 |
|------|--------|----------|
| [02](02-architecture.md) §7、[06](06-tcp-stack.md) §3 | SYN Cookie 由 `DosProtector.isNearExhaustion()` 触发 | 服务端 accept 路径**恒走 Cookie**；`isNearExhaustion()` 仅定义+自测，引擎未调用 |
| [06](06-tcp-stack.md) §3 | `syn_cookie_key` 源自 `hash_seed` | 由 `platform.random()` 随机；仅 `builtin.is_test` 用固定字面量 |
| [05](05-session-table.md) §4 | 曾按配置容量压缩 `PortMap`，不同端口可别名覆盖 | 现覆盖 65536 个端口；完整映射占用见该页 |
| [05](05-session-table.md) §3 | 会话哈希为 SipHash、默认 seed 为 0 | 自定义乘法-雪崩混列；未配置时从 getrandom 取随机 16 字节 |
| [02](02-architecture.md) §8、[10](10-build-testing.md) §1、[17](17-troubleshooting.md) §10、[18](18-glossary.md) | `-Dbatch_size` 决定单轮向量化批大小 | `BATCH_SIZE` 只管 `ingestBatch` 组批深度；`processFrameBatch` 的段宽是独立的固定量（**2026-10-31 已符号化**为 `BATCH_SEGMENT_LIMIT = 64`，见 §1.1 F-22） |
| [13](13-observability.md) §5 | 仅描述 critical 事件覆盖 `recv_ready` | 补充：`recv_ready`/`send_ready` 同类合并；满队列两级腾位 |
| [09](09-memory-timer.md) §4 | 时间轮与堆职责笼统描述为“兜底” | 明确 `schedule` 双写、tick=1ms、early_requeue、`compactHeap` 阈值与 fastForward 必要性 |
| [14](14-dos-flowcontrol.md) §2.5 | 曾记录 `enable_syn_cookie` 为死字段、UDP/ICMP/每 IP 未接线 | **2026-12-21 已接线**：`Config.dos` 暴露 + 引擎热路径消费 + zlstack `[zlink] dos_*` 映射；`allowSyn` 仍受 `last_now_ns > 1e9` 前提约束 |
| [08](08-udp-l2l3.md) §3 | ARP 状态机写作 `complete/incomplete`，且 `arp_cache_timeout_ms` 生效 | 实际五态为 `incomplete/reachable/stale/delay/probe`；该配置字段当时未接线，老化硬编码 30s（**2026-10-31 已接线**，见 §1.1 F-16）|
| [08](08-udp-l2l3.md) §11 | `validation.zig` 是 RX 解析前的统一防线 | 全仓除自测与 `@embedFile` 外无调用点，属预留库；真实防线在 `engine_rx_batch/frame` 的内联检查（**2026-10-31 已删除该文件**，见 §1.1 F-21）|
| [08](08-udp-l2l3.md) §8 | DXR 24-8 的一级表占用 16MB（照抄源码注释） | `alloc(u32, 1 << 24)` 实为 **64 MiB**，注释算术不一致；且该表为懒分配 |
| [07](07-congestion-control.md) §5、[16](16-protocol-compliance.md) §1 | 当前默认 CC 为 BBRv1 / NewReno 默认启用 | `Engine.init` 注入 **`noop`**；任何真实算法都需 `initWithCc` 显式注入 |
| [07](07-congestion-control.md) §3 | probe_bw 使用 RFC 增益 1.25 / 0.75 | `smooth_pacing` 默认 `true` → 实际用**平滑组 1.15 / 0.85**（“方案 07C”）|
| [07](07-congestion-control.md) §2 | NewReno 恢复期仅靠 cwnd = ssthresh+3MSS 膨胀 | 已实现 PRR（`on_ack_info`）；`ssthresh = max(cwnd/2, 2×MSS)`，且无 pacer 槽位 |
| [16](16-protocol-compliance.md) §3 | ICMP 差错报文“常量已定义但无生成路径” | `buildDestUnreach` / `buildTimeExceeded` 已实现且有单测，但 `engine_icmp.zig` 当时未接线（**2026-10-31 Port Unreachable 已接线**，见 §1.1 F-15）|
| [16](16-protocol-compliance.md) §4 | （未记录） | 新增：UDP-v6 校验和为 0 被当作合法跳过（违背 RFC 8200）；ARP 老化时间曾不读配置（**已接线**）|
| [06](06-tcp-stack.md) §9（新增）| 未区分“可配置”与“已生效” | 实测当时：`arp_cache_timeout_ms`、`ndp_cache_timeout_ms`、`init_cwnd_segments` 与 `TimeoutConfig` 六个字段中的五个均**无消费点**（前三项 **2026-10-31 已接线**，见 §1.1 F-16）|
| [19](19-dataflow-diagrams.md) §4 | 半开衰减周期写作 2s | 实为 `tcp_syn_timeout_ms = 30000ms`；当时整组 DoS 阈值不可经 Config 覆盖（2026-12-21 起可经 `Config.dos` / zlstack `[zlink] dos_*` 配置，见 [14](14-dos-flowcontrol.md) §2.5）|
| [08](08-udp-l2l3.md) §5、§9 | IPv6 “扩展头链遍历”与“分片重组”写成已生效 | 两者均为库能力：`ipv6.parse` 的 `payload_offset` 恒 40，`parseExtHeaders`/`parseFragHdr`/`ipv6_reassembly` 仅单测调用、引擎未实例化；**IPv6 分片包直接丢**（新增 [17](17-troubleshooting.md) §9 排障条目）|
| [04](04-config.md) §2、§9 | `buffer_size` / `max_buffers` / `prealloc_buffers` 描述为有效约束 | `Pool.initWithConfig` 只读 `pool_size_*` 与 `packet_headroom`，三者**均无运行时消费点**；全量 72 字段核验后汇总为 §9 未接线总表 |
| [04](04-config.md) §5、[16](16-protocol-compliance.md) §2 | `enable_nagle` = “关闭即等价 TCP_NODELAY” | 该字段**无读取点**，实现里不存在 Nagle 合流；`enable_stats` 同属死字段（**2026-10-31 已处理**：`enable_nagle=true` 显式 `NotSupported`、`enable_stats` 删除，见 §1.1 F-20）|
| [06](06-tcp-stack.md) §9.2 | `TcpConfig` 表将 `enable_nagle` 标为 ✅（与 [04](04-config.md)/[16](16-protocol-compliance.md) 矛盾） | 自查发现：应为 ❌ 死字段，已统一；同时把 `rcv_wscale`/`default_mss`/`enable_sack` 改标 ⚠️ 并新增 §9.4 半接线说明 |
| [06](06-tcp-stack.md) §9.4（新增）、[16](16-protocol-compliance.md) §1 | 未记录 MSS/WS 的实现偏差 | 实测：SYN/SYN-ACK 的 MSS 写死 1460；对端 MSS 无消费点；被动打开 `snd_wscale = cfg.rcv_wscale`（不读对端 WS）；`enable_sack=false` 连带关掉 WS 选项但仍按 ×128 换算窗口 |
| [04](04-config.md) §3 | `TableConfig` 写作 12 字段，只列“语义与校验” | 实为 **14** 字段；重写为“实际分配 + 一致性”双列，并新增 §3.1 四个陷阱（监听器占 TCP 槽、backlog 4.25 MiB/监听器、`max_rx_frames_per_conn` 的 u16 溢出、`timer_capacity` 无上限）|
| [04](04-config.md) §3.1、[09](09-memory-timer.md) §4（**代码已修**）| `validate()` 缺 u16 与时间轮上限（仅文档记录） | 已在 [core/config.zig](../../src/core/config.zig) `validate()` 补 `max_rx_frames_per_conn > 32768 → Invalid`、`timer_capacity > MAX_TIMERS → Invalid`，并加两条 `expectError` 单测；`zig build test` 251/251 通过（2026-10-30）|
| [05](05-session-table.md) §1 | `udpSlotBase()` = “tcp 容量 + listener 容量起”；`totalHandleSlots()` 含 listener | 实为 `udpSlotBase() = tcp_slot_count`（不含 listener），`totalHandleSlots() = tcp+udp+1` |
| [04](04-config.md) §3.1 陷阱 2（**代码已修**）| accept backlog 每 listener 固定 65536 项（≈4.25 MiB），与 `max_pending_accepts` 无关 | `TcpSession` 新增 `backlog_capacity`，`ensureBacklogSlice(max_limit)` 按 `clamp(值,1,65536)` 定容，环取模随之切换；默认 256 → ≈17 KiB/监听器；新增定容单测，`zig build test` 251/251 通过（2026-10-30）|
| [04](04-config.md) §8 | 内存预算的 `handle_slots` 含 `max_listeners`，且未计 accept backlog | 实现侧不含 listener（高估）；backlog 未计入（低估，≈68 B × `max_pending_accepts`/监听器）；已加偏差说明。**2026-10-31 已与实现同源**（`handle_slots` 去 listener、`session_mem` 用真实 `@sizeOf`、补 `backlog_mem`，见 §1.1 F-19）|
| [08](08-udp-l2l3.md) §5、§9、[16](16-protocol-compliance.md) §4、[17](17-troubleshooting.md) §9（**代码已修**）| 写“IPv6 扩展头链遍历 / 分片重组为库能力，引擎未接线” | 已接线：`ipv6.parseWithExtensions()` + `Engine.rx.ipv6_reassembly`（init/deinit/tick gc）+ RX 分支；新增扩展头/HBH+UDP、IPv6 分片 e2e、乱序分片、扩展头组合与越界等 11 条测试；`zig build test` 262/262（2026-10-31）|
| [12](12-limitations-roadmap.md) §1 第 1 条（**代码已修**）| “IPv4 分片重组已接入主路径”的结论不完整 | 重组器只产出裸 L3 包，`processFrame` 按 L2 解析 → 重组结果被丢；已补 `resealL2Header()` 并新增 IPv4 分片 UDP 端到端用例（F-10）|
| [05](05-session-table.md) §3（**F-17，代码已修**）| 碰撞统计（最大链长/平均桶深）在文档中被当作可用诊断指标 | `ProtocolTable.bucketStatsAll()` 遍历的 `shard.buckets` **从未被写入**（插入走 `level1_groups`/`level2_groups`）→ `getMaxCollisionChainLength()`/`getAverageBucketDepthX100()` 恒为 0；监听器统计复用 TCP 表后同样受影响。**2026-10-31 已修**：组相联组的占用路数也计入承载槽，`max_chain > 8` 才是真实碰撞退化 |
| [06](06-tcp-stack.md) §9.2/§9.4、[04](04-config.md) §9、[16](16-protocol-compliance.md) §1（**代码已修**）| 写“MSS 写死 1460 / 对端 MSS 无消费点 / 被动打开不读对端 WS / `enable_sack=false` 连带关掉 WS” | 已修（F-12/F-13/F-14）：`synOptionLayout` 统一线上选项与会话状态；`localMss` 按 MTU 与内联上限算 MSS；`peer_mss`/`snd_mss` 约束三路发送；fast parser 解析 MSS/WS；270/270 通过（2026-10-31）。残留：无状态 Cookie 无法携带对端 WS/MSS（保守不缩放）|

## 4. 演进脉络（git 历史核实的近期主线）

```
0245521 feat: BBRv2、TLP、PRR、GRO 软聚合          ← 高级恢复/聚合能力落地（默认关）
eff0548 feat: DoS 防护 + TCP 会话查询性能优化
602bb30 feat: TCP 接收窗口流控（wscale + 最大窗口配置）
73ae75b refactor(tcp): TCP 选项长度调整
8d198f1 feat: 包处理性能优化 + 半开连接管理
af461b4 perf: TCP 热字段前移消除 cache miss
c610175 perf(checksum): IPv6 校验和 + SIMD 加速
6e89845 fix(session): 连接代数赋值逻辑修正          ← HEAD (dev)
```

方向判读：当前迭代重心在**热路径性能**（cache/SIMD/快速路径）与**压力语义完备性**
（半开/DoS/窗口流控），高级协议特性（5961/PRR/TLP/GRO/BBRv2）采取
"实现先行、默认关闭、A/B 后开"的 gated rollout 策略。

## 5. 路线图（既有规划口径）

`.claude/roadmap.md` 的"一句话路线"与阶段划分虽已过时（文件路径漂移，见 §3），
但其总原则仍是当前工作的准绳：**先打通最小链路，再逐层增加复杂度**；
阶段 5/6/7（可观测性、TCP 最小可用、工程化收尾）均已大体完成——
per-core stats、drop reason counters（stage_* 诊断）、CI 门禁、正式 README 已落地。

面向下一阶段的自然延伸（与 README 限制清单一一对应）：

- IPv6 双栈索引收敛（消除端口回退路径）与 ICMPv6 Destination Unreachable 生成；
- ACK 策略与 CC 联动的定型（5961/PRR/TLP 的 A/B 与默认值翻转）；
- GRO 阶段 A（网卡 RSC）/阶段 B（软聚合）的实测开闸；
- zlstack 共享引擎（Phase 2+）接缝的固化验证。

## 6. 相关文档

- 实现边界与路线图：即本章（§1 实现边界、§2 扩展准入条件）；
- 架构与代码地图：[02](02-architecture.md)、[15](15-code-map.md)；
- 外部集成：[11](11-integration.md)；
- 缺陷台账与验收门禁：[docs/fix-plan.md](../fix-plan.md)；
- 文档导航：[docs/index.md](../index.md)；
- 体系级：[docs/index.md](../../../docs/index.md)（工作区根）。

> 旧的编号设计文档（`docs/01_guide.md` ~ `docs/15_flow-tcp-state-machine.md`，中英 30 篇）
> 已于 2026-10-31 全部删除：它们写于 2026-07，与当前实现的文件路径、调用链、状态机
> 细节均已漂移，并与本 Wiki 形成双重事实来源。

---

**上一章**：[11 外部集成指南](11-integration.md) ｜ **下一章**：[13 可观测性与诊断](13-observability.md) ｜ **返回**：[Wiki 首页](Home.md)
