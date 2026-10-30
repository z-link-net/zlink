# 12 限制与路线图

[← 返回 Wiki 首页](Home.md)

## 1. 当前实现边界（README「当前限制」源码核查版）

| # | 限制 | 现状与证据 |
|---|------|-----------|
| 1 | ICMPv6 仅部分支持 | Echo/NDP 可应答，**不生成** Destination Unreachable（engine.zig 注释：死代码 stub 已删除，未来实现落点 engine_icmp.zig）；IPv4 分片重组已接入主路径 |
| 2 | `writeNextTx()` 是兼容性序列化接口 | 适合测试/简单集成；真实驱动路径应直接消费 `tx_ring`（`flushTx`），见 [02 架构](02-architecture.md) §4 |
| 3 | TCP ACK 策略未定型 | Delayed ACK 与拥塞控制联动仍在收敛（README 原文），RFC 5961/PRR/TLP/GRO 均以默认关闭开关形式存在，待 A/B（门控默认值与 RFC 对应见 [16](16-protocol-compliance.md)） |
| 4 | IPv6 会话查找以本地端口回退为主 | 双栈精确索引语义未完全收敛（[src/session/table.zig](../../src/session/table.zig) 的 `*Unified/*6` 函数族），见 [05](05-session-table.md) §4 |
| 5 | 性能基线口径 | 以 direct benchmark 为准，`zig test` 型基准仅作回归参考，见 [10](10-build-testing.md) §2 |
| 6 | 单线程 | Engine 无内部锁；跨线程仅 SPSC 环一种原语；多核靠每核一个 Engine（session/pool/ring 均 per-core 设计） |
| 7 | 拥塞控制可插拔但基础 | README：当前实现仍以基础能力为主；BBRv2 等高级算法默认不启用 |
| 8 | 不做 VLAN | [src/l2/ethernet.zig](../../src/l2/ethernet.zig) 注释明示仅处理 14 字节基础头 |
| 9 | IPv6 扩展头与分片未接入 RX | `ipv6.parse` 只解析 40 字节基本头，`parseExtHeaders`/`parseFragHdr`/`ipv6_reassembly`（均带单测）未接线；`next_header ∈ {0,43,44,51,60}` 的包直接丢并推 `NotSupported`，见 [08](08-udp-l2l3.md) §5、[17](17-troubleshooting.md) §9 |
| 10 | 配置字段存在“能通过校验但不生效” | 72 个 `Config` 字段中有 10 个无运行时读取点，逐字段清单见 [04](04-config.md) §9 |
| 11 | TCP MSS / 窗口缩放是“半接线” | `default_mss` 只管 CC、不分段；SYN 的 MSS 选项写死 1460；对端 MSS 未消费；被动打开不读对端 WS 且 `enable_sack=false` 时不再通告缩放，见 [06](06-tcp-stack.md) §9.4 |
| 12 | 监听器容量语义与配置不符 | 监听器占 TCP 槽位（可建连接 = 槽位 − 监听器数）；`max_listeners` 仅决定两个无人读取的数组大小；accept backlog 已改为按 `max_pending_accepts` 定容，见 [04](04-config.md) §3.1 |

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

## 2. 扩展准入条件（README 原文约束，作为仓库纪律）

在继续扩 IPv6 双栈、ICMPv6、ACK 策略或更复杂 TX 抽象前，必须满足：

1. `Engine` 保持主边界聚合器角色，新增运行时状态收进内部子系统，**不回到顶层平铺字段**；
2. TCP 状态迁移统一走 `src/l4/tcp/tcp_state.zig` 的 `transition(...)`；
3. direct benchmark 输出必须能解释热路径结果，至少覆盖 queue/ring/event/pool/reassembly
   真实统计（`Stats.stage_*` 诊断计数器体系即为此准备）；
4. `README.md`、`docs/02_architecture.md`、`docs/05_limits.md` 对当前实现边界保持一致
   ——本 Wiki 同步维护（见首页核查声明）。

## 3. 已知文档/路径漂移点（编写本 Wiki 时发现；README 三处已于 2026-10-30 修正）

| 位置 | 问题 | 状态 |
|------|------|------|
| README 快速开始 | 曾写 `./scripts/ci_gate.sh` | ✅ 已修复（2026-10-30）：现为真实路径 `./script/ci_gate.sh`（`scripts` 软链仍存在，但不建议引用） |
| README 项目结构 | 曾提到顶层 `src/tcp/`、`src/udp/` | ✅ 已修复（2026-10-30）：现为 `src/l4/` 下的 `tcp/`、`udp/`，并同步补全 `l4/checksum.zig` 与 `cc/` 目录 |
| README 项目结构 | 曾写 `src/core/engine_rx.zig`、`src/core/engine_tx.zig` | ✅ 已修复（2026-10-30）：实际位于 `src/core/rx/`、`src/core/tx/` 子目录（含 `engine_rx_batch/frame/parser`、`engine_tx_compat`） |
| `.claude/roadmap.md` | 阶段 2 引用的 `src/netif/netif.zig`、`src/core/loop.zig`、`src/tcp/*` 均不存在 | ⚠️ 未修正：早期规划稿；runtime/backend 已降级为过渡兼容层并被移除，当前结构以 [01](01-overview.md) §6 为准 |
| `docs/02_architecture.md`、`docs/02_architecture_en.md` | 小节标题仍写 `src/core/engine_rx.zig` / `engine_tx.zig`（顶层） | ⚠️ 未修正：属早期设计文档；实际路径见 [15](15-code-map.md) §3 与 [02](02-architecture.md) |

### 3.1 Wiki 自身的事实修正（2026-10-30 逐条回源码复核）

以下均为本 Wiki 早期版本的描述与源码不符之处，已全部修正（保留记录以防回滚）；
前 8 条来自第一次全量复核，中间 10 条来自第二次“协议层与 CC 层”暨参数接线专项，
最后 8 条来自后续“全量字段接线 + IPv6 接收路径 + TcpConfig 半接线 + TableConfig 容量语义”复核：

| 章节 | 原描述 | 源码事实 |
|------|--------|----------|
| [02](02-architecture.md) §7、[06](06-tcp-stack.md) §3 | SYN Cookie 由 `DosProtector.isNearExhaustion()` 触发 | 服务端 accept 路径**恒走 Cookie**；`isNearExhaustion()` 仅定义+自测，引擎未调用 |
| [06](06-tcp-stack.md) §3 | `syn_cookie_key` 源自 `hash_seed` | 由 `platform.random()` 随机；仅 `builtin.is_test` 用固定字面量 |
| [05](05-session-table.md) §3 | `PortMap` 是 65536 项固定直映射 | 容量为 `nextPow2AtLeast(容量×2, 64)`，且 `put` 无冲突链（可静默覆盖） |
| [05](05-session-table.md) §3 | 会话哈希为 SipHash、默认 seed 为 0 | 自定义乘法-雪崩混列；未配置时从 getrandom 取随机 16 字节 |
| [02](02-architecture.md) §8、[10](10-build-testing.md) §1、[17](17-troubleshooting.md) §10、[18](18-glossary.md) | `-Dbatch_size` 决定单轮向量化批大小 | `BATCH_SIZE` 只管 `ingestBatch` 组批深度；`processFrameBatch` 按硬编码 64 分段（尾段递归） |
| [13](13-observability.md) §5 | 仅描述 critical 事件覆盖 `recv_ready` | 补充：`recv_ready`/`send_ready` 同类合并；满队列两级腾位 |
| [09](09-memory-timer.md) §4 | 时间轮与堆职责笼统描述为“兜底” | 明确 `schedule` 双写、tick=1ms、early_requeue、`compactHeap` 阈值与 fastForward 必要性 |
| [14](14-dos-flowcontrol.md) §2.5 | `enable_syn_cookie` 仅“未暴露到 Config” | 实为**死字段**（全仓无读取点）；并补充 `allowSyn` 仅在 `last_now_ns > 1e9` 时生效 |
| [08](08-udp-l2l3.md) §3 | ARP 状态机写作 `complete/incomplete`，且 `arp_cache_timeout_ms` 生效 | 实际五态为 `incomplete/reachable/stale/delay/probe`；该配置字段未接线，老化硬编码 30s |
| [08](08-udp-l2l3.md) §11 | `validation.zig` 是 RX 解析前的统一防线 | 全仓除自测与 `@embedFile` 外无调用点，属预留库；真实防线在 `engine_rx_batch/frame` 的内联检查 |
| [08](08-udp-l2l3.md) §8 | DXR 24-8 的一级表占用 16MB（照抄源码注释） | `alloc(u32, 1 << 24)` 实为 **64 MiB**，注释算术不一致；且该表为懒分配 |
| [07](07-congestion-control.md) §5、[16](16-protocol-compliance.md) §1 | 当前默认 CC 为 BBRv1 / NewReno 默认启用 | `Engine.init` 注入 **`noop`**；任何真实算法都需 `initWithCc` 显式注入 |
| [07](07-congestion-control.md) §3 | probe_bw 使用 RFC 增益 1.25 / 0.75 | `smooth_pacing` 默认 `true` → 实际用**平滑组 1.15 / 0.85**（“方案 07C”）|
| [07](07-congestion-control.md) §2 | NewReno 恢复期仅靠 cwnd = ssthresh+3MSS 膨胀 | 已实现 PRR（`on_ack_info`）；`ssthresh = max(cwnd/2, 2×MSS)`，且无 pacer 槽位 |
| [16](16-protocol-compliance.md) §3 | ICMP 差错报文“常量已定义但无生成路径” | `buildDestUnreach` / `buildTimeExceeded` 已实现且有单测，仅 `engine_icmp.zig` 未接线 |
| [16](16-protocol-compliance.md) §4 | （未记录） | 新增：UDP-v6 校验和为 0 被当作合法跳过（违背 RFC 8200）；ARP 老化时间不读配置 |
| [06](06-tcp-stack.md) §9（新增）| 未区分“可配置”与“已生效” | 实测：`arp_cache_timeout_ms`、`ndp_cache_timeout_ms`、`init_cwnd_segments` 与 `TimeoutConfig` 六个字段中的五个均**无消费点** |
| [19](19-dataflow-diagrams.md) §4 | 半开衰减周期写作 2s | 实为 `tcp_syn_timeout_ms = 30000ms`；且整组 DoS 阈值**不可经 Config 覆盖**（`DosProtector.init(.{})`）|
| [08](08-udp-l2l3.md) §5、§9 | IPv6 “扩展头链遍历”与“分片重组”写成已生效 | 两者均为库能力：`ipv6.parse` 的 `payload_offset` 恒 40，`parseExtHeaders`/`parseFragHdr`/`ipv6_reassembly` 仅单测调用、引擎未实例化；**IPv6 分片包直接丢**（新增 [17](17-troubleshooting.md) §9 排障条目）|
| [04](04-config.md) §2、§9 | `buffer_size` / `max_buffers` / `prealloc_buffers` 描述为有效约束 | `Pool.initWithConfig` 只读 `pool_size_*` 与 `packet_headroom`，三者**均无运行时消费点**；全量 72 字段核验后汇总为 §9 未接线总表 |
| [04](04-config.md) §5、[16](16-protocol-compliance.md) §2 | `enable_nagle` = “关闭即等价 TCP_NODELAY” | 该字段**无读取点**，实现里不存在 Nagle 合流；`enable_stats` 同属死字段 |
| [06](06-tcp-stack.md) §9.2 | `TcpConfig` 表将 `enable_nagle` 标为 ✅（与 [04](04-config.md)/[16](16-protocol-compliance.md) 矛盾） | 自查发现：应为 ❌ 死字段，已统一；同时把 `rcv_wscale`/`default_mss`/`enable_sack` 改标 ⚠️ 并新增 §9.4 半接线说明 |
| [06](06-tcp-stack.md) §9.4（新增）、[16](16-protocol-compliance.md) §1 | 未记录 MSS/WS 的实现偏差 | 实测：SYN/SYN-ACK 的 MSS 写死 1460；对端 MSS 无消费点；被动打开 `snd_wscale = cfg.rcv_wscale`（不读对端 WS）；`enable_sack=false` 连带关掉 WS 选项但仍按 ×128 换算窗口 |
| [04](04-config.md) §3 | `TableConfig` 写作 12 字段，只列“语义与校验” | 实为 **14** 字段；重写为“实际分配 + 一致性”双列，并新增 §3.1 四个陷阱（监听器占 TCP 槽、backlog 4.25 MiB/监听器、`max_rx_frames_per_conn` 的 u16 溢出、`timer_capacity` 无上限）|
| [04](04-config.md) §3.1、[09](09-memory-timer.md) §4（**代码已修**）| `validate()` 缺 u16 与时间轮上限（仅文档记录） | 已在 [core/config.zig](../../src/core/config.zig) `validate()` 补 `max_rx_frames_per_conn > 32768 → Invalid`、`timer_capacity > MAX_TIMERS → Invalid`，并加两条 `expectError` 单测；`zig build test` 251/251 通过（2026-10-30）|
| [05](05-session-table.md) §1 | `udpSlotBase()` = “tcp 容量 + listener 容量起”；`totalHandleSlots()` 含 listener | 实为 `udpSlotBase() = tcp_slot_count`（不含 listener），`totalHandleSlots() = tcp+udp+1` |
| [04](04-config.md) §3.1 陷阱 2（**代码已修**）| accept backlog 每 listener 固定 65536 项（≈4.25 MiB），与 `max_pending_accepts` 无关 | `TcpSession` 新增 `backlog_capacity`，`ensureBacklogSlice(max_limit)` 按 `clamp(值,1,65536)` 定容，环取模随之切换；默认 256 → ≈17 KiB/监听器；新增定容单测，`zig build test` 251/251 通过（2026-10-30）|
| [04](04-config.md) §8 | 内存预算的 `handle_slots` 含 `max_listeners`，且未计 accept backlog | 实现侧不含 listener（高估）；backlog 未计入（低估，≈68 B × `max_pending_accepts`/监听器）；已加偏差说明 |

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

## 6. 相关既有文档

- 设计与限制原文：[05_limits.md](../05_limits.md)、[02_architecture.md](../02_architecture.md)
- 代码风格与准入：[04_code-style.md](../04_code-style.md)、[10_contributing.md](../10_contributing.md)
- 发布流程：[09_release-process.md](../09_release-process.md)
- 调优：[11_tuning.md](../11_tuning.md)
- API 对齐：[13_api-alignment.md](../13_api-alignment.md)
- 体系级：[docs/INDEX.md](../../../docs/INDEX.md)

---

**上一章**：[11 外部集成指南](11-integration.md) ｜ **下一章**：[13 可观测性与诊断](13-observability.md) ｜ **返回**：[Wiki 首页](Home.md)
