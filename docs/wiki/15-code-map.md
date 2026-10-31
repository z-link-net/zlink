# 15 源码地图

[← 返回 Wiki 首页](Home.md)

> 全部数字由 `wc -l` 实测（2026-10-31，F-17 修复后重测）：**75 个 .zig 文件、约 32,260 行**（`src/` 下；
> 较 2026-10-30 的 76 文件/30,839 行少的 1 个文件是删除的 `core/validation.zig`）；
> 另加 `tests/` 2,876 行、`benchmark/` 1,028 行。
> 行数随代码演进会变，**职责描述比行数更可靠**。

## 1. 目录总览

| 目录 | 文件数 | 行数 | 职责 |
|------|-------|------|------|
| `src/`（顶层） | 2 | 199 | `lib.zig` 公共导出面、`main.zig` 占位入口 |
| `src/core/` | 23 | 9,617 | 引擎门面、配置、事件、统计、探针、DoS/流控/资源 |
| `src/core/rx/` | 4 | 1,881 | RX 批处理流水线（批/帧/解析） |
| `src/core/tx/` | 2 | 544 | TX 环取帧与兼容序列化 |
| `src/core/tcp/` | 4 | 3,055 | TCP 引擎胶水（收/发/SYN Cookie/ECN） |
| `src/l2/` | 2 | 929 | 以太网、ARP（含 pending_queue 泄漏防护） |
| `src/l3/` | 10 | 4,737 | IPv4/IPv6/ICMP/NDP/路由/重组 |
| `src/l4/` | 1 | 141 | L4 校验和公共库 |
| `src/l4/tcp/` | 9 | 2,837 | TCP 协议实现（状态机/乱序/重传/SACK/DSACK/Cookie） |
| `src/l4/udp/` | 1 | 177 | UDP 解析/写出/校验和 |
| `src/session/` | 6 | 3,960 | 会话表、类型、交付队列（含 ECN 字段） |
| `src/mem/` | 3 | 1,294 | 缓冲、slab 池、SPSC 环 |
| `src/timer/` | 2 | 1,110 | 时间轮 + 到期堆 |
| `src/cc/` | 6 | 1,779 | NewReno 之外的高级 CC（BBRv1/v2、估计器、Pacer） |

## 2. 入口与门面（`src/`、`src/core/`）

| 文件 | 行 | 职责 | Wiki 章节 |
|------|----|------|----------|
| `lib.zig` | 180 | 公共 API 导出面（`[FROZEN]`/`[STABLE]`/`[INTERNAL]` 分区），`setPendingTx` 顶层收口 | [03](03-engine-api.md) |
| `main.zig` | 19 | 占位可执行入口（仅打印提示，非运行时） | — |
| `core/engine.zig` | 710 | `Engine` 结构 + 全部 `pub fn` 门面（78 个） | [02](02-architecture.md)、[03](03-engine-api.md) |
| `core/engine_init.zig` | 244 | 运行时状态分配与初始化（含 ARP pending_free_fn 注入、IPv4/IPv6 重组缓冲） | [02](02-architecture.md) §2、[20](20-arp-memory-safety.md) §2 |
| `core/engine_session_api.zig` | 1,908 | 会话 API 实现：accept/connect/send/recv/close、pushEvent（critical 覆盖） | [03](03-engine-api.md) §4、[13](13-observability.md) §5 |
| `core/engine_event.zig` / `engine_event_q.zig` | 81 / 89 | 单线程无锁事件轮询、环形事件队列原语 | [13](13-observability.md) §5 |
| `core/engine_flow_cache.zig` | 288 | RX 流查找缓存（flow cache / last-flow） | [02](02-architecture.md) §3、[05](05-session-table.md) §4 |
| `core/engine_icmp.zig` | 187 | ICMPv4/v6 引擎侧处理与 ICMP 限速 | [08](08-udp-l2l3.md) §6 |
| `core/engine_probe.zig` | 91 | `PerfProbe` 分段计时结构 | [13](13-observability.md) §4 |
| `core/engine_stats.zig` | 50 | 活跃会话/监听器计数查询 | [13](13-observability.md) §2.4 |
| `core/engine_timer.zig` / `engine_time.zig` | 94 / 101 | 定时器推进与时间预算 | [09](09-memory-timer.md) |
| `core/engine_helpers.zig` | 203 | `MAX_PENDING_EVENTS`/`eventCapacity`、`tsoSegmentPayload`、**`localMss`/`synOptionLayout`/`writeSynOptions`（TCP 握手 MSS/WS/SACK 的唯一来源）** | [04](04-config.md)、[06](06-tcp-stack.md) §9.4、[13](13-observability.md) §5 |
| `core/engine_test.zig` | 3,318 | 引擎与集成单测（含 IPv4/IPv6 分片、MSS/WS 握手、ICMP 差错、配置接线端到端用例） | [10](10-build-testing.md) |
| `core/config.zig` | 512 | `Config` 全字段 + `validate()` + `calculateMemorySize()` | [04](04-config.md) |
| `core/types.zig` | 212 | `Error`、地址/端口类型、协议枚举、`EcnField` | [03](03-engine-api.md)、[21](21-ecn-explicit-congestion.md) §2 |
| `core/traits.zig` | 210 | `CongestionControl` vtable、`Platform` 平台抽象 | [07](07-congestion-control.md)、[11](11-integration.md) |
| `core/event.zig` | 15 | 事件边界 re-export（`Event`/`Stats`/`TxFrameMeta`） | [13](13-observability.md) |
| `core/handles.zig` | 13 | `ConnHandle`/`ListenerHandle` 定义 | [05](05-session-table.md) §1 |
| `core/deadline.zig` | 13 | `Deadline` 返回类型 | [03](03-engine-api.md) §3 |
| `core/batch.zig` | 418 | 批处理通用逻辑（`BATCH_SIZE` 组批深度 + `BATCH_SEGMENT_LIMIT` 段宽） | [02](02-architecture.md) §8 |
| `core/dos_protection.zig` | 326 | DoS 速率/半开控制 | [14](14-dos-flowcontrol.md) §2 |
| `core/flow_ctrl.zig` | 116 | 窗口流控缩放 | [14](14-dos-flowcontrol.md) §4 |
| `core/resource.zig` | 299 | 资源限额检查器（未接线） | [14](14-dos-flowcontrol.md) §5 |

> `core/validation.zig`（326 行预留库，无调用点）已于 2026-10-31 删除（fix-plan ZL-10 / §1.1 F-21），RX 结构校验在 `core/rx/engine_rx_frame.zig` 与 `engine_rx_batch.zig` 的内联检查里。

## 3. RX / TX / TCP 引擎胶水

| 文件 | 行 | 职责 |
|------|----|------|
| `core/rx/engine_rx.zig` | 430 | RX 入口：`ingestBatch` 主流程、批失败回退 |
| `core/rx/engine_rx_batch.zig` | 667 | 批处理与向量化（单轮 `BATCH_SEGMENT_LIMIT` = 64 帧分段，见 [02](02-architecture.md) §8） |
| `core/rx/engine_rx_frame.zig` | 562 | 单帧处理：L2/L3 解析 → 分发（含扩展头、分片重组、`resealL2Header`） |
| `core/rx/engine_rx_parser.zig` | 187 | FastParser（SIMD 以太网/IP 头解析） |
| `core/tx/engine_tx.zig` | 395 | TX 环：`flushTx`/`peekTx`/`txRingDepth` |
| `core/tx/engine_tx_compat.zig` | 133 | 兼容序列化 `writeNextTx` + `getStats(Impl)` 汇总 |
| `core/tcp/engine_tcp.zig` | 约 2,526 | TCP 引擎核心：查找、状态分发、deliver、SYN cookie、ECN 处理、SLOW 日志 |
| `core/tcp/engine_send.zig` | 213 | 发送路径（cwnd → 构帧 → 入环），含 ECN SYN 协商标志位 |
| `core/tcp/tcp_syn_cookie_handler.zig` | 283 | SYN Cookie 引擎胶水（生成/校验/克隆 payload） |
| `core/tcp/tcp_types.zig` | 35 | 引擎侧 TCP 类型 |

> 注意：**`core/tcp/` 是引擎胶水，`l4/tcp/` 是协议实现**。两者同名但职责不同，
> 这是本仓库最容易看错的目录边界。

## 4. L2 / L3 / L4

| 文件 | 行 | 职责 | 章节 |
|------|----|------|------|
| `l2/ethernet.zig` | 184 | 14 字节基础头（不做 VLAN） | [08](08-udp-l2l3.md) §2 |
| `l2/arp.zig` | 747 | ARP 缓存（老化时间由 `cfg.timers.arp_cache_timeout_ms` 注入）、请求/应答、pending 队列重放、泄漏防护、MAX_PENDING_PACKETS | [08](08-udp-l2l3.md) §3、[20](20-arp-memory-safety.md) |
| `l3/ipv4.zig` | 372 | IPv4 头解析/构造、TTL、选项处理 | [08](08-udp-l2l3.md) §4 |
| `l3/ipv6.zig` | 781 | IPv6 基础头 + 扩展头链（`parseWithExtensions`）、ECN 位提取 | [08](08-udp-l2l3.md) §5 |
| `l3/icmpv4.zig` | 235 | Echo 应答 + Dest Unreachable / Time Exceeded 常量与构造/解析 | [08](08-udp-l2l3.md) §6 |
| `l3/icmpv6.zig` | 1,447 | Echo/错误报文/邻居缓存（REACHABLE 期由配置注入）/默认路由 | [08](08-udp-l2l3.md) §6 |
| `l3/ndp.zig` | 412 | 邻居发现（NS/NA/RS/RA） | [08](08-udp-l2l3.md) §7 |
| `l3/route.zig` | 390 | 路由表（直连/默认路由；DXR 一级表 64 MiB 懒分配） | [08](08-udp-l2l3.md) §8 |
| `l3/ipv4_reassembly.zig` | 451 | IPv4 分片重组 | [08](08-udp-l2l3.md) §9 |
| `l3/ipv6_reassembly.zig` | 463 | IPv6 分片重组（已由 `Engine.rx.ipv6_reassembly` 实例化，2026-10-31） | [08](08-udp-l2l3.md) §9 |
| `l3/iface.zig` | 21 | 接口地址/掩码/MAC 描述 | [04](04-config.md) |
| `l3/ndp_test.zig` | 129 | NDP 单测 | [10](10-build-testing.md) |
| `l4/checksum.zig` | 141 | 一补码（1's complement）校验和（IPv4/IPv6 伪头、SIMD 加速） | [08](08-udp-l2l3.md) §10 |
| `l4/udp/udp.zig` | 177 | UDP 解析/写出/校验和 | [08](08-udp-l2l3.md) §1 |
| `l4/tcp/tcp.zig` | 468 | TCP 头解析/构造、选项（MSS/WS/SACK/TS） | [06](06-tcp-stack.md) §1 |
| `l4/tcp/tcp_state.zig` | 537 | 11 态状态机，`transition()` 唯一迁移入口 | [06](06-tcp-stack.md) §2 |
| `l4/tcp/tcp_ooo.zig` | 360 | 乱序重组三模式（list/fast_slots/bitmap_segmented） | [06](06-tcp-stack.md) §4 |
| `l4/tcp/tcp_rtx.zig` | 462 | RTO/快速重传/TLP（PTO 计算） | [06](06-tcp-stack.md) §6 |
| `l4/tcp/tcp_scoreboard.zig` | 381 | RFC 6675 SACK Scoreboard + RFC 5827 Early Retransmit | [06](06-tcp-stack.md) §6 |
| `l4/tcp/tcp_dsack.zig` | 60 | RFC 2883 DSACK 识别 | [06](06-tcp-stack.md) §6 |
| `l4/tcp/tcp_syn_cookie.zig` | 126 | SYN Cookie 算法（SipHash） | [14](14-dos-flowcontrol.md) §2.4 |
| `l4/tcp/cc_newreno.zig` | 266 | NewReno + PRR（RFC 5681/6937） | [07](07-congestion-control.md) §2 |
| `l4/tcp/tcp_scoreboard_test.zig` | 148 | Scoreboard 单测 | [10](10-build-testing.md) |

## 5. 会话 / 内存 / 定时器 / CC

| 文件 | 行 | 职责 | 章节 |
|------|----|------|------|
| `session/types.zig` | 495 | 句柄、事件、`TcpState`（11 态）、`Stats`（67 字段） | [05](05-session-table.md) §1、[13](13-observability.md) |
| `session/common.zig` | 587 | `ProtocolTable` 泛型、8 路组相联、PortMap、WayCache | [05](05-session-table.md) §3 |
| `session/table.zig` | 1,404 | `SessionTable` 聚合、查找 API（`find*Unified`、`*6`）；监听器统计复用 TCP 表 | [05](05-session-table.md) §2/§4 |
| `session/tcp_table.zig` | 772 | TCP 会话热/冷字段、监听器表、重传/TLP 定时器 ID、ECN 字段 | [05](05-session-table.md)、[06](06-tcp-stack.md)、[21](21-ecn-explicit-congestion.md) §3 |
| `session/udp_table.zig` | 233 | UDP 会话表 | [05](05-session-table.md) §2 |
| `session/deliver.zig` | 448 | 每连接接收队列、`clonePayloadToStableBuffer`、读就绪判定 | [05](05-session-table.md) §6 |
| `mem/buffer.zig` | 312 | `PacketBufHot`（64B）/`PacketBufCold`、卸载标志 | [09](09-memory-timer.md) §1 |
| `mem/pool.zig` | 810 | 三级 slab、mmap 动态初始化、租约 | [09](09-memory-timer.md) §2 |
| `mem/spsc_ring.zig` | 172 | SPSC 无锁环 | [09](09-memory-timer.md) §3 |
| `timer/timer.zig` | 874 | `Timer`：`schedule/cancel/pollBatch`、`TimerId`、诊断接口 | [09](09-memory-timer.md) §4 |
| `timer/wheel.zig` | 236 | 层级时间轮（`add/remove/advance/fastForward`） | [09](09-memory-timer.md) §4 |
| `cc/bbr.zig` | 399 | BBRv1（含 ECN 处理） | [07](07-congestion-control.md) §3 |
| `cc/bbr2.zig` | 563 | BBRv2（5 模式） | [07](07-congestion-control.md) §5 |
| `cc/bbr_types.zig` | 75 | 共享参数/类型 | [07](07-congestion-control.md) |
| `cc/estimator.zig` | 204 | 带宽/时延估计器 | [07](07-congestion-control.md) |
| `cc/pacer.zig` | 86 | 令牌桶 Pacer | [07](07-congestion-control.md) §4 |
| `cc/bbr_test.zig` | 404 | BBR 单测 | [10](10-build-testing.md) |

## 6. 测试、基准与脚本

| 路径 | 行/数量 | 说明 |
|------|--------|------|
| `tests/integration_test.zig` | 1,291 | 集成用例（23 项） |
| `tests/perf_test.zig` | 970 | 性能用例（14 项，`zig test` 型回归参考） |
| `tests/fuzz.zig` | 386 | Fuzz 冒烟/语料（2 项） |
| `tests/ooo_perf_bench.zig`、`tests/udp_perf_bench.zig` | 94 / 135 | 专项微基准 |
| `benchmark/*.zig` | 10 文件 / 1,028 | direct benchmark（tcp/udp/warm/probe） |
| `script/ci_gate.sh` | — | 本地 fail-closed 门禁（6 阶段） |
| `script/test_all.sh`、`bench_all.sh` | — | 批量测试/基准 |
| `script/zlstack_zlink_only_server.zig` | — | 仅 zlink 的最小验证 server |

详见 [10 构建、测试与基准](10-build-testing.md)。

## 7. 按任务找文件

| 我要…… | 先看 |
|---------|------|
| 改 API 签名 | `src/core/engine.zig` → `src/core/engine_session_api.zig` → `src/lib.zig` |
| 改配置项 | `src/core/config.zig`（`validate()` 必改）→ [04](04-config.md) |
| 定位 RX 丢包 | `src/core/rx/*` → `src/core/tcp/engine_tcp.zig` → [13](13-observability.md) §6 |
| 改 TCP 状态机 | `src/l4/tcp/tcp_state.zig`（唯一入口）→ [06](06-tcp-stack.md) §2 |
| 加拥塞控制算法 | `src/cc/` + `src/core/traits.zig` vtable → [07](07-congestion-control.md) §6 |
| 查会话表性能 | `src/session/common.zig`、`table.zig` → [05](05-session-table.md) §3 |
| 查内存泄漏 | `src/mem/pool.zig`、`buffer.zig` → [09](09-memory-timer.md) |
| 查定时器不触发 | `src/timer/timer.zig`（`diag*` 接口） → [09](09-memory-timer.md) §4 |
| 看性能数据 | `benchmark/`、`engine_probe.zig` → [10](10-build-testing.md)、[13](13-observability.md) §4 |

## 8. 建议阅读顺序

1. **新成员**：[01](01-overview.md) → [02](02-architecture.md) → [03](03-engine-api.md) → 本章 §2；
2. **集成方**：[11](11-integration.md) → [04](04-config.md) → [03](03-engine-api.md) §7；
3. **排障**：[13](13-observability.md) → [17](17-troubleshooting.md) → 对应协议章节；
4. **协议开发者**：[06](06-tcp-stack.md) → [07](07-congestion-control.md) → `l4/tcp/*`。

---

**上一章**：[14 DoS 防护、流控与资源限额](14-dos-flowcontrol.md) ｜ **下一章**：[16 协议合规矩阵](16-protocol-compliance.md) ｜ **返回**：[Wiki 首页](Home.md)
