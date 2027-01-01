# zlink Repo Wiki 首页

> 本 Wiki 基于源码实际核查撰写（核对分支：`dev`，核对时间：CURRENT，2026-12-31）。文中数字为核查时 `wc -l` 实测值，随开发会小幅漂移。
> **本 Wiki 是 zlink 的文档主入口**：旧的编号设计文档（`docs/01_guide.md` ~
> `docs/15_flow-tcp-state-machine.md`，中英 30 篇）已于 2026-10-31 全部删除。

## 项目一句话

`zlink` 是用 Zig 编写的事件驱动 L2-L4 协议处理引擎核心库：后端无关（不依赖 AF_XDP/TUN/TAP/DPDK）、
外部驱动（无内置事件循环）、O(1) 会话查找、引用计数零拷贝缓冲区。它是 zlstack 体系的协议层，
**不是**完整的用户态网络栈运行时。

## 规模与近期变更（2026-12-31）

| 维度 | 数据 |
|------|------|
| 源码规模 | `src/` 94 个 `.zig` 文件、35,239 行（2026-12-31 实测） |
| 测试声明 | 顶层 330 个 `test`（323 命名 + 7 匿名，2026-12-31 实测） |
| Wiki 页数 | 23 页（Home + 01-22） |

2026-12 变更：

- TCP 控制逻辑拆分到独立模块：[src/core/tcp/](../../src/core/tcp/) 的 `tcp_events.zig`、`tcp_init.zig`、`engine_send.zig`、`tcp_control.zig`（会话管理）
- IPv6 支持增强；SYN Cookie 处理改进
- `connect` 时利用 ARP 缓存预热目的 MAC
- 修复 SYN_SENT 超时处理
- 强化 ARP 帧校验（拒绝无效发送者，处理地址探测边界）
- UDP 路由选择重构
- 注释统一为中文
- TCP 延时 ACK 上限定时器与 `defer_pure_ack` 配置；`ZLSTACK_TCP_SESSION_TRACE`（非空且非 0）会话诊断；x86_64 CRC32C 会话哈希、PCB backward-shift 删除、Scoreboard 丢失段检测 O(N)

## Wiki 目录

| 章节 | 文档 | 内容 |
|------|------|------|
| 01 | [项目总览](01-overview.md) | 定位、能力矩阵、在 zlstack 体系中的角色、API 稳定性分级 |
| 02 | [架构设计](02-architecture.md) | 分层架构、Engine 门面与子系统、RX/TX 数据流、跨 shard 共享引擎 |
| 03 | [Engine API 参考](03-engine-api.md) | 初始化、会话、收发、事件、时间推进、诊断 API 全清单 |
| 04 | [配置参考](04-config.md) | Config 全部字段、默认值、校验规则、内存预算模型、**14 个 TableConfig 字段的实际分配核对**与 **74 字段接线状态总表**（2026-10-31 Phase 4 后无误接字段；`enable_nagle=true` 显式 `NotSupported`）|
| 05 | [会话表与句柄](05-session-table.md) | 三层哈希索引、PortMap/WayCache、分片、句柄代数机制；⚠️ 监听器占用 TCP 槽位（死数组已删，碰撞统计已随 F-17 修复）|
| 06 | [TCP 协议栈](06-tcp-stack.md) | 状态机、快速路径、乱序重组、重传、SACK Scoreboard、DSACK、SYN Cookie、参数默认值、死字段与 **握手选项（MSS/WS/SACK）接线现状** |
| 07 | [拥塞控制框架](07-congestion-control.md) | vtable 接线矩阵、NewReno+PRR、BBRv1 常量全集与 `smooth_pacing` 坑、Pacer、BBRv2 |
| 08 | [UDP 与 L2/L3 协议层](08-udp-l2l3.md) | UDP 双路径与两套校验和、ARP 五态与待发队列、IPv4/IPv6（扩展头链遍历与分片重组均已接入）、ICMP、NDP 状态与参数、路由表、快/慢路径分工 |
| 09 | [内存与时序子系统](09-memory-timer.md) | PacketBuf、三级 Slab 内存池、SPSC 环、层级时间轮 |
| 10 | [构建测试与基准](10-build-testing.md) | build.zig 全部 step、CI 门禁脚本、benchmark 与测试清单 |
| 11 | [外部集成指南](11-integration.md) | zlstack/zlwebserver 如何消费 zlink、零拷贝契约、共享视图 |
| 12 | [限制与路线图](12-limitations-roadmap.md) | 当前实现边界（12 条，MSS/WS 与监听器容量均已于 2026-10-31 修复）、F-1~F-23 已修复清单（F-17 碰撞统计同日修复）、扩展准入条件、Wiki 事实修正全量清单 |
| 13 | [可观测性与诊断](13-observability.md) | Stats 67 字段分组、`stage_*` 阶段计数器、PerfProbe、事件队列语义、丢包归因流程 |
| 14 | [DoS 防护、流控与资源限额](14-dos-flowcontrol.md) | 四类速率限制、半开控制（阈值经 `Config.dos` 与 zlstack `[zlink] dos_*` 可配）、窗口流控公式、各层接线现状 |
| 15 | [源码地图](15-code-map.md) | 目录职责与源码入口（文件总数按 2026-12 实测为 92；分目录明细待随模块拆分重测） |
| 16 | [协议合规矩阵](16-protocol-compliance.md) | RFC 对应、门控开关默认值、ICMP 支持矩阵、已知注释偏差 |
| 17 | [故障排查 FAQ](17-troubleshooting.md) | 13 类典型现象：判据 + 处理动作（含 IPv6 被判 `NotSupported` 丢弃） |
| 18 | [术语表](18-glossary.md) | 架构/句柄/内存/TCP/CC/时序术语与源码符号对照 |
| 19 | [端到端数据流图解](19-dataflow-diagrams.md) | 主循环顺序、RX 帧旅程与计数器对账、三次握手、TX 双通路、定时器闭环、容量一览 |
| 20 | [ARP 内存安全与待发队列管理](20-arp-memory-safety.md) | pending_queue PacketBuf 泄漏修复、MAX_PENDING_PACKETS 无界增长防护、回调注入机制 |
| 21 | [ECN 显式拥塞通知](21-ecn-explicit-congestion.md) | RFC 3168 完整实现路径：SYN 协商、CE 检测、ECE 回显、CWR 清除、CC 联动 |
| 22 | [日志降级与热路径性能优化](22-log-derating-hotpath.md) | warn→debug 降级策略、SLOW 日志 builtin 守卫、Timer 频率控制、零开销原则 |

## 快速链接

- 源码根：[src/lib.zig](../../src/lib.zig)（公共 API 导出面）
- 引擎门面：[src/core/engine.zig](../../src/core/engine.zig)
- 构建脚本：[build.zig](../../build.zig)
- 原有设计文档索引：[docs/INDEX.md](../INDEX.md)（Wiki 与编号设计文档的统一导航）与 README「文档」一节
- 跨项目对齐：[docs/cross-project-alignment.md](../../../docs/cross-project-alignment.md)
- 编写风格：[跨仓 Zig 编写风格基线](../../../docs/coding-conventions.md)（zlink 的双语注释、`tests/` 分步等例外见基线 §6）

## 阅读建议

按角色挑路径（每条约 3~5 个章节即可上手）：

| 角色 | 路径 |
|------|------|
| 新成员 | [01](01-overview.md) → [19](19-dataflow-diagrams.md) → [02](02-architecture.md) → [03](03-engine-api.md) → [15](15-code-map.md) |
| 集成方 | [11](11-integration.md) → [04](04-config.md) → [03](03-engine-api.md) §7-8 → [17](17-troubleshooting.md) |
| 调优/压测 | [13](13-observability.md) → [10](10-build-testing.md) → [14](14-dos-flowcontrol.md) → [05](05-session-table.md) |
| 协议开发者 | [06](06-tcp-stack.md) → [07](07-congestion-control.md) → [16](16-protocol-compliance.md) → [15](15-code-map.md) §4 |
| 评审/验收 | [12](12-limitations-roadmap.md) → [16](16-protocol-compliance.md) → [18](18-glossary.md) |
| 内存安全 | [20](20-arp-memory-safety.md) → [09](09-memory-timer.md) → [14](14-dos-flowcontrol.md) |

补充：想跑起来先读 [10](10-build-testing.md)；想改协议先定落点（[02](02-architecture.md)）再查专题（05~09）；
对流程/时序有疑问直接看 [19](19-dataflow-diagrams.md)。
