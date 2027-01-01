# zlink 文档索引（INDEX）

> 架构图：[archify/zlink-architecture.html](archify/zlink-architecture.html)

> 本文件是 zlink 全部文档的统一导航入口。
> 最近更新：2026-10-31（fix-plan Phase 4 完成 + F-17 碰撞统计修复：ZL-07~ZL-16 + 剩余 5 个配置字段，测试 286/286；全仓 P0/P1/P2 已清零）。
> 2026-12-11：README 与 Wiki 规模数字按当期源码更新（92 文件 / 33,892 行 / 305 个顶层测试声明 / 23 页）；并补充 TCP 控制模块拆分、IPv6、SYN Cookie、ARP 预热与 UDP 路由等变更。

## Repo Wiki（基于源码核查的实现事实文档）

入口：[wiki/Home.md](wiki/Home.md)

| 章节 | 文档 |
|------|------|
| 01 项目总览 | [wiki/01-overview.md](wiki/01-overview.md) |
| 02 架构设计 | [wiki/02-architecture.md](wiki/02-architecture.md) |
| 03 Engine API 参考 | [wiki/03-engine-api.md](wiki/03-engine-api.md) |
| 04 配置参考 | [wiki/04-config.md](wiki/04-config.md) |
| 05 会话表与句柄 | [wiki/05-session-table.md](wiki/05-session-table.md) |
| 06 TCP 协议栈 | [wiki/06-tcp-stack.md](wiki/06-tcp-stack.md) |
| 07 拥塞控制框架 | [wiki/07-congestion-control.md](wiki/07-congestion-control.md) |
| 08 UDP 与 L2/L3 协议层 | [wiki/08-udp-l2l3.md](wiki/08-udp-l2l3.md) |
| 09 内存与时序子系统 | [wiki/09-memory-timer.md](wiki/09-memory-timer.md) |
| 10 构建、测试与基准 | [wiki/10-build-testing.md](wiki/10-build-testing.md) |
| 11 外部集成指南 | [wiki/11-integration.md](wiki/11-integration.md) |
| 12 限制与路线图 | [wiki/12-limitations-roadmap.md](wiki/12-limitations-roadmap.md) |
| 13 可观测性与诊断 | [wiki/13-observability.md](wiki/13-observability.md) |
| 14 DoS 防护、流控与资源限额 | [wiki/14-dos-flowcontrol.md](wiki/14-dos-flowcontrol.md) |
| 15 源码地图 | [wiki/15-code-map.md](wiki/15-code-map.md) |
| 16 协议合规矩阵 | [wiki/16-protocol-compliance.md](wiki/16-protocol-compliance.md) |
| 17 故障排查 FAQ | [wiki/17-troubleshooting.md](wiki/17-troubleshooting.md) |
| 18 术语表 | [wiki/18-glossary.md](wiki/18-glossary.md) |
| 19 端到端数据流图解 | [wiki/19-dataflow-diagrams.md](wiki/19-dataflow-diagrams.md) |
| 20 ARP 内存安全与待发队列管理 | [wiki/20-arp-memory-safety.md](wiki/20-arp-memory-safety.md) |
| 21 ECN 显式拥塞通知 | [wiki/21-ecn-explicit-congestion.md](wiki/21-ecn-explicit-congestion.md) |
| 22 日志降级与热路径性能优化 | [wiki/22-log-derating-hotpath.md](wiki/22-log-derating-hotpath.md) |

## 修复规划

- [fix-plan.md](fix-plan.md) — 全部已核实缺陷的分级（P0/P1/P2）、逐项证据与修复方案、验收门禁、实施分期与风险回滚（P0/P1/P2 均已清零，F-1~F-23 全部已修复，2026-10-31）

## 体系级文档（位于工作区根 docs/）

- [cross-project-alignment.md](../../docs/cross-project-alignment.md) — 跨项目接口对齐
- [p0-zlcore-dual-backend-contract.md](../../docs/p0-zlcore-dual-backend-contract.md) — zlcore 双后端契约
- [pressure_testing_methodology.md](../../docs/pressure_testing_methodology.md) — 压测方法论
- [regression-test-guide.md](../../docs/regression-test-guide.md) — 回归测试指南

## 文档唯一来源

- **`wiki/` 是 zlink 唯一的实现事实来源**：每条结论都标注源码出处，与代码同批维护；
- 旧版编号文档 `docs/01_guide.md` ~ `docs/15_flow-tcp-state-machine.md`（中英共 30 篇，写于 2026-07）已于 2026-10-31 **全部删除**：它们与当前实现大量不一致（文件路径、调用链、状态机细节均已漂移），并与 wiki 形成双重事实来源。其中的有效图景已收敛到 [wiki/19 数据流](wiki/19-dataflow-diagrams.md)、[wiki/06 TCP 状态机](wiki/06-tcp-stack.md)、[wiki/02 架构](wiki/02-architecture.md) 等篇目。

发现文档与源码不一致时，以源码为准，并按 [wiki/12 §2 扩展准入条件](wiki/12-limitations-roadmap.md) 同步修正文档。
