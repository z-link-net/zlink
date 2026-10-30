# zlink 文档索引（INDEX）

> 本文件是 zlink 全部文档的统一导航入口。
> 最近更新：2026-10-30（新增 Repo Wiki 文档集；同日补充 13~18 章，并新增第 19 章数据流图解、第 20~22 章 ARP 内存安全/ECN/日志降级）。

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

## 既有设计文档（中文 / 英文对照）

| 编号 | 主题 | 中文 | 英文 |
|------|------|------|------|
| 01 | 使用指南 | [01_guide.md](01_guide.md) | [01_guide_en.md](01_guide_en.md) |
| 02 | 架构设计 | [02_architecture.md](02_architecture.md) | [02_architecture_en.md](02_architecture_en.md) |
| 03 | API 参考 | [03_api.md](03_api.md) | [03_api_en.md](03_api_en.md) |
| 04 | 代码风格 | [04_code-style.md](04_code-style.md) | [04_code-style_en.md](04_code-style_en.md) |
| 05 | 限制 | [05_limits.md](05_limits.md) | [05_limits_en.md](05_limits_en.md) |
| 06 | 测试 | [06_testing.md](06_testing.md) | [06_testing_en.md](06_testing_en.md) |
| 07 | 时序图 | [07_sequence-diagrams.md](07_sequence-diagrams.md) | [07_sequence-diagrams_en.md](07_sequence-diagrams_en.md) |
| 08 | 状态机 | [08_state-machines.md](08_state-machines.md) | [08_state-machines_en.md](08_state-machines_en.md) |
| 09 | 发布流程 | [09_release-process.md](09_release-process.md) | [09_release-process_en.md](09_release-process_en.md) |
| 10 | 贡献指南 | [10_contributing.md](10_contributing.md) | [10_contributing_en.md](10_contributing_en.md) |
| 11 | 调优 | [11_tuning.md](11_tuning.md) | [11_tuning_en.md](11_tuning_en.md) |
| 12 | 外部接入 | [12_external_integration.md](12_external_integration.md) | [12_external_integration_en.md](12_external_integration_en.md) |
| 13 | API 对齐 | [13_api-alignment.md](13_api-alignment.md) | [13_api-alignment_en.md](13_api-alignment_en.md) |
| 14 | 包处理流程 | [14_flow-packet-processing.md](14_flow-packet-processing.md) | [14_flow-packet-processing_en.md](14_flow-packet-processing_en.md) |
| 15 | TCP 状态机流程 | [15_flow-tcp-state-machine.md](15_flow-tcp-state-machine.md) | [15_flow-tcp-state-machine_en.md](15_flow-tcp-state-machine_en.md) |

## 体系级文档（位于工作区根 docs/）

- [cross-project-alignment.md](../../docs/cross-project-alignment.md) — 跨项目接口对齐
- [p0-zlcore-dual-backend-contract.md](../../docs/p0-zlcore-dual-backend-contract.md) — zlcore 双后端契约
- [pressure_testing_methodology.md](../../docs/pressure_testing_methodology.md) — 压测方法论
- [regression-test-guide.md](../../docs/regression-test-guide.md) — 回归测试指南

## 两类文档的分工

- **Wiki（wiki/）**：实现事实与代码地图——每个结论标注源码出处，随代码演进维护；
- **设计文档（编号 01~15）**：方案、流程与图示——偏设计意图与完整图景。

发现两者与源码不一致时，以源码为准，并按 [wiki/12 §2 扩展准入条件](wiki/12-limitations-roadmap.md) 同步修正文档。
