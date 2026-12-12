# 01 项目总览

[← 返回 Wiki 首页](Home.md)

## 1. 这是什么

zlink 是 [zlstack](../../../zlstack) 用户态网络栈体系的**协议引擎层核心库**，
用 Zig 编写（`minimum_zig_version = 0.16.0`，见 [build.zig.zon](../../build.zig.zon)），
以静态库形式交付（`build.zig` 中 `b.addLibrary(.{ .linkage = .static })`）。

它的职责边界（源码定义见 [src/lib.zig](../../src/lib.zig) 头部注释）：

- **L2**：以太网帧解析与构建、ARP
- **L3**：IPv4/IPv6（含分片重组）、ICMPv4/ICMPv6（部分支持）、NDP、路由表
- **L4**：TCP（完整状态机 + 重传 + SACK/DSACK + SYN Cookie）、UDP
- **会话管理与事件分发**、定时器/时间轮、引用计数内存池

它**不是**：

- 完整的用户空间网络栈运行时（无内置事件循环，`src/main.zig` 仅是占位入口程序）
- I/O 后端（不依赖 AF_XDP/TUN/TAP/DPDK，由调用方喂帧取帧）
- 语言绑定层（那是 zlstack-abi / zlstack-sdk 的职责）

## 2. 核心设计原则

| 原则 | 实现落点 |
|------|----------|
| 后端无关 | Engine 只暴露 `ingestBatch()` 收帧 / `flushTx()` 取帧，帧从哪来不管 |
| 外部驱动 | 时间由调用方通过 `advance(now_ns)` 推进，无系统时钟依赖 |
| O(1) 查找 | [src/session/](../../src/session/) 三层哈希索引 + 端口直映射 + 流缓存 |
| 零拷贝 | [src/mem/buffer.zig](../../src/mem/buffer.zig) 引用计数 PacketBuf |
| 单线程语义 | 无线程安全承诺；`Config.single_threaded=true` 时 SPSC 环去掉原子操作 |
| 可插拔拥塞控制 | [src/core/traits.zig](../../src/core/traits.zig) vtable 接口，NewReno/BBR/BBRv2 可注入 |

## 3. 在 zlstack 体系中的位置

依据 [docs/cross-project-alignment.md](../../../docs/cross-project-alignment.md)：

```
zlwebserver (HTTP 应用层)
    │ ABI 调用
zlstack (运行时/事件管理层：AF_XDP/TAP/DPDK 后端、Worker 调度)
    │ 调用协议引擎 ★ 本仓库
zlink (L2-L4 协议栈、SessionTable、状态机、定时器、内存池)
```

三层单向依赖：zlink 不持有 I/O 资源、不感知后端、不向上依赖任何仓库。
这使得 zlink 可以脱离真实网卡，用纯内存构造的以太网帧完成协议行为验证
（`zig build test-integration` 即如此运作）。

## 4. 能力矩阵（源码核查版）

| 能力 | 状态 | 证据 |
|------|------|------|
| TCP 完整 11 态状态机 | ✅ | [src/l4/tcp/tcp_state.zig](../../src/l4/tcp/tcp_state.zig) `transition()` |
| TCP 快速路径（last-flow + flow cache） | ✅ | [src/core/rx/engine_rx_batch.zig](../../src/core/rx/engine_rx_batch.zig)、[src/core/engine_flow_cache.zig](../../src/core/engine_flow_cache.zig) |
| 乱序重组三模式（list/fast_slots/bitmap_segmented） | ✅ | [src/l4/tcp/tcp_ooo.zig](../../src/l4/tcp/tcp_ooo.zig)、`TcpConfig.ooo_mode` |
| RTO 超时重传 + 快速重传（Jacobson/Karn） | ✅ | [src/l4/tcp/tcp_rtx.zig](../../src/l4/tcp/tcp_rtx.zig) |
| RFC 6675 SACK Scoreboard（O(log N) 空洞检索） | ✅ | [src/l4/tcp/tcp_scoreboard.zig](../../src/l4/tcp/tcp_scoreboard.zig) |
| RFC 2883 DSACK 伪重传识别与 CWND Undo | ✅ | [src/l4/tcp/tcp_dsack.zig](../../src/l4/tcp/tcp_dsack.zig) |
| SYN Cookie（SipHash，抗 SYN Flood） | ✅ 默认启用路径 | [src/l4/tcp/tcp_syn_cookie.zig](../../src/l4/tcp/tcp_syn_cookie.zig) |
| NewReno / BBRv1 / BBRv2 + 令牌桶 Pacer | ✅ | [src/l4/tcp/cc_newreno.zig](../../src/l4/tcp/cc_newreno.zig)、[src/cc/](../../src/cc/) |
| TLP (RFC 8375) / PRR (RFC 6937) | ⚠️ 实现存在、默认关闭 | `TcpConfig.enable_tlp / enable_prr`（默认 false） |
| RFC 5961 接收校验 | ⚠️ 默认关闭 | `TcpConfig.enable_rfc5961 = false` |
| IPv4 分片重组 | ✅ 已接入主路径 | [src/l3/ipv4_reassembly.zig](../../src/l3/ipv4_reassembly.zig) |
| IPv6 地址与 TCP/UDP 会话处理 | ✅ | [src/l3/ipv6.zig](../../src/l3/ipv6.zig)、`src/session/tcp_table.zig` |
| IPv6 分片重组 | ✅ | [src/l3/ipv6_reassembly.zig](../../src/l3/ipv6_reassembly.zig) |
| NDP 邻居发现（RFC 4861 五状态 NUD） | ✅ | [src/l3/ndp.zig](../../src/l3/ndp.zig) |
| ICMPv4/v6 Echo（Ping）+ 限速 | ✅ 部分支持（无 Destination Unreachable 生成） | [src/core/engine_icmp.zig](../../src/core/engine_icmp.zig) |
| 栈内软聚合 GRO | ⚠️ 实现存在、默认关闭 | `OffloadConfig.rx_gro = false` |
| 校验和/TSO 硬件卸载协商 | ✅ | `OffloadConfig`、PacketBuf `ol_flags` |
| DoS 防护（SYN/连接/UDP/ICMP 速率限制） | ✅ | [src/core/dos_protection.zig](../../src/core/dos_protection.zig) |
| 跨 shard 共享引擎（zlstack Phase 2+） | ✅ | `initWithFullIntoFromShared`、`SharedFlowLookupFn` |
| 多路径 / QUIC 内部集成 | ❌ 不在本层 | QUIC 属 [zlquic](../../../zlquic) |

## 5. API 稳定性分级

依据 [src/lib.zig](../../src/lib.zig) 的分区注释与 README：

| 分级 | 符号 | 含义 |
|------|------|------|
| `[FROZEN]` | `Engine`、`Event`、`ConnHandle`、`ListenerHandle` | 禁止重命名或修改基本借用生命周期契约 |
| `[STABLE]` | `Config`/`defaultConfig`/`validateConfig`/`calculateMemorySize`、协议模块、`TcpState` 等会话类型 | 接口稳定，字段语义可能微调 |
| `[INTERNAL]` | `batch`、`mem_pool`、`tcp_rtx`、`session_table`、`tcp_table`、`udp_table`、`engine_tcp`、`engine_session_api` | 内部使用，随时变更 |
| 顶层收口 | `zlink.setPendingTx` | 下游（zlstack 等）排队待发 TX 帧的推荐入口，勿按内部文件名引用 |

## 6. 代码规模与目录

`src/` 共 92 个 `.zig` 文件、33,892 行（CURRENT，2026-12-11 实测，不含 `tests/`、`benchmark/`；
数字随开发浮动，不宜当作回归基线）。
最大单文件为 [src/session/table.zig](../../src/session/table.zig)（1,450 行）与
[src/l3/icmpv6.zig](../../src/l3/icmpv6.zig)（1,446 行）。
2026-12 将 TCP 控制逻辑拆分到 [src/core/tcp/](../../src/core/tcp/) 的独立模块
（`tcp_events.zig`、`tcp_init.zig`、`engine_send.zig`、`tcp_control.zig` 等），
原 `engine_test.zig` 中的用例已迁至 `engine_test_*` 系列文件。

```
src/
├── lib.zig        # 公共 API 导出面（稳定性分区）
├── main.zig       # 占位入口（非运行时）
├── core/          # Engine 门面 + RX/TX/TCP/ICMP/time 子系统实现
├── session/       # SessionTable（TCP/UDP 双表、三层索引）、deliver 队列
├── l2/            # ethernet, arp
├── l3/            # ipv4, ipv6, icmpv4, icmpv6, ndp, route, iface, 分片重组
├── l4/            # checksum, tcp/（状态机、ooo、rtx、scoreboard、dsack、syn_cookie）, udp/
├── cc/            # BBRv1/BBRv2 算法、速率估计器、Pacer
├── mem/           # buffer, pool（三级 slab）, spsc_ring
└── timer/         # timer（wheel + heap 混合）、层级时间轮
```

各目录深入解析见：[02 架构](02-architecture.md)、[05 会话表](05-session-table.md)、
[06 TCP](06-tcp-stack.md)、[07 拥塞控制](07-congestion-control.md)、
[08 L2/L3](08-udp-l2l3.md)、[09 内存与时序](09-memory-timer.md)。
逐文件职责与行数见 [15 源码地图](15-code-map.md)。

## 7. 性能基线（README 记载，Debug build 参考值）

| 操作 | 延迟 | 吞吐 |
|------|------|------|
| Ethernet 解析 | 77 ns | 13M ops/s |
| IPv4 解析 | 246 ns | 4M ops/s |
| TCP 往返 | 451 ns | 2.2M ops/s |
| Session 查找（端口回退） | 1030 ns | - |
| Session 查找（Socket 索引） | 16 ns | 62M ops/s |

> 官方口径：性能基线以 direct benchmark（`bench-tcp-direct` / `bench-udp-direct`）为准，
> `zig test` 型 benchmark 仅作兼容回归参考（见 README「当前限制」）。复现方法见 [10 构建测试与基准](10-build-testing.md)。

---

**下一章**：[02 架构设计](02-architecture.md) ｜ **返回**：[Wiki 首页](Home.md)
