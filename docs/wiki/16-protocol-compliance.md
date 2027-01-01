# 16 协议合规矩阵

[← 返回 Wiki 首页](Home.md)

> **口径**：本表由「源码中显式 RFC 引用 + 配置门控 + 实现分支」三者交叉核对得出。
> "已实现"仅表示代码路径存在，**不代表通过任何一致性测试套件**；
> 默认关闭的特性会单独标注。
> 统计方式：`grep -rhoE 'RFC ?[0-9]{3,4}' src/ | sort | uniq -c`。

## 1. 总览

| 协议 / 特性 | 依据 RFC | 实现位置 | 状态 |
|-------------|----------|----------|------|
| TCP 基础状态机 | RFC 793 语义（源码未显式引用） | [src/l4/tcp/tcp_state.zig](../../src/l4/tcp/tcp_state.zig) | ✅ 11 态 |
| NewReno 拥塞控制 | RFC 5681 | [src/l4/tcp/cc_newreno.zig](../../src/l4/tcp/cc_newreno.zig) | ✅ 已实现；⚠️ **库默认不是它**——`Engine.init` 注入 `noop`，需 `initWithCc` 显式选（见 [07](07-congestion-control.md) §1） |
| 初始窗口 IW10 | RFC 6928 | `cc_newreno.zig`（硬编码 `10 × MSS`）+ `cc/bbr_types.zig` | ✅ 生效；⚠️ `tcp.init_cwnd_segments` 字段未被读取（见 [06](06-tcp-stack.md) §9.2） |
| 窗口缩放 | RFC 7323 | `engine_helpers.zig`（`synOptionLayout`）、`engine_tcp.zig`、`tcp_syn_cookie_handler.zig` | ✅ 主动打开：仅当本端 SYN 带了 WS 才接受对端 WS（`snd_wscale = 对端值`，`rcv_wscale = 本端值`）；⚠️ 被动打开受无状态 Cookie 限制，`snd_wscale=0` 保守不缩放（[06](06-tcp-stack.md) §9.4 #4）|
| MSS 选项 | RFC 9293 §3.7.1 | `engine_helpers.zig`（`localMss`/`synOptionLayout`）、`engine_send.zig` | ✅ SYN/SYN-ACK 的 MSS = `min(mtu−40/60, tx_inline_payload_cap)`；对端 MSS 进入 `peer_mss` 并参与 `snd_mss`，三路发送均按单段 `snd_mss` 收敛（[06](06-tcp-stack.md) §9.4 #2）|
| SACK 选项 | RFC 2018 | [src/l4/tcp/tcp.zig](../../src/l4/tcp/tcp.zig) | ✅（`enable_sack=true`，至多 4 块） |
| SACK 丢失恢复 | RFC 6675 | [src/l4/tcp/tcp_scoreboard.zig](../../src/l4/tcp/tcp_scoreboard.zig) | ✅ |
| DSACK | RFC 2883 | [src/l4/tcp/tcp_dsack.zig](../../src/l4/tcp/tcp_dsack.zig) | ✅ |
| Early Retransmit | RFC 5827 | `tcp_scoreboard.zig` | ✅ |
| PRR 恢复期收敛 | RFC 6937 | `cc_newreno.zig`（`on_ack_info`）+ `engine_tcp.zig` 门控 | ⚠️ 默认**关**（`enable_prr=false`）；算法侧 PRR 代码已就位，开关只控制引擎是否走 PRR 分支 |
| 盲攻击缓解 | RFC 5961 | [src/core/tcp/engine_tcp.zig](../../src/core/tcp/engine_tcp.zig) | ⚠️ 默认**关**（`enable_rfc5961=false`，挑战 ACK 限速 100/s） |
| ECN 协商与响应 | RFC 3168 | `engine_send.zig`（SYN 带 ECE/CWR）、`engine_tcp.zig`（ECE→降速+CWR） | ✅ |
| DSCP/ECN 位解析 | RFC 2474 | [src/l3/ipv4.zig](../../src/l3/ipv4.zig)、[src/l3/ipv6.zig](../../src/l3/ipv6.zig) | ✅ |
| 尾部丢失探测 TLP | 源码标注 "RFC 8375"（见 §4） | [src/l4/tcp/tcp_rtx.zig](../../src/l4/tcp/tcp_rtx.zig) | ⚠️ 默认**关**（`enable_tlp=false`） |
| IPv6 地址/组播 | RFC 4291 | [src/l3/ndp.zig](../../src/l3/ndp.zig) | ✅ Solicited-Node 计算 |
| IPv6 over Ethernet | RFC 2464 | `ndp.zig` | ✅ 组播 MAC 映射 |
| ICMPv6 | RFC 4443 | [src/l3/icmpv6.zig](../../src/l3/icmpv6.zig) | ⚠️ 部分（§3） |
| ICMPv6 NDP | RFC 4861 | `ndp.zig`、`icmpv6.zig` | ⚠️ 部分（§3） |
| IPv4 / UDP / ARP | RFC 791/768/826（源码未显式引用） | `l3/ipv4*.zig`、`l4/udp/`、`l2/arp.zig` | ✅ 基础实现 |

## 2. TCP 特性门控矩阵

`TcpConfig` 中与合规相关的开关及默认值（[src/core/config.zig](../../src/core/config.zig)）：

| 开关 | 默认 | 影响 |
|------|------|------|
| `enable_sack` | `true` | SACK 选项收发 + scoreboard |
| `enable_delayed_ack` | `true` | ACK 聚合/捎带；`delayed_ack_timeout_ms`（默认 40ms，≤500ms 符合 RFC 1122 §4.2.3.2）；`defer_pure_ack` 默认 false |
| `enable_nagle` | `false` | ❌ **Nagle 未实现**：无读取点；置 `true` 会被 `validate()` 以 `NotSupported` 拒绝（[04](04-config.md) §9） |
| `enable_rfc5961` | `false` | 挑战 ACK + 窗口外 RST/ACK 校验 |
| `challenge_ack_rate_per_s` | `100` | 挑战 ACK 每连接限速（0=不限） |
| `enable_prr` | `false` | RFC 6937 PRR（需 `on_ack_info` 可用） |
| `enable_tlp` | `false` | 尾丢失探测 |
| `tlp_max_probes` | `2` | 连续探测上限，超出升级 RTO |
| `syn_cookie_slot_seconds` / `accepted_slots` | `64` / `2` | SYN Cookie 时间槽 |
| `ooo_mode` | `.bitmap_segmented` | 乱序重组策略（list/fast_slots/bitmap_segmented） |
| `rx_fastpath_enabled` | `true` | RX 快速路径 |

> 设计策略：**实现先行、默认关闭、A/B 后开启**（[12](12-limitations-roadmap.md) §2 已写入仓库纪律）。

## 3. ICMPv4 / ICMPv6 支持矩阵

| 消息 | IPv4 | IPv6 | 行为 |
|------|------|------|------|
| Echo Request → Reply | ✅ | ✅ | 受 `icmp_rate_*` 预算限速（[14](14-dos-flowcontrol.md) §3） |
| Echo Reply（入向） | 解析不回复 | 解析不回复 | 走通用事件 |
| Destination Unreachable | ✅ 生成 Type 3 / Code 3（Port Unreachable）| ✅ 生成 Type 1 / Code 4（Port Unreachable）| UDP 未命中会话时由 `engine.sendIcmpPortUnreachable` 生成：回填上限 v4 548 B / v6 1232 B，带 RFC 1122/4443 不应答过滤与 `icmp_rate_*` 限速（[08](08-udp-l2l3.md) §6）|
| Time Exceeded | — 不生成 | — 不生成 | 引擎不转发（只做本机终点），无 TTL/Hop-Limit 递减路径，**无合法触发点**；`buildTimeExceeded` 保留为将来接转发路径的预留（[08](08-udp-l2l3.md) §6）|
| Router Solicitation / Advertisement | — | ⚠️ RS 常量与间隔已定义；RA 解析入 `ndp_cache` | [src/l3/ndp.zig](../../src/l3/ndp.zig) |
| Neighbor Solicitation → Advertisement | — | ✅ | `handleIcmpv6NeighborSolicit` |
| Neighbor Advertisement | — | ✅ 解析入邻居缓存 | `icmpv6.handleMsg` |

`handleIcmpv6Rx` 的 `switch` 仅显式分支 `ICMPV6_ECHO_REQUEST` 与
`ICMPV6_NEIGHBOR_SOLICIT`，其余走 `else => {}` 后仍推 `recv_ready` 事件。

## 4. 已知偏差与注释问题

| 项 | 说明 | 建议 |
|----|------|------|
| TLP 标注 "RFC 8375" | RFC 8375 实际是 `home.arpa` 特殊用途域；TLP 从未成为 RFC（属 IETF draft） | 文档引用时写作 "TLP（源码注释标为 RFC 8375，实际为 IETF draft）" |
| 无 IPv4 分片 RFC 引用 | 重组实现（[ipv4_reassembly.zig](../../src/l3/ipv4_reassembly.zig)）语义符合 RFC 791/815，但源码未标注 | 阅读时以实现为准 |
| ARP 无 RFC 引用 | [arp.zig](../../src/l2/arp.zig) 按 RFC 826 语义实现，未标注 | 同上 |
| ICMP 差错报文 | ✅ 部分已接线（2026-10-31）：Port Unreachable 已生成（v4/v6）；Time Exceeded 因引擎不转发而无触发点 | 保持不实现 TTL 递减；将来接转发路径时直接复用 `icmpv6.buildTimeExceeded` 与 `icmpv4.buildDestUnreach(code=4)` |
| IPv6 扩展头/分片 | ✅ 已合规（2026-10-31）：`ipv6.parseWithExtensions` 按 RFC 8200 顺序遍历扩展头链（上限 `IPV6_MAX_EXT_HOPS=8`），分片交 `ipv6_reassembly` 重组；非法长度返回 `Invalid`（[08](08-udp-l2l3.md) §5、§9）| 无需额外规避；仍不处理 ESP 之后的内容（不剥 ESP） |
| UDP-v6 校验和 0 宽松 | `validateUdpChecksum` 与 `verifyChecksumIpv4` 都把 `checksum == 0` 当作合法跳过；对 IPv4 符合 RFC 768，对 IPv6 违背 RFC 8200（必填） | 硬校验场景需在 v6 分支单独报错（[08](08-udp-l2l3.md) §1.3） |
| ARP 老化时间 | ✅ 已接线（2026-10-31）：`cfg.timers.arp_cache_timeout_ms` 经 `ArpCache.setTimeoutNs` 生效；NDP 同理注入 `NeighborCache.reachable_time_ns` | 无需额外规避；注意 NDP 该项语义是 RFC 4861 REACHABLE_TIME（默认 60s 比 RFC 建议的 30s 更长）|

> 以上偏差已同步记录在 [12](12-limitations-roadmap.md) §1，属于**已知边界而非缺陷**。

## 5. 合规相关测试覆盖

| 关注点 | 用例位置 |
|--------|---------|
| 乱序重组 / scoreboard | `tests/perf_test.zig`、`src/l4/tcp/tcp_scoreboard_test.zig` |
| 状态机迁移 | `src/core/engine_test.zig`（状态迁移断言） |
| 半开/DoS/SYN Cookie | `tests/integration_test.zig`、`engine_test.zig` |
| 畸形报文 | `tests/fuzz.zig`（`test-fuzz-smoke` / `test-fuzz-corpus`） |
| 校验和 | `src/l4/checksum.zig` 内联测试 + `engine_test.zig` |

## 6. 相关章节

- TCP 细节：[06 TCP 协议栈](06-tcp-stack.md)
- 拥塞控制：[07](07-congestion-control.md)
- ICMP/L2/L3：[08](08-udp-l2l3.md)
- 边界与路线图：[12](12-limitations-roadmap.md)

---

**上一章**：[15 源码地图](15-code-map.md) ｜ **下一章**：[17 故障排查 FAQ](17-troubleshooting.md) ｜ **返回**：[Wiki 首页](Home.md)
