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
| 窗口缩放 | RFC 7323 | `engine_tcp.zig`、`tcp_syn_cookie_handler.zig` | ⚠️ 部分：我方 `rcv_wscale` 可配；但**被动打开不读对端 WS**，`snd_wscale` 直接取本地值（[06](06-tcp-stack.md) §9.4 #4）|
| MSS 选项 | RFC 9293 §3.7.1 | `tcp_syn_cookie_handler.zig` | ⚠️ SYN/SYN-ACK 的 MSS 写死 1460，不随 `iface.mtu`/`default_mss` 变化；对端 MSS 被解析但未消费（[06](06-tcp-stack.md) §9.4 #2）|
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
| `enable_delayed_ack` | `true` | ACK 聚合/捎带 |
| `enable_nagle` | `false` | ⚠️ **死字段**：无读取点，实现里不存在 Nagle 合流（[04](04-config.md) §9） |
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
| Destination Unreachable | ❌ 不生成 | ⚠️ `buildDestUnreach` 已实现且有单测，但引擎未接线 | 见 [08](08-udp-l2l3.md) §6 与 [12](12-limitations-roadmap.md) §1 |
| Time Exceeded | ❌ | ⚠️ `buildTimeExceeded` 同上（含 1232B 触发包截断） | 同上 |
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
| ICMPv6 错误报文不生成 | 类型常量、`buildDestUnreach`/`buildTimeExceeded` 构造器与单测齐备，但 `engine_icmp.zig` 只调 `writeEcho` | 集成方需自行保证对端可达性探测；接线只需在 `engine_icmp.zig` 接入现有构造器 |
| IPv6 扩展头不解析 | 引擎只解析 40 字节基本头（`ipv6.parse` 不做 `parseExtHeaders` 遍历，`payload_offset` 恒 40）；`next_header ∈ {0,43,44,51,60}` 的包落 `else` 分支丢包并推 `Error.NotSupported`。后果：**IPv6 分片包 100% 不交付**，`ipv6_reassembly` 虽已实现（414 行 + 单测）但引擎未实例化 | 需支持时在 RX 入口接入 `parseExtHeaders` + 实例化 `ipv6_reassembly`；当前只能靠 MTU/不分片规避（[08](08-udp-l2l3.md) §5、[17](17-troubleshooting.md) §9） |
| UDP-v6 校验和 0 宽松 | `validateUdpChecksum` 与 `verifyChecksumIpv4` 都把 `checksum == 0` 当作合法跳过；对 IPv4 符合 RFC 768，对 IPv6 违背 RFC 8200（必填） | 硬校验场景需在 v6 分支单独报错（[08](08-udp-l2l3.md) §1.3） |
| ARP 老化时间不读配置 | `cfg.timers.arp_cache_timeout_ms` 仅参与校验，`ArpCache` 用模块内硬编码 `ARP_CACHE_TIMEOUT_NS = 30s` | 需改老化时间只能改源码或补接线（[12](12-limitations-roadmap.md) §3.1） |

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
