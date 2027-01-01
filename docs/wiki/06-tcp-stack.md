# 06 TCP 协议栈

[← 返回 Wiki 首页](Home.md)

> 源码分布：协议纯函数在 [src/l4/tcp/](../../src/l4/tcp/)，引擎侧处理在
> [src/core/tcp/engine_tcp.zig](../../src/core/tcp/engine_tcp.zig)（约 2500 行，
> 含快速路径、状态推进、控制包构造），会话结构在
> [src/session/tcp_table.zig](../../src/session/tcp_table.zig)。

## 1. 报文解析与选项

[src/l4/tcp/tcp.zig](../../src/l4/tcp/tcp.zig)：

- `TcpHdr` 为 `packed struct`（线序），提供 `flagsFromWire` /
  `dataOffsetBytesWire/Native` 等字节序转换原语；头长 20~60 字节。
- `parse(buf) !TcpView` 零拷贝视图；`write` / `writeWithOptions` 构建。
- 支持的选项：`EOL/NOP/MSS(2)/WSCALE(3)/SACK_PERM(4)/SACK(5)/TIMESTAMP(8)`；
  `buildSackOption(Aligned)` 生成 4 块 SACK 选项。
  注意：窗口缩放选项长度近期做过调整（git `73ae75b`），以源码为准。
- 时间戳语义：`updatePawsTimestamp` / `shouldDropForPaws`（PAWS 防旧包）在
  engine_tcp.zig 中实现。

批量接收路径还有一个向量化 `FastParser`
（[src/core/rx/engine_rx_parser.zig](../../src/core/rx/engine_rx_parser.zig)），
一次解析 Eth+IPv4+TCP 并抽取 SACK 块/TS 选项（`ParsedTcpOptions`）。

## 2. 状态机：唯一迁移入口

[src/l4/tcp/tcp_state.zig](../../src/l4/tcp/tcp_state.zig) 的
`transition(state, Input{ flags, close_requested, ... }) ! StateTransition`
是**全仓唯一**的 TCP 状态迁移出口（README 扩展准入条件第 2 条），返回结构携带
副作用标志：`new_state`、`send_ack`、`send_syn_ack`、`send_rst`、
`notify_established`、`notify_closed`、`notify_error` 等，由引擎侧统一执行。

11 个状态定义于 [src/session/types.zig](../../src/session/types.zig)
（`closed, listen, syn_sent, syn_received, established, fin_wait_1, fin_wait_2,
close_wait, closing, last_ack, time_wait`，编号 0~10 与 TCP 标准一致）。

关键迁移（逐条核对自各 `handleXxx` 函数）：

| 当前态 | 输入 | 迁移 | 副作用 |
|--------|------|------|--------|
| listen | SYN | syn_received（服务端半开） | send_syn_ack |
| syn_sent（客户端） | SYN+ACK | established | send_ack + notify_established |
| syn_sent | 纯 SYN（同时打开） | syn_received | send_syn_ack |
| syn_sent / syn_received | RST | closed | notify_closed |
| syn_received | ACK | established | notify_established |
| established | FIN | close_wait | send_ack，被动方 |
| established + 本地 close | FIN | fin_wait_1 | 主动方 |
| fin_wait_1 | FIN+ACK | time_wait / closing | 依对端是否同时关闭 |
| fin_wait_2 | FIN | time_wait | send_ack |
| close_wait + 本地 close | FIN | last_ack | 主动方 |
| last_ack | ACK | time_wait（或 closed） | |
| closing | ACK | time_wait | |
| time_wait | 2MSL 到期 | closed | `tcp_tw_reuse=true` 允许端口快速复用 |

TIME_WAIT = 2×`timers.tcp_msl_ms`（默认 60s）。RST 立即拆除走
`abort()` → `send_rst` → 槽位回收（含流缓存 invalidate）。

## 3. SYN Cookie 与半开管理

- [src/l4/tcp/tcp_syn_cookie.zig](../../src/l4/tcp/tcp_syn_cookie.zig)：
  SipHash(1,3) 覆盖（src/dst IP、port、时间槽）生成 ISN；`verify` 检查
  `ACK-1 == ISN`，容忍当前与前 `syn_cookie_accepted_slots`（默认 2）个槽；
  v4/v6 各有 `generate/generateV6`、`verify/verifyV6`。密钥为 Engine 的
  `syn_cookie_key: [16]u8`，由 `engine_init` 写入：**非测试构建一律用
  `platform.random()`（getrandom）取 16 字节随机密钥**；仅 `builtin.is_test` 时
  才使用固定字面量（`"ZLinkSecretKey12"`）以保证用例可重现（engine_init.zig:148~153）。
  它与 `Config.hash_seed` **无关**，不影响会话表哈希；
- 触发方式：**服务端 accept 路径恒定走 Cookie**——纯 SYN 命中监听器时
  `handleTcpParsed` 返回 `.accept_ready` 但 `matched_conn = null`，SYN **不分配会话**，
  仅回 SYN-ACK（ISN = cookie）；不存在“压力阈值判断后切换”的逻辑
  （`DosProtector.isNearExhaustion()` 仅有定义与自测，引擎并未调用）；
  真正的压力阀门是 `allowSyn`（SYN 速率 + 半开上限），超限直接丢包并计入
  `stats.tcp_dropped_dos_syn_rate_limit`（详见 [14](14-dos-flowcontrol.md) §2.5）；
- ACK 验证通过后走 `acceptWithSynCookie`（engine_tcp.zig）：分配会话、
  `bindPendingTcpConnTuple` → `promotePendingTcpConnTuple` 转正、入 accept 队列并
  发 `accept_ready`。相关 SYN cookie 引擎入口在
  [src/core/tcp/tcp_syn_cookie_handler.zig](../../src/core/tcp/tcp_syn_cookie_handler.zig)。
- 半开连接管理逻辑近期修正过连接代数赋值（git `6e89845`）。

## 4. 接收路径：有序交付与乱序重组

`handleTcpRx`（engine_tcp.zig）主流程：序列号窗口校验（含 RFC 5961 可选
challenge ACK）→ 状态机推进 → ACK/SACK 处理（联动 [07](07-congestion-control.md)）→
数据段按 `rcv_nxt` 判断有序/乱序：

- **有序**：剥去 TCP 头后直接 `enqueuePacketToConn`（zero_copy 模式 ref 计数，
  否则 clone 到稳定缓冲），发 `recv_ready`；通告接收窗口受
  `tcp.max_rx_window_bytes`（默认 1MiB，含 `rcv_wscale=7` 缩放）约束。
- **乱序**：[src/l4/tcp/tcp_ooo.zig](../../src/l4/tcp/tcp_ooo.zig)
  `insertOoo`，字节上限 `tables.max_ooo_bytes`；期望段到达后 `deliverOoo` 连续交付。

三种乱序模式（`tcp.ooo_mode`，默认 `bitmap_segmented`）：

| 模式 | 结构 | 适用 |
|------|------|------|
| `list` | 单链表，O(N) | 轻量环境 |
| `fast_slots` | 固定 8 槽数组，微乱序 O(1) | 少量连续乱序 |
| `bitmap_segmented` | 64 槽位分段位图，零拷贝 | 重负载大乱序（默认） |

`collectSackBlocks` 从乱序状态生成 SACK 回执块。

## 5. 确认与 ACK 策略

- **Delayed ACK**（`enable_delayed_ack=true` 默认开）：ACK 聚合/捎带，减少纯 ACK
  帧对 TX ring 与中断的消耗；ACK 模板化构造走 `buildAckTemplate` /
  `enqueueTemplatedAck` / `enqueueSackAck`（engine_tcp.zig）。
- **上限定时器（2026-12-29）**：ACK 被推迟时挂 `.tcp_delayed_ack` 定时器，`delayed_ack_timeout_ms`
  默认 40ms（RFC 1122 §4.2.3.2 上限 500ms；校验拒绝 0 与 >500）。期间搭载 ACK 会清零
  `unacked_pkts` 使到期直接收敛；到期仍未确认则由定时器补发纯 ACK；关闭会话时取消定时器。
- **`tcp.defer_pure_ack`（默认 false）**：`shouldFlushAckNow` 在非立即、`unacked_pkts<2` 且
  窗口非 0 时，原本按“TX 环深度为 0 则立即发纯 ACK”自适应；跨进程部署下 ACK 决策点 TX 环
  必然为空，该启发式退化为每请求一个独立纯 ACK。置 `true` 后跳过该启发式，只靠上限定时器
  或响应数据搭载 ACK 收敛；`force_immediate`（`enable_delayed_ack=false`）优先级最高。
- SACK 开启时（`enable_sack=true`）通告 SACK_PERM/SACK 选项。
- README 明示：ACK 发送策略与拥塞控制的联动**仍在持续收敛**，属已知未完成项。

## 6. 丢包检测与恢复

### RTO 与指数退避

[src/l4/tcp/tcp_rtx.zig](../../src/l4/tcp/tcp_rtx.zig)：

- `updateRto`：Jacobson/Karn SRTT/RTTVAR 算法（初始 `timers.tcp_init_rto_ms=200ms`）；
- RTO 超时 `handleRtoTimeout`：重传最早未确认段，`rto = min(rto×2, 60s)` 退避，
  超过 `tcp.max_retrans`（默认 5）断开；超时同时通知 `cc.on_loss(.timeout)`；
- `maybeFastRetransmit`：DupACK 触发快速重传（配合 Scoreboard `IsLost` 判定）；
- `enqueueRtx`/`ackRtx` 维护发送重传队列；
- TLP：`computePtoNs` + `handleTlpTimeout`（`enable_tlp` 默认关，连续探测
  `tlp_max_probes=2` 次后升级 RTO），定时器事件 `tcp_tlp`。

### RFC 6675 SACK Scoreboard

[src/l4/tcp/tcp_scoreboard.zig](../../src/l4/tcp/tcp_scoreboard.zig)：

- 区间合并 + 二分检索，把丢包检测/空洞定位从 O(N) 扫描降为 **O(log N)**；
- `SegmentState = unacked / sacked / lost`；`insertTx` 登记段、
  `onCumulativeAck` 推进基线、`updateSackBlocks` 应用对端 SACK 块；
- `IsLost(Seq)` 规则（`DUP_THRESH_SEGMENTS=3`）消除伪重传；
  `flightSize` 输出 Packets-In-Flight，供 PRR 与 `AckInfo.bytes_in_flight`；
- 容量 `MAX_ENTRIES=32`，`compact` 压缩区间数组。

### RFC 2883 DSACK

[src/l4/tcp/tcp_dsack.zig](../../src/l4/tcp/tcp_dsack.zig)：
`checkDsack(blocks, snd_una)` 识别重复确认块 → `DsackVerdict` →
执行拥塞窗口撤销（CWND Undo）并自适应调节乱序门限，纠正乱序引发的伪快速重传。

### PRR（RFC 6937）

`enable_prr`（默认关）时恢复期按 Scoreboard 的 Pipe 估计收敛发送量，
依赖 CC vtable 的 `on_ack_info` 富信息通道（见 [07](07-congestion-control.md)）。

## 7. 窗口与流控

- 接收侧：每连接 deliver queue 占用（`RxQueue.total_bytes`）折算通告窗口，
  上限 `max_rx_window_bytes`；零窗时启用 persist 定时器
  （`timers.tcp_persist_interval_ms=1000ms`）探测。
- 发送侧：`min(cwnd, rwnd, flow_ctrl 缩放)`；`FlowCtrlState.scaleWindowBytes`
  支持运行时全局降窗背压（zlstack 注入）。
- 窗口缩放：`rcv_wscale` 通告于握手选项；控制报文窗口 `default_ctrl_window=65535`。

## 8. GRO 软聚合（阶段 B，默认关）

`offload.rx_gro=true` 时，`processFrameBatch` 在连续同流段上置位
`RxRuntime.gro_suppress_tail/gro_run_bytes`：非末端成员延迟窗口更新/ACK/事件，
末端一次性交付累计字节（`gro_max_merge_segs=8` 段上限）。
关闭时这两个字段从不读取，快路径零开销。

## 9. 参数与默认值汇总（源码实测）

定位参数时需注意：**同名语义的参数分散在三个结构体里**，且其中部分字段**只定义、无消费点**。
表中 `生效` 为 ❌ 的字段目前不改变任何行为（改了也不会生效）。

### 9.1 `Config.timers`（`TimerConfig`，[config.zig](../../src/core/config.zig)：77）

| 字段 | 默认 | 生效 | 实际语义 / 消费点 |
|---|---|---|---|
| `tcp_msl_ms` | 30000 | ✅ | TIME_WAIT = 2×MSL = **60s**（`engine_session_api`：1113、`engine_tcp`：1619）|
| `tcp_tw_reuse` | `true` | ✅ | TIME_WAIT 快速复用，且**只对 IPv4 生效**（`engine_tcp`：1918/2165/2308）|
| `tcp_init_rto_ms` | 200 | ✅ | 初始 RTO，也是 connect/SYN 侧定时器基准（`engine_session_api`：228/477/501）|
| `tcp_persist_interval_ms` | 1000 | ✅ | 零窗 persist 探测间隔（`engine_helpers`：56）|
| `arp_cache_timeout_ms` | 60000 | ✅ | 注入 `ArpCache.timeout_ns`（`engine_init`），3 处 `expires_at_ns` 按它计算（[08](08-udp-l2l3.md) §3）|
| `ndp_cache_timeout_ms` | 60000 | ✅ | 注入 `NeighborCache.reachable_time_ns`（RFC 4861 REACHABLE_TIME），7 处 `expires_ns` 按它计算（[08](08-udp-l2l3.md) §7）|

### 9.2 `Config.tcp`（`TcpConfig`，22 个字段）

> 另有同名的 `tables.max_ooo_bytes`（1 MiB）不在本组，但它是乱序缓冲字节上限的真正来源
> （`engine_tcp`：1565 `const max_ooo_bytes = self.cfg.tables.max_ooo_bytes`）。

| 字段 | 默认 | 生效 | 说明 |
|---|---|---|---|
| `max_retrans` | 5 | ✅ | RTO 重传次数上限，超限断链（仅 `engine_session_api`：178/244 两处）|
| `max_rx_window_bytes` | 1048576 | ✅ | 通告窗口上限（1 MiB），经 `scaleWindowBytes` 与队列长度折算 |
| `rcv_wscale` | 7 | ✅ | 我方通告的缩放因子，同时也是本地接收窗口的缩放依据；`>0` 时 SYN/SYN-ACK 带 WS 选项，`=0` 时不发 WS（见 §9.4）|
| `max_ooo_bytes`（`tables`） | 1048576 | ✅ | 乱序缓冲字节上限；**在 `TableConfig` 而非 `TcpConfig`** |
| `ooo_mode` | `bitmap_segmented` | ✅ | `list` / `fast_slots` / `bitmap_segmented` 三路均已实现（`processRxData` 的 `switch`）|
| `enable_sack` | true | ✅ | SACK 收发 + scoreboard；**仅门控 SACK-Permitted 选项**，不再影响 WS/MSS（§9.4）|
| `enable_delayed_ack` | true | ✅ | 作为 `noteDeliveredDataAck(..., !enable_delayed_ack)` 的"立即 ACK"开关 |
| `delayed_ack_timeout_ms` | 40 | ✅ | 延迟 ACK 上限定时器（1..500ms，RFC 1122 §4.2.3.2）；推迟 ACK 时挂单飞定时器，搭载 ACK 清定时器 |
| `defer_pure_ack` | false | ✅ | 跳过“TX 环空即立即纯 ACK”启发式，抑制跨进程部署每请求纯 ACK；不覆盖立即 ACK 路径 |
| `default_mss` | 1460 | ⚠️ | **只作 CC 初值**：喂给 `initCc()`；分段上限改为 `snd_mss`（§9.4）|
| `default_ctrl_window` | 65535 | ✅ | SYN-ACK 通告窗口 + `snd_wnd` 回退值 |
| `rx_fastpath_enabled` | true | ✅ | 门控 header prediction（`engine_tcp`：1825）|
| `tx_inline_payload_cap` | 1500 | ✅ | 与 `iface.mtu` 取 min 得 `tsoSegmentPayload`，也是内联上限 |
| `icmp_rate_window_frames` / `budget_frames` | 1024 / 512 | ✅ | ICMPv4 Echo 回复令牌桶（[14](14-dos-flowcontrol.md) §3）|
| `syn_cookie_slot_seconds` / `accepted_slots` | 64 / 2 | ✅ | Cookie 时间槽与重放容忍深度 |
| `enable_rfc5961` / `challenge_ack_rate_per_s` | false / 100 | ✅ | 盲攻击缓解与 challenge ACK 限速 |
| `enable_prr` | false | ✅ | 作为参数传入 CC 的 ACK/丢包回调，门控 PRR（[07](07-congestion-control.md) §2）|
| `enable_tlp` / `tlp_max_probes` | false / 2 | ✅ | 尾丢失探测；超出升级为 RTO |
| `gro_max_merge_segs` | 8 | ✅ | 栈内软聚合单次最大合并段数（0=禁用）|
| `enable_nagle` | false | ❌ | **Nagle 未实现**：收发路径无读取点；2026-10-31 起置 `true` 会被 `validate()` 以 `NotSupported` 拒绝（[04](04-config.md) §9）|
| `init_cwnd_segments` | 10 | ✅ | 建连初值：`TcpSession.initCc(algo, mss, now_ns, init_cwnd_segments)` → `Bbr/Bbr2/NewReno.initWithCwnd`（`mss × 段数`）；各 CC 保存 `init_cwnd_segments` 字段，`ccInit` 重置时复用；传 0 回退算法默认（[04](04-config.md) §5）|

### 9.3 `DosProtectionConfig.timeout`（[dos_protection.zig](../../src/core/dos_protection.zig)：29）

这组参数位于 `Config.dos.timeout`，随 `Config.dos` 传入 `DosProtector.init(cfg.dos)`
（`engine_init.zig`），但其中大部分字段仍未被引擎读取：

| 字段 | 默认 | 生效 |
|---|---|---|
| `tcp_syn_timeout_ms` | 30000 | ✅ 仅用于半开计数衰减周期（`allowSyn`）+ SYN 超时查询 |
| `tcp_connection_timeout_ms` | 60000 | ❌ |
| `tcp_fin_timeout_ms` | 2000 | ❌ |
| `tcp_time_wait_ms` | 2000 | ❌（TIME_WAIT 实际用 `tcp_msl_ms × 2`）|
| `udp_session_timeout_ms` | 300000 | ❌（UDP 空闲靠 `tables.udp_idle_timeout_ns`）|
| `idle_timeout_ms` | 300000 | ❌ |

同一结构体的速率阈值：`max_connections_per_sec=100_000`、`max_syn_per_sec=200_000`、
`max_udp_per_sec=100_000`、`max_icmp_per_sec=10_000`、`window_ms=1000`；
另有 `max_half_open_connections=1024`、`max_connections_per_ip=100`，
`enable_syn_cookie=true`（已接线：关闭时监听器拒绝新 SYN，详见 [14](14-dos-flowcontrol.md) §2.5）；阈值经 `Config.dos` 与 zlstack `[zlink] dos_*` 可配。

> 结论：速率上限与开关阈值已可经 `Config.dos`（及 zlstack `[zlink] dos_*` 的 8 个映射字段）
> 调整；`Config.dos.timeout` 中仅 `tcp_syn_timeout_ms` 真正被读取，其余超时字段仍未接线。

### 9.4 握手选项（MSS / WS / SACK）的接线现状

2026-10-31 的 ZL-03/ZL-04 已把“线上选项”与“本地会话状态”收成同一来源：
[engine_helpers.zig](../../src/core/engine_helpers.zig) 的 `synOptionLayout(cfg, v6)` 返回
`{ len, mss, wscale, sack }`，`writeSynOptions()` 只消费它；SYN-ACK（v4/v6 快路径与
Cookie 路径）与 `TcpSession` 的 `rcv_wscale` / `wscale_ok` / `snd_mss` 都取自它。

1. **`default_mss` 仍然不是分段依据**。它只作为 `initCc(algo, default_mss, now)` 的入参，
   影响 cwnd 折算与 pacer 速率；实际分段上限是 `snd_mss`（见第 2 条），本端 MSS 由
   `localMss(cfg, v6) = min(mtu − 40 / 60, tx_inline_payload_cap)` 决定。想改段长改 **`iface.mtu`**。
2. **对端 MSS 已被消费**。`parseTcpOptions` 现在解析 MSS(2)/WS(3)（`ParsedTcpOptions.mss/wscale`），
   `TcpParsedMeta` 透传给合成的 `TcpView`，主动打开在 SYN-ACK 时收敛
   `peer_mss = 对端值`、`snd_mss = min(local_mss, peer_mss)`；普通发送、TSO 分段、
   `sendExternal` 三路都按 `snd_mss` 压缩单段。
3. **`enable_sack` 只管 SACK**。WS 是否通告改由 `rcv_wscale > 0` 决定，
   因此 `enable_sack=false` 不再连带关掉窗口缩放；反之 `rcv_wscale=0` 时 SYN-ACK 只有 MSS 选项
   （4 字节头），会话 `wscale_ok=false`、`snd_wscale=0`。
4. **被动打开的对端 WS/MSS 按未知处理**（设计取舍，非缺陷）。SYN Cookie 是 32 位纯
   SipHash，没有冗余位可编码对端参数，ACK 完成时只能 `snd_wscale = 0`（按未缩放的
   16 位窗口解读，**只会低估、不会超发**）与 `peer_mss = 0`（发送用本端 MSS）。
   要精确对齐 Linux（cookie 里嵌 WS/MSS 位）属后续项，见 [12](12-limitations-roadmap.md) §1 第 11 条。

> 实践建议：混合环境（Linux/Windows 默认 WS=7，部分嵌入式栈为 0）下，被动打开侧看到
> 的发送窗口是“未缩放值”，吞吐上限受对端 16 位窗口限制；对端主动连接时如需大窗口，
> 应让本端作为**主动打开方**（或后续把 WS 编进 cookie）。

## 10. 时序图与状态图资源

旧的编号设计文档（`docs/07_sequence-diagrams.md`、`docs/08_state-machines.md`、
`docs/15_flow-tcp-state-machine.md`）已于 2026-10-31 删除——它们与当前实现的文件路径
和调用链已漂移。状态枚举与迁移表即本章 §2（`transition(...)` 是唯一入口）；
端到端报文时序见 [19 数据流图解](19-dataflow-diagrams.md)。

RFC 对应关系、配置门控开关与默认值汇总见 [16 协议合规矩阵](16-protocol-compliance.md)。

---

**上一章**：[05 会话表与句柄](05-session-table.md) ｜ **下一章**：[07 拥塞控制框架](07-congestion-control.md) ｜ **返回**：[Wiki 首页](Home.md)
