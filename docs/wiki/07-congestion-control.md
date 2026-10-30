# 07 拥塞控制框架

[← 返回 Wiki 首页](Home.md)

> 接口与实现在 [src/core/traits.zig](../../src/core/traits.zig)（vtable）与
> [src/l4/tcp/cc_newreno.zig](../../src/l4/tcp/cc_newreno.zig)、
> [src/cc/](../../src/cc/)（BBR 家族）。README 口径：拥塞控制是**可插拔接入点**，
> 当前实现以基础能力为主，复杂 ACK/CC 联动仍在收敛。

## 1. CongestionControl vtable

函数指针表实现策略模式，`initWithCc` / `initWithFull` 注入，所有方法经
`ctx: *anyopaque` 操作算法自身状态：

| 槽位 | 必选 | 语义 |
|------|------|------|
| `init(ctx)` | ✅ | 连接建立时注入初始 cwnd 等 |
| `on_ack(ctx, rtt_ns, bytes_acked, now_ns)` | ✅ | 新确认交付 |
| `on_loss(ctx)` / `on_loss_ex(ctx, reason)` | ✅ / 可选 | 丢包通知；`LossReason` 取 `dup_ack` 或 `timeout` |
| `cwnd(ctx) u32` | ✅ | 查询当前允许发送窗口（字节） |
| `can_send(ctx, now_ns) bool` | 可选 | Pacer 节奏控制：现在是否允许发下一包 |
| `on_packet_sent(ctx, pkt_len, now_ns)` | 可选 | 已发包，更新令牌桶 |
| `on_ecn(ctx, now_ns)` | 可选 | ECN 显式拥塞通知（ECE/IP CE） |
| `on_ack_info(ctx, *AckInfo)` | 可选 | **富信息 ACK 通道**（PRR/TLP/BBRv2 消费）；未实现时引擎回退 `on_ack` |

`AlgorithmId = noop / newreno / bbr / bbr2 / custom`。

`noop()` 是内置占位算法（[traits.zig](../../src/core/traits.zig)：147）：`init/on_ack/on_loss` 全空，
`cwnd()` 恒返回 **65535**，且**不填任何可选槽位**（`can_send` 为 null → `canSend()` 恒 true，
等于没有 pacer）。`Engine.init` 与带平台参数的初始化走的正是 noop
（[engine.zig](../../src/core/engine.zig)：187 / 193），只有显式
`initWithCc(...)` / `initWithFull(...)` 才会注入真实算法——**库本身不替你选 CC**。

三个内置实现的实际接线差异（决定"为什么配了算法却没看到限速"）：

| 算法 | `can_send` | `on_packet_sent` | `on_ecn` | `on_ack_info` |
|---|---|---|---|---|
| `noop` | — | — | — | — |
| `newreno` | — | — | — | ✅（PRR）|
| `bbr`（v1） | ✅ | ✅ | ✅ | — |
| `bbr2` | ✅ | ✅ | ✅ | ✅ |

两个直接推论：只有 BBR 家族带 pacer；NewReno 的发送节奏只能靠 `cwnd()` 窗口约束。

`AckInfo` 字段（引擎在每次 ACK 处理后填充）：
`rtt_ns`（Karn 下重传确认置 0）、`bytes_acked`、`now_ns`、
`bytes_in_flight`（RFC 6675 Pipe）、`lost_pkts`、`sacked_pkts`、`is_rtx`、`at_rto`。

## 2. NewReno（RFC 5681）

[src/l4/tcp/cc_newreno.zig](../../src/l4/tcp/cc_newreno.zig) `NewReno.init(mss)` +
`.interface()`：

- 初始状态：`cwnd = 10 × MSS`、`ssthresh = 65535`（因此初值下直接处于慢启动）；
- 慢启动：`cwnd < ssthresh` 时每个 ACK +1 MSS；拥塞避免：否则按 `MSS² / cwnd` 加性增长
  （每 RTT 约 +1 MSS）；
- 丢包处理（`on_loss_ex`）：先统一取 `ssthresh = max(cwnd / 2, 2 × MSS)`——
  **不是裸 `cwnd/2`**，有 2 段下限；然后：
  - `dup_ack` → 进入快速恢复，`cwnd = ssthresh + 3 × MSS`，记录 `recover_seq`；
  - 其他（`timeout`）→ `cwnd = 1 × MSS` 回慢启动；
- **PRR（RFC 6937）**：`interface()` 里挂了 `on_ack_info`，恢复期用 `prr_delivered /
  recover_fs`（RecoverFS）与 `pipe` 对比，走 PRR-SSRB 或比例速率
  `sndcnt = ceil(prr_delivered × ssthresh / RecoverFS) - prr_out`，
  把"每收一个 ACK 发几个包"从 cwnd 膨胀改为速率约束——这也是恢复期 `cwnd()` 不等于
  `ssthresh + 3MSS` 的原因；
- 无 `can_send`，因此 NewReno 没有令牌桶，突发抑制完全依赖 `cwnd()` 窗口（对比 §4）。

## 3. BBRv1

[src/cc/bbr.zig](../../src/cc/bbr.zig)（draft-cardwell-iccrg-bbr-02），
`Bbr.init(mss, now_ns)` + `.interface()`。四阶段模式机
（[cc/bbr_types.zig](../../src/cc/bbr_types.zig) `BbrMode`）：

| 模式 | 行为 | 关键常量 |
|------|------|----------|
| `startup` | 指数探测带宽直到填满管道 | `HIGH_GAIN=2.885`、增长目标 1.25、3 轮阈值 |
| `drain` | 降速排空 Startup 积压 | `DRAIN_GAIN=0.3466` |
| `probe_bw` | 巡航 + 8 阶段增益轮换 | `PROBE_BW_PACING_GAINS={1.25,0.75,1,1,1,1,1,1}`、cwnd gain 2.0 |
| `probe_rtt` | 每 10s 降 inflight 至 4 MSS 持续 200ms 测真实 RTprop | `PROBE_RTT_INTERVAL/DURATION` |

常量全集（`BbrConstants`，[cc/bbr_types.zig](../../src/cc/bbr_types.zig)：22 起）——
以下为影响行为的全部硬编码值，调参时直接对应：

| 常量 | 值 | 作用 |
|---|---|---|
| `HIGH_GAIN` | 2.885390… | Startup 的 pacing/cwnd 增益（2/ln2）|
| `DRAIN_GAIN` | 0.346573… | Drain 降速（1/HIGH_GAIN）|
| `PROBE_BW_PACING_GAINS` | `{1.25,0.75,1,1,1,1,1,1}` | RFC 标准 8 相位轮换 |
| `PROBE_BW_SMOOTH_GAINS` | `{1.15,0.85,1,1,1,1,1,1}` | "方案 07C" 高并发小包抗抖动版 |
| `CWND_GAIN` | 2.0 | ProbeBW 的 cwnd 增益 |
| `MIN_CWND_SEGMENTS` | 4 | cwnd 下限 |
| `DEFAULT_INITIAL_CWND_SEGMENTS` | 10 | 初始 cwnd（RFC 6928）|
| `STARTUP_GROWTH_TARGET / ROUNDS` | 1.25 / 3 | Startup 退出条件 |
| `BTLBW_FILTER_LEN` | 10 | BtlBw 窗口轮数 |
| `MIN_RTT_FLOOR_NS` | 50us | RTprop 防除零下限 |
| `MIN_RTT_AGING_RATE_PER_S` | 0.05 | MinRTT 过期后每秒衰减 5% |
| `PROBE_BW_MIN_PHASE_DURATION_NS` | 1ms | 相位最小驻留（抗抖动）|
| `HIGH_BDP_RTT_THRESHOLD_NS` | 100ms | 高 BDP 判定阀值 |
| `HIGH_BDP_PACING_DERATE` | 0.9 | 高 BDP 时 pacing 抗过冲系数 |

⚠️ **实际增益不是 RFC 那一组**：`Bbr` 结构体 `smooth_pacing` 字段**默认为 `true`**
（[cc/bbr.zig](../../src/cc/bbr.zig)：72、88），而相位增益选择是
`if (self.smooth_pacing) SMOOTH_GAINS else PACING_GAINS`（同文件 252/292）。
所以开箱即用时 probe_bw 的探测/排空增益是 **1.15/0.85**；要与 RFC 对齐或做 A/B，
需显式把 `smooth_pacing` 置 false。

核心状态估计（[cc/estimator.zig](../../src/cc/estimator.zig)）：

- `BtlBwFilter`：10 轮 RTT 滑动窗口**最大**交付速率滤波器；
- `MinRttFilter`：10 秒窗口**最小** RTprop 滤波器（`getAged` 支持窗口过期后老化取值、
  `touch` 重置时钟）；
- `RateEstimator`：由 DELIVERED/ACKED 计数器生成 `RateSample`。

模型：`BDP = BtlBw × RTprop`，cwnd = `CWND_GAIN × BDP`（下限
`MIN_CWND_SEGMENTS=4`），彻底解耦丢包与拥塞判断。

## 4. 令牌桶 Pacer

[src/cc/pacer.zig](../../src/cc/pacer.zig)（86 行）：微秒级精度令牌桶，消解微突发。
结构只有四个字段：`pacing_rate_bps`、`tokens: i64`、`max_burst`、`last_update_ns`。

- 令牌按 `elapsed_ns × pacing_rate / 1e9` 补充，上限被 `max_burst` 封顶；
  `Bbr.init` 传的初值是 `mss × 2`，即最多 2 个 MSS 的瞬时突发；
- `tokens` 用 **i64 允许透支为负**：`canSend` 只判 `tokens > 0`，负值等价于把后续发包推迟，
  避免整数取整把实际速率推高；
- `onPacketSent(pkt_len, now_ns)` 扣减令牌（字节数由调用方给，通常含 L3/L4 头）；
- `timeUntilNextPacketNs(now_ns)`：若当前无令牌，返回还需等多少纳秒，
  供驱动层把等待转成定时器或 tx 节奏（BBR 的 `can_send` 就靠它）；
- `setPacingRate` 在 `pacing_gain` 变化时被算法回调；`setMaxBurst` 可动态调突发上限
  （调大换吞吐、调小换平滑）。

## 5. BBRv2

[src/cc/bbr2.zig](../../src/cc/bbr2.zig)（`Bbr2Mode`: `startup / drain / probe_bw /
probe_rtt / recover`）：

- 在 v1 的 BtlBw/MinRTT 模型上叠加**三类拥塞信号**：丢包率（`loss_thresh`）、
  ECN 标记率（`ecn_thresh`）、RTT 抬升（`rtt_thresh` 增益因子）；
- 引入 `inflight_hi / inflight_lo / bw_lo` 上下界与 probeBW 相位增益下调；
- 探测期命中拥塞信号不再像 v1 激进 enterDrain，而是转入 `recover` 模式做 PRR 式收敛
  （`RECOVER_CWND_GAIN=1.73`），退出时以 inflight/BDP 重新定界；
- 消费引擎 `AckInfo` 富信息（lost/sacked/bytes_in_flight）计算丢包率——
  因此要求会话开启 SACK scoreboard 路径；
- **默认关闭**：仅显式以 `bbr2` 注入时才生效。注意 `Engine.init` 的默认是 **`noop`**
  （见 §1），所以"库默认"既不是 bbr2 也不是 bbr1，而是不下任何拥塞控制；
  选型与 A/B 回归见 [cc/bbr_test.zig](../../src/cc/bbr_test.zig)（404 行）。
- 常量（`Bbr2Constants`，[cc/bbr2.zig](../../src/cc/bbr2.zig)：36 起）：
  `HIGH_GAIN 2.89`、`DRAIN_GAIN 0.346`、`PROBE_BW_CWND_GAIN 2.0`、
  `RECOVER_CWND_GAIN 1.73`、`UP_GAIN 1.25`、`DOWN_GAIN 0.75`——
  与 v1 的差别集中在 `recover` 模式：进入时 `cwnd_gain = RECOVER_CWND_GAIN(1.73)`，
  比 v1 的 2.0 更保守。

## 6. 选型与注入示例

```zig
var reno = zlink.cc_newreno.NewReno.init(cfg.tcp.default_mss);
var engine = try zlink.Engine.initWithCc(alloc, cfg, reno.interface());

var bbr = zlink.bbr.Bbr.init(cfg.tcp.default_mss, now_ns);
var engine2 = try zlink.Engine.initWithCc(alloc, cfg, bbr.interface());
```

引擎在 TCP 输出路径每包查询 `cc.cwnd()` 与 `cc.canSend()`，在 ACK/SACK/丢包点回调
（见 [06 TCP 协议栈](06-tcp-stack.md) §5-§6）；zlstack 集成层的算法选择开关记录于
[docs/p1-udp-path-and-quic-integration.md](../../../docs/p1-udp-path-and-quic-integration.md)
相关章节。

---

**上一章**：[06 TCP 协议栈](06-tcp-stack.md) ｜ **下一章**：[08 UDP 与 L2/L3 协议层](08-udp-l2l3.md) ｜ **返回**：[Wiki 首页](Home.md)
