# 14 DoS 防护、流控与资源限额

[← 返回 Wiki 首页](Home.md)

> 本章基于 [src/core/dos_protection.zig](../../src/core/dos_protection.zig)、
> [src/core/flow_ctrl.zig](../../src/core/flow_ctrl.zig)、
> [src/core/resource.zig](../../src/core/resource.zig) 核查编写。
> **重点标注"已接线 / 未接线"**——这是阅读源码时最容易踩坑的地方。

## 1. 三层防线总览

| 层 | 实现 | 作用 | 接线状态 |
|----|------|------|---------|
| 速率与半开控制 | `DosProtector`（dos_protection.zig） | SYN/UDP/ICMP 速率、半开上限、每 IP 连接数、SYN Cookie 开关、超时衰减 | ✅ 已接线（§2.5） |
| 通告窗口收缩 | `FlowCtrlState`（flow_ctrl.zig） | 按接收队列水位线性收缩 TCP 通告窗口 | ✅ 已接线（3 处 `scaleWindowBytes`） |
| 资源上限检查 | `ResourceManager`（resource.zig） | 连接/会话/定时器/缓冲/事件/待发帧上限 | ⚠️ 未接线（仅导出 API） |
| 报文结构校验 | `engine_rx_frame.zig` / `engine_rx_batch.zig` 内联检查 | 帧长、IPv4/IPv6/UDP/TCP 头、端口/地址合法性 | ✅ 已接线（原 `validation.zig` 预留库已于 2026-10-31 删除，见 §6） |
| ICMP 回复限速 | `engine.zig` 调用 `shouldRateLimitIcmp` | ICMPv4 Echo 回复按帧采样限速 | ✅ 已接线 |

## 2. DoS 防护（dos_protection.zig）

### 2.1 四类速率限制（`RateLimitConfig`）

| 字段 | 默认值 | 窗口 |
|------|--------|------|
| `max_connections_per_sec` | 100_000 | `window_ms`（默认 1000） |
| `max_syn_per_sec` | 200_000 | 同上 |
| `max_udp_per_sec` | 100_000 | 同上 |
| `max_icmp_per_sec` | 10_000 | 同上 |
| `enable_udp_limit` | true | UDP 限流开关（false = 不计数直接放行） |
| `enable_icmp_limit` | true | ICMP 限流开关（false = 不计数直接放行） |

实现为滑动窗口计数器 `RateCounter.checkAndUpdate(now_ns, limit, window_ns)`：
窗口过期即清零重新计数，超限返回 `false`。

### 2.2 半开连接控制（`allowSyn` 内联）

`allowSyn` 在校验速率前先执行两道闸门：

1. **超时衰减**：距上次衰减超过 `tcp_syn_timeout_ms`（默认 30s）则
   `half_open_count = 0`——防止无状态 SYN Flood 让计数器永久锁死；
2. **上限检查**：`half_open_count >= max_half_open_connections`（默认 1024）直接拒绝。

计数器由引擎在 SYN 分支 `incrementHalfOpen()`、握手完成/清理分支
`decrementHalfOpen()`（[src/core/tcp/engine_tcp.zig](../../src/core/tcp/engine_tcp.zig)）。

### 2.3 超时配置（`TimeoutConfig`）

| 字段 | 默认 | 用途 |
|------|------|------|
| `tcp_connection_timeout_ms` | 60_000 | 已建立连接空闲超时 |
| `tcp_syn_timeout_ms` | 30_000 | 半开连接超时（同时作衰减周期） |
| `tcp_fin_timeout_ms` | 2_000 | FIN 等待 |
| `tcp_time_wait_ms` | 2_000 | TIME_WAIT |
| `udp_session_timeout_ms` | 300_000 | UDP 会话老化 |
| `idle_timeout_ms` | 300_000 | 通用空闲 |

引擎侧实际使用的超时以定时器调度为准（[09](09-memory-timer.md) §4），
`DosProtector` 的 `get*TimeoutNs()` 是提供方接口。

### 2.4 SYN Cookie（无状态握手）

- 算法实现：[src/l4/tcp/tcp_syn_cookie.zig](../../src/l4/tcp/tcp_syn_cookie.zig)（SipHash）；
- 引擎胶水：[src/core/tcp/tcp_syn_cookie_handler.zig](../../src/core/tcp/tcp_syn_cookie_handler.zig)
  （`generateSynAck`、`verifySynCookieAck`、`clonePayloadToStableBuffer`）；
- 时间槽：`TcpConfig.syn_cookie_slot_seconds`（默认 64s）、
  `syn_cookie_accepted_slots`（默认 2，接受相邻槽以容忍时钟抖动）；
- **触发方式（重要）**：服务端 accept 路径**恒定走 SYN Cookie**，不存在压力阈值判断——
  纯 SYN 命中监听器时 `handleTcpParsed` 直接返回 `event_type = .accept_ready`
  且 `matched_conn = null`（不建会话），`engine_tcp` 随后调 `generateSynAckFast`
  把 cookie 编入 SYN-ACK 的 seq；
- 会话只在**第三个 ACK** 验证通过后才创建：该 ACK 未命中任何会话但命中监听器时进入
  cookie 验证分支（`slow_reason = "listener_cookie"`），调用
  `verifySynCookieAck(..., syn_cookie_slot_seconds, syn_cookie_accepted_slots, last_now_ns)`；
- `engine_tcp` 中明确不再在 SYN 路径 `enqueuePendingAccept`（源码 P0 fix 注释：提前创建的
  entry 带 `snd_nxt=0` 默认值会被 `tcp_table.zig` 去重逻辑拒绝，导致 accept 取错 entry）；
- 密钥：`Engine.syn_cookie_key`——非测试构建下由 `platform.random()` 随机，
  与 `Config.hash_seed` 无关（见 [06](06-tcp-stack.md) §3）。

### 2.5 接线现状（关键事实）

| 项 | 现状 |
|----|------|
| `allowSyn` + 半开计数 | ✅ 已接线（engine_tcp SYN 分支） |
| `allowUdp` / `allowIcmp` | ✅ 已接线：UDP 入口 `engine.zig::handleUdpRx`、ICMPv4/v6 入口 `handleIcmpv4Rx`/`handleIcmpv6Rx` 解包前检查（`enable_udp_limit`/`enable_icmp_limit` 可关）；超限计入 `udp_dropped_dos_rate_limit` / `icmp_dropped_dos_rate_limit` |
| `max_connections_per_ip` | ✅ 已接线：SYN Cookie 验证后创建 accepted session 时按源 IP 计数，`releaseSessionTcpBuffers` 在连接释放时按 `TcpSession.dos_per_ip_counted` 精确归还；超限计入 `tcp_dropped_dos_conn_per_ip`（`0` 表示不限制，固定 128 项零分配表） |
| `isNearExhaustion()` | ⚠️ 仅有定义与自测，引擎未调用 |
| `enable_syn_cookie`（`DosProtectionConfig`） | ✅ 已接线：`Config.dos` 暴露；`false` 时监听器 SYN 与 cookie 验证分支拒绝并计入 `tcp_dropped_dos_syn_cookie_disabled`（当前 accept 仅有无状态 cookie 路径，关闭即拒绝新连接，仅用于排障） |
| 整组阈值（`DosProtectionConfig`） | ✅ 可经 `Config.dos` 覆盖；`zlstack` 在 `[zlink]` 提供 `dos_max_syn_per_sec`/`dos_max_udp_per_sec`/`dos_max_icmp_per_sec`/`dos_max_half_open_connections`/`dos_max_connections_per_ip`/`dos_enable_syn_cookie`/`dos_enable_udp_limit`/`dos_enable_icmp_limit` 并映射到 `zlink.Config.dos`（`runtime/core/dos_mapping.zig`） |
| `allowSyn` 生效前提 | ⚠️ 仅当 `last_now_ns > 1_000_000_000` 才检查。`last_now_ns` 由 `ingestBatch(frames, now_ns)`（engine_rx.zig:301）与定时器通路（engine_timer.zig:39）共同写入，因此只要调用方传入真实时间戳（如 `nanoTimestamp()`）即生效；传 `0`（常见于测试）则 SYN 完全不经过 DoS 判定（源码注释：避免测试注入帧被误杀）。UDP/ICMP 入口沿用同一运行态时间前提 |

> 结论：**SYN 速率 + 半开上限 + 每 IP 连接数 + SYN Cookie 开关 + UDP/ICMP 限流均已接入热路径**；
> 阈值经 `Config.dos`（zlstack `[zlink] dos_*`）可配。`allowConnection` 仍为导出 API（不在本次接线范围）。

## 3. ICMP 回复限速

由 `TcpConfig` 的两个字段控制（虽在 `tcp` 段，实为 ICMP 用途）：

| 字段 | 默认 | 语义 |
|------|------|------|
| `icmp_rate_window_frames` | 1024 | 每累计 N 帧采样一次 |
| `icmp_rate_budget_frames` | 512 | 采样周期内允许回复的预算（0 = 不限） |

`validate()` 强制 `icmp_rate_window_frames != 0` 且
`icmp_rate_budget_frames <= icmp_rate_window_frames`。

## 4. 接收窗口流控（flow_ctrl.zig）

### 4.1 两个缩放函数

```zig
scaleCtrl(cap, queue_len)                 // 通用容量缩放
scaleWindowBytes(max_window_bytes, cap_frames, queue_len)  // TCP 通告窗口
```

`scaleWindowBytes` 的计算（源码逐行核对）：

```
avail      = cap_frames -| queue_len                 // 饱和减法
unscaled   = max_window_bytes * avail / cap_frames    // 线性比例
result     = unscaled * global_scale                  // 全局缩放
return min(result, max_window_bytes)                  // 上界钳制
```

- `queue_len == 0` → 满窗口；
- `queue_len >= cap_frames` → 返回 0（通告零窗口，防溢）；
- `global_scale` 默认 1.0，可设 <1 主动限速，>1 无效（被上限钳制）。

### 4.2 接线点

`engine_tcp.zig` 有 3 处调用 `scaleWindowBytes`（发送路径、ACK 生成、窗口更新），
入参固定为 `cfg.tcp.max_rx_window_bytes` 与 `cfg.tables.max_rx_frames_per_conn`，
`queue_len` 取 `deliver_mod.queueLenConn(...)`。

外部注入：

```zig
var ctrl = zlink.FlowCtrlState{ .global_scale = 0.5 };  // 全局减半
engine.setFlowCtrl(&ctrl);
```

生命周期由调用方保证（引擎只持有 `*const`，见 [src/core/engine.zig](../../src/core/engine.zig)）。

### 4.3 与容量配置的关系

| 配置 | 角色 |
|------|------|
| `tcp.max_rx_window_bytes` | 通告给对端的**逻辑**窗口上限（字节） |
| `tables.max_rx_frames_per_conn` | 每连接物理队列**帧数**上限（内存预算） |
| `FlowCtrlState.global_scale` | 在上述两者之上再叠加的全局系数 |

三者解耦：物理队列小但逻辑窗口大时，靠 `scaleWindowBytes` 按水位收缩，避免通告窗口假大。

## 5. 资源限额（resource.zig，未接线）

`LimitsConfig` 默认值与 `Config` 的对应关系：

| LimitsConfig 字段 | 默认 | 对应 Config 项 |
|-------------------|------|---------------|
| `max_tcp_connections` | 65_536 | `tables.max_tcp_conn`（默认 131_072） |
| `max_udp_sessions` | 65_536 | `tables.max_udp_sessions` |
| `max_listeners` | 1_024 | `tables.max_listeners` |
| `max_timers` | 65_536 | `tables.timer_capacity`（**不是** `timers.capacity`，后者不存在）/ `MAX_TIMERS` |
| `max_events` | 4_096 | `tables.max_events` |
| `max_buffers` | 65_536 | `memory.pool_size_*` 之和 |
| `max_pending_tx` | 4_096 | `tables.max_pending_tx` |

`ResourceManager` 提供 `canCreateXxx()` / `incrementXxx()` / `decrementXxx()` /
`getUsagePercent()` / `isNearLimit()`（>80% 判定）。

> ⚠️ **未接线**：`src/` 内除自身与 [src/lib.zig](../../src/lib.zig) 导出外无调用点。
> 其数值也与 `Config` 默认值不一致，**不要把它当作引擎的真实上限来源**；
> 真实上限由 `Config.tables` + 池容量决定（[04](04-config.md)）。

## 6. 输入校验（已收敛到 RX 内联检查）

> **变更（2026-10-31，fix-plan ZL-10 / wiki/12 §1.1 F-21）**：原 `src/core/validation.zig`
> （326 行，提供 `validateFrameLen`、`validateIpv4Header`、`validateIpv6Header`、
> `validateUdpHeader`、`validateTcpHeader`、`validatePort`、`validateIpv4Addr`、
> `validateIpv6Addr`）虽然实现完整，但全仓除 `lib.zig` 导出与 `engine_test` 的 `@embedFile`
> 外没有任何调用点，已在 Phase 4 删除（连同其 4 条自带单测）。
>
> RX 的真实防线是 [src/core/rx/](../../src/core/rx/) 里 `engine_rx_frame.zig` /
> `engine_rx_batch.zig` 的**内联边界检查与长度校验**（见 [19](19-dataflow-diagrams.md) §2），
> 被丢弃的帧计入 `rx_dropped_invalid_frame`（[13](13-observability.md) §2.1）。
> 安全评审应以这些内联检查为准，不要再把任何“预留校验库”当作已生效防护。

## 7. 调参建议与陷阱

| 目标 | 做法 | 陷阱 |
|------|------|------|
| 抗 SYN Flood | 保持 `dos_enable_syn_cookie=true`（默认）+ 合理 `dos_max_half_open_connections` | 关闭 cookie 会拒绝全部新监听连接（仅排障）；半开上限过小会误杀正常突发握手 |
| 限制整体接收速率 | 设置 `global_scale < 1.0` | 系数对全引擎所有连接生效，无 per-conn 粒度 |
| 防接收队列溢出 | 调大 `tables.max_rx_frames_per_conn` | 只调 `max_rx_window_bytes` 无效——物理队列仍会满 |
| 防事件丢失 | 调大 `tables.max_events` + 增加 `pollEvents` 频率 | 上限被 `MAX_PENDING_EVENTS`（1_048_576）钳制 |
| 期望 per-IP 限连 | 设置 `[zlink] dos_max_connections_per_ip=N`（`0`=不限，默认 100） | 计数对象为经 SYN Cookie 建立的 inbound TCP 连接；固定 128 项 IP 表满后对新 IP fail-closed |
| 期望限速 UDP/ICMP | 设置 `dos_enable_udp_limit`/`dos_max_udp_per_sec`、`dos_enable_icmp_limit`/`dos_max_icmp_per_sec` | 仅 `last_now_ns > 1e9` 运行态生效 |

## 8. 相关章节

- 容量语义与内存预算：[04 配置](04-config.md)
- 接收队列与窗口交互：[05 会话表](05-session-table.md) §6、[06 TCP](06-tcp-stack.md) §7
- 相关计数器解读：[13 可观测性](13-observability.md) §2.2

---

**上一章**：[13 可观测性与诊断](13-observability.md) ｜ **下一章**：[15 源码地图](15-code-map.md) ｜ **返回**：[Wiki 首页](Home.md)
