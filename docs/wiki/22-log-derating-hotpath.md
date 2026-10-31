# 22 日志降级与热路径性能优化

[← 返回 Wiki 首页](Home.md)

> 源码：[src/core/rx/engine_rx.zig](../../src/core/rx/engine_rx.zig)、
> [src/core/rx/engine_rx_batch.zig](../../src/core/rx/engine_rx_batch.zig)、
> [src/core/tcp/engine_tcp.zig](../../src/core/tcp/engine_tcp.zig)、
> [src/timer/timer.zig](../../src/timer/timer.zig)。
> 本章记录热路径日志降级策略与性能优化惯例，确保 ReleaseFast 构建下零日志开销。

## 1. 问题背景

zlink 的热路径（RX 批处理、TCP 收发、定时器推进）在高吞吐场景下每秒处理数百万包。
如果这些路径中存在 `std.log.warn` 调用，即使日志被后端过滤不输出，
`std.fmt` 格式化参数评估和格式化缓冲区分配仍有显著开销。

**实测影响**：30K 并发压测中，8 处热路径 `warn` 日志导致 QPS 下降约 15-20%，
P99 尾延迟增加 30-50ms。

## 2. P1-1/P1-2：RX 热路径 warn → debug 降级

### 2.1 engine_rx.zig（8 处）

| 原日志级别 | 降级后 | 触发条件 |
|-----------|--------|----------|
| `warn` | `debug` | `ingestBatch` 边界校验失败（非法帧） |
| `warn` | `debug` | `processFrameBatch` 批处理失败（batch full） |
| `warn` | `debug` | `processFrameBatch` 尾段处理失败 |
| `warn` | `debug` | 帧长度不足（short PacketBuf） |
| `warn` | `debug` | 其他 RX 诊断信息 |

降级原因：这些场景在高吞吐 + 混合流量下属于**预期内**的非致命事件
（如校验和失败的上游抖动、对端发的畸形帧），不应以 `warn` 级别打扰运维。

### 2.2 engine_rx_batch.zig

同样将 8 处 TCP/UDP 处理路径的 `warn` 降级为 `debug`：
- FastParser 失败诊断
- 校验和失败诊断（IP/TCP）
- UDP 交付失败
- TCP handleTcpRx 失败
- 非 L2 回退帧诊断

### 2.3 保留 warn 的场景

以下场景**保留** `warn` 级别（真正需要运维关注）：

| 保留位置 | 原因 |
|----------|------|
| `engine_rx_batch.zig:190` FastParser FAIL on TCP frame | 非预期解析失败，可能指示配置/后端问题 |
| `engine_rx_frame.zig:117` 通用日志转发 | 由调用方决定级别 |

## 3. P1-3：SYN Cookie accept 路径日志降级

[engine_tcp.zig:2179/2322](../../src/core/tcp/engine_tcp.zig)：

```zig
// 降级前：std.log.warn("SYN_COOKIE_DIAG create_data_conn_failed err={s}", ...)
// 降级后：
if (builtin.mode == .Debug) std.log.debug("SYN_COOKIE_DIAG create_data_conn_failed err={s}", .{@errorName(err)});
```

两处 SYN Cookie accept 路径（v4/v6）的非致命错误（如会话表满）从 `warn` 降级为 `debug`，
并增加 `builtin.mode == .Debug` 前置守卫——ReleaseFast 构建下完全不执行格式化调用。

## 4. P1-4：SLOW 日志守卫

### 4.1 问题

`slowTcpRxLog` 函数在 TCP 接收路径单次调用超过 `SLOW_TCP_RX_THRESHOLD_NS`（1ms）时输出告警。
该函数调用 `getcpu`（syscall）和 `clock_gettime`（vDSO）获取 CPU ID 和时间戳，
在 ReleaseFast 下仍有 syscall 开销。

### 4.2 修复

[engine_tcp.zig:851](../../src/core/tcp/engine_tcp.zig)：

```zig
fn slowTcpRxLog(...) void {
    // P1-4: ReleaseFast 下跳过 SLOW 日志的 syscall 开销
    if (builtin.mode != .Debug) return;
    // ...
}
```

- Debug 构建下保留完整 SLOW 追踪能力；
- ReleaseFast 构建下 `return` 在函数入口，零开销。

### 4.3 频率控制

即使在 Debug 模式下，SLOW 日志也有频率控制（[行 853-856](../../src/core/tcp/engine_tcp.zig)）：

```zig
if (elapsed_ns < 10_000_000) {  // < 10ms
    slow_tcp_rx_suppressed +%= 1;
    if (slow_tcp_rx_suppressed > 1 and slow_tcp_rx_suppressed < 256) return;
    if (slow_tcp_rx_suppressed >= 256) slow_tcp_rx_suppressed = 0;
}
```

- `>= 10ms` 的长尾事件**不做抑制**（罕见且需要捕获）；
- `< 10ms` 的常见慢路径按 1/256 采样率输出（每 256 次仅输出 1 次）。

## 5. P1-5：listener dropped 日志降级

TCP 监听器丢包（accept 队列满等）场景的 `warn` 降级为 `debug`，
因为高并发压测中 accept 队列瞬时满是正常现象。

## 6. P2-2：pushEventBestEffort 日志降级

事件队列 `pushEventBestEffort` 路径中的 `warn` 降级为 `debug`。

## 7. P2-3：Timer lagging 日志频率控制

[timer.zig:356-358](../../src/timer/timer.zig)：

```zig
// P2-3: 限制 warn 频率，避免系统负载高时日志风暴（每 256 次仅输出 1 次）
if (self.diag_fast_forward % 256 == 0) {
    std.log.warn("Timer wheel lagging excessively (current_tick={}, now_tick={}), ...", .{...});
}
```

- 时间轮 `fastForward` 在系统高负载时可能频繁触发（每轮 `advance` 都滞后）；
- 不降级为 `debug`（lagging 确实需要运维关注），但限制为每 256 次仅输出 1 次；
- `diag_fast_forward` 计数器在 `diagCounters()` 中可查，供精确判断频率。

## 8. 总结：日志级别策略

| 级别 | 使用场景 | 热路径中的行为 |
|------|----------|---------------|
| `err` | 数据结构不一致、不可恢复错误 | 保留（罕见且关键） |
| `warn` | 运维需要关注的异常、频率受控 | 仅保留真正需要关注的（如 FastParser FAIL、Timer lagging） |
| `info` | 连接生命周期事件（RST 等） | 仅 Debug 模式 |
| `debug` | 诊断信息、预期内的非致命事件 | 热路径降级到此级别 |
| `debug + builtin guard` | SYN Cookie 诊断、探针 | ReleaseFast 下零开销 |

### 设计原则

1. **热路径零日志开销**：ReleaseFast 构建下，所有 `debug` 日志被编译器消除
   （`std.log.debug` 在非 Debug 构建下为 `noop`）；
2. **Debug 构建保留全量诊断**：开发与调试时可以看到所有路径的详细日志；
3. **频率控制兜底**：即使 `warn` 级别也可能在高负载下频繁触发，
   用 `% N == 0` 采样避免日志风暴；
4. **`builtin.mode` 守卫**：对需要 syscall（`getcpu`/`clock_gettime`）的日志函数，
   在函数入口 `return` 而非依赖 `std.log.debug` 的 noop——消除参数评估开销。

## 9. 相关章节

- 可观测性与日志体系：[13 可观测性与诊断](13-observability.md) §1
- 构建模式与优化选项：[10 构建、测试与基准](10-build-testing.md) §1
- PerfProbe 分段计时：[13 可观测性与诊断](13-observability.md) §4
- Timer 诊断计数器：[09 内存与时序子系统](09-memory-timer.md) §4.2

---

**上一章**：[21 ECN 显式拥塞通知](21-ecn-explicit-congestion.md) ｜ **返回**：[Wiki 首页](Home.md)
