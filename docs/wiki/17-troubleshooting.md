# 17 故障排查 FAQ

[← 返回 Wiki 首页](Home.md)

> 每条都标注**判据**（看哪个计数器/返回值）与**处理动作**，避免凭感觉调参。
> 统计字段定义见 [13](13-observability.md)，配置约束见 [04](04-config.md)。

## 1. `accept` 拿不到连接，或 listen 后毫无反应

| 检查 | 判据 |
|------|------|
| 监听是否成功 | `listen()` 返回的 `ListenerHandle` 非空；`getStats().session_inserts` 有增长 |
| 是否收到 SYN | `stats.rx_frames` 增长但 `stats.stage_rx_tcp_syn` 不增 → L2/L3 层问题（MAC/VLAN/校验和） |
| SYN 是否被限速 | `stats.tcp_dropped_dos_syn_rate_limit` 增长 → DoS 半开上限/SYN 速率命中（[14](14-dos-flowcontrol.md) §2） |
| 事件是否被取走 | `eventQueueDepth()` 持续 > 0 而业务未 `pollEvents` |
| 是否已有 `accept_ready` | `hasPendingAccept(listener)` 为 true 时再调用 `accept()` |
| 是否监听器占满了 TCP 槽位 | 监听器与连接**共用** `nextPow2(max_tcp_conn)` 槽位；建连返回 `NoMem` 而 `stats.rx_frames` 正常时，核算「监听器数 + 连接数」是否逼近槽位数（[04](04-config.md) §3.1）|

**常见误用**：只调 `accept()` 不先 `pollEvents()`。`accept_ready` 事件与
`hasPendingAccept` 是两条路径，事件队列满时 `accept_ready` 可能被 `closed` 覆盖。

## 2. `send()` 返回 `WouldBlock`

`stage_send_wouldblock` 增长说明发送被流量控制拦截，而非错误：

1. **cwnd/对端窗口为 0**：等 `send_ready` 事件后重试（[06](06-tcp-stack.md) §5/§7）；
2. **TX ring 满**：`txRingDepth()` 接近 `max_pending_tx` → 说明后端没有持续 `flushTx`；
3. **Nagle 关闭 + 小包**：`enable_nagle=false` 时每次 send 都会立即尝试构帧，
   高频小包会放大小包开销。

**正确处理**：注册事件驱动重试，不要忙等自旋（会推高 `send_qt_*` 桶）。

## 3. 应用收不到数据，但 `stage_deliver_ok` 在涨

按序排查：

1. `recvPacket()` 是否被调用？未消费的缓冲会计入 `rx_queue_cleared_packets`；
2. `hasReadablePackets(conn)` 是否为 true？false 说明可读字节为 0（多次 `recvPacket` 后正常）；
3. `payload_no_readable_log_tick` 增长 → payload 已接受但 `queueReadableBytes==0`，属采样节流诊断，不是丢弃；
4. 事件 `recv_ready.readable_bytes` 与实际读数是否一致（读空后不要再依赖事件次数）。

## 4. 内存池耗尽（`pool_available_*` 逼近 0）

| 判据 | 含义 |
|------|------|
| `pool_alloc_failures` 增长 | 直接分配失败 |
| `stage_deliver_drop_clone` 增长 | 交付时克隆失败（池空） |
| `rx_ring_alloc_failures` 增长 | RX ring 分配失败 |

处理顺序：

1. 确认是否存在**未归还**路径：每个 `recvPacket` 必须配 `releaseRxPacket`；
   每个 `flushTx` 弹出的帧必须 `pool.free`（[11](11-integration.md) §3）；
2. `zero_copy=true` 时检查 `lease_*`/`free_cb` 是否真的归还（[09](09-memory-timer.md) §5）；
3. 再考虑调大 `memory.pool_size_2048/512/256`（受 `max_buffers ≤ 1,048,576` 约束）。

## 5. 事件丢失（`event_queue_dropped` 增长）

- `recv_ready` 会被 `closed`/`reset`/`err` **覆盖**（critical 优先，[13](13-observability.md) §5）——
  这是**设计行为**，业务应把 `recv_ready` 当作"可能合并"的信号，而非计数；
- 若 `event_queue_dropped` 增长且队列中无 `recv_ready` 可覆盖 → 真正丢弃；
- 处理：提高 `pollEvents` 频率，或调大 `tables.max_events`（2 的幂，≤1,048,576）。

## 6. 握手卡在 SYN_RECEIVED / 半开堆积

- `stats.stage_rx_tcp_syn` 增长但 `session_inserts` 不涨 → cookie 校验失败或半开上限拦截；
- 第三个 ACK 丢失 → 连接在 `tcp_syn_timeout_ms`（默认 30s）后老化；
- 对端不认 SYN-ACK 的 cookie（NAT 改写端口/时间偏差）→ 检查 `syn_cookie_slot_seconds`（默认 64s）
  与 `accepted_slots`（默认 2）；
- 半开计数只减不增的场景：`decrementHalfOpen` 在完成/清理分支调用，若自定义路径绕过状态机，
  计数会漂移（[14](14-dos-flowcontrol.md) §2.5）。

## 7. 定时器不触发

| 判据 | 处理 |
|------|------|
| `nextDeadline()` 返回的时间已过但无事件 | 主循环未按 `nextDeadline` 推进 `advance(now_ns)` |
| `advance(now)` 中 `now` 回退 | 时间必须单调递增，回退会造成时间轮不前进 |
| `timer_capacity` 不足 | `schedule()` 返回 `NoMem`；高连接数建议 16384/65536（上限 `MAX_TIMERS=65536`） |
| 单次推进处理过多定时器 | 用 `advanceBounded(now, budget)` / `advanceWithTimeBudget(now, budget, ns)` 限制预算 |

诊断接口：[src/timer/timer.zig](../../src/timer/timer.zig) 的 `diagCounters()`、
`diagState()`、`diagStuckNode()`、`diagStuckLevel()`、`diagMapState()`。

## 8. 所有报文都被丢（校验和失败）

- 后端已做校验和卸载（`rx_checksum=true` 语义是"信任网卡"），但实际网卡未算 →
  全部判为失败。**规则：`OffloadConfig.rx_checksum` 必须与后端真实能力一致**；
- 抓包确认报文字段偏移：`buffer_size=2048`、`packet_headroom=128` 是引擎的解析前提，
  自行构造 `PacketBuf` 时 headroom 不足会错位；
- IPv6 无校验和（仅伪头参与 L4 校验），UDPv6 校验和为 0 表示未计算，需按 RFC 谨慎处理。

## 9. IPv6 报文被判 `NotSupported` 丢弃（2026-10-31 已修）

> 本节保留作为排障基线：扩展头与分片已于 2026-10-31 接入 RX（[12](12-limitations-roadmap.md) §1.1 F-11）。
> 若仍看到以下特征，说明版本早于该修复，或**最终上层协议确实不在 {TCP,UDP,ICMPv6}**（如 ESP/IPComp）。

特征：IPv4 正常，IPv6 全部不通，`rx_dropped_unsupported_proto` 持续增长，事件队列里堆满
`{ typ = .err, l3_proto = .ipv6, err = NotSupported }`。

- **旧版根因**：IPv6 入口只解析 40 字节基本头，`next_header` 为
  0(Hop-by-Hop)/43(Routing)/44(Fragment)/51(AH)/60(DestOpts) 时落入 `else` 丢包。
- **当前行为**：`ipv6.parseWithExtensions` 跳过扩展头链，分片交 `ipv6_reassembly` 重组；
  重组包补回二层头后再回调 `processFrame`（[08](08-udp-l2l3.md) §5、§9）。
- **典型触发场景**：对端 MTU < 1280 或 PMTU 发现失败导致分片；中间设备插 Hop-by-Hop；
  某些内核在 PMTU 探测时携带 Destination Options；主动封装 ESP（仍未支持）。
- **排查顺序**：先看 `next_header` 链尾值（不是首字节）；若为 ESP(50)/ICMP-for-unknown
  则属预期丢弃；若 `reassembly.ipv6_max_entries=0` 导致启动 `Invalid`，属于配置问题。
- **验证方法**：抓包看 IPv6 头 next header 链；或看 `ipv6_reassembly` 是否留下半成品条目（超时后 `gc` 回收）。

## 10. `validateConfig()` 返回 `Invalid`

按源码顺序逐条核对（[src/core/config.zig](../../src/core/config.zig) `validate`）：

| 规则 | 易错点 |
|------|--------|
| `max_events`、`max_pending_tx`、`max_rx_frames_per_conn`、`default_ring_capacity`、`timer_capacity` 必须 2 的幂 | 写 1000/3000 这类"整数" |
| `default_ring_capacity ≤ max_rx_frames_per_conn` | 两个都调成 2 的幂但大小颠倒 |
| `packet_headroom < buffer_size` | headroom 与 buffer 同值 |
| `rcv_wscale ≤ 14` | 按直觉写 16 |
| `icmp_rate_budget_frames ≤ icmp_rate_window_frames` | 预算大于窗口 |
| `iface.mtu ∈ [64, 9000]` | 9001 或 60 |
| `reassembly.*_max_entries ≤ 65536` | 按连接数比例放大过头 |

## 11. 性能低于预期

1. **构建模式**：Debug 构建的性能数字不可用；用 `-Doptimize=ReleaseFast` 与 direct benchmark（[10](10-build-testing.md) §2）；
2. **批处理**：`ingestBatch` 可接受任意长度切片（内部按 `BATCH_SIZE` 收齐即刷，默认 64），
   喂入侧应攒批调用，逐帧喂会丢失批处理与预取收益；
   想调大单轮深度光改 `-Dbatch_size` 不够——`processFrameBatch` 的向量化段宽是独立符号
   `BATCH_SEGMENT_LIMIT`（固定 64，见 [02](02-architecture.md) §8）；
3. **看 PerfProbe 均值**：`session_lookup_ns / calls`、`tcp_dispatch_fast_path_*` 是否退化为 generic/ctrl；
4. **流缓存命中**：`tcp_flow_cache_misses` 高而 `last_flow_hits` 低 → 流量随机性大，
   属预期；若在同一连接上不命中则可能是缓存容量问题（[05](05-session-table.md) §4）；
5. **测试口径**：`zig test` 型基准只作回归参考，不要当绝对性能（[12](12-limitations-roadmap.md) §1 #5）。

## 12. `zig build test` 输出 `failed command` 但测试统计 0 failed

Zig 0.16 下 `zig build` 的 step 失败信息可能来自**其他 step**（如 `zig fmt --check`、
`test-fuzz-smoke`）而非单测本体。判读方法：

1. 看输出末尾的 `Build Summary` 定位失败 step 名；
2. 单独跑 `zig build test` 与 `zig build test-all` 对比；
3. 详见 [10](10-build-testing.md) §5。

## 13. 复现问题的标准提交流程

1. 附 `Config` 快照 + 构建模式 + `batch_size`；
2. 附 `getStats()`（完整版）与 `getPerfProbe()` 前后差；
3. 附最小复现代码：`ingestBatch` 的帧由 `benchmark/benchmark_common.zig` 生成可保证格式正确；
4. 若涉及协议行为，附 `tests/integration_test.zig` 中相近用例的改造版。

## 14. 相关章节

- 计数器字典：[13](13-observability.md)
- 构建与测试：[10](10-build-testing.md)
- 集成契约：[11](11-integration.md)

---

**上一章**：[16 协议合规矩阵](16-protocol-compliance.md) ｜ **下一章**：[18 术语表](18-glossary.md) ｜ **返回**：[Wiki 首页](Home.md)
