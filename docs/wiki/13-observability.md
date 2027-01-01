# 13 可观测性与诊断

[← 返回 Wiki 首页](Home.md)

> 本章基于 [src/session/types.zig](../../src/session/types.zig) 的 `Stats` 定义、
> [src/core/engine_probe.zig](../../src/core/engine_probe.zig) 的 `PerfProbe`
> 与 [src/core/tx/engine_tx_compat.zig](../../src/core/tx/engine_tx_compat.zig) 的统计汇总逻辑编写。
> 目标是回答一个问题：**出问题时，看哪几个数、按什么顺序看。**

## 1. 三个观测面

| 观测面 | 接口 | 粒度 | 典型用途 |
|--------|------|------|---------|
| 累计计数器 | `engine.getStats()` / `getStatsFast()` | 引擎生命周期累计 | 吞吐、丢包归因、会话表健康度 |
| 分段探针 | `engine.getPerfProbe()` / `resetPerfProbe()` | 纳秒级累计计时 | 定位 RX/TX 内部分段耗时 |
| 日志 | `std.log.debug`（仅 debug 构建的热点分支） | 事件级 | 复核单条连接异常（如 SYN 限速命中） |

`Stats` 定义在 [src/session/types.zig](../../src/session/types.zig)（共 67 个字段），
经 [src/core/event.zig](../../src/core/event.zig) 以 `zlink.Stats` 对外导出。

## 2. Stats 字段分组

### 2.1 流量与协议计数

| 字段 | 含义 |
|------|------|
| `rx_frames` / `tx_frames` | 收/发以太网帧总数 |
| `udp_datagrams` / `tcp_segments` | 协议层报文计数 |
| `session_lookup_hits/misses` | 会话查找命中/未命中（含各级索引汇总） |
| `tcp_flow_cache_hits/misses`、`tcp_last_flow_hits` | TCP 流缓存、last-flow 快路径命中 |
| `udp_flow_cache_hits/misses` | UDP 流缓存命中 |

### 2.2 丢弃归因（对应错误路径）

| 字段 | 触发点 |
|------|--------|
| `rx_dropped_unsupported_proto` | L3 协议号不在支持集；IPv6 侧指**扩展头链尾值**不在 {TCP,UDP,ICMPv6}（扩展头与分片已于 2026-10-31 接入，见 [12](12-limitations-roadmap.md) §1.1 F-11）|
| `rx_dropped_invalid_frame` | L2/L3 结构校验失败（`engine_rx_batch/frame` 的**内联检查**；原 `validation.zig` 已于 2026-10-31 删除，见 [08](08-udp-l2l3.md) §11） |
| `rx_dropped_checksum_fail` | RX 校验和校验失败（未开启卸载时） |
| `rx_dropped_batch_fail` / `rx_dropped_frame_fail` | 批处理 / 逐帧回退路径失败 |
| `rx_dropped_udp_deliver` | UDP 交付（clone/入队）失败 |
| `tx_dropped_queue_full` | TX ring 满，发送被拒 |
| `pool_alloc_failures` / `rx_ring_alloc_failures` | 内存池 / RX ring 分配失败 |
| `rx_queue_dropped` / `rx_queue_cleared_packets` | 每连接接收队列满 / 清理时丢弃（`dropped_no_mem`、`cleared_packets` 汇总） |
| `reassembly_dropped` | IPv4/IPv6 重组条目耗尽或超时丢弃 |
| `event_queue_dropped` | 事件队列满且无法覆盖（见 §5） |
| `tcp_dropped_dos_syn_rate_limit` | DoS 防护 SYN 速率限制丢弃（见 [14](14-dos-flowcontrol.md)） |
| `icmp_errors_sent` | 已生成并成功推入 `tx_ring` 的 ICMP 差错报文（当前为 Port Unreachable，[08](08-udp-l2l3.md) §6）|
| `icmp_errors_suppressed` | 因限速（`icmp_rate_*`）或 RFC 1122/4443 不应答规则而未生成的差错报文 |
| `icmp_errors_dropped` | 差错报文已判定应生成，但构造成 `pool.alloc` 失败或 `tx_ring` 满而丢弃（后者同时累加 `tx_dropped_queue_full`）|

### 2.3 阶段诊断计数器 `stage_*`（9 个）

按流水线顺序排列，用于定位"**第一丢弃级**"：

```
RX → TCP 输入 → SYN → Deliver → App → Send → TX → Complete
```

| 字段 | 语义 |
|------|------|
| `stage_rx_tcp_input` | 带 payload 的 TCP 段进入处理 |
| `stage_rx_tcp_payload` | payload 长度可用的段 |
| `stage_rx_tcp_syn` | SYN 段到达 |
| `stage_deliver_ok` | 成功交付到 `conn_rx_queue` |
| `stage_deliver_drop_clone` | `clonePayloadToStableBuffer` 失败 |
| `stage_deliver_drop_queue` | 每连接队列满导致入队失败 |
| `stage_tx_ring_push_ok` / `stage_tx_ring_push_fail` | TX ring 推入成功/失败 |
| `stage_send_wouldblock` | `send` 因 cwnd/窗口为 0 返回 `WouldBlock` |

另有 `payload_no_readable_log_tick`：payload 已接受但 `queueReadableBytes==0`
的不产生读事件采样节流计数（诊断用，不是丢弃）。

### 2.4 会话表健康度

| 字段 | 含义 |
|------|------|
| `session_inserts` / `session_evictions` | 插入 / 驱逐次数 |
| `max_exact_collision_chain` / `max_listener_collision_chain` | 精确表 / 监听表单槽最大条目数（口径见下） |
| `avg_exact_bucket_depth_x100` / `avg_listener_bucket_depth_x100` | 非空承载槽的平均条目数 ×100（放大两位小数） |

> **口径（2026-10-31，F-17 修复）**：会话表插入优先走 8 路组相联，两级组都满才落主桶链，
> 所以统计把两类结构都当作“承载槽”：主桶链计**链长**、组计**占用路数**。
> 于是 `max_chain` 在 `1~8` 区间只说明条目由组相联承载（8 是路数上限，**不是**碰撞）；
> 只有 `> 8` 才表示有主桶链溢出且该链长度超过 8——那才是真实的哈希碰撞退化。
> IPv6 exact 表（`tcp_v6_exact`）是纯链式，沿用旧口径。
>
> 仅 `getStats()`（完整版）会计算这 4 个字段；`getStatsFast()` 跳过（需扫全部 buckets + 两级 groups），见 §3。

### 2.5 队列与池水位

| 字段 | 含义 |
|------|------|
| `tx_ring_depth` | 待发 TX 帧数量 |
| `event_queue_depth` | 事件队列当前长度 |
| `pool_available_2048/512/256` | 三级 slab 剩余缓冲数（每核池） |

### 2.6 发送耗时分解（`send_*`）

11 个 `*_ns` 分段计时（`send_session_lookup_ns`、`send_cwnd_ns`、`send_queue_tx_ns`、
`send_alloc_packet_ns`、`send_build_frame_ns`、`send_finalize_tx_ns`、`send_tx_push_ns`、
`send_finalize_lookup_ns`、`send_finalize_enqueue_ns`、`send_finalize_timer_ns`、
`send_push_event_ns`）＋ 3 个排队时延桶（`send_qt_fast/med/slow`，`std.atomic.Value(u64)`）。

### 2.7 GRO/TSO 取证

`gro_merge_runs`（合并 ≥2 段的运行数）、`gro_merged_segs`（合并段总数）、
`tcp_tso_sends` / `tcp_tso_segments`（TSO 次数与产出段数）。
仅在对应开关打开时累加，可用来验证 GRO/TSO 是否真的生效。

## 3. `getStats()` vs `getStatsFast()`

两者共用 `getStatsImpl(engine, include_bucket_stats)`（[src/core/tx/engine_tx_compat.zig](../../src/core/tx/engine_tx_compat.zig)）：

| 行为 | 两者都做 | 仅 `getStats()` |
|------|---------|----------------|
| 拷贝 `engine.stats` 并回填派生值 | ✅ | — |
| 汇总每连接队列 `dropped_no_mem` / `cleared_packets` | ✅ | — |
| 回填会话表 lookup/insert/evict 计数 | ✅ | — |
| 回填 `tx_ring_depth`、`event_queue_depth`、重组丢弃、三级池水位 | ✅ | — |
| 计算单槽最大条目数与平均承载槽占用 ×100 | — | ✅（O(表规模)：扫全部 buckets + 两级 groups） |

**结论**：热路径周期采样用 `getStatsFast()`，只在诊断时用 `getStats()`。

## 4. PerfProbe：纳秒级分段计时

`PerfProbe`（[src/core/engine_probe.zig](../../src/core/engine_probe.zig)）覆盖从批处理到
TX 完成的全链路，典型字段分组：

| 分组 | 字段示例 |
|------|---------|
| 批处理/解析 | `process_frame_batch_ns`、`process_frame_ns`、`l2_parse_ns`、`l3_parse_ns`、`tcp_parse_ns` |
| TCP 分发 | `tcp_dispatch_fast_path_ns/calls`、`generic_path_*`、`ctrl_path_*` |
| 会话查找 | `session_lookup_ns`、`session_lookup_cache_hit_ns/calls`、`table_probe_*`、`last_flow_hit_*` |
| 查找路径细分 | `tcp_session_lookup_flow_cache_*`、`_unified_*`、`_tuple_*`、`_pending_*`、`_wildcard_*` |

每个 `*_ns` 通常配 `*_calls`，**用均值（ns/calls）而不是总量判断热点**。
用法：`engine.resetPerfProbe()` → 跑压测 → `engine.getPerfProbe()` 取快照。
计时基准由 `engine.perfNowNs()` 提供。

## 5. 事件队列的诊断语义

[src/core/engine_event_q.zig](../../src/core/engine_event_q.zig) 提供 `isFull`/`count`/
`push`/`pop`/`popBatch`/`clear`/`capacityFromConfig`；容量由
`engine_helpers.eventCapacity(cfg)` 计算：

```
实际容量 = min(cfg.tables.max_events, MAX_PENDING_EVENTS)
MAX_PENDING_EVENTS = 1048576            // src/core/engine_helpers.zig
```

关键语义（[src/core/engine_session_api.zig](../../src/core/engine_session_api.zig) `pushEvent`，1363 行起）：

- **同类事件会合并而不重复入队**（按 `conn.slot` 索引入 `recv_ready_event_idx` /
  `send_ready_event_idx` 缓存）：
  - 新 `recv_ready` 且该连接已有**同 generation** 的 `recv_ready` 在队 →
    `pending.readable_bytes +|= ev.readable_bytes` 后**直接返回**（不新增条目）；
  - 新 `send_ready`（仅 `l4_proto == .tcp`）同理合并 `writable_bytes`；
  - 因此“事件个数”不等于“数据包个数”——应用收到一个 `recv_ready` 后应**读到空为止**，
    不能只读一次（这也是 `readable_bytes` 字段存在的原因）；
- **满队列时的两级腾位策略**（仅对 critical：`closed`/`reset`/`err`）：
  1. 优先**原地替换**该连接已排队的那个 `recv_ready` 条目（并清除其索引缓存）；
  2. 若没有可替换项，且**队首恰为 `recv_ready`** → 丢弃队首腾出一位（同时清索引）；
  3. 两者均不可用 → `event_q.push` 失败，`stats.event_queue_dropped += 1` 并返回 `Error.NoMem`；
  保证连接终止信号不丢（单测见 [src/lib.zig](../../src/lib.zig)
  "critical close event is preserved when queue is full"）；
- ⚠️ **非 critical 事件没有抢占权**：队列满时直接计入 `event_queue_dropped`；
  且腾位只抢 `recv_ready`，不会抢 `send_ready`/`accept_ready`/`connected`；
- 应用侧必须持续 `pollEvents`，否则 `event_queue_depth` 会持续攀升并开始丢事件；
  事件被消费后 `*_event_idx` 缓存相应失效（越界/陈旧索引会被重置为 `maxInt(u32)` 哨兵）。

## 6. 丢包归因实战顺序

按以下顺序排查，能最快定位"第一丢弃级"（逐级对应的源码位置见
[19 数据流图解](19-dataflow-diagrams.md) §2）：

1. **看总账**：`rx_frames` 增长但 `tcp_segments + udp_datagrams` 不增 → 看
   `rx_dropped_unsupported_proto` / `rx_dropped_invalid_frame` / `rx_dropped_checksum_fail`；
2. **看阶段**：`stage_rx_tcp_input` 增长但 `stage_deliver_ok` 不增 →
   看 `stage_deliver_drop_clone`（池耗尽）与 `stage_deliver_drop_queue`（每连接队列满）；
3. **看应用侧**：`stage_deliver_ok` 增长但业务收不到 → 事件队列（`event_queue_depth/dropped`）
   或应用未调用 `recvPacket`（`rx_queue_cleared_packets` 上升）；
4. **看发送侧**：`stage_send_wouldblock` 高 → cwnd/窗口受限（[07](07-congestion-control.md)、[06](06-tcp-stack.md) §7）；
   `stage_tx_ring_push_fail` 高 → `max_pending_tx` 不足或后端未及时 `flushTx`；
5. **看池**：`pool_alloc_failures` 或 `pool_available_*` 逼近 0 → 调大 `MemoryConfig` 或检查泄漏（[09](09-memory-timer.md)）。

## 7. 报障最小信息集

提交问题（或写压测报告）时建议附上：

- `Config` 全量快照（尤其 `tables`、`memory`、`tcp` 开关）；
- `getStats()` 完整输出（含 4 个桶深字段）；
- `getPerfProbe()` 前后差值；
- 构建模式（Debug/ReleaseSafe/ReleaseFast）与 `batch_size`（[10](10-build-testing.md)）。

## 8. 相关章节

- 引擎状态机与数据结构：[02 架构](02-architecture.md)
- API 签名：[03 Engine API](03-engine-api.md)
- DoS/流控/资源限额：[14](14-dos-flowcontrol.md)
- 常见异常处置：[17 故障排查](17-troubleshooting.md)

---

### 2.5 TCP 会话诊断（环境变量开关，2026-12-29）

设置 `ZLSTACK_TCP_SESSION_TRACE` 为非空且非 `0`（注意前缀为 `ZLSTACK_`）打开会话诊断字段更新（`engine_init.zig`），
默认关闭零开销/冷字段清零。异常关闭时 `diagLogTcpClose`（`engine_session_shared.zig`）输出
RX/TX/ACK 时间与计数轨迹：若 idle ≥ 300ms、发送后又有 RX、仍有未确认包、或只收不发，则打印
`last_rx_age_ms` / `last_send_age_ms` / `last_ack_age_ms` / `last_event_age_ms`、`unacked` 等。
新增统计计数：`tcp_flow_cache_cross_shard_drops`（跨分片 flow cache 丢弃）、
`tcp_rx_unknown_data_drops`（未知数据丢弃）。

**上一章**：[12 限制与路线图](12-limitations-roadmap.md) ｜ **下一章**：[14 DoS 防护、流控与资源限额](14-dos-flowcontrol.md) ｜ **返回**：[Wiki 首页](Home.md)
