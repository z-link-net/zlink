# zlink 参数分层与调优规范

> **License**: Apache License 2.0

## 目标

本文档定义 zlink 参数的分层边界，避免上层把“全局资源参数”和“连接行为参数”混用。

## 分层原则

- 全局参数（Engine 级）通过 `Config` 在 `Engine.init(...)` 前设置。
- 连接参数（Conn 级）通过 `setSockOpt/getSockOpt` 在运行期按连接调整。
- 协议内部状态只读，不对上层开放写入。

## 一、建议导出为全局调参（Engine 级）

来源: [config.zig](file:///root/zlink/src/core/config.zig)

- `MemoryConfig.*`
  - `buffer_size`
  - `max_buffers`
  - `prealloc_buffers`
  - `packet_headroom`
- `TableConfig.*`
  - `max_tcp_conn`
  - `max_udp_sessions`
  - `max_listeners`
  - `max_pending_tx`（真实驱动 TX ring 容量与发送背压上限）
  - `max_ooo_bytes`
  - `max_rx_frames_per_conn`（真实驱动每连接 software RX queue 容量）
  - `default_ring_capacity`（真实驱动每连接 RX ring 容量；必须为 2 的幂且不能超过 `max_rx_frames_per_conn`）
  - `max_arp_entries`
  - `max_ndp_entries`
  - `max_events`（真实驱动事件队列上限，但当前实际容量受 `MAX_PENDING_EVENTS=8192` 钳制）
- `TimerConfig.*`
  - `tcp_msl_ms`
  - `tcp_tw_reuse`
  - `tcp_init_rto_ms`
  - `arp_cache_timeout_ms`
  - `ndp_cache_timeout_ms`
  - `tcp_persist_interval_ms`
- `TcpConfig.*`
  - `init_cwnd_segments`
  - `rcv_wscale`
  - `enable_sack`
  - `enable_nagle`
  - `max_retrans`
  - `default_ctrl_window`
  - `rx_fastpath_enabled`
  - `ooo_mode`
  - `tx_inline_payload_cap`
  - `icmp_rate_window_frames`
  - `icmp_rate_budget_frames`
  - `syn_cookie_slot_seconds`
  - `syn_cookie_accepted_slots`
- `OffloadConfig.*`
  - `rx_checksum`
  - `tx_ip_checksum`
  - `tx_tcp_checksum`
  - `tx_udp_checksum`
  - `tx_tso`
- 观测/基准口径
  - direct benchmark（`bench-tcp-direct` / `bench-udp-direct`）作为性能基线
  - warm benchmark（`bench-warm`）作为稳态趋势参考
- 全局核心开关
  - `single_threaded`: **单线程模式开关**。开启后消除原子操作，适合绑定核心的 Worker。
  - `hash_seed`: 哈希种子设置。

## 二、建议导出为连接级调参（Conn 级）

来源: [types.zig](file:///root/zlink/src/session/types.zig#L269-L294) `SockOpt`

- 缓冲与超时
  - `recv_buf_size`
  - `send_buf_size`
  - `recv_timeout`
  - `send_timeout`
- TCP 行为
  - `tcp_nodelay`
  - `keepalive`
  - `keepalive_idle_ms`
  - `keepalive_intvl_ms`
  - `keepalive_probes`
- 地址复用
  - `reuse_addr`
  - `reuse_port`

## 三、不建议导出为可写调参（只读观测）

来源: [types.zig](file:///root/zlink/src/session/types.zig)

- 状态机类
  - `TcpState`
  - `SessionState`
- 会话内部过程状态
  - `SessionEntry.next_seq`
  - `SessionEntry.next_ack`
  - `SessionEntry.recv_window`
  - `SessionEntry.send_window`
- 哈希与安全实现细节
  - `hashKey(...)` 种子与算法内部细节

## 推荐接口形态

- 启动期
  - `var cfg = zlink.defaultConfig();`
  - `cfg.tables.max_tcp_conn = ...;`
  - `var engine = try zlink.Engine.init(allocator, cfg);`
- 运行期
  - `try engine.setSockOpt(conn, opt);`
  - `const opt_now = try engine.getSockOpt(conn);`

## 默认策略建议

- 云服务场景
  - 全局偏保守，连接级按业务调优。
- 网关/边缘场景
  - 提高 `max_ooo_bytes` 与 `max_rx_frames_per_conn`，同时收紧 Keepalive 超时。
- 高并发短连接场景
  - 保持 `tcp_tw_reuse = true`，并结合业务层重试策略。

## 新增参数建议值

- 低延迟服务（单机高吞吐）
  - `memory.packet_headroom = 128`
  - `tables.default_ring_capacity = 1024`（保持 2 的幂）
  - `tcp.rx_fastpath_enabled = true`
  - `tcp.tx_inline_payload_cap = 1400~1500`
- 连接波动/跨公网服务
  - `timers.tcp_persist_interval_ms = 1000~3000`
  - `tcp.default_ctrl_window = 32768~65535`
  - `tcp.icmp_rate_window_frames = 1024`
  - `tcp.icmp_rate_budget_frames = 256~512`

## 上层服务配置模板

### Profile A：低延迟优先（内网/同机房）

```zig
var cfg = zlink.defaultConfig();

cfg.memory.packet_headroom = 128;
cfg.tables.max_rx_frames_per_conn = 1024;
cfg.tables.default_ring_capacity = 1024;
cfg.tables.max_ooo_bytes = 1 * 1024 * 1024;

cfg.tcp.rx_fastpath_enabled = true;
cfg.tcp.tx_inline_payload_cap = 1500;
cfg.tcp.default_ctrl_window = 65535;

cfg.timers.tcp_persist_interval_ms = 1000;
cfg.tcp.icmp_rate_window_frames = 1024;
cfg.tcp.icmp_rate_budget_frames = 512;
```

### Profile B：公网稳态优先（抖动/丢包更高）

```zig
var cfg = zlink.defaultConfig();

cfg.memory.packet_headroom = 128;
cfg.tables.max_rx_frames_per_conn = 2048;
cfg.tables.default_ring_capacity = 2048;
cfg.tables.max_ooo_bytes = 2 * 1024 * 1024;

cfg.tcp.rx_fastpath_enabled = true;
cfg.tcp.tx_inline_payload_cap = 1400;
cfg.tcp.default_ctrl_window = 32768;

cfg.timers.tcp_persist_interval_ms = 2000;
cfg.tcp.icmp_rate_window_frames = 1024;
cfg.tcp.icmp_rate_budget_frames = 256;
```

### Profile C：问题排查（对照模式）

```zig
var cfg = zlink.defaultConfig();

cfg.tcp.rx_fastpath_enabled = false;
cfg.tcp.tx_inline_payload_cap = 1500;
cfg.timers.tcp_persist_interval_ms = 1000;
cfg.tcp.default_ctrl_window = 65535;
```

## A/B/C 压测切换示例

下面示例用于上层服务做自动化回归：通过环境变量选择 Profile，连续执行压测并提取核心指标。

```bash
#!/usr/bin/env bash
set -euo pipefail

# 可选: A / B / C
PROFILE="${PROFILE:-A}"
RUNS="${RUNS:-5}"

echo "profile=${PROFILE} runs=${RUNS}"

for i in $(seq 1 "${RUNS}"); do
  echo "=== RUN ${i} (PROFILE=${PROFILE}) ==="
  ZLINK_PROFILE="${PROFILE}" taskset -c 0 zig build test-perf -Doptimize=ReleaseFast \
    | grep -E "avg_ns|throughput|bandwidth"
done
```

服务侧启动时根据 `ZLINK_PROFILE` 映射到对应 `cfg` 模板（A/B/C）即可；这样无需改业务逻辑，只替换参数集。
