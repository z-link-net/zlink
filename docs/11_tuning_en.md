# zlink Parameter Layering and Tuning Guide

> **License**: Apache License 2.0

## Goal

This document defines clear parameter boundaries in zlink so upper layers do not mix global resource controls with per-connection behavior controls.

## Layering Rules

- Global (Engine-level) parameters are configured via `Config` before `Engine.init(...)`.
- Per-connection (Conn-level) parameters are tuned at runtime via `setSockOpt/getSockOpt`.
- Internal protocol state is read-only and should not be writable from upper layers.

## 1) Export as Global Tuning (Engine-level)

Source: [config.zig](file:///root/zlink/src/core/config.zig)

- `MemoryConfig.*`
  - `buffer_size` *(currently fixed to the built-in slab implementation; validated for semantic alignment, not dynamic pool shaping)*
  - `max_buffers` *(currently fixed to the built-in slab implementation; validated for semantic alignment, not dynamic pool shaping)*
  - `prealloc_buffers` *(currently fixed to the built-in slab implementation; validated for semantic alignment, not dynamic pool shaping)*
  - `packet_headroom`
- `TableConfig.*`
  - `max_tcp_conn`
  - `max_udp_sessions`
  - `max_listeners`
  - `max_pending_tx`
  - `max_ooo_bytes`
  - `max_rx_frames_per_conn` *(logical per-connection upper bound for planning and validation)*
  - `default_ring_capacity` *(actual RX ring allocation size; power-of-two and must not exceed `max_rx_frames_per_conn`)*
  - `max_arp_entries`
  - `max_ndp_entries`
  - `max_events`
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

## 2) Export as Per-Connection Tuning (Conn-level)

Source: [types.zig](file:///root/zlink/src/session/types.zig#L269-L294) `SockOpt`

- Buffering and timeout
  - `recv_buf_size`
  - `send_buf_size`
  - `recv_timeout`
  - `send_timeout`
- TCP behavior
  - `tcp_nodelay`
  - `keepalive`
  - `keepalive_idle_ms`
  - `keepalive_intvl_ms`
  - `keepalive_probes`
- Address reuse
  - `reuse_addr`
  - `reuse_port`

## 3) Do Not Export as Writable Tuning (Read-only Observability)

Source: [types.zig](file:///root/zlink/src/session/types.zig)

- State-machine types
  - `TcpState`
  - `SessionState`
- Internal session progression state
  - `SessionEntry.next_seq`
  - `SessionEntry.next_ack`
  - `SessionEntry.recv_window`
  - `SessionEntry.send_window`
- Hashing/security internals
  - `hashKey(...)` seeds and algorithm internals

## Recommended API Shape

- Startup
  - `var cfg = zlink.defaultConfig();`
  - `cfg.tables.max_tcp_conn = ...;`
  - `var engine = try zlink.Engine.init(allocator, cfg);`
- Runtime
  - `try engine.setSockOpt(conn, opt);`
  - `const opt_now = try engine.getSockOpt(conn);`

## Suggested Defaults

- Cloud services
  - Keep global defaults conservative; tune per-connection by workload.
- Edge/gateway workloads
  - Increase `max_ooo_bytes` and `max_rx_frames_per_conn`; tighten keepalive intervals.
- High-rate short-lived TCP workloads
  - Keep `tcp_tw_reuse = true` and pair with application-level retry policy.

## New Parameter Baselines

- Low-latency services (single-node high throughput)
  - `memory.packet_headroom = 128`
  - `tables.default_ring_capacity = 1024` (keep power-of-two)
  - `tcp.rx_fastpath_enabled = true`
  - `tcp.tx_inline_payload_cap = 1400~1500`
- Internet-facing / variable-path services
  - `timers.tcp_persist_interval_ms = 1000~3000`
  - `tcp.default_ctrl_window = 32768~65535`
  - `tcp.icmp_rate_window_frames = 1024`
  - `tcp.icmp_rate_budget_frames = 256~512`

## Service-Side Config Templates

### Profile A: Low-Latency First (intra-DC)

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

### Profile B: Internet Steady-State (higher jitter/loss)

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

### Profile C: Troubleshooting Baseline

```zig
var cfg = zlink.defaultConfig();

cfg.tcp.rx_fastpath_enabled = false;
cfg.tcp.tx_inline_payload_cap = 1500;
cfg.timers.tcp_persist_interval_ms = 1000;
cfg.tcp.default_ctrl_window = 65535;
```

## A/B/C Benchmark Switch Example

The snippet below is intended for automated regression in service repos: pick a profile via environment variable, run multiple perf passes, and extract core metrics.

```bash
#!/usr/bin/env bash
set -euo pipefail

# A / B / C
PROFILE="${PROFILE:-A}"
RUNS="${RUNS:-5}"

echo "profile=${PROFILE} runs=${RUNS}"

for i in $(seq 1 "${RUNS}"); do
  echo "=== RUN ${i} (PROFILE=${PROFILE}) ==="
  ZLINK_PROFILE="${PROFILE}" taskset -c 0 zig build test-perf -Doptimize=ReleaseFast \
    | grep -E "avg_ns|throughput|bandwidth"
done
```

## SYN Cookie and Hashing Boundary Notes

- Session hash and listener hash seeds are randomized per process in non-test builds.
- Test builds intentionally keep deterministic seeds to preserve repeatable unit/integration expectations.
- The current SYN Cookie implementation is intentionally minimal:
  - binds IPv4 4-tuple + time slot
  - accepts the current slot and the immediately previous slot
  - does **not** encode MSS / WSCALE / SACK negotiation state
- Treat it as a lightweight anti-spoofing / anti-state-exhaustion guard, not as a full production-grade SYN Cookie compatibility layer.

## Route Table Strategy Note

- The current IPv4 route table uses a DXR-inspired 24-8 direct lookup layout.
- This favors lookup speed, but keeps a large always-resident `dir24` table (~16 MiB before `dir8`).
- Use the perf route lookup probes to compare small / medium / large route-set behavior before treating it as the universal default.
- Recommended interpretation:
  - small route sets: validate that memory residency is acceptable before enabling broadly
  - medium route sets: current implementation is usually a good default if latency is prioritized
  - large route sets: current implementation is the preferred fast-path baseline, but still needs cache-pressure validation in production-like runs
