# zlink Runtime Boundaries and Resource Limits

> **License**: Apache License 2.0

## Goal

Define current runtime limits, concurrency assumptions, and degradation behavior under heavy load so upper layers can plan capacity correctly.

## Concurrency Boundary

- Engine is currently designed around a single-instance event-loop model.
- Concurrent multi-threaded calls into the same `Engine` instance are not guaranteed to be thread-safe.
- Recommended deployment model is one Engine per thread/core, with upper-layer traffic sharding.
- Internal components (session table, memory pool, event queue) are not globally mutex-protected by default.

## Memory Pool Boundary

Source: [pool.zig](file:///root/zlink/src/mem/pool.zig)

- Memory pool uses fixed slab classes and does not auto-expand.
- `alloc(owner, requested_size)` maps requests into 256/512/2048-byte slabs.
- Pool exhaustion returns `NoMem`; caller must apply degradation (drop, rate-limit, backpressure).
- Capacity should be pre-sized via `Config.memory`.

## Queue and Table Capacity Boundary

Source: [config.zig](file:///root/zlink/src/core/config.zig)

- Connection/session limits
  - `tables.max_tcp_conn`
  - `tables.max_udp_sessions`
  - `tables.max_listeners`
  - `tables.max_pending_accepts`
- Queue limits
  - `tables.max_pending_tx`
  - `tables.max_events`
  - `tables.max_rx_frames_per_conn`
  - `tables.default_ring_capacity`
- Buffer limits
  - `tables.max_ooo_bytes` (per-connection out-of-order buffer)

## Recommended Degradation Under Pressure

- Prioritize control-plane packets (handshake/retransmission related ACK paths).
- On `NoMem` or queue overflow, drop lower-priority data packets first.
- Use shorter `SockOpt.keepalive_*` values to reclaim zombie connections sooner.
- Keep `timers.tcp_tw_reuse = true` for high-rate short-lived TCP workloads.

## Current Implementation Boundaries

### Protocol Capability Boundaries

- IPv4 reassembly is integrated into the main RX path with basic fragment reassembly, overlap discard, and timeout GC.
  - `Stats.reassembly_dropped` can be used to observe reassembly-related drops.
- ICMPv4 currently covers basic Echo Request / Echo Reply handling with rate limiting.
- ICMPv6 should be treated as **partial support**.
- TCP ACK / Delayed ACK and congestion-control interaction are still being refined.

## Integration Recommendations

- Perform capacity modeling before startup and set global limits in `Config`.
- Apply runtime per-connection tuning with `setSockOpt`.
- At minimum, monitor:
  - `NoMem` error counters
  - `tx_dropped_queue_full`
  - `rx_dropped_*` counters
  - active connection count and queue depth

## Capacity Estimation Template

### Input Parameters

- `QPS`: requests per second
- `ConnHoldSec`: average connection lifetime (seconds)
- `PktPerReq`: average packets per request (rx + tx)
- `AvgPktBytes`: average packet size (bytes)
- `BurstFactor`: burst factor (recommended 1.5~3.0)

### Estimation Formulas

- Active connections
  - `ActiveConn = QPS * ConnHoldSec * BurstFactor`
- Packet rate
  - `Pps = QPS * PktPerReq * BurstFactor`
- Throughput
  - `Bps = Pps * AvgPktBytes`
- Event queue recommendation
  - `tables.max_events >= ActiveConn * 2`
- TCP session limit recommendation
  - `tables.max_tcp_conn >= ActiveConn * 1.2`
- Per-connection RX ring recommendation
  - `tables.max_rx_frames_per_conn >= ceil(Pps / ActiveConn * 2)`

### Mapping to Config

- `tables.max_tcp_conn`
  - Set to `ActiveConn` plus 20%~50% headroom
- `tables.max_pending_tx`
  - Start with `Pps * 0.01 ~ Pps * 0.05` based on acceptable queueing latency
- `tables.max_events`
  - Start with `ActiveConn * 2 ~ 4`
- `memory.max_buffers`
  - At least `max_tcp_conn + max_udp_sessions + max_pending_tx + safety_margin`

### Example (Short-lived HTTP)

- Inputs
  - `QPS = 50,000`
  - `ConnHoldSec = 0.2`
  - `PktPerReq = 12`
  - `AvgPktBytes = 900`
  - `BurstFactor = 2.0`
- Estimated
  - `ActiveConn = 20,000`
  - `Pps = 1,200,000`
  - `Bps = 1,080,000,000` bytes/s (~8.64 Gbps)
- Suggested starting point
  - `tables.max_tcp_conn = 30,000`
  - `tables.max_events = 80,000`
  - `tables.max_pending_tx = 20,000`
  - `tables.max_rx_frames_per_conn = 128`

## Backward Sizing from Target Bandwidth

### Input Parameters

- `TargetGbps`: target link bandwidth (Gbps)
- `AvgPktBytes`: average packet size (bytes)
- `PktPerReq`: average packets per request
- `ConnHoldSec`: average connection lifetime
- `BurstFactor`: burst factor

### Reverse-Sizing Steps

- Convert bandwidth to byte throughput
  - `Bps = TargetGbps * 1_000_000_000 / 8`
- Derive packets per second
  - `Pps = Bps / AvgPktBytes`
- Derive requests per second
  - `QPS = Pps / PktPerReq`
- Derive active connections
  - `ActiveConn = QPS * ConnHoldSec * BurstFactor`
- Map to config
  - `tables.max_tcp_conn >= ActiveConn * 1.2`
  - `tables.max_events >= ActiveConn * 2`
  - `tables.max_pending_tx >= Pps * 0.01`

### Quick Reference

- Target 10 Gbps (`AvgPktBytes=900`, `PktPerReq=12`, `ConnHoldSec=0.2`, `BurstFactor=2.0`)
  - `Bps ≈ 1.25e9`
  - `Pps ≈ 1.39e6`
  - `QPS ≈ 115,740`
  - `ActiveConn ≈ 46,296`
  - Suggested baseline: `max_tcp_conn >= 56,000`, `max_events >= 92,000`
- Target 25 Gbps (same assumptions)
  - `Bps ≈ 3.125e9`
  - `Pps ≈ 3.47e6`
  - `QPS ≈ 289,351`
  - `ActiveConn ≈ 115,740`
  - Suggested baseline: `max_tcp_conn >= 140,000`, `max_events >= 232,000`

## Pre-Launch Load Test Checklist (SOP)

### 1) Test Targets

- Throughput target: at least 90% of target bandwidth (or business-defined threshold).
- Latency target: P99 latency within SLA.
- Error target: `NoMem`, `tx_dropped_queue_full`, and `rx_dropped_*` remain below thresholds.

### 2) Pre-Test Preparation

- Freeze test inputs and record versions (commit hash, config, test scripts).
- Use both estimation templates in this document for initial sizing.
- Enable metrics/logging (active connections, queue depth, drops, error codes, event queue length).

### 3) Staged Execution Plan

- Stage A (baseline): 30% load for 10~15 minutes.
- Stage B (linear ramp): 50% → 70% → 90%, 10 minutes per level.
- Stage C (peak steady): 100% load for 30 minutes.
- Stage D (burst): add 1.5~2.0x burst over 100% for 1~3 minutes.
- Stage E (recovery): return to 60% and observe recovery for 10 minutes.

### 4) Thresholds and Alerts

- Red line (stop immediately)
  - sustained `NoMem` growth without recovery
  - sustained fast growth of `tx_dropped_queue_full`
  - P99 latency > 2x SLA
- Yellow line (continue with tuning)
  - queue depth stays above 80%
  - active connections exceed 85% of `max_tcp_conn`
  - periodic spikes in `rx_dropped_*`

### 5) Rollback Conditions

- Any red-line condition lasting over 60 seconds.
- Functional correctness failure (handshake errors, event ordering issues, close-path failures).
- Load-generator bottleneck invalidates measurements.

### 6) Tuning Loop Recommendation

- Tune capacity first: `max_tcp_conn` / `max_events` / `max_pending_tx` / `max_buffers`.
- Then tune per-connection behavior: `SockOpt.keepalive_*`, `tcp_nodelay`, timeout values.
- Change one parameter group at a time and keep A/B evidence for each iteration.
