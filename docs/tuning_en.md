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
  - `buffer_size`
  - `max_buffers`
  - `prealloc_buffers`
- `TableConfig.*`
  - `max_tcp_conn`
  - `max_udp_sessions`
  - `max_listeners`
  - `max_pending_tx`
  - `max_ooo_bytes`
  - `max_rx_frames_per_conn`
  - `max_arp_entries`
  - `max_ndp_entries`
  - `max_events`
- `TimerConfig.*`
  - `tcp_msl_ms`
  - `tcp_tw_reuse`
  - `tcp_init_rto_ms`
  - `arp_cache_timeout_ms`
  - `ndp_cache_timeout_ms`
- `TcpConfig.*`
  - `init_cwnd_segments`
  - `rcv_wscale`
  - `enable_sack`
  - `enable_nagle`
  - `max_retrans`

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
