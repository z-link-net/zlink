# zlink External Integration Guide (User-space Protocol Core)

> Documentation Status: draft  
> Branch: main  
> Audit Scope: `src/lib.zig`, `src/core/engine.zig`, `tests/integration_test.zig`  
> Last Audited: 2026-05-03T12:00:00Z

## 1. What Problem Does This Document Solve?

When an external project wants to "reference zlink and connect it to its own I/O backend", there are usually three questions:

- How to import the dependency?
- How to connect packet receive/transmit and the event loop?
- How to avoid pitfalls with resources and ownership?

This guide provides the minimal closed-loop integration method.

## 2. Clarifying Boundaries First

`zlink` is a "protocol core library", not a full runtime.  
This means it is responsible for the protocol state machine, but not for NIC driver threads, epoll main loops, or process hosting.

External systems need to provide:

- RX source (AF_XDP/TAP/pcap/custom)
- TX dispatch
- Time advancement (`now_ns`)
- Application event processing loop
- Platform adaptation layer (`Platform`): providing basic services like random numbers, clock, and logging

## 3. External Referencing (build integration)

### 3.1 Local Source Dependency (Most Direct)

Import `zlink` as a module in your `build.zig`:

```zig
const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});

    const zlink_mod = b.addModule("zlink", .{
        .root_source_file = b.path("../zlink/src/lib.zig"),
        .target = target,
        .optimize = optimize,
    });

    const app_root = b.createModule(.{
        .root_source_file = b.path("src/main.zig"),
        .target = target,
        .optimize = optimize,
    });
    app_root.addImport("zlink", zlink_mod);

    const exe = b.addExecutable(.{
        .name = "my-app",
        .root_module = app_root,
    });
    b.installArtifact(exe);
}
```

In your business code directly:

```zig
const zlink = @import("zlink");
```

## 4. Minimal Integration Loop (RX/TX/Event)

### 4.1 Initialization

```zig
var cfg = zlink.defaultConfig();
var engine = try zlink.Engine.initWithFull(
    allocator,
    cfg,
    zlink.traits.noop(), // Congestion control algorithm
    zlink.traits.defaultPlatform(), // Platform adaptation layer
);
defer engine.deinit();
```

### 4.2 RX Injection

The current public entry point is `ingestBatch(...)`.

```zig
fn ingestOne(engine: *zlink.Engine, frame: []const u8, now_ns: u64) !void {
    const pkt = try engine.pool.alloc(0, @intCast(frame.len));
    errdefer engine.pool.free(pkt);

    // Reserve headroom (consistent with existing integration tests in the repo)
    pkt.data_off = 128;
    if (frame.len > pkt.buf_len - pkt.data_off) return error.NoMem;

    @memcpy(pkt.buf_addr[pkt.data_off .. pkt.data_off + frame.len], frame);
    pkt.data_len = @intCast(frame.len);

    var arr = [_]*zlink.buffer.PacketBuf{pkt};
    // ingestBatch takes ownership of pkt, do not free(pkt) again after calling
    engine.ingestBatch(arr[0..], now_ns);
}
```

### 4.3 Event Consumption + Application Read/Write

```zig
while (engine.pollEvent()) |ev| {
    switch (ev.typ) {
        .accept_ready => {
            const conn = try engine.accept(ev.listener.?);
            _ = conn;
        },
        .connected => {},
        .recv_ready => {
            if (ev.conn) |conn| {
                const pkt = try engine.recvPacket(conn);
                defer engine.releaseRxPacket(pkt);
                // Read payload: pkt.buf_addr[pkt.data_off .. pkt.data_off + pkt.data_len]
            }
        },
        .send_ready => {},
        .closed => {},
        .reset => {},
        .err => {},
    }
}
```

### 4.4 TX Dispatch

Two methods:

- Simple integration/testing: `peekTx()` + `writeNextTx()`
- Complex/high-performance path: `flushTx()` directly getting `PacketBuf`

```zig
// Simple mode: compatible serialization interface
while (engine.peekTx()) |_| {
    var out: [1518]u8 = undefined;
    const n = try engine.writeNextTx(out[0..]);
    try backendSendRaw(out[0..n]);
}
```

```zig
// High-performance mode: consume PacketBuf directly
var out_pkts: [64]*zlink.buffer.PacketBuf = undefined;
const n = engine.flushTx(out_pkts[0..]);
for (out_pkts[0..n]) |pkt| {
    try backendSendPacketBuf(pkt);
    releaseChain(&engine, pkt);
}

fn releaseChain(engine: *zlink.Engine, pkt_head: *zlink.buffer.PacketBuf) void {
    var cur: ?*zlink.buffer.PacketBuf = pkt_head;
    while (cur) |p| {
        const next = p.next;
        engine.pool.free(p);
        cur = next;
    }
}
```

## 5. External Main Loop Template

```zig
while (running) {
    const now_ns = @as(u64, @intCast(std.time.nanoTimestamp()));

    // 1) Pull backend RX and inject into engine.ingestBatch(...)
    try pumpRx(&engine, now_ns);

    // 2) Advance protocol time (retransmissions/timeouts depend on this)
    try engine.advance(now_ns);

    // 3) Consume protocol events (accept/recv/closed/err)
    try pumpEvents(&engine);

    // 4) Dispatch pending TX frames
    try pumpTx(&engine);
}
```

## 6. Common Pitfalls

- Forgetting to call `advance(now_ns)`: will cause timers, retransmissions, and timeout behaviors not to trigger.
- Not calling `recvPacket/releaseRxPacket` after `recv_ready`: will cause delayed recovery of RX buffers.
- Manually freeing the same `pkt` again after `ingestBatch`: risks a double free.
- Treating `writeNextTx()` as the high-performance main path: it is a compatibility interface, more suited for testing or simple integration.
- Concurrent multi-threaded calls to the same `Engine`: currently not recommended.

## 7. Recommended Implementation Sequence

1. First, use `writeNextTx()` to run a functional closed loop.
2. Then switch to the `flushTx()` + `PacketBuf` direct path.
3. Finally, do batching, core affinity, and parameter tuning based on your scenario (see `docs/11_tuning.md`).

## 8. Exposed Tunable Parameters (Recommended to Expose)

The following are distinguished into "tunable before startup (Engine level)" and "connection level parameters (Conn level)".

### 8.1 Engine Level (`Config`, Set Before Init)

Example:

```zig
var cfg = zlink.defaultConfig();
cfg.hash_seed = [_]u8{ 0x12, 0x34, 0x56, 0x78, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 }; // Manually specify hash seed (optional)
cfg.tables.max_pending_tx = 8192; // Power of 2
cfg.tables.default_ring_capacity = 2048; // Power of 2
cfg.timers.tcp_init_rto_ms = 300;
cfg.tcp.tx_inline_payload_cap = 1400; // <= 9000
```

Key fields (recommended for external configuration centers):

| Category | Parameter | Default | Constraint/Note |
|---|---|---:|---|
| `iface` | `iface.mtu` | `1500` | `64..9000` |
| `tables` | `max_tcp_conn` | `MAX_SESSIONS` | `>0` and `<= 1048576` |
| `tables` | `max_udp_sessions` | `MAX_SESSIONS` | `>0` and `<= 1048576` |
| `tables` | `max_listeners` | `1024` | `>0` and `<= 65536` |
| `tables` | `max_pending_tx` | `4096` | Must be a power of 2; real driver TX ring capacity and send backpressure limit |
| `tables` | `max_ooo_bytes` | `1048576` | `>0` |
| `tables` | `max_rx_frames_per_conn` | `1024` | Must be a power of 2; real driver per-connection software RX queue capacity |
| `tables` | `default_ring_capacity` | `1024` | Must be a power of 2; real driver RX ring capacity, cannot exceed `max_rx_frames_per_conn` |
| `tables` | `max_events` | `8192` | Must be a power of 2; real runtime capacity = `min(max_events, MAX_PENDING_EVENTS)` |
| `timers` | `tcp_msl_ms` | `30000` | Affects TIME_WAIT length |
| `timers` | `tcp_tw_reuse` | `true` | TIME_WAIT reuse switch |
| `timers` | `tcp_init_rto_ms` | `200` | Connection establishment initial RTO |
| `timers` | `tcp_persist_interval_ms` | `1000` | Must be `>0` |
| `timers` | `arp_cache_timeout_ms` | `60000` | ARP cache aging |
| `timers` | `ndp_cache_timeout_ms` | `60000` | NDP cache aging |
| `tcp` | `init_cwnd_segments` | `10` | Initial congestion window (segments) |
| `tcp` | `rcv_wscale` | `7` | Receive window scaling |
| `tcp` | `enable_sack` | `true` | SACK switch |
| `tcp` | `enable_nagle` | `false` | `false` implies low latency mode |
| `tcp` | `max_retrans` | `5` | Maximum retransmission count |
| `tcp` | `default_ctrl_window` | `65535` | Must be `>0` |
| `tcp` | `rx_fastpath_enabled` | `true` | RX fast path switch |
| `tcp` | `tx_inline_payload_cap` | `1500` | `1..9000` |
| `tcp` | `icmp_rate_window_frames` | `1024` | Must be `>0` |
| `tcp` | `icmp_rate_budget_frames` | `512` | `<= window_frames` |
| `common` | `hash_seed` | `null` | `null` means random seed generated by the platform |
| `common` | `enable_stats` | `true` | Statistics switch |
| `common` | `debug_mode` | `false` | Debug/performance probe switch |

### 8.2 Memory Configuration (`MemoryConfig`)

| Parameter | Default | Note |
|---|---:|---|
| `memory.packet_headroom` | `128` | Packet header reserved space, must be `< buffer_size` |
| `memory.pool_size_2048` | `16384` | Count of 2048-byte Slabs (main data packets) |
| `memory.pool_size_512` | `4096` | Count of 512-byte Slabs (small packets/ACKs) |
| `memory.pool_size_256` | `2048` | Count of 256-byte Slabs (control messages) |

> [!NOTE]
> `memory.buffer_size`, `memory.max_buffers`, `memory.prealloc_buffers` currently require matching the built-in pool totals; modifying them is not recommended unless specifically needed.

### 8.3 Conn Level Parameters (`SockOpt`) Description

`session/types.zig` defines the connection parameter model `SockOpt` (such as `tcp_nodelay`, `keepalive_*`, `recv_buf_size`, etc.), and `Engine` currently provides stable support for:

- `getSockOpt(conn)`
- `setSockOpt(conn, opt)`

Conclusion:

- Tune Engine-level resources and protocol parameters via `Config` before startup.
- Tune connection-level parameters dynamically via `SockOpt` at runtime.
- It is not recommended to expose TCP internal state fields directly as writable parameters.

## 9. Production Recommended Parameter Templates (Copy & Paste)

### 9.1 Profile A: Low Latency Priority (Intranet/Same DC)

```zig
var cfg = zlink.defaultConfig();

cfg.tables.max_pending_tx = 8192;
cfg.tables.default_ring_capacity = 1024;
cfg.tables.max_rx_frames_per_conn = 1024;
cfg.tables.max_ooo_bytes = 1 * 1024 * 1024;

cfg.timers.tcp_init_rto_ms = 200;
cfg.timers.tcp_persist_interval_ms = 1000;
cfg.timers.tcp_tw_reuse = true;

cfg.tcp.enable_nagle = false;
cfg.tcp.rx_fastpath_enabled = true;
cfg.tcp.tx_inline_payload_cap = 1500;
cfg.tcp.default_ctrl_window = 65535;
cfg.tcp.icmp_rate_window_frames = 1024;
cfg.tcp.icmp_rate_budget_frames = 512;
```

### 9.2 Profile B: Internet Steady State Priority (Higher Jitter/Loss)

```zig
var cfg = zlink.defaultConfig();

cfg.tables.max_pending_tx = 8192;
cfg.tables.default_ring_capacity = 2048;
cfg.tables.max_rx_frames_per_conn = 2048;
cfg.tables.max_ooo_bytes = 2 * 1024 * 1024;

cfg.timers.tcp_init_rto_ms = 300;
cfg.timers.tcp_persist_interval_ms = 2000;
cfg.timers.tcp_tw_reuse = true;

cfg.tcp.enable_nagle = true;
cfg.tcp.rx_fastpath_enabled = true;
cfg.tcp.tx_inline_payload_cap = 1400;
cfg.tcp.default_ctrl_window = 32768;
cfg.tcp.icmp_rate_window_frames = 1024;
cfg.tcp.icmp_rate_budget_frames = 256;
```

### 9.3 Profile C: Troubleshooting Control (More Conservative Behavior)

```zig
var cfg = zlink.defaultConfig();

cfg.tables.max_pending_tx = 4096;
cfg.tables.default_ring_capacity = 1024;
cfg.tables.max_rx_frames_per_conn = 1024;
cfg.tables.max_ooo_bytes = 1 * 1024 * 1024;

cfg.timers.tcp_init_rto_ms = 300;
cfg.timers.tcp_persist_interval_ms = 1000;
cfg.timers.tcp_tw_reuse = true;

cfg.tcp.enable_nagle = true;
cfg.tcp.rx_fastpath_enabled = false;
cfg.tcp.tx_inline_payload_cap = 1500;
cfg.tcp.default_ctrl_window = 65535;
cfg.tcp.icmp_rate_window_frames = 1024;
cfg.tcp.icmp_rate_budget_frames = 512;
cfg.debug_mode = true;
```

### 9.4 Selection Suggestions

- Latency-sensitive RPC: prefer `Profile A`
- Cross-region / Internet: prefer `Profile B`
- Regression testing / issue localization: prefer `Profile C`

### 9.5 Pre-launch Checklist

- `max_pending_tx`, `default_ring_capacity`, `max_rx_frames_per_conn`, `max_events` must be powers of 2.
- `default_ring_capacity` cannot exceed `max_rx_frames_per_conn`.
- `max_events` current actual runtime capacity is clamped by `MAX_PENDING_EVENTS = 8192`.
- `tx_inline_payload_cap` must be `<= 9000` (for jumbo frame support).
- `icmp_rate_budget_frames` must be `<= icmp_rate_window_frames`.
- When load testing, at least record `p50/p99 latency + packet loss rate + CPU` before deciding on the final profile.

## 10. Environment Variable Toggle Template (`ZLINK_PROFILE`)

The following example can be used directly to select a parameter set based on an environment variable at startup.

```zig
const std = @import("std");
const zlink = @import("zlink");

pub const ZlinkProfile = enum {
    A, // Low latency
    B, // Internet steady state
    C, // Troubleshooting control
};

pub fn detectProfile() ZlinkProfile {
    // Convention:
    // - Default to A if not set
    // - Fallback to A if invalid value
    const raw = std.posix.getenv("ZLINK_PROFILE") orelse return .A;
    if (std.mem.eql(u8, raw, "A") or std.mem.eql(u8, raw, "a")) return .A;
    if (std.mem.eql(u8, raw, "B") or std.mem.eql(u8, raw, "b")) return .B;
    if (std.mem.eql(u8, raw, "C") or std.mem.eql(u8, raw, "c")) return .C;
    return .A;
}

pub fn buildConfigByProfile(p: ZlinkProfile) zlink.Config {
    var cfg = zlink.defaultConfig();

    switch (p) {
        .A => {
            cfg.tables.max_pending_tx = 8192;
            cfg.tables.default_ring_capacity = 1024;
            cfg.tables.max_rx_frames_per_conn = 1024;
            cfg.tables.max_ooo_bytes = 1 * 1024 * 1024;

            cfg.timers.tcp_init_rto_ms = 200;
            cfg.timers.tcp_persist_interval_ms = 1000;
            cfg.timers.tcp_tw_reuse = true;

            cfg.tcp.enable_nagle = false;
            cfg.tcp.rx_fastpath_enabled = true;
            cfg.tcp.tx_inline_payload_cap = 1500;
            cfg.tcp.default_ctrl_window = 65535;
            cfg.tcp.icmp_rate_window_frames = 1024;
            cfg.tcp.icmp_rate_budget_frames = 512;
        },
        .B => {
            cfg.tables.max_pending_tx = 8192;
            cfg.tables.default_ring_capacity = 2048;
            cfg.tables.max_rx_frames_per_conn = 2048;
            cfg.tables.max_ooo_bytes = 2 * 1024 * 1024;

            cfg.timers.tcp_init_rto_ms = 300;
            cfg.timers.tcp_persist_interval_ms = 2000;
            cfg.timers.tcp_tw_reuse = true;

            cfg.tcp.enable_nagle = true;
            cfg.tcp.rx_fastpath_enabled = true;
            cfg.tcp.tx_inline_payload_cap = 1400;
            cfg.tcp.default_ctrl_window = 32768;
            cfg.tcp.icmp_rate_window_frames = 1024;
            cfg.tcp.icmp_rate_budget_frames = 256;
        },
        .C => {
            cfg.tables.max_pending_tx = 4096;
            cfg.tables.default_ring_capacity = 1024;
            cfg.tables.max_rx_frames_per_conn = 1024;
            cfg.tables.max_ooo_bytes = 1 * 1024 * 1024;

            cfg.timers.tcp_init_rto_ms = 300;
            cfg.timers.tcp_persist_interval_ms = 1000;
            cfg.timers.tcp_tw_reuse = true;

            cfg.tcp.enable_nagle = true;
            cfg.tcp.rx_fastpath_enabled = false;
            cfg.tcp.tx_inline_payload_cap = 1500;
            cfg.tcp.default_ctrl_window = 65535;
            cfg.tcp.icmp_rate_window_frames = 1024;
            cfg.tcp.icmp_rate_budget_frames = 512;
            cfg.debug_mode = true;
        },
    }

    return cfg;
}

pub fn initEngineWithEnvProfile(
    allocator: std.mem.Allocator,
) !zlink.Engine {
    const p = detectProfile();
    const cfg = buildConfigByProfile(p);
    return zlink.Engine.initWithFull(
        allocator,
        cfg,
        zlink.traits.noop(),
        zlink.traits.defaultPlatform(),
    );
}
```

Startup Examples:

```bash
ZLINK_PROFILE=A ./your_app
ZLINK_PROFILE=B ./your_app
ZLINK_PROFILE=C ./your_app
```
