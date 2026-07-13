# zlink API Documentation

> Documentation Status: stable  
> Branch: `main`  
> Audit Scope: `docs/03_api_en.md`, `src/lib.zig`, `src/core/engine.zig`, `src/core/config.zig`  
> Last Audited: 2026-04-07T15:35:00Z

## Overview

`zlink` is a lightweight protocol-stack core library that provides L2-L4 protocol processing. This document describes the current public API surface and its intended usage.

## Related Documents

- [01_guide_en.md](01_guide_en.md)
- [02_architecture_en.md](02_architecture_en.md)
- [05_limits_en.md](05_limits_en.md)
- [11_tuning_en.md](11_tuning_en.md)

## API Stability Classes

| Class | Meaning | Policy |
|---|---|---|
| `FROZEN` | Frozen interface | No breaking changes |
| `STABLE` | Stable public API | Backward-compatible evolution |
| `INTERNAL` | Internal-only interface | No compatibility guarantee |

## Core Types

### Engine

Main protocol engine, responsible for:

- protocol state advancement
- session and listener management
- event dispatch
- pending TX frame management
- timer driving

> In non-test builds, prefer `Engine.initWithCc()` to inject congestion control.  
> `Engine.init()` is intended for test scenarios only.

```zig
pub fn initWithCc(
    allocator: std.mem.Allocator,
    cfg: Config,
    cc: CongestionControl,
) Error!Engine

pub fn initWithFull(
    allocator: std.mem.Allocator,
    cfg: Config,
    cc: CongestionControl,
    platform: Platform,
) Error!Engine

pub fn deinit(self: *Engine) void
pub fn advance(self: *Engine, now_ns: u64) Error!void
pub fn pollEvent(self: *Engine) ?Event
pub fn pollEvents(self: *Engine, out: []Event) usize
```

**Stability**: `STABLE`

### ConnHandle

Connection handle representing an established connection.

```zig
const conn = try engine.openUdp(12345);
const conn2 = try engine.connect(remote_ip, remote_port);
```

**Stability**: `FROZEN`

### ListenerHandle

Listener handle representing a TCP listener.

```zig
const listener = try engine.listen(80);
const conn = try engine.accept(listener);
```

**Stability**: `FROZEN`

## UDP API

### openUdp

Create a UDP connection handle.

```zig
pub fn openUdp(self: *Engine, local_port: Port) Error!ConnHandle
```

**Parameters**:
- `local_port`: local port number

**Returns**:
- connection handle

**Stability**: `STABLE`

### openUdp6

Create an IPv6 UDP connection handle.

```zig
pub fn openUdp6(self: *Engine, local_port: Port) Error!ConnHandle
```

**Parameters**:
- `local_port`: local port number

**Returns**:
- connection handle

**Stability**: `STABLE`

### sendTo

Send a UDP datagram to an explicit IPv4 destination.

```zig
pub fn sendTo(
    self: *Engine,
    conn: ConnHandle,
    dst_ip: Ipv4Addr,
    dst_port: Port,
    data: []const u8,
) Error!usize
```

**Parameters**:
- `conn`: connection handle
- `dst_ip`: destination IPv4 address
- `dst_port`: destination port
- `data`: payload data

**Returns**:
- number of bytes accepted

**Stability**: `STABLE`

### sendTo6

Send a UDP datagram to an explicit IPv6 destination.

```zig
pub fn sendTo6(
    self: *Engine,
    conn: ConnHandle,
    dst_ip: Ipv6Addr,
    dst_port: Port,
    data: []const u8,
) Error!usize
```

**Parameters**:
- `conn`: connection handle
- `dst_ip`: destination IPv6 address
- `dst_port`: destination port
- `data`: payload data

**Returns**:
- number of bytes accepted

**Stability**: `STABLE`

### send

Send data through an existing session.

```zig
pub fn send(self: *Engine, conn: ConnHandle, data: []const u8) Error!usize
```

**Notes**:
- For UDP sessions, uses the peer address/port already recorded in the session.
- For TCP sessions, this is currently a copy-in send API.
- If the TCP send window or congestion control does not allow sending, it may return `WouldBlock`.

**Stability**: `STABLE`

## TCP API

### listen

Create a TCP listener.

```zig
pub fn listen(self: *Engine, local_port: Port) Error!ListenerHandle
```

**Parameters**:
- `local_port`: local listening port

**Returns**:
- listener handle

**Stability**: `STABLE`

### listen6

Create an IPv6 TCP listener.

```zig
pub fn listen6(self: *Engine, local_port: Port) Error!ListenerHandle
```

**Parameters**:
- `local_port`: local listening port

**Returns**:
- listener handle

**Stability**: `STABLE`

### accept

Accept a new pending TCP connection.

```zig
pub fn accept(self: *Engine, listener: ListenerHandle) Error!ConnHandle
```

**Parameters**:
- `listener`: listener handle

**Returns**:
- accepted connection handle

**Stability**: `STABLE`

### connect

Initiate an outgoing IPv4 TCP connection.

```zig
pub fn connect(self: *Engine, remote_ip: Ipv4Addr, remote_port: Port) Error!ConnHandle
```

**Parameters**:
- `remote_ip`: destination IPv4 address
- `remote_port`: destination port

**Returns**:
- connection handle

**Notes**:
- Connection establishment is asynchronous.
- Poll the `connected` event to confirm establishment.

**Stability**: `STABLE`

### connect6

Initiate an outgoing IPv6 TCP connection.

```zig
pub fn connect(self: *Engine, remote_ip: Ipv6Addr, remote_port: Port) Error!ConnHandle
```

**Parameters**:
- `remote_ip`: destination IPv6 address
- `remote_port`: destination port

**Returns**:
- connection handle

**Stability**: `STABLE`

### close

Close a connection.

```zig
pub fn close(self: *Engine, conn: ConnHandle) Error!void
```

**Parameters**:
- `conn`: connection handle

**Stability**: `STABLE`

### abort

Abort a connection and send RST when applicable.

```zig
pub fn abort(self: *Engine, conn: ConnHandle) Error!void
```

**Parameters**:
- `conn`: connection handle

**Stability**: `STABLE`

## Event System

### EventType

```zig
pub const EventType = enum(u8) {
    accept_ready,
    connected,
    recv_ready,
    send_ready,
    closed,
    reset,
    err,
};
```

### Event

```zig
pub const Event = struct {
    typ: EventType,
    conn: ?ConnHandle = null,
    listener: ?ListenerHandle = null,
    l3_proto: ?EventL3Proto = null,
    l4_proto: ?EventL4Proto = null,
    readable_bytes: u32 = 0,
    writable_bytes: u32 = 0,
    err: ?Error = null,
};
```

### pollEvent

Poll the next event.

```zig
pub fn pollEvent(self: *Engine) ?Event
```

**Returns**:
- next event, or `null` when none is pending

**Stability**: `STABLE`

### pollEvents

Poll multiple events in batch.

```zig
pub fn pollEvents(self: *Engine, out: []Event) usize
```

**Parameters**:
- `out`: event output buffer

**Returns**:
- actual number of events written

**Stability**: `STABLE`

## Frame Processing

### ingestBatch

Receive and process a batch of network frames. Used with high-performance drivers (DPDK, AF_XDP).

```zig
pub fn ingestBatch(self: *Engine, frames: []const *PacketBuf, now_ns: u64) void
```

**Parameters**:
- `frames`: array of `*PacketBuf` pointers
- `now_ns`: current nanosecond timestamp

**Notes**:
- `PacketBuf` should be allocated from `Engine.pool` or via `allocPacket()`.
- Ownership of each `PacketBuf` is transferred to the engine; do not free after calling.
- Unsupported IPv4 protocol numbers or unsupported IPv6 next-header values return `NotSupported`.

**Stability**: `STABLE`

### peekTx

Inspect current pending TX frame metadata.

```zig
pub fn peekTx(self: *const Engine) ?TxFrameMeta
```

**Returns**:
- pending TX frame metadata, or `null` if none is pending

**Stability**: `STABLE`

### writeNextTx

Serialize the next pending TX frame into a caller-provided buffer.

```zig
pub fn writeNextTx(self: *Engine, out: []u8) Error!usize
```

**Parameters**:
- `out`: output buffer

**Returns**:
- number of bytes written

**Notes**:
- `writeNextTx()` is a compatibility serialization API.
- It is better suited to tests and simple integrations.
- If TX uses chained `sendBuf` structures, prefer consuming engine-owned pending buffers directly.

**Stability**: `STABLE`

## Configuration

### Config

```zig
pub const Config = struct {
    iface: Iface,
    ipv6_addr: ?Ipv6Addr = null,
    memory: MemoryConfig = .{},
    tables: TableConfig = .{},
    timers: TimerConfig = .{},
    tcp: TcpConfig = .{},
    reassembly: ReassemblyConfig = .{},
    hash_seed: ?[16]u8 = null,
    enable_stats: bool = true,
    debug_mode: bool = false,
    single_threaded: bool = true,
    offload: OffloadConfig = .{},
    zero_copy: bool = false,
}
```

### defaultConfig

```zig
pub fn defaultConfig() Config
```

**Stability**: `STABLE`

## Error Handling

### Error

```zig
pub const Error = error{
    Invalid,
    NoMem,
    NotFound,
    AlreadyExists,
    Timeout,
    Closed,
    Reset,
    NotSupported,
    ArpIncomplete,
    QueueFull,
    WouldBlock,
};
```

## Statistics

### Stats

```zig
pub const Stats = struct {
    rx_frames: u64 = 0,
    tx_frames: u64 = 0,
    dropped_frames: u64 = 0,
    udp_datagrams: u64 = 0,
    tcp_segments: u64 = 0,
    rx_dropped_unsupported_proto: u64 = 0,
    rx_dropped_invalid_frame: u64 = 0,
    rx_dropped_checksum_fail: u64 = 0,
    tx_dropped_queue_full: u64 = 0,
    pool_alloc_failures: u64 = 0,
    rx_ring_alloc_failures: u64 = 0,
    session_lookup_hits: u64 = 0,
    session_lookup_misses: u64 = 0,
    listener_lookup_hits: u64 = 0,
    listener_lookup_misses: u64 = 0,
    max_exact_collision_chain: u32 = 0,
    max_listener_collision_chain: u32 = 0,
    avg_exact_bucket_depth_x100: u32 = 0,
    avg_listener_bucket_depth_x100: u32 = 0,
    tx_ring_depth: u32 = 0,
    event_queue_depth: u32 = 0,
    event_queue_dropped: u64 = 0,
    rx_queue_dropped: u64 = 0,
    rx_queue_cleared_packets: u64 = 0,
    reassembly_dropped: u64 = 0,
    pool_available_2048: u32 = 0,
    pool_available_512: u32 = 0,
    pool_available_256: u32 = 0,
    tcp_flow_cache_hits: u64 = 0,
    tcp_flow_cache_misses: u64 = 0,
    tcp_last_flow_hits: u64 = 0,
    udp_flow_cache_hits: u64 = 0,
    udp_flow_cache_misses: u64 = 0,
}
```

### getStats

```zig
pub fn getStats(self: *const Engine) Stats
```

**Stability**: `STABLE`

## Timers

### advance

```zig
pub fn advance(self: *Engine, now_ns: u64) Error!void
```

**Parameters**:
- `now_ns`: current timestamp in nanoseconds

**Stability**: `STABLE`