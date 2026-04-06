# zlink API Documentation

> **License**: Apache License 2.0

## Overview

zlink is a lightweight network protocol stack providing L2-L4 layer protocol processing capabilities. This document describes the public API interfaces and their usage.

## Parameter Tuning Guide

- Parameter layering and export boundaries: [tuning_en.md](file:///root/zlink/docs/tuning_en.md)
- Runtime boundaries and resource limits: [limits_en.md](file:///root/zlink/docs/limits_en.md)
- Architecture details: [architecture_en.md](file:///root/zlink/docs/architecture_en.md)
- Usage guide: [guide_en.md](file:///root/zlink/docs/guide_en.md)

## API Stability Classification

| Classification | Meaning | Change Policy |
|----------------|---------|---------------|
| `FROZEN` | Frozen interface, never changes | Only security fixes |
| `STABLE` | Stable interface, backward compatible | 2 versions deprecation notice |
| `DEPRECATED` | Deprecated interface, will be removed | Migration path provided |
| `INTERNAL` | Internal interface, no compatibility guarantee | Internal use only |

## Core Types

### Engine

The main protocol engine managing all protocol states and events.

```zig
const zlink = @import("zlink");

// Initialize engine
var engine = try zlink.Engine.init(allocator, zlink.defaultConfig());
defer engine.deinit();

// Advance protocol time
try engine.advance(now_ns);

// Poll events
while (engine.pollEvent()) |ev| {
    switch (ev.typ) {
        .accept_ready => // Handle new connection
        .connected => // Connection established
        .recv_ready => // Data ready to read
        .send_ready => // Ready to send data
        .closed => // Connection closed
        .reset => // Connection reset
        .err => // Error occurred
    }
}
```

**Stability**: `STABLE`

### ConnHandle

Connection handle representing an established connection.

```zig
const conn = try engine.openUdp(12345);
const conn = try engine.connect(remote_ip, remote_port);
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
- `local_port`: Local port number

**Returns**: Connection handle

**Stability**: `STABLE`

### openUdp6

Create an IPv6 UDP connection handle.

```zig
pub fn openUdp6(self: *Engine, local_port: Port) Error!ConnHandle
```

**Stability**: `STABLE`

### sendTo

Send UDP data.

```zig
pub fn sendTo(self: *Engine, conn: ConnHandle, dst_ip: Ipv4Addr, dst_port: Port, data: []const u8) Error!usize
```

**Parameters**:
- `conn`: Connection handle
- `dst_ip`: Destination IP address
- `dst_port`: Destination port
- `data`: Data to send

**Returns**: Number of bytes sent

**Stability**: `STABLE`

### send

Send UDP data (using preset destination).

```zig
pub fn send(self: *Engine, conn: ConnHandle, data: []const u8) Error!usize
```

**Stability**: `STABLE`

## TCP API

### listen

Create a TCP listener.

```zig
pub fn listen(self: *Engine, local_port: Port) Error!ListenerHandle
```

**Parameters**:
- `local_port`: Local listening port

**Returns**: Listener handle

**Stability**: `STABLE`

### listen6

Create an IPv6 TCP listener.

```zig
pub fn listen6(self: *Engine, local_port: Port) Error!ListenerHandle
```

**Stability**: `STABLE`

### accept

Accept a new connection.

```zig
pub fn accept(self: *Engine, listener: ListenerHandle) Error!ConnHandle
```

**Parameters**:
- `listener`: Listener handle

**Returns**: New connection handle

**Stability**: `STABLE`

### connect

Initiate a TCP connection.

```zig
pub fn connect(self: *Engine, remote_ip: Ipv4Addr, remote_port: Port) Error!ConnHandle
```

**Parameters**:
- `remote_ip`: Destination IP address
- `remote_port`: Destination port

**Returns**: Connection handle

**Note**: Connection is asynchronous, poll `connected` event to confirm establishment

**Stability**: `STABLE`

### connect6

Initiate an IPv6 TCP connection.

```zig
pub fn connect6(self: *Engine, remote_port: Port) Error!ConnHandle
```

**Stability**: `STABLE`

### close

Close a connection.

```zig
pub fn close(self: *Engine, conn: ConnHandle) Error!void
```

**Parameters**:
- `conn`: Connection handle

**Stability**: `STABLE`

### abort

Abort a connection (send RST).

```zig
pub fn abort(self: *Engine, conn: ConnHandle) Error!void
```

**Stability**: `STABLE`

## Event System

### EventType

Event type enumeration.

```zig
pub const EventType = enum(u8) {
    accept_ready,  // TCP listener received SYN packet
    connected,     // TCP connection established
    recv_ready,    // Data ready to read
    send_ready,    // Ready to send data
    closed,        // Connection closed
    reset,         // Connection reset
    err,           // Error occurred
};
```

### Event

Event structure.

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

Poll for the next event.

```zig
pub fn pollEvent(self: *Engine) ?Event
```

**Returns**: Next event, or `null` if no events

**Stability**: `STABLE`

### pollEvents

Batch poll events.

```zig
pub fn pollEvents(self: *Engine, out: []Event) usize
```

**Parameters**:
- `out`: Event output buffer

**Returns**: Actual number of events

**Stability**: `STABLE`

## Frame Processing

### ingestFrame

Receive and process a network frame.

```zig
pub fn ingestFrame(self: *Engine, frame: Frame) Error!void
```

**Parameters**:
- `frame`: Network frame data

**Stability**: `STABLE`

### writeNextTx

Get the next frame to transmit.

```zig
pub fn writeNextTx(self: *Engine, out: []u8) Error!usize
```

**Parameters**:
- `out`: Output buffer

**Returns**: Number of bytes written

**Stability**: `STABLE`

## Configuration

### Config

Engine configuration structure.

```zig
pub const Config = struct {
    iface: Iface,           // Network interface config
    ipv6_addr: ?Ipv6Addr,   // IPv6 address
    memory: MemoryConfig,   // Memory config
    tables: TableConfig,    // Table capacity config
    timers: TimerConfig,    // Timer config
    enable_stats: bool,     // Enable statistics
    debug_mode: bool,       // Debug mode
};
```

### defaultConfig

Get default configuration.

```zig
pub fn defaultConfig() Config
```

**Stability**: `STABLE`

## Error Handling

### Error

Error type enumeration.

```zig
pub const Error = error{
    Invalid,      // Invalid data
    NoMem,        // Out of memory
    NotFound,     // Not found
    WouldBlock,   // Non-blocking operation
    NotSupported, // Not supported
    Closed,       // Already closed
    Timeout,      // Timeout
};
```

## Performance Statistics

### Stats

Statistics structure.

```zig
pub const Stats = struct {
    rx_frames: u64,    // Received frames
    tx_frames: u64,    // Transmitted frames
    rx_bytes: u64,     // Received bytes
    tx_bytes: u64,     // Transmitted bytes
    rx_errors: u64,    // Receive errors
    tx_errors: u64,    // Transmit errors
};
```

### getStats

Get statistics.

```zig
pub fn getStats(self: *const Engine) Stats
```

**Stability**: `STABLE`

## Timers

### advance

Advance protocol time.

```zig
pub fn advance(self: *Engine, now_ns: u64) Error!void
```

**Parameters**:
- `now_ns`: Current timestamp (nanoseconds)

**Stability**: `STABLE`

### nextDeadline

Get the next deadline.

```zig
pub fn nextDeadline(self: *const Engine) ?u64
```

**Returns**: Next deadline (nanoseconds), or `null` if no timers

**Stability**: `STABLE`

### scheduleCustomDeadline

Schedule a custom timer.

```zig
pub fn scheduleCustomDeadline(self: *Engine, deadline_ns: u64, value: u64) Error!void
```

**Parameters**:
- `deadline_ns`: Deadline (nanoseconds)
- `value`: Custom value

**Stability**: `STABLE`
