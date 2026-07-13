# zlink Usage Guide

> Documentation Status: stable  
> Branch: `main`  
> Audit Scope: `docs/01_guide_en.md`, `src/lib.zig`, `src/core/engine.zig`, `src/core/config.zig`  
> Last Audited: 2026-04-07T14:55:00Z

## Quick Start

### Requirements

- Zig 0.13.0 or newer
- Linux recommended

### Build

```bash
git clone https://github.com/netxfw/zlink.git
cd zlink

zig build
zig build test-all
zig build test-docs
```

## Basic Usage

### 1. Initialize Engine

```zig
const std = @import("std");
const zlink = @import("zlink");

pub fn main() !void {
    var gpa = std.heap.GeneralPurposeAllocator(.{}){};
    defer _ = gpa.deinit();
    const allocator = gpa.allocator();

    var engine = try zlink.Engine.initWithCc(
        allocator,
        zlink.defaultConfig(),
        zlink.traits.noop(),
    );
    defer engine.deinit();

    while (true) {
        const now_ns = @as(u64, @intCast(std.time.nanoTimestamp()));
        try engine.advance(now_ns);

        while (engine.pollEvent()) |ev| {
            try handleEvent(&engine, ev);
        }

        // Compatibility serialization API for tests / simple integrations.
        while (engine.peekTx()) |_| {
            var out: [1518]u8 = undefined;
            const len = try engine.writeNextTx(out[0..]);
            try sendFrame(out[0..len]);
        }
    }
}

fn handleEvent(engine: *zlink.Engine, ev: zlink.Event) !void {
    _ = engine;
    switch (ev.typ) {
        .accept_ready => std.log.info("listener ready", .{}),
        .connected => std.log.info("connected", .{}),
        .recv_ready => std.log.info("recv_ready", .{}),
        .send_ready => std.log.info("send_ready", .{}),
        .closed => std.log.info("closed", .{}),
        .reset => std.log.warn("reset", .{}),
        .err => std.log.err("error={}", .{ev.err.?}),
    }
}
```

## UDP Examples

### UDP Server

```zig
const std = @import("std");
const zlink = @import("zlink");

pub fn udpServer(allocator: std.mem.Allocator, port: u16) !void {
    var engine = try zlink.Engine.initWithCc(
        allocator,
        zlink.defaultConfig(),
        zlink.traits.noop(),
    );
    defer engine.deinit();

    const conn = try engine.openUdp(port);
    _ = conn;

    while (true) {
        try engine.advance(@intCast(std.time.nanoTimestamp()));

        while (engine.pollEvent()) |ev| {
            switch (ev.typ) {
                .recv_ready => {
                    const pkt = try engine.recvPacket(ev.conn.?);
                    defer engine.releaseRxPacket(pkt);
                    _ = try engine.send(ev.conn.?, pkt.buf_addr[pkt.data_off..pkt.data_off + pkt.data_len]);
                },
                else => {},
            }
        }
    }
}
```

### UDP Client

```zig
const std = @import("std");
const zlink = @import("zlink");

pub fn udpClient(allocator: std.mem.Allocator, server_ip: u32, server_port: u16) !void {
    var engine = try zlink.Engine.initWithCc(
        allocator,
        zlink.defaultConfig(),
        zlink.traits.noop(),
    );
    defer engine.deinit();

    const conn = try engine.openUdp(0);
    _ = try engine.sendTo(conn, server_ip, server_port, "hello");

    while (true) {
        try engine.advance(@intCast(std.time.nanoTimestamp()));

        while (engine.pollEvent()) |ev| {
            switch (ev.typ) {
                .recv_ready => {
                    const pkt = try engine.recvPacket(ev.conn.?);
                    defer engine.releaseRxPacket(pkt);
                    const payload = pkt.buf_addr[pkt.data_off..pkt.data_off + pkt.data_len];
                    std.log.info("received {s}", .{payload});
                    return;
                },
                else => {},
            }
        }
    }
}
```

## TCP Examples

### TCP Server

```zig
const std = @import("std");
const zlink = @import("zlink");

pub fn tcpServer(allocator: std.mem.Allocator, port: u16) !void {
    var engine = try zlink.Engine.initWithCc(
        allocator,
        zlink.defaultConfig(),
        zlink.traits.noop(),
    );
    defer engine.deinit();

    const listener = try engine.listen(port);

    while (true) {
        try engine.advance(@intCast(std.time.nanoTimestamp()));

        while (engine.pollEvent()) |ev| {
            switch (ev.typ) {
                .accept_ready => {
                    const conn = try engine.accept(listener);
                    _ = conn;
                },
                .recv_ready => {
                    const pkt = try engine.recvPacket(ev.conn.?);
                    defer engine.releaseRxPacket(pkt);
                    _ = try engine.send(ev.conn.?, pkt.buf_addr[pkt.data_off..pkt.data_off + pkt.data_len]);
                },
                else => {},
            }
        }
    }
}
```

### TCP Client

```zig
const std = @import("std");
const zlink = @import("zlink");

pub fn tcpClient(allocator: std.mem.Allocator, server_ip: u32, server_port: u16) !void {
    var engine = try zlink.Engine.initWithCc(
        allocator,
        zlink.defaultConfig(),
        zlink.traits.noop(),
    );
    defer engine.deinit();

    const conn = try engine.connect(server_ip, server_port);

    while (true) {
        try engine.advance(@intCast(std.time.nanoTimestamp()));

        while (engine.pollEvent()) |ev| {
            switch (ev.typ) {
                .connected => _ = try engine.send(conn, "GET / HTTP/1.1\r\n\r\n"),
                .recv_ready => {
                    const pkt = try engine.recvPacket(conn);
                    defer engine.releaseRxPacket(pkt);
                    std.log.info("received {s}", .{pkt.buf_addr[pkt.data_off..pkt.data_off + pkt.data_len]});
                },
                .closed, .err => return,
                else => {},
            }
        }
    }
}
```

## IPv6 Examples

### IPv6 UDP

```zig
var cfg = zlink.defaultConfig();
cfg.ipv6_addr = [_]u8{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 };

var engine = try zlink.Engine.initWithCc(
    allocator,
    cfg,
    zlink.traits.noop(),
);
defer engine.deinit();

const conn = try engine.openUdp6(8080);
_ = conn;
```

### IPv6 TCP Listener

```zig
var cfg = zlink.defaultConfig();
cfg.ipv6_addr = [_]u8{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 };

var engine = try zlink.Engine.initWithCc(
    allocator,
    cfg,
    zlink.traits.noop(),
);
defer engine.deinit();

const listener = try engine.listen6(8080);
_ = listener;
```

## Configuration

### Interface

```zig
var cfg = zlink.defaultConfig();
cfg.iface.mac = .{ 0x00, 0x11, 0x22, 0x33, 0x44, 0x55 };
cfg.iface.ip = 0xC0A80001;
cfg.ipv6_addr = [_]u8{ 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 };
```

### Memory

```zig
cfg.memory.max_buffers = 65536;
cfg.memory.prealloc_buffers = 4096;
cfg.memory.buffer_size = 2048;
```

### Tables

```zig
cfg.tables.max_tcp_conn = 4096;
cfg.tables.max_udp_sessions = 4096;
cfg.tables.default_ring_capacity = 1024;
```

### Timers

```zig
cfg.timers.tcp_init_rto_ms = 1000;
```

## Performance Tips

### Batch Polling

```zig
var events: [16]zlink.Event = undefined;
const count = engine.pollEvents(events[0..]);

for (events[0..count]) |ev| {
    try handleEvent(&engine, ev);
}
```

### TX Path Recommendation

```zig
while (engine.peekTx()) |_| {
    var out: [1518]u8 = undefined;
    const len = try engine.writeNextTx(out[0..]);
    try sendFrame(out[0..len]);
}
```

> `writeNextTx()` is a compatibility serialization API.  
> If TX uses chained `sendBuf` structures, prefer consuming the engine-owned pending buffers directly.

## Statistics

```zig
var cfg = zlink.defaultConfig();
cfg.enable_stats = true;

const stats = engine.getStats();
std.log.info("rx_frames={} tx_frames={}", .{ stats.rx_frames, stats.tx_frames });
```

## Common Errors

- `NoMem`: insufficient buffers / queue capacity
- `WouldBlock`: TCP send window or congestion control currently blocks sending
- `NotSupported`: unsupported protocol variant, or fragmented IPv4 packet on RX path
- `NotFound`: invalid handle or no pending TX frame

## FAQ

### Q: How do I scale connection capacity?

Prefer tuning:

- `cfg.tables.max_tcp_conn`
- `cfg.tables.max_udp_sessions`
- `cfg.memory.max_buffers`

### Q: Is one Engine thread-safe?

No. Use one `Engine` instance per thread/core.

### Q: Is ICMPv6 fully supported?

No. Current documentation should treat ICMPv6 as partial support.

## Next Reading

- [API Reference](03_api_en.md)
- [Architecture](02_architecture_en.md)
- [Limits](05_limits_en.md)
- [Tuning](11_tuning_en.md)