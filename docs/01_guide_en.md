# zlink Usage Guide

> **License**: Apache License 2.0

## Quick Start

### Requirements

- Zig 0.13.0 or higher
- Linux operating system (recommended)

### Build Project

```bash
# Clone project
git clone https://github.com/netxfw/zlink.git
cd zlink

# Build project
zig build

# Run tests
zig build test-all
```

### Basic Usage

#### 1. Initialize Engine

```zig
const std = @import("std");
const zlink = @import("zlink");

pub fn main() !void {
    var gpa = std.heap.GeneralPurposeAllocator(.{}){};
    defer _ = gpa.deinit();
    const allocator = gpa.allocator();

    // Initialize engine
    var engine = try zlink.Engine.init(allocator, zlink.defaultConfig());
    defer engine.deinit();

    // Main loop
    while (true) {
        // Advance protocol time
        const now_ns = @as(u64, @intCast(std.time.nanoTimestamp()));
        try engine.advance(now_ns);

        // Process events
        while (engine.pollEvent()) |ev| {
            try handleEvent(&engine, ev);
        }

        // Process transmit queue
        var buf: [1500]u8 = undefined;
        while (try engine.writeNextTx(&buf)) |len| {
            // Send frame to network interface
            try sendFrame(buf[0..len]);
        }
    }
}

fn handleEvent(engine: *zlink.Engine, ev: zlink.Event) !void {
    switch (ev.typ) {
        .accept_ready => {
            const conn = try engine.accept(ev.listener.?);
            std.log.info("New connection: {}", .{conn});
        },
        .connected => {
            std.log.info("Connection established: {}", .{ev.conn.?});
        },
        .recv_ready => {
            var buf: [1500]u8 = undefined;
            const len = try engine.recv(ev.conn.?, &buf);
            std.log.info("Received {} bytes", .{len});
        },
        .send_ready => {
            std.log.info("Ready to send", .{});
        },
        .closed => {
            std.log.info("Connection closed: {}", .{ev.conn.?});
        },
        .reset => {
            std.log.warn("Connection reset: {}", .{ev.conn.?});
        },
        .err => {
            std.log.err("Error: {}", .{ev.err.?});
        },
    }
}
```

## UDP Examples

### UDP Server

```zig
const std = @import("std");
const zlink = @import("zlink");

pub fn udpServer(allocator: std.mem.Allocator, port: u16) !void {
    var engine = try zlink.Engine.init(allocator, zlink.defaultConfig());
    defer engine.deinit();

    // Create UDP socket
    const conn = try engine.openUdp(port);
    std.log.info("UDP server listening on port {}", .{port});

    while (true) {
        try engine.advance(@intCast(std.time.nanoTimestamp()));

        while (engine.pollEvent()) |ev| {
            switch (ev.typ) {
                .recv_ready => {
                    var buf: [1500]u8 = undefined;
                    const len = try engine.recv(ev.conn.?, &buf);

                    // Echo data
                    _ = try engine.send(ev.conn.?, buf[0..len]);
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
    var engine = try zlink.Engine.init(allocator, zlink.defaultConfig());
    defer engine.deinit();

    // Create UDP socket
    const conn = try engine.openUdp(0); // Random port

    // Send data
    const msg = "Hello, World!";
    _ = try engine.sendTo(conn, server_ip, server_port, msg);

    // Receive response
    while (true) {
        try engine.advance(@intCast(std.time.nanoTimestamp()));

        while (engine.pollEvent()) |ev| {
            switch (ev.typ) {
                .recv_ready => {
                    var buf: [1500]u8 = undefined;
                    const len = try engine.recv(ev.conn.?, &buf);
                    std.log.info("Received: {s}", .{buf[0..len]});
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
    var engine = try zlink.Engine.init(allocator, zlink.defaultConfig());
    defer engine.deinit();

    // Create listener
    const listener = try engine.listen(port);
    std.log.info("TCP server listening on port {}", .{port});

    while (true) {
        try engine.advance(@intCast(std.time.nanoTimestamp()));

        while (engine.pollEvent()) |ev| {
            switch (ev.typ) {
                .accept_ready => {
                    const conn = try engine.accept(listener);
                    std.log.info("New connection: {}", .{conn});
                },
                .recv_ready => {
                    var buf: [1500]u8 = undefined;
                    const len = try engine.recv(ev.conn.?, &buf);

                    // Echo data
                    _ = try engine.send(ev.conn.?, buf[0..len]);
                },
                .closed => {
                    std.log.info("Connection closed: {}", .{ev.conn.?});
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
    var engine = try zlink.Engine.init(allocator, zlink.defaultConfig());
    defer engine.deinit();

    // Initiate connection
    const conn = try engine.connect(server_ip, server_port);
    std.log.info("Connecting to {}:{}...", .{ server_ip, server_port });

    var connected = false;

    while (true) {
        try engine.advance(@intCast(std.time.nanoTimestamp()));

        while (engine.pollEvent()) |ev| {
            switch (ev.typ) {
                .connected => {
                    connected = true;
                    std.log.info("Connected!", .{});

                    // Send request
                    const msg = "GET / HTTP/1.1\r\n\r\n";
                    _ = try engine.send(conn, msg);
                },
                .recv_ready => {
                    var buf: [4096]u8 = undefined;
                    const len = try engine.recv(conn, &buf);
                    std.log.info("Received: {s}", .{buf[0..len]});
                },
                .closed => {
                    std.log.info("Connection closed", .{});
                    return;
                },
                .err => {
                    std.log.err("Connection error: {}", .{ev.err.?});
                    return;
                },
                else => {},
            }
        }
    }
}
```

## IPv6 Examples

### IPv6 UDP Server

```zig
const std = @import("std");
const zlink = @import("zlink");

pub fn ipv6UdpServer(allocator: std.mem.Allocator, port: u16) !void {
    var config = zlink.defaultConfig();
    config.ipv6_addr = .{ 0, 0, 0, 0, 0, 0, 0, 1 }; // ::1

    var engine = try zlink.Engine.init(allocator, config);
    defer engine.deinit();

    // Create IPv6 UDP socket
    const conn = try engine.openUdp6(port);
    std.log.info("IPv6 UDP server listening on port {}", .{port});

    // ... Same processing logic as IPv4
}
```

### IPv6 TCP Server

```zig
const std = @import("std");
const zlink = @import("zlink");

pub fn ipv6TcpServer(allocator: std.mem.Allocator, port: u16) !void {
    var config = zlink.defaultConfig();
    config.ipv6_addr = .{ 0, 0, 0, 0, 0, 0, 0, 1 }; // ::1

    var engine = try zlink.Engine.init(allocator, config);
    defer engine.deinit();

    // Create IPv6 listener
    const listener = try engine.listen6(port);
    std.log.info("IPv6 TCP server listening on port {}", .{port});

    // ... Same processing logic as IPv4
}
```

## Configuration Options

### Network Interface Configuration

```zig
var config = zlink.defaultConfig();

// Set MAC address
config.iface.mac = .{ 0x00, 0x11, 0x22, 0x33, 0x44, 0x55 };

// Set IPv4 address
config.iface.ipv4_addr = 0xC0A80001; // 192.168.0.1

// Set IPv6 address
config.ipv6_addr = .{ 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 1 };
```

### Memory Configuration

```zig
// Memory pool size
config.memory.pool_size = 1024;

// Buffer size
config.memory.buffer_size = 2048;
```

### Table Capacity Configuration

```zig
// Maximum sessions
config.tables.max_sessions = 4096;

// Hash table size
config.tables.table_size = 1024;
```

### Timer Configuration

```zig
// TCP initial RTO (milliseconds)
config.timers.tcp_init_rto_ms = 1000;

// TCP TIME_WAIT timeout (milliseconds)
config.timers.tcp_time_wait_ms = 60000;
```

## Performance Optimization

### Batch Processing

```zig
// Batch poll events
var events: [16]zlink.Event = undefined;
const count = engine.pollEvents(&events);

for (events[0..count]) |ev| {
    try handleEvent(&engine, ev);
}
```

### Zero-Copy Send

```zig
// Use reference counted buffer
const buffer = try zlink.Buffer.init(allocator, data);
defer buffer.deinit();

// Send without copying data
_ = try engine.sendBuffer(conn, buffer);
```

### Statistics

```zig
// Enable statistics
var config = zlink.defaultConfig();
config.enable_stats = true;

// Get statistics
const stats = engine.getStats();
std.log.info("RX: {} frames, {} bytes", .{ stats.rx_frames, stats.rx_bytes });
std.log.info("TX: {} frames, {} bytes", .{ stats.tx_frames, stats.tx_bytes });
```

## Error Handling

### Common Errors

```zig
const zlink = @import("zlink");

fn example(engine: *zlink.Engine) void {
    const result = engine.connect(0xC0A80001, 80);

    if (result) |conn| {
        std.log.info("Connected: {}", .{conn});
    } else |err| {
        switch (err) {
            error.Invalid => std.log.err("Invalid parameters", .{}),
            error.NoMem => std.log.err("Out of memory", .{}),
            error.NotFound => std.log.err("Not found", .{}),
            error.WouldBlock => std.log.err("Would block", .{}),
            error.NotSupported => std.log.err("Not supported", .{}),
            error.Closed => std.log.err("Already closed", .{}),
            error.Timeout => std.log.err("Operation timed out", .{}),
        }
    }
}
```

### Timeout Handling

```zig
// Set connection timeout
const conn = engine.connect(remote_ip, remote_port) catch |err| {
    if (err == error.Timeout) {
        std.log.warn("Connection timeout", .{});
    }
    return err;
};
```

## Debugging

### Enable Debug Mode

```zig
var config = zlink.defaultConfig();
config.debug_mode = true;
```

### Log Level

```zig
// Set log level
std.log.scoped(.zlink).level = .debug;
```

## Testing

### Unit Tests

```bash
zig build test-unit
```

### Integration Tests

```bash
zig build test-integration
```

### Performance Tests

```bash
zig build test-perf
```

### All Tests

```bash
zig build test-all
```

## FAQ

### Q: How to handle large numbers of connections?

A: Adjust `config.tables.max_sessions` to increase session capacity.

### Q: How to avoid memory leaks?

A: Ensure `engine.deinit()` is called to release resources. Use `std.testing.allocator` for testing.

### Q: How to support multi-threading?

A: Current version is single-threaded. Multi-threading support is planned for future versions.

### Q: How to integrate into existing projects?

A: Add zlink as a Zig dependency in `build.zig.zon`, then add the dependency in `build.zig`.

## Next Steps

- Read [API Documentation](03_api_en.md) for detailed interfaces
- Read [Architecture Documentation](02_architecture_en.md) for internal implementation
- Check test cases in `tests/` directory
- Check example code in `examples/` directory
