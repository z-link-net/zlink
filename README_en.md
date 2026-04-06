# zlink

Lightweight protocol stack core library written in Zig.

## Overview

`zlink` is an event-driven protocol processing engine supporting L2-L4 layers. Designed as a foundational component for user-space network architecture, its responsibilities are limited to protocol processing, state machines, timers, and retransmission.

**Not**: a complete user-space netstack runtime, backend framework, or language binding layer.

## Features

- **Backend Agnostic** - No dependency on AF_XDP/TUN/TAP/DPDK
- **Externally Driven** - No built-in event loop, controlled by caller
- **O(1) Lookup** - Three-layer hash indexing for Session table
- **Zero Copy** - Reference counted buffers
- **Testable** - No real NIC required for testing

## Protocol Support

| Layer | Protocols |
|-------|-----------|
| L2 | Ethernet, ARP |
| L3 | IPv4, IPv6, ICMPv6 |
| L4 | TCP, UDP |

## Quick Start

```bash
# Build
zig build

# Test
zig build test-all

# Run example
zig build run-example
```

## Usage Example

```zig
const zlink = @import("zlink");

var engine = try zlink.Engine.init(allocator, zlink.defaultConfig());
defer engine.deinit();

// Listen on TCP port
const listener = try engine.listen(8080);

// Advance time
engine.advance(std.time.nanoTimestamp());

// Poll events
while (engine.pollEvent()) |event| {
    switch (event.typ) {
        .accept_ready => {
            const conn = try engine.accept(listener);
            // Handle connection...
        },
        .recv_ready => {
            // Read data...
        },
        else => {},
    }
}

// Get pending TX frame
if (engine.peekTx()) |_| {
    var buf: [1518]u8 = undefined;
    const len = try engine.writeNextTx(&buf);
    // Send buf[0..len]...
}
```

## Performance Benchmarks

| Operation | Latency | Throughput |
|-----------|---------|------------|
| Ethernet parse | 77 ns | 13M ops/s |
| IPv4 parse | 246 ns | 4M ops/s |
| TCP round-trip | 451 ns | 2.2M ops/s |
| Session lookup (port) | 1030 ns | - |
| Session lookup (Socket) | 16 ns | 62M ops/s |

*Debug build, for reference only*

## Documentation

| Document | Description |
|----------|-------------|
| [01_guide.md](docs/01_guide.md) | User guide |
| [02_architecture.md](docs/02_architecture.md) | Architecture design |
| [03_api.md](docs/03_api.md) | API reference |
| [08_state-machines.md](docs/08_state-machines.md) | State machines |

## Project Structure

```
src/
├── lib.zig           # Public API exports
├── core/
│   ├── engine.zig    # Protocol engine
│   ├── config.zig    # Configuration
│   └── types.zig     # Core types
├── l2/
│   ├── ethernet.zig  # Ethernet
│   └── arp.zig       # ARP
├── l3/
│   ├── ipv4.zig      # IPv4
│   ├── ipv6.zig      # IPv6
│   └── icmpv6.zig    # ICMPv6
├── l4/
│   ├── tcp/          # TCP implementation
│   └── udp/          # UDP implementation
├── session/          # Session management
├── mem/              # Memory pool
└── timer/            # Timer wheel
```

## API Stability

| Category | Description |
|----------|-------------|
| `[FROZEN]` | Frozen, no changes: Engine, Event, ConnHandle, ListenerHandle |
| `[STABLE]` | Stable: Config, protocol modules |
| `[INTERNAL]` | Internal use, may change anytime |

## Limitations

- Single-threaded
- TCP has no congestion control
- TCP has no data retransmission

## License

Apache License 2.0
