# zlink

> Audit Scope: `README_en`, `src/lib.zig`, `src/core/engine.zig`, `src/core/config.zig`  
> Last Audited: 2026-04-07T13:46:19Z

Lightweight protocol stack core library written in Zig.

## Overview

`zlink` is an event-driven protocol processing engine supporting L2-L4 layers. It is designed as a foundational component for user-space network architecture, with responsibilities limited to protocol processing, state machines, timers, and retransmission.

**Not**: a complete user-space netstack runtime, backend framework, or language binding layer.

## Features

- **Backend Agnostic** - No dependency on AF_XDP/TUN/TAP/DPDK
- **Externally Driven** - No built-in event loop, controlled by caller
- **O(1) Lookup** - Three-layer hash indexing for Session table
- **Zero Copy** - Reference counted buffers
- **Testable** - No real NIC required for testing

## Protocol Support

| Layer | Protocols                                    |
| ----- | -------------------------------------------- |
| L2    | Ethernet, ARP                                |
| L3    | IPv4, IPv6, ICMPv4, ICMPv6 (partial support) |
| L4    | TCP, UDP                                     |

## Quick Start

```bash
# Build
zig build

# Test
zig build test-all

# Run example
zig build run
```

## Usage Example

```zig
const std = @import("std");
const zlink = @import("zlink");

var engine = try zlink.Engine.initWithCc(
    allocator,
    zlink.defaultConfig(),
    zlink.noopCongestionControl(),
);
defer engine.deinit();

// Listen on TCP port
const listener = try engine.listen(8080);

// Advance time
try engine.advance(@intCast(std.time.nanoTimestamp()));

// Poll events
while (engine.pollEvent()) |event| {
    switch (event.typ) {
        .accept_ready => {
            const conn = try engine.accept(listener);
            _ = conn;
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
    // Compatibility serialization API: better suited for tests or simple integrations
    // Send buf[0..len]...
}
```

## Performance Benchmarks

| Operation               | Latency | Throughput |
| ----------------------- | ------- | ---------- |
| Ethernet parse          | 77 ns   | 13M ops/s  |
| IPv4 parse              | 246 ns  | 4M ops/s   |
| TCP round-trip          | 451 ns  | 2.2M ops/s |
| Session lookup (port)   | 1030 ns | -          |
| Session lookup (Socket) | 16 ns   | 62M ops/s  |

_Debug build, for reference only_

## Documentation

| Document                                           | Description                                                       |
| -------------------------------------------------- | ----------------------------------------------------------------- |
| [docs/INDEX.md](docs/INDEX.md)                     | **Unified documentation index** (22-chapter repo wiki + fix plan) |
| [docs/wiki/Home.md](docs/wiki/Home.md)             | Repo wiki home (source-verified facts, code map, troubleshooting) |
| [01-overview.md](docs/wiki/01-overview.md)         | Project overview and quick start                                  |
| [02-architecture.md](docs/wiki/02-architecture.md) | Architecture design                                               |
| [03-engine-api.md](docs/wiki/03-engine-api.md)     | Engine API reference                                              |
| [11-integration.md](docs/wiki/11-integration.md)   | External integration guide                                        |
| [06-tcp-stack.md](docs/wiki/06-tcp-stack.md)       | TCP state machine, handshake and retransmission                   |

## Project Structure

```
src/
├── lib.zig           # Public API exports
├── core/
│   ├── engine.zig    # Protocol engine
│   ├── engine_rx.zig # RX path helpers
│   ├── engine_tx.zig # TX path helpers
│   ├── config.zig    # Configuration
│   └── types.zig     # Core types
├── l2/
│   ├── ethernet.zig  # Ethernet
│   └── arp.zig       # ARP
├── l3/
│   ├── ipv4.zig      # IPv4
│   ├── ipv6.zig      # IPv6
│   ├── icmpv4.zig    # ICMPv4
│   └── icmpv6.zig    # ICMPv6
├── tcp/              # TCP implementation
├── udp/              # UDP implementation
├── session/          # Session management
├── mem/              # Memory pool
└── timer/            # Timer wheel
```

## Current Limits

- IPv4 reassembly is not implemented yet; fragmented IPv4 packets are dropped and return `NotSupported`.
- ICMPv4 currently supports basic Echo Request / Echo Reply handling; ICMPv6 is better described as partial support at this stage.
- `writeNextTx()` is a compatibility serialization API suited to tests and simple integrations; advanced TX paths should prefer consuming the engine's pending buffers directly.
- TCP ACK behavior is still being refined; Delayed ACK and congestion-control interaction are not fully finalized yet.

## API Stability

| Category     | Description                                                   |
| ------------ | ------------------------------------------------------------- |
| `[FROZEN]`   | Frozen, no changes: Engine, Event, ConnHandle, ListenerHandle |
| `[STABLE]`   | Stable: Config, protocol modules                              |
| `[INTERNAL]` | Internal use, may change anytime                              |

## Limitations

- Single-threaded
- TCP has no congestion control
- TCP has no data retransmission

## License

Apache License 2.0
