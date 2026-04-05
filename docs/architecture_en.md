# zlink Architecture Documentation

> **License**: Apache License 2.0

## Overview

zlink is a lightweight network protocol stack using an event-driven architecture, supporting L2-L4 layer protocol processing. This document describes the system architecture, module organization, and data flow.

## Architecture Diagram

```
┌─────────────────────────────────────────────────────────────────┐
│                         Application Layer                        │
│  ┌─────────────────────────────────────────────────────────────┐│
│  │                         Engine API                           ││
│  │  openUdp | listen | connect | sendTo | pollEvent | advance  ││
│  └─────────────────────────────────────────────────────────────┘│
└─────────────────────────────────────────────────────────────────┘
                                  │
                                  ▼
┌─────────────────────────────────────────────────────────────────┐
│                          Core Layer                              │
│  ┌────────────┐  ┌────────────┐  ┌────────────┐  ┌────────────┐│
│  │   Engine   │  │   Config   │  │   Timer    │  │   Event    ││
│  │            │  │            │  │            │  │            ││
│  │ - RX Path  │  │ - Iface    │  │ - Schedule │  │ - Types    ││
│  │ - TX Path  │  │ - Memory   │  │ - Poll     │  │ - Queue    ││
│  │ - Time     │  │ - Tables   │  │ - Deadline │  │            ││
│  └────────────┘  └────────────┘  └────────────┘  └────────────┘│
└─────────────────────────────────────────────────────────────────┘
                                  │
                                  ▼
┌─────────────────────────────────────────────────────────────────┐
│                        Session Layer                             │
│  ┌─────────────────────────────────────────────────────────────┐│
│  │                      Session Table                           ││
│  │  ┌─────────────┐  ┌─────────────┐  ┌─────────────┐         ││
│  │  │   Session   │  │   Session   │  │   Session   │  ...    ││
│  │  │  (UDP/TCP)  │  │  (UDP/TCP)  │  │  (UDP/TCP)  │         ││
│  │  └─────────────┘  └─────────────┘  └─────────────┘         ││
│  │                                                              ││
│  │  - O(1) Hash Lookup (buckets, listener_buckets, socket_index)│
│  │  - Connection State Management                               ││
│  │  - TCP State Machine                                         ││
│  └─────────────────────────────────────────────────────────────┘│
└─────────────────────────────────────────────────────────────────┘
                                  │
                                  ▼
┌─────────────────────────────────────────────────────────────────┐
│                        Protocol Layer                            │
│  ┌────────────┐  ┌────────────┐  ┌────────────┐  ┌────────────┐│
│  │    L4      │  │    L3      │  │    L2      │  │   Timer    ││
│  │            │  │            │  │            │  │            ││
│  │ - TCP      │  │ - IPv4     │  │ - Ethernet │  │ - Timer    ││
│  │ - UDP      │  │ - IPv6     │  │ - ARP      │  │ - Event    ││
│  │ - QUIC     │  │ - ICMPv6   │  │            │  │            ││
│  └────────────┘  └────────────┘  └────────────┘  └────────────┘│
└─────────────────────────────────────────────────────────────────┘
                                  │
                                  ▼
┌─────────────────────────────────────────────────────────────────┐
│                        Memory Layer                              │
│  ┌─────────────────────────────────────────────────────────────┐│
│  │                      Buffer & Pool                           ││
│  │  - Reference Counted Buffer                                  ││
│  │  - Memory Pool                                               ││
│  │  - Zero-Copy Support                                         ││
│  └─────────────────────────────────────────────────────────────┘│
└─────────────────────────────────────────────────────────────────┘
                                  │
                                  ▼
┌─────────────────────────────────────────────────────────────────┐
│                      Network Interface                           │
│  ┌─────────────────────────────────────────────────────────────┐│
│  │                       Netif                                  ││
│  │  - AF_XDP Driver (Future)                                    ││
│  │  - Raw Socket (Development)                                  ││
│  │  - TAP/TUN (Testing)                                         ││
│  └─────────────────────────────────────────────────────────────┘│
└─────────────────────────────────────────────────────────────────┘
```

## Module Organization

### 1. Core Layer

#### Engine (`src/core/engine.zig`)

Main protocol engine coordinating all subsystems.

**Responsibilities**:
- Manage Session table
- Coordinate RX/TX/Time paths
- Event queue management
- Statistics collection

**Key Methods**:
- `init()`: Initialize engine
- `deinit()`: Release resources
- `advance()`: Advance protocol time
- `pollEvent()`: Poll events
- `ingestFrame()`: Receive network frame

#### Engine RX (`src/core/engine_rx.zig`)

Receive path processing.

**Responsibilities**:
- Ethernet frame parsing
- IPv4/IPv6 header parsing
- TCP/UDP port matching
- Event generation

**Processing Flow**:
```
Frame → Ethernet → IPv4/IPv6 → TCP/UDP → Session Match → Event
```

#### Engine TX (`src/core/engine_tx.zig`)

Transmit path processing.

**Responsibilities**:
- TCP/UDP header construction
- IPv4/IPv6 header construction
- Ethernet frame encapsulation
- Checksum calculation

**Processing Flow**:
```
TxMeta → TCP/UDP Header → IPv4/IPv6 Header → Ethernet Frame
```

#### Engine Time (`src/core/engine_time.zig`)

Time management.

**Responsibilities**:
- Timer polling
- Event conversion
- Deadline calculation

### 2. Session Layer

#### Session Table (`src/session/table.zig`)

Session table management.

**Responsibilities**:
- Session creation/destruction
- O(1) hash lookup
- Connection state management
- Ephemeral port allocation

**Data Structure**:
```zig
SessionTable {
    sessions: [MAX_SESSIONS]Session,
    buckets: [TABLE_SIZE]?u32,        // 5-tuple hash
    listener_buckets: [TABLE_SIZE]?u32, // 3-tuple hash
    socket_index: [TABLE_SIZE]?u32,   // Socket ID hash
}
```

**Lookup Complexity**:
- `getBySocket()`: O(1)
- `findUdpByLocalPort()`: O(1)
- `findTcpConnByLocalPort()`: O(1)

#### Session Types (`src/session/types.zig`)

Session type definitions.

**Session Structure**:
```zig
Session {
    key: PcbKey,              // 5-tuple
    socket_id: SocketId,
    pcb_id: PcbId,
    conn_generation: HandleGeneration,
    state: SessionState,
    tcp_state: TcpState,
    addr_family: AddressFamily,
    in_use: bool,
}
```

### 3. Protocol Layer

#### L2: Ethernet (`src/l2/ethernet.zig`)

Ethernet frame processing.

**Responsibilities**:
- Frame parsing
- Frame construction
- MAC address handling

#### L2: ARP (`src/l2/arp.zig`)

ARP protocol processing.

**Responsibilities**:
- ARP request/response handling
- MAC address caching

#### L3: IPv4 (`src/l3/ipv4.zig`)

IPv4 protocol processing.

**Responsibilities**:
- Header parsing
- Header construction
- Checksum validation

#### L3: IPv6 (`src/l3/ipv6.zig`)

IPv6 protocol processing.

**Responsibilities**:
- Header parsing
- Header construction
- Extension header handling

#### L3: ICMPv6 (`src/l3/icmpv6.zig`)

ICMPv6 protocol processing.

**Responsibilities**:
- Neighbor discovery
- Echo request/response
- Error message handling

#### L4: TCP (`src/tcp/`)

TCP protocol implementation.

**Modules**:
- `tcp.zig`: Header parsing/construction
- `tcp_state.zig`: State machine

**Header Structure** (20 byte basic header):
```
+------+------+------+------+
| Source Port   | Dest Port  |  0-3
+------+------+------+------+
| Sequence Number           |  4-7
+------+------+------+------+
| Acknowledgment Number     |  8-11
+------+------+------+------+
| Data |Reserved|U|A|P|R|S|F|  12-15
|Offset|      |R|C|S|S|Y|I|
|      |      |G|K|H|T|N|N|
+------+------+------+------+
| Window        | Checksum   |  16-19
+------+------+------+------+
| Urgent Pointer            |  20-23
+------+------+------+------+
```

**Flags**:
| Flag | Value | Description |
|------|-------|-------------|
| FIN | 0x01 | Finish connection |
| SYN | 0x02 | Synchronize sequence numbers |
| RST | 0x04 | Reset connection |
| PSH | 0x08 | Push data |
| ACK | 0x10 | Acknowledgment number valid |
| URG | 0x20 | Urgent pointer valid |

**State Machine**:
```
CLOSED → LISTEN → SYN_RECEIVED → ESTABLISHED → FIN_WAIT_1
    │                                            ↓
    └─────────────────────────────────→ TIME_WAIT ← FIN_WAIT_2
```

**State Transitions**:
| Current State | Event | Action | Next State |
|---------------|-------|--------|------------|
| CLOSED | listen | Wait for connection | LISTEN |
| CLOSED | connect | Send SYN | SYN_SENT |
| LISTEN | recv SYN | Send SYN+ACK | SYN_RECEIVED |
| SYN_SENT | recv SYN+ACK | Send ACK | ESTABLISHED |
| SYN_RECEIVED | recv ACK | None | ESTABLISHED |
| ESTABLISHED | close | Send FIN | FIN_WAIT_1 |
| ESTABLISHED | recv FIN | Send ACK | CLOSE_WAIT |
| FIN_WAIT_1 | recv ACK | None | FIN_WAIT_2 |
| FIN_WAIT_2 | recv FIN | Send ACK | TIME_WAIT |
| CLOSE_WAIT | close | Send FIN | LAST_ACK |
| LAST_ACK | recv ACK | None | CLOSED |
| TIME_WAIT | 2MSL timeout | None | CLOSED |

**Key Functions**:
- `parse()`: Parse TCP header
- `writeHeader()`: Build TCP header
- `calcChecksum()`: Calculate checksum
- `handleListen()`: Handle listening state
- `handleSynSent()`: Handle SYN_SENT state
- `handleEstablished()`: Handle established state

#### L4: UDP (`src/udp/udp.zig`)

UDP protocol implementation.

**Header Structure** (8 bytes):
```
+------+------+------+------+
| Source Port   | Dest Port  |  0-3
+------+------+------+------+
| Length        | Checksum   |  4-7
+------+------+------+------+
```

**Features**:
- Connectionless datagram service
- IPv4 and IPv6 support
- Optional checksum

**Key Functions**:
- `parse()`: Parse UDP header
- `writeHeader()`: Build UDP header
- `calcChecksum()`: Calculate checksum

**Data Flow**:
```
Receive: Frame → IPv4/IPv6 → UDP Parse → Session Match → Event
Send: TxMeta → UDP Build → IPv4/IPv6 → Ethernet Frame
```

### 4. Memory Layer

#### Buffer (`src/mem/buffer.zig`)

Reference counted buffer.

**Features**:
- Reference counting
- Zero-copy support
- Automatic release

#### Pool (`src/mem/pool.zig`)

Memory pool management.

**Features**:
- Pre-allocated memory
- Fast allocation/release
- Reduced memory fragmentation

### 5. Timer Layer

#### Timer (`src/timer/timer.zig`)

Timer implementation.

**Features**:
- Min-heap scheduling
- O(log n) insertion
- O(1) get minimum

**Event Types**:
```zig
Event {
    tcp_retransmit: PcbId,
    tcp_close_timeout: PcbId,
    custom: u64,
}
```

## Data Flow

### Receive Path (RX)

```
┌─────────┐    ┌─────────┐    ┌─────────┐    ┌─────────┐
│  Frame  │───▶│ Ethernet│───▶│   L3    │───▶│   L4    │
└─────────┘    │  Parse  │    │  Parse  │    │  Parse  │
               └─────────┘    └─────────┘    └─────────┘
                                                  │
                                                  ▼
               ┌─────────┐    ┌─────────┐    ┌─────────┐
               │  Event  │◀───│ Session │◀───│  Match  │
               │  Queue  │    │  Table  │    │         │
               └─────────┘    └─────────┘    └─────────┘
```

### Transmit Path (TX)

```
┌─────────┐    ┌─────────┐    ┌─────────┐    ┌─────────┐
│ TxMeta  │───▶│   L4    │───▶│   L3    │───▶│ Ethernet│
│         │    │  Build  │    │  Build  │    │  Build  │
└─────────┘    └─────────┘    └─────────┘    └─────────┘
                                                  │
                                                  ▼
               ┌─────────┐    ┌─────────┐    ┌─────────┐
               │  Frame  │◀───│  Buffer │◀───│  Copy   │
               │  Output │    │  Pool   │    │  Data   │
               └─────────┘    └─────────┘    └─────────┘
```

### Time Path

```
┌─────────┐    ┌─────────┐    ┌─────────┐    ┌─────────┐
│ advance │───▶│  Timer  │───▶│  Poll   │───▶│  Event  │
│ (now_ns)│    │  Poll   │    │ Events  │    │  Queue  │
└─────────┘    └─────────┘    └─────────┘    └─────────┘
```

## Performance Characteristics

### O(1) Lookup

Session table uses three-layer hash indexes:
1. `buckets`: 5-tuple hash (proto, local_ip, local_port, remote_ip, remote_port)
2. `listener_buckets`: 3-tuple hash (proto, local_ip, local_port)
3. `socket_index`: Socket ID hash

### Zero Copy

Buffer supports reference counting, avoiding data copies:
- Pass by reference instead of value
- Automatic release of unreferenced buffers

### Batch Processing

Supports batch event processing:
- `pollEvents()`: Batch event retrieval
- Reduced function call overhead

## Extension Points

### Network Interface

Currently supported:
- Raw frame input (`ingestFrame`)
- Frame output (`writeNextTx`)

Planned support:
- AF_XDP driver
- TAP/TUN interface
- Raw Socket

### Protocol Extension

Protocol layer uses modular design, easy to extend:
- New L3 protocol: Implement `parse()` and `write()`
- New L4 protocol: Implement `parse()` and `write()`
- Register with Engine

## Limitations

### Current Limitations

1. **Single-threaded**: Current implementation is single-threaded
2. **No congestion control**: TCP has no congestion control algorithm
3. **No retransmission**: TCP has no data retransmission mechanism
4. **No flow control**: TCP has no flow control

### Planned Improvements

1. **Multi-core extension**: RSS/RPS support
2. **Congestion control**: BBR/CUBIC algorithms
3. **Retransmission**: Fast retransmit/timeout retransmit
4. **Flow control**: Sliding window implementation
