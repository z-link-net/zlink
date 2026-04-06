# zlink Architecture Documentation

> **License**: Apache License 2.0

## 1. Overview

`zlink` is a lightweight protocol stack core library written in Zig, using an event-driven architecture, supporting L2-L4 layer protocol processing.

It is designed as the first-stage foundational project in a larger user-space networking architecture. Its responsibility is limited to protocol processing, state machines, timers, retransmission, and protocol-level optimization.

`zlink` is **not** a complete user-space netstack runtime, backend framework, language binding layer, or application platform.

---

## 2. Project Positioning

### 2.1 Position in the Larger Architecture

The full system is planned in separate stages/projects:

1. **zlink** - Lightweight protocol stack core library, focus on protocol processing and optimization
2. **User-space high-performance netstack** - Separate Zig project, focus on AF_XDP integration, worker model
3. **C ABI and multi-language bindings** - Separate project, focus on stable external ABI
4. **Runtime / platform layer** - Separate project, focus on application hosting and control plane

### 2.2 Goals

`zlink` is responsible for:

- Ethernet frame parsing/building
- ARP processing and neighbor cache
- IPv4/IPv6 parsing/building
- TCP/UDP state machine
- TCP retransmission and timers
- Listener / connection abstraction
- Protocol events
- Logical pending-TX model
- Protocol-focused performance optimization
- Deterministic and testable protocol execution

### 2.3 Non-Goals

`zlink` must **not** include:

- AF_XDP / TUN/TAP / DPDK integration
- NIC driver or DMA logic
- Worker loop / CPU affinity
- C ABI / FFI / language binding code
- Full POSIX socket compatibility
- OS event loop integration (epoll/eventfd etc.)

---

## 3. Core Design Principles

### 3.1 Backend Agnostic
`zlink` must not depend on any concrete packet I/O backend. It only understands input frames, time progression, protocol commands, pending logical transmissions, and protocol events.

### 3.2 Externally Driven
`zlink` must not run its own thread or event loop. It is driven externally by: incoming frames, time advancement, application commands, output polling.

### 3.3 Per-Instance Engine
A single `Engine` represents a logical protocol stack instance. Future upper layers may run multiple instances (one per core).

### 3.4 Stable Public Boundary
Public APIs must expose stable handles and public types, not internal implementation details.

External code should interact through:
- `Engine` / `Config` / `PacketView`
- `ConnHandle` / `ListenerHandle`
- `Event` / `TxFrameMeta`

### 3.5 Testability First
Must be testable without real NIC hardware, supporting synthetic frames, replayed traces, deterministic time progression.

### 3.6 Correctness Before Deep Optimization
First version prioritizes: correct boundaries, correct state transitions, correct timer model, clear ownership, stable modularity.

---

## 4. Architecture Diagram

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

## 5. Module Organization

### 5.1 Core Layer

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

### 5.2 Session Layer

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

### 5.3 Protocol Layer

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

### 5.4 Memory Layer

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

### 5.5 Timer Layer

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

## 6. Data Flow

### 6.1 Receive Path (RX)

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

### 6.2 Transmit Path (TX)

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

### 6.3 Time Path

```
┌─────────┐    ┌─────────┐    ┌─────────┐    ┌─────────┐
│ advance │───▶│  Timer  │───▶│  Poll   │───▶│  Event  │
│ (now_ns)│    │  Poll   │    │ Events  │    │  Queue  │
└─────────┘    └─────────┘    └─────────┘    └─────────┘
```

## 7. Performance Characteristics

### 7.1 O(1) Lookup

Session table uses three-layer hash indexes:
1. `buckets`: 5-tuple hash (proto, local_ip, local_port, remote_ip, remote_port)
2. `listener_buckets`: 3-tuple hash (proto, local_ip, local_port)
3. `socket_index`: Socket ID hash

### 7.2 Zero Copy

Buffer supports reference counting, avoiding data copies:
- Pass by reference instead of value
- Automatic release of unreferenced buffers

### 7.3 Batch Processing

Supports batch event processing:
- `pollEvents()`: Batch event retrieval
- Reduced function call overhead

## 8. Extension Points

### 8.1 Network Interface

Currently supported:
- Raw frame input (`ingestFrame`)
- Frame output (`writeNextTx`)

Planned support:
- AF_XDP driver
- TAP/TUN interface
- Raw Socket

### 8.2 Protocol Extension

Protocol layer uses modular design, easy to extend:
- New L3 protocol: Implement `parse()` and `write()`
- New L4 protocol: Implement `parse()` and `write()`
- Register with Engine

## 9. Limitations and Improvements

### 9.1 Current Limitations

1. **Single-threaded**: Current implementation is single-threaded
2. **No congestion control**: TCP has no congestion control algorithm
3. **No retransmission**: TCP has no data retransmission mechanism
4. **No flow control**: TCP has no flow control

### 9.2 Planned Improvements

1. **Multi-core extension**: RSS/RPS support
2. **Congestion control**: BBR/CUBIC algorithms
3. **Retransmission**: Fast retransmit/timeout retransmit
4. **Flow control**: Sliding window implementation
