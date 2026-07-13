# zlink Architecture Documentation

> Documentation Status: stable  
> Branch: `main`  
> Audit Scope: `docs/02_architecture_en.md`, `src/core/engine.zig`, `src/core/config.zig`, `src/session/table.zig`  
> Last Audited: 2026-04-07T15:20:00Z

## 1. Overview

`zlink` is a lightweight protocol stack core library written in Zig with an event-driven architecture for L2-L4 protocol processing.

It is designed as a foundational component inside a larger user-space networking system. Its responsibilities are limited to:

- protocol parsing and construction
- state-machine advancement
- timer management
- retransmission and protocol-level optimization
- event dispatch
- pending TX frame management

`zlink` is **not**:

- a complete user-space netstack runtime
- a concrete I/O backend integration layer
- a language binding layer
- an application hosting platform

---

## 2. Positioning

### 2.1 Position in a Larger System

A complete system can be separated into independent layers:

1. **zlink**: protocol-processing core
2. **High-performance I/O backend**: AF_XDP / TUN/TAP / DPDK integration
3. **ABI / language bindings**: C ABI and multi-language adapters
4. **Runtime / platform layer**: threading model, scheduling, control plane

### 2.2 Goals

Current goals include:

- Ethernet / ARP handling
- IPv4 / IPv6 parsing and construction
- TCP / UDP sessions and state machines
- listener / connection abstractions
- timers and retransmission
- deterministic and testable protocol execution

### 2.3 Non-Goals

The current version explicitly does **not** provide:

- NIC driver or DMA logic
- AF_XDP / TAP / Raw Socket runtime wrappers
- a built-in event loop
- thread-safe concurrent calls into the same `Engine`
- full POSIX socket compatibility

---

## 3. Core Design Principles

### 3.1 Backend Agnostic

`zlink` does not depend on any concrete RX/TX backend. It only processes input frames, time advancement, protocol commands, events, and pending TX data.

### 3.2 Externally Driven

`Engine` does not start its own thread or event loop. The caller drives it by:

- calling `advance(now_ns)` to advance time
- calling `ingestBatch(...)` to inject batch received frames
- calling `pollEvent()` / `pollEvents(...)` to consume events
- calling `peekTx()` / `writeNextTx()` or consuming pending buffers directly

### 3.3 Stable Public Boundary

Public APIs are bounded by stable handles and configuration structures, rather than exposing internal storage details.

### 3.4 Testability First

Protocol logic must remain testable without a real NIC. The project therefore prioritizes:

- synthetic input frames
- deterministic time advancement
- test coverage for major protocol paths

### 3.5 Correctness Before Premature Abstraction

Current priorities are:

- correct boundaries
- correct state transitions
- explicit lifecycle and resource release
- documentation aligned with implementation

---

## 4. Main Modules

## 4.1 Core

### `src/core/engine.zig`

Main protocol engine, responsible for:

- coordinating RX / TX / time paths
- managing sessions and listeners
- maintaining the event queue
- maintaining pending TX frames and statistics

Key public entry points include:

- `initWithCc(...)`
- `advance(...)`
- `listen(...)` / `listen6(...)`
- `connect(...)` / `connect6(...)`
- `openUdp(...)` / `openUdp6(...)`
- `pollEvent()` / `pollEvents(...)`
- `peekTx()` / `writeNextTx()`

### `src/core/engine_rx.zig`

RX-path helper logic, responsible for:

- L2 / L3 dispatch
- placeholder matching for TCP / UDP / ICMPv6
- statistics and validation helpers

### `src/core/engine_tx.zig`

TX-path helper logic, responsible for:

- TCP / UDP / IPv4 / IPv6 / Ethernet header serialization
- checksum handling
- pending TX frame layout

### `src/core/engine_time.zig`

Time and timer-related logic, responsible for:

- timer polling
- deadline advancement
- timeout-to-event conversion

### `src/core/config.zig`

Defines configuration boundaries, including:

- `iface`
- `ipv6_addr`
- `memory`
- `tables`
- `timers`
- `tcp`

---

## 4.2 Session

### `src/session/table.zig`

The session table uses a multi-index structure. Core responsibilities:

- TCP / UDP session management
- listener management
- O(1)-class hash lookup
- generational handle validation

Main indexes include:

- `buckets`
- `listener_buckets`
- `socket_index`

### `src/session/types.zig`

Defines:

- `ConnHandle`
- `ListenerHandle`
- `Event`
- `Stats`
- other public session-related types

---

## 4.3 Protocol

### L2

- `src/l2/ethernet.zig`
- `src/l2/arp.zig`

### L3

- `src/l3/ipv4.zig`
- `src/l3/ipv6.zig`
- `src/l3/icmpv4.zig`
- `src/l3/icmpv6.zig`

### L4

- `src/l4/tcp/`
- `src/udp/`

Current capability notes:

- `ICMPv4` mainly covers basic Echo Request / Echo Reply handling
- `ICMPv6` should currently be treated as **partial support**
- `TCP` has basic connection, send, receive, retransmission, and congestion-control integration points
- `UDP` provides basic session and send/receive behavior

---

## 4.4 Memory

### `src/mem/buffer.zig`

Reference-counted buffers and packet-buffer base types.

### `src/mem/pool.zig`

Fixed-slab style buffer pool used to control memory boundaries and allocation cost.

---

## 5. Data Flow

### 5.1 RX Path

```text
Frame
  -> Ethernet parse
  -> IPv4 / IPv6 parse
  -> TCP / UDP / ICMP dispatch
  -> Session match
  -> State transition
  -> Event enqueue / RX delivery
```

### 5.2 TX Path

```text
App send / protocol response
  -> build TxFrameMeta
  -> serialize headers
  -> enqueue pending TX
  -> caller polls TX
```

### 5.3 Time Path

```text
advance(now_ns)
  -> timer poll
  -> retransmission / timeout handling
  -> event generation
```

---

## 6. Performance Characteristics

### 6.1 O(1) Lookup

The session table uses multi-layer hash indexes for efficient lookup.

### 6.2 Zero-Copy Direction

The project uses reference-counted buffers and chained packet buffers, leaving room for a more complete zero-copy TX / RX path.

### 6.3 Batch Event Polling

`pollEvents(...)` provides batched event retrieval to reduce high-frequency call overhead.

---

## 7. Current Implementation Boundaries

### 7.1 Concurrency Boundary

A single `Engine` is not currently safe for concurrent multi-threaded calls. The recommended model is one instance per thread / core.

### 7.2 Protocol Boundary

- IPv4 reassembly is integrated into the main RX path with basic fragment reassembly, overlap discard, and timeout GC
- ICMPv6 is partial support and should not be described as fully supported
- `writeNextTx()` is a compatibility serialization API better suited to tests and simple integrations
- TCP ACK / Delayed ACK and congestion-control interaction are still being refined

### 7.3 Documentation Boundary

This architecture document describes the current implementation and public boundaries. Future plans must not be documented as if already implemented.

---

## 8. Extension Directions

Recommended next directions include:

1. continuing automated validation of documentation examples and API descriptions
2. further responsibility-based splitting of `engine.zig`
3. an IPv4 reassembly strategy
4. a more stable abstraction for complex TX paths
5. fuller ICMPv6 / ACK behavior convergence