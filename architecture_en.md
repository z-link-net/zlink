# zlink Architecture

> **License**: Apache License 2.0

## 1. Overview

`zlink` is a lightweight protocol stack core library written in Zig.

It is designed as the first-stage foundational project in a larger user-space networking architecture. Its responsibility is limited to protocol processing, state machines, timers, retransmission, and protocol-level optimization.

`zlink` is **not** a complete user-space netstack runtime, backend framework, language binding layer, or application platform.

---

## 2. Position in the Larger Architecture

The full system is planned in separate stages/projects:

1. **zlink**  
   Lightweight protocol stack core library  
   Focus: protocol processing and optimization

2. **User-space high-performance netstack**  
   Separate Zig project  
   Focus: AF_XDP / future custom backend integration, worker model, queue model, flow sharding, runtime execution

3. **C ABI and multi-language bindings**  
   Separate project  
   Focus: stable external ABI and language integrations

4. **Runtime / platform layer**  
   Separate project  
   Focus: application hosting, platform orchestration, control plane

`zlink` should remain clean and reusable across these later stages.

---

## 3. Goals

`zlink` is responsible for:

- Ethernet frame parsing/building
- ARP processing and neighbor cache
- IPv4 parsing/building
- TCP state machine
- TCP retransmission and timers
- listener / connection abstraction
- protocol events
- logical pending-TX model
- protocol-focused performance optimization
- deterministic and testable protocol execution
- embeddable design for future user-space netstack integration

---

## 4. Non-Goals

`zlink` must **not** include:

- AF_XDP integration
- TUN/TAP integration
- DPDK/netmap/raw-socket integration
- NIC driver or DMA logic
- UMEM / XSK / ring descriptors
- worker loop / CPU affinity / threading runtime
- daemonization
- platform orchestration
- C ABI / FFI / language binding code
- full POSIX socket compatibility
- OS event loop integration (epoll/eventfd/etc.)

These belong to later projects.

---

## 5. Core Design Principles

### 5.1 Backend Agnostic
`zlink` must not depend on any concrete packet I/O backend.

It should not know:
- AF_XDP descriptors
- UMEM frame layout
- backend queues
- kernel or driver internals

It only understands:
- input frames
- time progression
- protocol commands
- pending logical transmissions
- protocol events

### 5.2 Externally Driven
`zlink` must not run its own thread or event loop.

It is driven externally by:
- incoming frames
- time advancement
- application commands
- output polling

### 5.3 Per-Instance Engine
A single `Engine` represents a logical protocol stack instance.

Future upper layers may run multiple `Engine` instances, for example one per core / one per worker.

### 5.4 Stable Public Boundary
Public APIs must expose stable handles and public types, not internal implementation details.

External code should interact through:
- `Engine`
- `Config`
- `PacketView`
- `ConnHandle`
- `ListenerHandle`
- `Event`
- `TxFrameMeta`

External code must not access:
- internal PCB layouts
- internal linked lists
- timer nodes
- ARP cache internals

### 5.5 Testability First
`zlink` must be testable without real NIC hardware or a concrete backend.

It should be possible to test with:
- synthetic frames
- replayed packet traces
- deterministic time progression
- unit tests for protocol transitions

### 5.6 Correctness Before Deep Optimization
The first version should prioritize:
- correct boundaries
- correct state transitions
- correct timer model
- clear ownership
- stable modularity

Optimization should be prepared structurally, but not over-specialized prematurely.

---

## 6. Protocol Scope

### 6.1 Included in First Version
- Ethernet
- ARP
- IPv4
- TCP

### 6.2 Recommended Early Addition
- ICMP Echo Reply

ICMP echo handling is very useful for connectivity testing before TCP is fully mature.

### 6.3 Deferred
- UDP
- IPv6
- IP fragmentation / reassembly
- TCP SACK
- TCP timestamps
- window scaling
- keepalive
- advanced persist behavior
- advanced congestion control
- zero-copy APIs
- GSO/TSO related features

---

## 7. High-Level Runtime Model

`zlink` uses an **Engine-driven protocol model**.

External code drives it via:
- network input
- time input
- application commands

And retrieves from it:
- pending TX frames
- protocol events
- next deadline

---

## 8. Core Objects

### 8.1 Engine
The main protocol stack instance.

Responsibilities:
- local protocol configuration
- listener table
- connection table
- ARP cache
- timer management
- pending TX queue
- event queue

### 8.2 Config
Static and semi-static configuration for an engine.

Examples:
- local MAC
- local IPv4
- netmask
- default gateway
- MTU
- MSS
- table capacities
- timer defaults

### 8.3 PacketView
A borrowed view of one incoming Ethernet frame.

The engine may parse it during the call, but must not retain its memory after the call returns.

### 8.4 ConnHandle
Stable external handle for a TCP connection.

### 8.5 ListenerHandle
Stable external handle for a listening socket abstraction.

### 8.6 Event
A protocol / connection event exported by the engine.

### 8.7 TxFrameMeta
Metadata describing the next pending TX frame.

### 8.8 Deadline
Represents the next time the engine must be advanced.

---

## 9. Input / Output Model

### 9.1 Inputs

#### Network Input
An external caller passes one received Ethernet frame into the engine.

Example conceptual API:
- `ingestFrame(frame)`

#### Time Input
An external caller advances logical time.

Example conceptual API:
- `advance(now_ns)`
- `nextDeadline()`

#### Application Command Input
External caller submits protocol commands.

Examples:
- `listen()`
- `accept()`
- `connect()`
- `send()`
- `recv()`
- `close()`
- `abort()`

---

### 9.2 Outputs

#### Pending TX Frame
A logical frame ready to be serialized and sent by the upper layer.

#### Protocol Event
A state/event notification emitted by the engine.

Examples:
- `accept_ready`
- `connected`
- `recv_ready`
- `send_ready`
- `closed`
- `reset`
- `error`

#### Next Deadline
The next time the engine requires advancement for timers.

---

## 10. Ownership Rules

### 10.1 RX Frame Ownership
Incoming frame memory is borrowed from the caller.

`zlink`:
- may read during `ingestFrame()`
- must not retain slices/pointers after return

Caller:
- owns RX memory
- may recycle or reuse it after the call returns

### 10.2 TX Frame Ownership
`zlink` does not allocate or own backend-specific transmit buffers.

Instead:
- `zlink` holds logical pending TX items
- caller provides output memory
- `zlink` serializes the next frame into caller-provided memory

Conceptual model:
- `peekTx()`
- `writeNextTx(out_buffer)`

### 10.3 send() Ownership
The first version uses **copy-in semantics**.

Caller:
- provides application payload

`zlink`:
- copies required payload into internal send/segment storage
- may retain it for retransmission and TCP bookkeeping

### 10.4 recv() Ownership
The engine manages internal receive-side buffering.

Caller retrieves readable data explicitly through API.

The first version should keep this simple and internal to `zlink`.

---

## 11. Timer Model

`zlink` uses a **deadline-based timer model**, not a global fast/slow tick scanning model.

Public conceptual API:
- `nextDeadline() -> ?u64`
- `advance(now_ns)`

Internal timers may include:
- delayed ACK
- retransmission timeout
- persist timer (may be deferred initially)
- FIN_WAIT_2 expiration
- TIME_WAIT expiration
- keepalive (reserved for later)

A min-heap or similarly clear internal structure is preferred for the first version.

---

## 12. ARP / Neighbor Model

Since the future user-space netstack will start directly with AF_XDP rather than TUN, `zlink` must include basic L2 neighbor logic.

### Included Responsibilities
- parse ARP requests
- generate ARP replies
- send ARP requests
- maintain ARP cache
- queue pending IPv4 transmissions on ARP miss
- flush pending transmissions when neighbor resolution succeeds

### Simplified Routing Model for First Version
- same-subnet destinations are directly reachable
- other destinations use default gateway
- no system routing table integration
- no kernel neighbor table synchronization

---

## 13. Event Model

The event system should be simple and extensible.

### Candidate Event Types
- `accept_ready`
- `connected`
- `recv_ready`
- `send_ready`
- `closed`
- `reset`
- `error`

Events should refer to connections/listeners using handles, not raw pointers.

---

## 14. Handle Model

Handles must be stable and stale-safe.

A handle should include:
- slot or object id
- generation counter
- reserved bits / extension field

Goals:
- prevent stale handle reuse
- avoid exposing object pointers
- prepare for future sharding or multi-instance mapping

---

## 15. TX Output Model

The first version should avoid backend-specific TX ownership models.

Recommended pattern:
1. caller asks whether TX is pending
2. caller obtains required frame size
3. caller provides output buffer
4. engine serializes next pending Ethernet frame into that buffer

Conceptual APIs:
- `peekTx()`
- `writeNextTx(out)`

This keeps `zlink` backend-agnostic and easy to integrate.

---

## 16. Suggested Module Layout

```text
src/
  root.zig

  core/
    config.zig
    engine.zig
    handles.zig
    event.zig
    deadline.zig
    stats.zig

  packet/
    eth.zig
    arp.zig
    ipv4.zig
    tcp.zig
    icmp.zig
    checksum.zig

  link/
    arp_cache.zig
    neighbor.zig

  transport/
    tcp/
      state.zig
      pcb.zig
      listener.zig
      input.zig
      output.zig
      timer.zig
      retransmit.zig
      sendq.zig
      recvq.zig

  mem/
    buf.zig
    pool.zig

  test/
    smoke.zig
    packet_tests.zig
    engine_tests.zig