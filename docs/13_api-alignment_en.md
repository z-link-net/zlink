# zlink API Alignment Document

## 1. zlink Public Core APIs

### 1.1 Engine Core Interfaces

| Interface | Signature | Description | Caller |
|------|------|------|--------|
| `Engine.init` | `init(allocator, cfg) !Engine` | Initialize engine instance | zlstack runtime |
| `Engine.deinit` | `deinit()` | Release engine resources | zlstack runtime |
| `Engine.ingestBatch` | `ingestBatch(frames, now) void` | Batch receive network frames | zlstack worker |
| `Engine.advance` | `advance(now) !void` | Advance protocol state machine | zlstack worker |
| `Engine.flushTx` | `flushTx(out) usize` | Get pending TX frames | zlstack worker |
| `Engine.peekTx` | `peekTx() ?TxFrameMeta` | Peek next TX frame | zlstack worker |
| `Engine.pollEvents` | `pollEvents(out) usize` | Batch poll engine events | zlstack worker |
| `Engine.listen` | `listen(port) !ListenerHandle` | Listen on TCP port | zlstack ABI |
| `Engine.accept` | `accept(listener) !ConnHandle` | Accept TCP connection | zlstack ABI |
| `Engine.connect` | `connect(addr) !ConnHandle` | Initiate TCP connection | zlstack ABI |
| `Engine.send` | `send(conn, data) !usize` | Send data | zlstack ABI |
| `Engine.recvPacket` | `recvPacket(conn) !*PacketBuf` | Receive packet (zero-copy) | zlstack ABI |
| `Engine.recvBatch` | `recvBatch(conn, out) !usize` | Batch receive packets | zlstack ABI |
| `Engine.close` | `close(conn) !void` | Close connection | zlstack ABI |

### 1.2 Integration Interfaces with Backend

| Interface | Direction | Data Type | Description |
|------|------|----------|------|
| `ingestBatch` | Backend → Engine | `[]*PacketBuf` | Backend feeds batch received frames into engine |
| `flushTx` | Engine → Backend | `[]*PacketBuf` | Engine outputs batch pending TX frames to backend |
| `peekTx` | Engine → Backend | `?TxFrameMeta` | Backend queries if there are pending TX frames |

**TxFrameMeta Structure:**
```zig
pub const TxFrameMeta = struct {
    data: []const u8,
    // ...additional metadata fields
};
```

Note: `PacketBuf` is the core buffer type; see `mem/buffer.zig`.

### 1.3 Interaction Interfaces with Session Table

| Interface | Description |
|------|------|
| `SessionTable.lookup()` | Lookup session by 5-tuple |
| `SessionTable.insert()` | Insert new session |
| `SessionTable.remove()` | Remove session |
| `deliver.zig` | Deliver packet to connection RX queue |

## 2. zlink Internal Inter-Module Interfaces

### 2.1 Engine Internal Submodules

| Submodule | Responsibility | Methods Called by Engine |
|--------|------|---------------------|
| `engine_rx.zig` | RX path processing | `handleFrameRx()` |
| `engine_tx.zig` | TX path processing | `buildTxFrame()` |
| `engine_tcp.zig` | TCP protocol processing | `handleTcpRx()`, `handleTcpTx()` |
| `engine_time.zig` | Time management | `processTimers()` |
| `engine_icmp.zig` | ICMP processing | `handleIcmpRx()` |
| `engine_event.zig` | Event management | `enqueueEvent()` |
| `engine_session_api.zig` | Session APIs | `accept()`, `connect()` |

### 2.2 Protocol Layer Interfaces

| Module | Public Interfaces | Description |
|------|----------|------|
| `l2/ethernet.zig` | `parse()`, `write()` | Ethernet frame parsing/building |
| `l2/arp.zig` | `parse()`, `buildRequest()`, `buildReply()` | ARP protocol processing |
| `l3/ipv4.zig` | `parse()`, `write()` | IPv4 header parsing/building |
| `l3/ipv6.zig` | `parse()`, `write()` | IPv6 header parsing/building |
| `l3/iface.zig` | `Iface` struct | Network interface configuration |
| `l3/route.zig` | `RouteTable` | Routing table management |
| `l4/tcp/tcp.zig` | `parse()`, `write()` | TCP segment parsing/building |
| `l4/tcp/tcp_state.zig` | `TcpState` enum | TCP state machine definition |
| `l4/udp/udp.zig` | `parse()`, `write()` | UDP datagram parsing/building |

### 2.3 Memory and Session Management Interfaces

| Module | Public Interfaces | Description |
|------|----------|------|
| `mem/buffer.zig` | `PacketBuf`, `prepend()`, `append()` | Buffer management |
| `mem/pool.zig` | `Pool` | Buffer pool |
| `mem/spsc_ring.zig` | `SpscRing` | Single-producer single-consumer ring queue |
| `session/table.zig` | `SessionTable` | Session table |
| `session/tcp_table.zig` | `TcpTable` | TCP session table |
| `session/udp_table.zig` | `UdpTable` | UDP session table |
| `session/deliver.zig` | `deliver()` | Deliver packet to connection |
| `timer/timer.zig` | `Timer` | Timer management |

## 3. Data Type Alignment

### 3.1 Handle Types

| Type | Definition | Purpose |
|------|------|------|
| `ConnHandle` | `{ slot: u32, generation: u32 }` | Connection handle, exposed externally |
| `ListenerHandle` | `{ slot: u32, generation: u32 }` | Listener handle, exposed externally |

### 3.2 Event Types

| Event | Trigger Condition | Subsequent Action |
|------|----------|----------|
| `accept_ready` | Received SYN matching listener | Call `accept()` |
| `connected` | TCP 3-way handshake complete | Call `recv()`/`send()` |
| `recv_ready` | Received data packet | Call `recv()` |
| `send_ready` | TX send complete | Call `writeNextTx()` |
| `closed` | Received FIN or sent FIN | Connection handle invalidated |
| `reset` | Received RST | Connection handle invalidated |
| `err` | Protocol error | Check `err` field |

### 3.3 Error Codes

| Error Code | Meaning | Common Scenarios |
|--------|------|----------|
| `Invalid` | Invalid input | Invalid frame length, checksum error |
| `NoMem` | Out of memory | Buffer pool exhausted |
| `NotFound` | Not found | Session lookup failed |
| `AlreadyExists` | Already exists | Duplicate listener creation |
| `Timeout` | Timeout | Connection timeout |
| `Closed` | Closed | Operation on closed connection |
| `Reset` | Connection reset | Received RST |
| `NotSupported` | Not supported | Unsupported protocol |
| `ArpIncomplete` | ARP incomplete | Waiting for ARP response |
| `QueueFull` | Queue full | TX/RX queue full |
| `WouldBlock` | Would block | Non-blocking operation cannot complete |
