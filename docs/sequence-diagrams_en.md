# Sequence Diagrams

> **License**: Apache License 2.0

This document describes sequence diagrams for key processes in the zlink protocol stack.

## TCP Three-Way Handshake

### Normal Connection Establishment

```
Client                            Server
     |                                  |
     |  ---------- SYN -------------->  |  [SYN_SENT]
     |         seq=100                  |
     |                                  |  [SYN_RECEIVED]
     |  <-------- SYN+ACK ------------- |
     |         seq=200, ack=101         |
     |                                  |
     |  ---------- ACK -------------->  |  [ESTABLISHED]
     |         seq=101, ack=201         |
     |                                  |
     |        [ESTABLISHED]             |
```

### Code Example

```zig
// Server listening
const listener = try engine.listenTcp(8080);

// Wait for connection request
const ev = engine.pollEvent();
if (ev != null and ev.?.typ == .accept_ready) {
    const conn = try engine.acceptTcp(listener);
    // Connection established
}

// Client connection
const conn = try engine.connectTcp(server_ip, 8080);
// Wait for connection establishment
while (true) {
    const ev = engine.pollEvent();
    if (ev != null and ev.?.typ == .connected) {
        break;
    }
    try engine.advance(now_ns);
}
```

### State Transitions

| State | Trigger Event | Next State |
|-------|---------------|------------|
| CLOSED | Active open | SYN_SENT |
| CLOSED | Passive open (listen) | LISTEN |
| LISTEN | Receive SYN | SYN_RECEIVED |
| SYN_SENT | Receive SYN+ACK | ESTABLISHED |
| SYN_RECEIVED | Receive ACK | ESTABLISHED |

## TCP Four-Way Close

### Normal Connection Close

```
Active Closer                   Passive Closer
     |                                  |
     |  ---------- FIN -------------->  |  [FIN_WAIT_1]
     |         seq=500                  |
     |                                  |  [CLOSE_WAIT]
     |  <-------- ACK ----------------- |
     |         seq=600, ack=501         |
     |                                  |
     |  [FIN_WAIT_2]                    |
     |                                  |
     |  <-------- FIN ----------------- |
     |         seq=601, ack=501         |
     |                                  |  [LAST_ACK]
     |  ---------- ACK -------------->  |
     |         seq=501, ack=602         |
     |                                  |
     |  [TIME_WAIT]                     |  [CLOSED]
     |                                  |
     |  (wait 2MSL)                     |
     |                                  |
     |  [CLOSED]                        |
```

### Code Example

```zig
// Active close
try engine.closeTcp(conn);

// Wait for close completion
while (true) {
    const ev = engine.pollEvent();
    if (ev != null and ev.?.typ == .closed) {
        break;
    }
    try engine.advance(now_ns);
}
```

### State Transitions

| State | Trigger Event | Next State |
|-------|---------------|------------|
| ESTABLISHED | Active close | FIN_WAIT_1 |
| ESTABLISHED | Receive FIN | CLOSE_WAIT |
| FIN_WAIT_1 | Receive ACK | FIN_WAIT_2 |
| FIN_WAIT_2 | Receive FIN | TIME_WAIT |
| CLOSE_WAIT | Active close | LAST_ACK |
| LAST_ACK | Receive ACK | CLOSED |
| TIME_WAIT | 2MSL timeout | CLOSED |

## UDP Communication

### Unidirectional Communication

```
Sender                           Receiver
     |                                  |
     |  -------- UDP Data ----------->  |
     |         src_port=12345           |
     |         dst_port=8080            |
     |         payload="hello"          |
     |                                  |
     |                          [recv_ready event]
     |                                  |
     |                          Read data
```

### Bidirectional Communication

```
Client                            Server
     |                                  |
     |  -------- UDP Request -------->  |
     |         "ping"                   |
     |                                  |
     |  <------- UDP Response --------- |
     |         "pong"                   |
     |                                  |
```

### Code Example

```zig
// Receiver binds port
const socket = try engine.openUdp(8080);

// Wait for data
while (true) {
    const ev = engine.pollEvent();
    if (ev != null and ev.?.typ == .recv_ready) {
        var buf: [1500]u8 = undefined;
        const n = try engine.readUdp(socket, &buf);
        // Process data
    }
    try engine.advance(now_ns);
}

// Sender sends data
try engine.sendUdp(socket, server_ip, 8080, "hello");
```

## IPv6 Neighbor Discovery (NDP)

### Address Resolution

```
Node A                              Node B
   |                                   |
   |  ---- Neighbor Solicitation --->  |
   |         target=fe80::2            |
   |         src=fe80::1               |
   |                                   |
   |  <--- Neighbor Advertisement ---  |
   |         target=fe80::2            |
   |         src=fe80::2               |
   |         mac=00:11:22:33:44:55     |
   |                                   |
```

### Code Example

```zig
// Send NS
try engine.sendNeighborSolicitation(target_ip);

// Wait for NA
while (true) {
    const ev = engine.pollEvent();
    if (ev != null and ev.?.typ == .neighbor_resolved) {
        // Neighbor address resolution successful
        break;
    }
    try engine.advance(now_ns);
}
```

## ARP Resolution (IPv4)

### Address Resolution Process

```
Host A                              Host B
   |                                   |
   |  ---- ARP Request ------------->  |
   |         who-has 192.168.1.2?      |
   |         tell 192.168.1.1          |
   |                                   |
   |  <--- ARP Reply ----------------  |
   |         192.168.1.2 is at         |
   |         00:11:22:33:44:55         |
   |                                   |
```

### Code Example

```zig
// Send ARP request
try engine.sendArpRequest(target_ip);

// Wait for ARP response
while (true) {
    const ev = engine.pollEvent();
    if (ev != null and ev.?.typ == .arp_resolved) {
        // ARP resolution successful
        break;
    }
    try engine.advance(now_ns);
}
```

## Timeout Retransmission

### TCP Retransmission Mechanism

```
Sender                           Receiver
   |                                   |
   |  -------- DATA ---------------->  |
   |         seq=100                   |
   |                                   |
   |        (lost)                     |
   |                                   |
   |  [RTO timeout]                    |
   |                                   |
   |  -------- DATA (retransmit) --->  |
   |         seq=100                   |
   |                                   |
   |  <------- ACK ------------------- |
   |         ack=200                   |
   |                                   |
```

### Code Example

```zig
// Configure retransmission timeout
const config = zlink.Config{
    .tcp = .{
        .initial_rto_ms = 1000,
        .max_retries = 5,
    },
};

// Engine handles retransmission automatically
var engine = try zlink.Engine.init(allocator, config);
```

## Event Processing Flow

### Engine Event Loop

```
Application              Engine                  Network
    |                     |                      |
    |  ingestFrame()      |                      |
    | ------------------> |                      |
    |                     |  <--- network frame -|
    |                     |                      |
    |                     |  Parse frame         |
    |                     |  Update state        |
    |                     |  Generate event      |
    |                     |                      |
    |  pollEvent()        |                      |
    | ------------------> |                      |
    |                     |                      |
    |  <--- Event ------  |                      |
    |                     |                      |
    |  Process event      |                      |
    |                     |                      |
    |  sendUdp()          |                      |
    | ------------------> |                      |
    |                     |  Build frame         |
    |                     |  Network frame --->  |
    |                     |                      |
    |  advance()          |                      |
    | ------------------> |                      |
    |                     |  Process timers      |
    |                     |  Trigger timeout     |
    |                     |                      |
```

### Code Example

```zig
var engine = try zlink.Engine.init(allocator, config);
defer engine.deinit();

var now_ns: u64 = 0;
while (running) {
    // Receive network frame
    if (receive_frame(&frame)) {
        try engine.ingestFrame(.{ .data = frame });
    }

    // Process events
    while (engine.pollEvent()) |ev| {
        switch (ev.typ) {
            .recv_ready => handle_data(ev),
            .connected => handle_connected(ev),
            .closed => handle_closed(ev),
            else => {},
        }
    }

    // Send data
    if (has_pending_data()) {
        try engine.sendUdp(socket, dest, port, data);
    }

    // Advance time
    now_ns += 1_000_000;  // 1ms
    try engine.advance(now_ns);
}
```

## Timer Processing

### Timer Trigger Flow

```
Application              Engine                  Timer
    |                     |                      |
    |  advance(now_ns)    |                      |
    | ------------------> |                      |
    |                     |                      |
    |                     |  Check timers        |
    |                     |  --------------------|
    |                     |                      |
    |                     |  Trigger expired     |
    |                     |  <-------------------|
    |                     |                      |
    |                     |  Execute callback    |
    |                     |  Generate event      |
    |                     |                      |
    |  pollEvent()        |                      |
    | ------------------> |                      |
    |                     |                      |
    |  <--- timeout ----  |                      |
    |                     |                      |
```

### Code Example

```zig
// Set timeout
const timer_id = try engine.setTimer(now_ns + timeout_ns, .tcp_timeout);

// Check timeout
while (true) {
    try engine.advance(now_ns);

    const ev = engine.pollEvent();
    if (ev != null and ev.?.typ == .timeout) {
        // Handle timeout
        break;
    }

    now_ns += 1_000_000;
}
```

## Batch Processing

### Batch Receive

```
Application              Engine                  Network
    |                     |                      |
    |                     |  <--- frame1         |
    |                     |  <--- frame2         |
    |                     |  <--- frame3         |
    |                     |                      |
    |  ingestFrame() x 3  |                      |
    | ------------------> |                      |
    |                     |  Batch process       |
    |                     |  Batch generate      |
    |                     |                      |
    |  pollEvent() x N    |                      |
    | ------------------> |                      |
    |                     |                      |
    |  <--- Event1 ----   |                      |
    |  <--- Event2 ----   |                      |
    |  <--- Event3 ----   |                      |
    |                     |                      |
```

### Batch Send

```
Application              Engine                  Network
    |                     |                      |
    |  sendUdp() x 3      |                      |
    | ------------------> |                      |
    |                     |  Batch build frames  |
    |                     |  Batch send          |
    |                     |  ---> frame1         |
    |                     |  ---> frame2         |
    |                     |  ---> frame3         |
    |                     |                      |
    |  writeNextTx()      |                      |
    | ------------------> |                      |
    |                     |  Get pending frame   |
    |  <--- frame -----   |                      |
    |                     |                      |
```

### Code Example

```zig
// Batch receive
var frames: [32][]u8 = undefined;
var count: usize = 0;
while (count < frames.len) {
    if (receive_frame(&frame)) {
        frames[count] = frame;
        count += 1;
    } else {
        break;
    }
}

for (frames[0..count]) |f| {
    try engine.ingestFrame(.{ .data = f });
}

// Batch process events
while (engine.pollEvent()) |ev| {
    handle_event(ev);
}

// Batch send
for (pending_data) |d| {
    try engine.sendUdp(socket, dest, port, d);
}

// Flush transmit buffer
var tx_buf: [1500]u8 = undefined;
while (try engine.writeNextTx(&tx_buf)) |len| {
    send_to_network(tx_buf[0..len]);
}
```
