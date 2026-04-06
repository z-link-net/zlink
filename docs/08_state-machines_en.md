# State Machine Diagrams

> **License**: Apache License 2.0

This document describes state machines for key components in the zlink protocol stack.

## TCP Connection State Machine

### Complete State Diagram

```
                              +-------------+
                              |   CLOSED    |
                              +-------------+
                                    |
          +-------------------------+-------------------------+
          |                                                   |
          | passive open                                 active open
          | (listen)                                         (connect)
          v                                                   v
    +-------------+                                   +-------------+
    |   LISTEN    |                                   |  SYN_SENT   |
    +-------------+                                   +-------------+
          |                                                   |
          | recv SYN                                   recv SYN+ACK
          | send SYN+ACK                                  send ACK
          v                                                   v
    +-------------+                                   +-------------+
    | SYN_RECEIVED|                                   | ESTABLISHED |
    +-------------+                                   +-------------+
          |                                                   ^
          | recv ACK                                          |
          +---------------------------------------------------+
                                                              |
                                                    +---------+---------+
                                                    |                   |
                                              active close        passive close
                                              (close)             (recv FIN)
                                                    |                   |
                                                    v                   v
                                              +-------------+     +-------------+
                                              | FIN_WAIT_1  |     | CLOSE_WAIT  |
                                              +-------------+     +-------------+
                                                    |                   |
                                              recv ACK            active close
                                                    |              (close)
                                                    v                   v
                                              +-------------+     +-------------+
                                              | FIN_WAIT_2  |     |  LAST_ACK   |
                                              +-------------+     +-------------+
                                                    |                   |
                                              recv FIN            recv ACK
                                                    |                   |
                                                    v                   v
                                              +-------------+     +-------------+
                                              | TIME_WAIT   |     |   CLOSED    |
                                              +-------------+     +-------------+
                                                    |
                                              2MSL timeout
                                                    |
                                                    v
                                              +-------------+
                                              |   CLOSED    |
                                              +-------------+
```

### State Descriptions

| State | Description | Trigger |
|-------|-------------|---------|
| CLOSED | Initial state, no connection | - |
| LISTEN | Waiting for connection request | Passive open (listen) |
| SYN_SENT | SYN sent, waiting for SYN+ACK | Active open (connect) |
| SYN_RECEIVED | SYN received, SYN+ACK sent | LISTEN state received SYN |
| ESTABLISHED | Connection established | Three-way handshake complete |
| FIN_WAIT_1 | FIN sent, waiting for ACK | Active close |
| FIN_WAIT_2 | ACK received, waiting for FIN | FIN_WAIT_1 received ACK |
| CLOSE_WAIT | FIN received, waiting for local close | Passive close |
| LAST_ACK | FIN sent, waiting for ACK | CLOSE_WAIT state close |
| TIME_WAIT | Waiting for 2MSL | FIN_WAIT_2 received FIN |

### State Transition Table

```
Current State        Event                    Action                    Next State
---------------------------------------------------------------------------
CLOSED              passive open            create TCB                LISTEN
CLOSED              active open             send SYN                  SYN_SENT
LISTEN              recv SYN                send SYN+ACK              SYN_RECEIVED
LISTEN              active open             send SYN                  SYN_SENT
SYN_SENT            recv SYN+ACK            send ACK                  ESTABLISHED
SYN_SENT            recv SYN                send ACK+SYN              SYN_RECEIVED
SYN_RECEIVED        recv ACK                none                      ESTABLISHED
ESTABLISHED         close                   send FIN                  FIN_WAIT_1
ESTABLISHED         recv FIN                send ACK                  CLOSE_WAIT
FIN_WAIT_1          recv ACK                none                      FIN_WAIT_2
FIN_WAIT_1          recv FIN+ACK            send ACK                  TIME_WAIT
FIN_WAIT_2          recv FIN                send ACK                  TIME_WAIT
CLOSE_WAIT          close                   send FIN                  LAST_ACK
LAST_ACK            recv ACK                none                      CLOSED
TIME_WAIT           2MSL timeout            delete TCB                CLOSED
```

### Code Implementation

```zig
pub const TcpState = enum(u8) {
    closed = 0,
    listen = 1,
    syn_sent = 2,
    syn_received = 3,
    established = 4,
    fin_wait_1 = 5,
    fin_wait_2 = 6,
    close_wait = 7,
    last_ack = 8,
    time_wait = 9,
};

pub fn handleTcpEvent(conn: *TcpConn, event: TcpEvent) void {
    switch (conn.state) {
        .closed => {
            if (event == .passive_open) {
                conn.state = .listen;
            } else if (event == .active_open) {
                conn.sendSyn();
                conn.state = .syn_sent;
            }
        },
        .listen => {
            if (event == .recv_syn) {
                conn.sendSynAck();
                conn.state = .syn_received;
            }
        },
        .syn_sent => {
            if (event == .recv_syn_ack) {
                conn.sendAck();
                conn.state = .established;
            }
        },
        .syn_received => {
            if (event == .recv_ack) {
                conn.state = .established;
            }
        },
        .established => {
            if (event == .close) {
                conn.sendFin();
                conn.state = .fin_wait_1;
            } else if (event == .recv_fin) {
                conn.sendAck();
                conn.state = .close_wait;
            }
        },
        .fin_wait_1 => {
            if (event == .recv_ack) {
                conn.state = .fin_wait_2;
            } else if (event == .recv_fin_ack) {
                conn.sendAck();
                conn.state = .time_wait;
            }
        },
        .fin_wait_2 => {
            if (event == .recv_fin) {
                conn.sendAck();
                conn.state = .time_wait;
            }
        },
        .close_wait => {
            if (event == .close) {
                conn.sendFin();
                conn.state = .last_ack;
            }
        },
        .last_ack => {
            if (event == .recv_ack) {
                conn.state = .closed;
            }
        },
        .time_wait => {
            if (event == .timeout_2msl) {
                conn.state = .closed;
            }
        },
    }
}
```

## UDP Session State

### State Diagram

```
                    +-------------+
                    |   IDLE      |
                    +-------------+
                          |
                    bind/open
                          |
                          v
                    +-------------+
                    |   BOUND     |
                    +-------------+
                          |
                    recv/send data
                          |
                          v
                    +-------------+
                    |   ACTIVE    |
                    +-------------+
                          |
                    close/timeout
                          |
                          v
                    +-------------+
                    |   CLOSED    |
                    +-------------+
```

### State Descriptions

| State | Description |
|-------|-------------|
| IDLE | Initial state, port not bound |
| BOUND | Port bound, can send/receive data |
| ACTIVE | Currently sending/receiving data |
| CLOSED | Closed |

### Code Implementation

```zig
pub const UdpState = enum(u8) {
    idle = 0,
    bound = 1,
    active = 2,
    closed = 3,
};

pub fn handleUdpEvent(session: *UdpSession, event: UdpEvent) void {
    switch (session.state) {
        .idle => {
            if (event == .bind) {
                session.state = .bound;
            }
        },
        .bound => {
            if (event == .recv_data or event == .send_data) {
                session.state = .active;
            } else if (event == .close) {
                session.state = .closed;
            }
        },
        .active => {
            if (event == .close or event == .timeout) {
                session.state = .closed;
            }
        },
        .closed => {},
    }
}
```

## Engine Lifecycle State Machine

### State Diagram

```
                    +-------------+
                    |   CREATED   |
                    +-------------+
                          |
                      init()
                          |
                          v
                    +-------------+
                    |   READY     |
                    +-------------+
                          |
                    ingestFrame()
                    advance()
                          |
                          v
                    +-------------+
                    |   RUNNING   |
                    +-------------+
                          |
                      deinit()
                          |
                          v
                    +-------------+
                    |   DESTROYED |
                    +-------------+
```

### State Descriptions

| State | Description | Allowed Operations |
|-------|-------------|-------------------|
| CREATED | Engine created | init() |
| READY | Engine initialized | All operations |
| RUNNING | Engine running | All operations |
| DESTROYED | Engine destroyed | None |

### Code Implementation

```zig
pub const EngineState = enum(u8) {
    created = 0,
    ready = 1,
    running = 2,
    destroyed = 3,
};

pub const Engine = struct {
    state: EngineState = .created,

    pub fn init(allocator: Allocator, config: Config) !Engine {
        return .{
            .state = .ready,
            // ...
        };
    }

    pub fn deinit(self: *Engine) void {
        self.state = .destroyed;
        // Cleanup resources...
    }

    pub fn ingestFrame(self: *Engine, frame: Frame) !void {
        if (self.state == .destroyed) return Error.InvalidState;
        self.state = .running;
        // Process frame...
    }
};
```

## Timer State Machine

### State Diagram

```
                    +-------------+
                    |   IDLE      |
                    +-------------+
                          |
                     setTimer()
                          |
                          v
                    +-------------+
                    |   PENDING   |
                    +-------------+
                          |
                    Time reached
                          |
                          v
                    +-------------+
                    |   EXPIRED   |
                    +-------------+
                          |
                    Callback executed
                          |
                          v
                    +-------------+
                    |   FIRED     |
                    +-------------+
                          |
                    cancelTimer()
                          |
                          v
                    +-------------+
                    |   CANCELLED |
                    +-------------+
```

### State Descriptions

| State | Description |
|-------|-------------|
| IDLE | Initial state |
| PENDING | Waiting to trigger |
| EXPIRED | Time reached, waiting to execute |
| FIRED | Callback executed |
| CANCELLED | Cancelled |

### Code Implementation

```zig
pub const TimerState = enum(u8) {
    idle = 0,
    pending = 1,
    expired = 2,
    fired = 3,
    cancelled = 4,
};

pub const Timer = struct {
    state: TimerState = .idle,
    deadline_ns: u64 = 0,
    callback: TimerCallback = .none,

    pub fn set(self: *Timer, deadline_ns: u64, callback: TimerCallback) void {
        self.deadline_ns = deadline_ns;
        self.callback = callback;
        self.state = .pending;
    }

    pub fn tick(self: *Timer, now_ns: u64) void {
        if (self.state == .pending and now_ns >= self.deadline_ns) {
            self.state = .expired;
        }
    }

    pub fn fire(self: *Timer) void {
        if (self.state == .expired) {
            self.callback.execute();
            self.state = .fired;
        }
    }

    pub fn cancel(self: *Timer) void {
        self.state = .cancelled;
    }
};
```

## Memory Pool State Machine

### State Diagram

```
                    +-------------+
                    |   EMPTY     |
                    +-------------+
                          |
                    allocate()
                          |
                          v
                    +-------------+
                    |   PARTIAL   |
                    +-------------+
                          |
                    allocate() until full
                          |
                          v
                    +-------------+
                    |    FULL     |
                    +-------------+
                          |
                    release()
                          |
                          v
                    +-------------+
                    |   PARTIAL   |
                    +-------------+
```

### State Descriptions

| State | Description |
|-------|-------------|
| EMPTY | Pool empty, all buffers available |
| PARTIAL | Some buffers allocated |
| FULL | All buffers allocated |

### Code Implementation

```zig
pub const PoolState = enum(u8) {
    empty = 0,
    partial = 1,
    full = 2,
};

pub const BufferPool = struct {
    state: PoolState = .empty,
    allocated: u32 = 0,
    capacity: u32,

    pub fn allocate(self: *BufferPool) ?[]u8 {
        if (self.state == .full) return null;

        self.allocated += 1;
        self.state = if (self.allocated == self.capacity) .full else .partial;

        // Return buffer...
    }

    pub fn release(self: *BufferPool) void {
        if (self.allocated > 0) {
            self.allocated -= 1;
        }
        self.state = if (self.allocated == 0) .empty else .partial;
    }
};
```

## Event Queue State Machine

### State Diagram

```
                    +-------------+
                    |   EMPTY     |
                    +-------------+
                          |
                    pushEvent()
                          |
                          v
                    +-------------+
                    |   HAS_DATA  |
                    +-------------+
                          |
                    pushEvent() until full
                          |
                          v
                    +-------------+
                    |    FULL     |
                    +-------------+
                          |
                    popEvent()
                          |
                          v
                    +-------------+
                    |   HAS_DATA  |
                    +-------------+
                          |
                    popEvent() until empty
                          |
                          v
                    +-------------+
                    |   EMPTY     |
                    +-------------+
```

### State Descriptions

| State | Description |
|-------|-------------|
| EMPTY | Queue empty |
| HAS_DATA | Queue has data |
| FULL | Queue full |

### Code Implementation

```zig
pub const QueueState = enum(u8) {
    empty = 0,
    has_data = 1,
    full = 2,
};

pub const EventQueue = struct {
    state: QueueState = .empty,
    head: u32 = 0,
    tail: u32 = 0,
    capacity: u32,

    pub fn push(self: *EventQueue, event: Event) !void {
        if (self.state == .full) return Error.NoMem;

        // Add event...
        self.tail = (self.tail + 1) % self.capacity;

        if ((self.tail + 1) % self.capacity == self.head) {
            self.state = .full;
        } else {
            self.state = .has_data;
        }
    }

    pub fn pop(self: *EventQueue) ?Event {
        if (self.state == .empty) return null;

        // Get event...
        self.head = (self.head + 1) % self.capacity;

        self.state = if (self.head == self.tail) .empty else .has_data;
    }
};
```

## Connection Lifecycle

### Complete Lifecycle Diagram

```
                    +------------------+
                    |    CREATED       |
                    |  (allocate       |
                    |   resources)     |
                    +------------------+
                          |
                          v
                    +------------------+
                    |    INITIALIZING  |
                    |  (initialize     |
                    |   state)         |
                    +------------------+
                          |
                          v
                    +------------------+
                    |    ACTIVE        |
                    |  (normal         |
                    |   operation)     |
                    +------------------+
                          |
            +-------------+-------------+
            |                           |
      Normal close                Error/timeout
            |                           |
            v                           v
    +------------------+        +------------------+
    |    CLOSING       |        |    ERROR         |
    |  (cleanup        |        |  (error          |
    |   resources)     |        |   handling)      |
    +------------------+        +------------------+
            |                           |
            +-------------+-------------+
                          |
                          v
                    +------------------+
                    |    CLOSED        |
                    |  (release        |
                    |   resources)     |
                    +------------------+
                          |
                          v
                    +------------------+
                    |    DESTROYED     |
                    |  (object         |
                    |   destroyed)     |
                    +------------------+
```

### Lifecycle Phases

| Phase | Description | Main Operations |
|-------|-------------|-----------------|
| CREATED | Object created | Allocate memory |
| INITIALIZING | Initializing | Set initial state |
| ACTIVE | Active state | Process requests |
| CLOSING | Closing | Cleanup resources |
| ERROR | Error state | Error handling |
| CLOSED | Closed | Release resources |
| DESTROYED | Destroyed | Object reclamation |
