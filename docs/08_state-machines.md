# 状态机图

> **许可证**: Apache License 2.0

本文档描述 zlink 协议栈中关键组件的状态机。

## TCP 连接状态机

### 完整状态图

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

### 状态说明

| 状态 | 说明 | 触发条件 |
|------|------|----------|
| CLOSED | 初始状态，无连接 | - |
| LISTEN | 等待连接请求 | 被动 open (listen) |
| SYN_SENT | 已发送 SYN，等待 SYN+ACK | 主动 open (connect) |
| SYN_RECEIVED | 已收到 SYN，已发送 SYN+ACK | LISTEN 状态收到 SYN |
| ESTABLISHED | 连接已建立 | 三次握手完成 |
| FIN_WAIT_1 | 已发送 FIN，等待 ACK | 主动 close |
| FIN_WAIT_2 | 已收到 ACK，等待 FIN | FIN_WAIT_1 收到 ACK |
| CLOSE_WAIT | 已收到 FIN，等待本地 close | 被动 close |
| LAST_ACK | 已发送 FIN，等待 ACK | CLOSE_WAIT 状态 close |
| TIME_WAIT | 等待 2MSL | FIN_WAIT_2 收到 FIN |

### 状态转换表

```
当前状态        事件                    动作                    下一状态
---------------------------------------------------------------------------
CLOSED         passive open            创建 TCB                LISTEN
CLOSED         active open             发送 SYN                SYN_SENT
LISTEN         recv SYN                发送 SYN+ACK            SYN_RECEIVED
LISTEN         active open             发送 SYN                SYN_SENT
SYN_SENT       recv SYN+ACK            发送 ACK                ESTABLISHED
SYN_SENT       recv SYN                发送 ACK+SYN            SYN_RECEIVED
SYN_RECEIVED   recv ACK                无                      ESTABLISHED
ESTABLISHED    close                   发送 FIN                FIN_WAIT_1
ESTABLISHED    recv FIN                发送 ACK                CLOSE_WAIT
FIN_WAIT_1     recv ACK                无                      FIN_WAIT_2
FIN_WAIT_1     recv FIN+ACK            发送 ACK                TIME_WAIT
FIN_WAIT_2     recv FIN                发送 ACK                TIME_WAIT
CLOSE_WAIT     close                   发送 FIN                LAST_ACK
LAST_ACK       recv ACK                无                      CLOSED
TIME_WAIT      2MSL timeout            删除 TCB                CLOSED
```

### 代码实现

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

## UDP 会话状态

### 状态图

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

### 状态说明

| 状态 | 说明 |
|------|------|
| IDLE | 初始状态，未绑定端口 |
| BOUND | 已绑定端口，可收发数据 |
| ACTIVE | 正在收发数据 |
| CLOSED | 已关闭 |

### 代码实现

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

## 引擎生命周期状态机

### 状态图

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

### 状态说明

| 状态 | 说明 | 允许操作 |
|------|------|----------|
| CREATED | 引擎已创建 | init() |
| READY | 引擎已初始化 | 所有操作 |
| RUNNING | 引擎正在运行 | 所有操作 |
| DESTROYED | 引擎已销毁 | 无 |

### 代码实现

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
        // 清理资源...
    }

    pub fn ingestFrame(self: *Engine, frame: Frame) !void {
        if (self.state == .destroyed) return Error.InvalidState;
        self.state = .running;
        // 处理帧...
    }
};
```

## 定时器状态机

### 状态图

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
                    时间到达
                          |
                          v
                    +-------------+
                    |   EXPIRED   |
                    +-------------+
                          |
                    回调执行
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

### 状态说明

| 状态 | 说明 |
|------|------|
| IDLE | 初始状态 |
| PENDING | 等待触发 |
| EXPIRED | 时间已到，等待执行 |
| FIRED | 回调已执行 |
| CANCELLED | 已取消 |

### 代码实现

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

## 内存池状态机

### 状态图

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
                    allocate() 直到满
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

### 状态说明

| 状态 | 说明 |
|------|------|
| EMPTY | 池为空，所有缓冲区可用 |
| PARTIAL | 部分缓冲区已分配 |
| FULL | 所有缓冲区已分配 |

### 代码实现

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

        // 返回缓冲区...
    }

    pub fn release(self: *BufferPool) void {
        if (self.allocated > 0) {
            self.allocated -= 1;
        }
        self.state = if (self.allocated == 0) .empty else .partial;
    }
};
```

## 事件队列状态机

### 状态图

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
                    pushEvent() 直到满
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
                    popEvent() 直到空
                          |
                          v
                    +-------------+
                    |   EMPTY     |
                    +-------------+
```

### 状态说明

| 状态 | 说明 |
|------|------|
| EMPTY | 队列为空 |
| HAS_DATA | 队列有数据 |
| FULL | 队列已满 |

### 代码实现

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

        // 添加事件...
        self.tail = (self.tail + 1) % self.capacity;

        if ((self.tail + 1) % self.capacity == self.head) {
            self.state = .full;
        } else {
            self.state = .has_data;
        }
    }

    pub fn pop(self: *EventQueue) ?Event {
        if (self.state == .empty) return null;

        // 取出事件...
        self.head = (self.head + 1) % self.capacity;

        self.state = if (self.head == self.tail) .empty else .has_data;
    }
};
```

## 连接生命周期

### 完整生命周期图

```
                    +------------------+
                    |    CREATED       |
                    |  (分配资源)       |
                    +------------------+
                          |
                          v
                    +------------------+
                    |    INITIALIZING  |
                    |  (初始化状态)     |
                    +------------------+
                          |
                          v
                    +------------------+
                    |    ACTIVE        |
                    |  (正常工作)       |
                    +------------------+
                          |
            +-------------+-------------+
            |                           |
      正常关闭                      异常/超时
            |                           |
            v                           v
    +------------------+        +------------------+
    |    CLOSING       |        |    ERROR         |
    |  (清理资源)       |        |  (错误处理)       |
    +------------------+        +------------------+
            |                           |
            +-------------+-------------+
                          |
                          v
                    +------------------+
                    |    CLOSED        |
                    |  (释放资源)       |
                    +------------------+
                          |
                          v
                    +------------------+
                    |    DESTROYED     |
                    |  (对象销毁)       |
                    +------------------+
```

### 生命周期阶段

| 阶段 | 说明 | 主要操作 |
|------|------|----------|
| CREATED | 对象创建 | 分配内存 |
| INITIALIZING | 初始化 | 设置初始状态 |
| ACTIVE | 活动状态 | 处理请求 |
| CLOSING | 关闭中 | 清理资源 |
| ERROR | 错误状态 | 错误处理 |
| CLOSED | 已关闭 | 释放资源 |
| DESTROYED | 已销毁 | 对象回收 |
