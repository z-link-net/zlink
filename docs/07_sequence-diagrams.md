# 时序图

> **许可证**: Apache License 2.0

本文档描述 zlink 协议栈中关键流程的时序图。

## TCP 三次握手

### 正常建立连接

```
客户端 (Client)                    服务端 (Server)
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

### 代码示例

```zig
// 服务端监听
const listener = try engine.listenTcp(8080);

// 等待连接请求
const ev = engine.pollEvent();
if (ev != null and ev.?.typ == .accept_ready) {
    const conn = try engine.acceptTcp(listener);
    // 连接已建立
}

// 客户端连接
const conn = try engine.connectTcp(server_ip, 8080);
// 等待连接建立
while (true) {
    const ev = engine.pollEvent();
    if (ev != null and ev.?.typ == .connected) {
        break;
    }
    try engine.advance(now_ns);
}
```

### 状态转换

| 状态 | 触发事件 | 下一状态 |
|------|----------|----------|
| CLOSED | 主动 open | SYN_SENT |
| CLOSED | 被动 open (listen) | LISTEN |
| LISTEN | 收到 SYN | SYN_RECEIVED |
| SYN_SENT | 收到 SYN+ACK | ESTABLISHED |
| SYN_RECEIVED | 收到 ACK | ESTABLISHED |

## TCP 四次挥手

### 正常关闭连接

```
主动关闭方 (Active)               被动关闭方 (Passive)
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
     |  (等待 2MSL)                     |
     |                                  |
     |  [CLOSED]                        |
```

### 代码示例

```zig
// 主动关闭
try engine.closeTcp(conn);

// 等待关闭完成
while (true) {
    const ev = engine.pollEvent();
    if (ev != null and ev.?.typ == .closed) {
        break;
    }
    try engine.advance(now_ns);
}
```

### 状态转换

| 状态 | 触发事件 | 下一状态 |
|------|----------|----------|
| ESTABLISHED | 主动 close | FIN_WAIT_1 |
| ESTABLISHED | 收到 FIN | CLOSE_WAIT |
| FIN_WAIT_1 | 收到 ACK | FIN_WAIT_2 |
| FIN_WAIT_2 | 收到 FIN | TIME_WAIT |
| CLOSE_WAIT | 主动 close | LAST_ACK |
| LAST_ACK | 收到 ACK | CLOSED |
| TIME_WAIT | 2MSL 超时 | CLOSED |

## UDP 通信

### 单向通信

```
发送方 (Sender)                   接收方 (Receiver)
     |                                  |
     |  -------- UDP Data ----------->  |
     |         src_port=12345           |
     |         dst_port=8080            |
     |         payload="hello"          |
     |                                  |
     |                          [recv_ready 事件]
     |                                  |
     |                          读取数据
```

### 双向通信

```
客户端 (Client)                    服务端 (Server)
     |                                  |
     |  -------- UDP Request -------->  |
     |         "ping"                   |
     |                                  |
     |  <------- UDP Response --------- |
     |         "pong"                   |
     |                                  |
```

### 代码示例

```zig
// 接收方绑定端口
const socket = try engine.openUdp(8080);

// 等待数据
while (true) {
    const ev = engine.pollEvent();
    if (ev != null and ev.?.typ == .recv_ready) {
        var buf: [1500]u8 = undefined;
        const n = try engine.readUdp(socket, &buf);
        // 处理数据
    }
    try engine.advance(now_ns);
}

// 发送方发送数据
try engine.sendUdp(socket, server_ip, 8080, "hello");
```

## IPv6 邻居发现 (NDP)

### 地址解析

```
节点 A                              节点 B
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

### 代码示例

```zig
// 发送 NS
try engine.sendNeighborSolicitation(target_ip);

// 等待 NA
while (true) {
    const ev = engine.pollEvent();
    if (ev != null and ev.?.typ == .neighbor_resolved) {
        // 邻居地址解析成功
        break;
    }
    try engine.advance(now_ns);
}
```

## ARP 解析 (IPv4)

### 地址解析流程

```
主机 A                              主机 B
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

### 代码示例

```zig
// 发送 ARP 请求
try engine.sendArpRequest(target_ip);

// 等待 ARP 响应
while (true) {
    const ev = engine.pollEvent();
    if (ev != null and ev.?.typ == .arp_resolved) {
        // ARP 解析成功
        break;
    }
    try engine.advance(now_ns);
}
```

## 超时重传

### TCP 重传机制

```
发送方                              接收方
   |                                   |
   |  -------- DATA ---------------->  |
   |         seq=100                   |
   |                                   |
   |        (丢失)                     |
   |                                   |
   |  [RTO 超时]                       |
   |                                   |
   |  -------- DATA (重传) --------->  |
   |         seq=100                   |
   |                                   |
   |  <------- ACK ------------------- |
   |         ack=200                   |
   |                                   |
```

### 代码示例

```zig
// 配置重传超时
const config = zlink.Config{
    .tcp = .{
        .initial_rto_ms = 1000,
        .max_retries = 5,
    },
};

// 引擎会自动处理重传
var engine = try zlink.Engine.init(allocator, config);
```

## 事件处理流程

### 引擎事件循环

```
应用程序                Engine                  网络
    |                     |                      |
    |  ingestFrame()      |                      |
    | ------------------> |                      |
    |                     |  <--- 网络帧 ------  |
    |                     |                      |
    |                     |  解析帧              |
    |                     |  更新状态            |
    |                     |  生成事件            |
    |                     |                      |
    |  pollEvent()        |                      |
    | ------------------> |                      |
    |                     |                      |
    |  <--- Event ------  |                      |
    |                     |                      |
    |  处理事件           |                      |
    |                     |                      |
    |  sendUdp()          |                      |
    | ------------------> |                      |
    |                     |  构建帧              |
    |                     |  网络帧 --->         |
    |                     |                      |
    |  advance()          |                      |
    | ------------------> |                      |
    |                     |  处理定时器          |
    |                     |  触发超时事件        |
    |                     |                      |
```

### 代码示例

```zig
var engine = try zlink.Engine.init(allocator, config);
defer engine.deinit();

var now_ns: u64 = 0;
while (running) {
    // 接收网络帧
    if (receive_frame(&frame)) {
        try engine.ingestFrame(.{ .data = frame });
    }

    // 处理事件
    while (engine.pollEvent()) |ev| {
        switch (ev.typ) {
            .recv_ready => handle_data(ev),
            .connected => handle_connected(ev),
            .closed => handle_closed(ev),
            else => {},
        }
    }

    // 发送数据
    if (has_pending_data()) {
        try engine.sendUdp(socket, dest, port, data);
    }

    // 推进时间
    now_ns += 1_000_000;  // 1ms
    try engine.advance(now_ns);
}
```

## 定时器处理

### 定时器触发流程

```
应用程序                Engine                  Timer
    |                     |                      |
    |  advance(now_ns)    |                      |
    | ------------------> |                      |
    |                     |                      |
    |                     |  检查定时器          |
    |                     |  --------------------|
    |                     |                      |
    |                     |  触发超时定时器      |
    |                     |  <-------------------|
    |                     |                      |
    |                     |  执行回调            |
    |                     |  生成事件            |
    |                     |                      |
    |  pollEvent()        |                      |
    | ------------------> |                      |
    |                     |                      |
    |  <--- timeout ----  |                      |
    |                     |                      |
```

### 代码示例

```zig
// 设置超时
const timer_id = try engine.setTimer(now_ns + timeout_ns, .tcp_timeout);

// 检查超时
while (true) {
    try engine.advance(now_ns);

    const ev = engine.pollEvent();
    if (ev != null and ev.?.typ == .timeout) {
        // 处理超时
        break;
    }

    now_ns += 1_000_000;
}
```

## 批量处理

### 批量接收

```
应用程序                Engine                  网络
    |                     |                      |
    |                     |  <--- 帧1            |
    |                     |  <--- 帧2            |
    |                     |  <--- 帧3            |
    |                     |                      |
    |  ingestFrame() x 3  |                      |
    | ------------------> |                      |
    |                     |  批量处理            |
    |                     |  批量生成事件        |
    |                     |                      |
    |  pollEvent() x N    |                      |
    | ------------------> |                      |
    |                     |                      |
    |  <--- Event1 ----   |                      |
    |  <--- Event2 ----   |                      |
    |  <--- Event3 ----   |                      |
    |                     |                      |
```

### 批量发送

```
应用程序                Engine                  网络
    |                     |                      |
    |  sendUdp() x 3      |                      |
    | ------------------> |                      |
    |                     |  批量构建帧          |
    |                     |  批量发送            |
    |                     |  ---> 帧1            |
    |                     |  ---> 帧2            |
    |                     |  ---> 帧3            |
    |                     |                      |
    |  writeNextTx()      |                      |
    | ------------------> |                      |
    |                     |  获取待发送帧        |
    |  <--- frame -----   |                      |
    |                     |                      |
```

### 代码示例

```zig
// 批量接收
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

// 批量处理事件
while (engine.pollEvent()) |ev| {
    handle_event(ev);
}

// 批量发送
for (pending_data) |d| {
    try engine.sendUdp(socket, dest, port, d);
}

// 刷新发送缓冲区
var tx_buf: [1500]u8 = undefined;
while (try engine.writeNextTx(&tx_buf)) |len| {
    send_to_network(tx_buf[0..len]);
}
```
