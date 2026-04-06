# zlink 使用指南

> **许可证**: Apache License 2.0

## 快速开始

### 环境要求

- Zig 0.13.0 或更高版本
- Linux 操作系统（推荐）

### 构建项目

```bash
# 克隆项目
git clone https://github.com/netxfw/zlink.git
cd zlink

# 构建项目
zig build

# 运行测试
zig build test-all
```

### 基本使用

#### 1. 初始化引擎

```zig
const std = @import("std");
const zlink = @import("zlink");

pub fn main() !void {
    var gpa = std.heap.GeneralPurposeAllocator(.{}){};
    defer _ = gpa.deinit();
    const allocator = gpa.allocator();

    // 初始化引擎
    var engine = try zlink.Engine.init(allocator, zlink.defaultConfig());
    defer engine.deinit();

    // 主循环
    while (true) {
        // 推进协议时间
        const now_ns = @as(u64, @intCast(std.time.nanoTimestamp()));
        try engine.advance(now_ns);

        // 处理事件
        while (engine.pollEvent()) |ev| {
            try handleEvent(&engine, ev);
        }

        // 处理发送队列
        var buf: [1500]u8 = undefined;
        while (try engine.writeNextTx(&buf)) |len| {
            // 将帧发送到网络接口
            try sendFrame(buf[0..len]);
        }
    }
}

fn handleEvent(engine: *zlink.Engine, ev: zlink.Event) !void {
    switch (ev.typ) {
        .accept_ready => {
            const conn = try engine.accept(ev.listener.?);
            std.log.info("New connection: {}", .{conn});
        },
        .connected => {
            std.log.info("Connection established: {}", .{ev.conn.?});
        },
        .recv_ready => {
            var buf: [1500]u8 = undefined;
            const len = try engine.recv(ev.conn.?, &buf);
            std.log.info("Received {} bytes", .{len});
        },
        .send_ready => {
            std.log.info("Ready to send", .{});
        },
        .closed => {
            std.log.info("Connection closed: {}", .{ev.conn.?});
        },
        .reset => {
            std.log.warn("Connection reset: {}", .{ev.conn.?});
        },
        .err => {
            std.log.err("Error: {}", .{ev.err.?});
        },
    }
}
```

## UDP 示例

### UDP 服务器

```zig
const std = @import("std");
const zlink = @import("zlink");

pub fn udpServer(allocator: std.mem.Allocator, port: u16) !void {
    var engine = try zlink.Engine.init(allocator, zlink.defaultConfig());
    defer engine.deinit();

    // 创建 UDP socket
    const conn = try engine.openUdp(port);
    std.log.info("UDP server listening on port {}", .{port});

    while (true) {
        try engine.advance(@intCast(std.time.nanoTimestamp()));

        while (engine.pollEvent()) |ev| {
            switch (ev.typ) {
                .recv_ready => {
                    var buf: [1500]u8 = undefined;
                    const len = try engine.recv(ev.conn.?, &buf);

                    // 回显数据
                    _ = try engine.send(ev.conn.?, buf[0..len]);
                },
                else => {},
            }
        }
    }
}
```

### UDP 客户端

```zig
const std = @import("std");
const zlink = @import("zlink");

pub fn udpClient(allocator: std.mem.Allocator, server_ip: u32, server_port: u16) !void {
    var engine = try zlink.Engine.init(allocator, zlink.defaultConfig());
    defer engine.deinit();

    // 创建 UDP socket
    const conn = try engine.openUdp(0); // 随机端口

    // 发送数据
    const msg = "Hello, World!";
    _ = try engine.sendTo(conn, server_ip, server_port, msg);

    // 接收响应
    while (true) {
        try engine.advance(@intCast(std.time.nanoTimestamp()));

        while (engine.pollEvent()) |ev| {
            switch (ev.typ) {
                .recv_ready => {
                    var buf: [1500]u8 = undefined;
                    const len = try engine.recv(ev.conn.?, &buf);
                    std.log.info("Received: {s}", .{buf[0..len]});
                    return;
                },
                else => {},
            }
        }
    }
}
```

## TCP 示例

### TCP 服务器

```zig
const std = @import("std");
const zlink = @import("zlink");

pub fn tcpServer(allocator: std.mem.Allocator, port: u16) !void {
    var engine = try zlink.Engine.init(allocator, zlink.defaultConfig());
    defer engine.deinit();

    // 创建监听器
    const listener = try engine.listen(port);
    std.log.info("TCP server listening on port {}", .{port});

    while (true) {
        try engine.advance(@intCast(std.time.nanoTimestamp()));

        while (engine.pollEvent()) |ev| {
            switch (ev.typ) {
                .accept_ready => {
                    const conn = try engine.accept(listener);
                    std.log.info("New connection: {}", .{conn});
                },
                .recv_ready => {
                    var buf: [1500]u8 = undefined;
                    const len = try engine.recv(ev.conn.?, &buf);

                    // 回显数据
                    _ = try engine.send(ev.conn.?, buf[0..len]);
                },
                .closed => {
                    std.log.info("Connection closed: {}", .{ev.conn.?});
                },
                else => {},
            }
        }
    }
}
```

### TCP 客户端

```zig
const std = @import("std");
const zlink = @import("zlink");

pub fn tcpClient(allocator: std.mem.Allocator, server_ip: u32, server_port: u16) !void {
    var engine = try zlink.Engine.init(allocator, zlink.defaultConfig());
    defer engine.deinit();

    // 发起连接
    const conn = try engine.connect(server_ip, server_port);
    std.log.info("Connecting to {}:{}...", .{ server_ip, server_port });

    var connected = false;

    while (true) {
        try engine.advance(@intCast(std.time.nanoTimestamp()));

        while (engine.pollEvent()) |ev| {
            switch (ev.typ) {
                .connected => {
                    connected = true;
                    std.log.info("Connected!", .{});

                    // 发送请求
                    const msg = "GET / HTTP/1.1\r\n\r\n";
                    _ = try engine.send(conn, msg);
                },
                .recv_ready => {
                    var buf: [4096]u8 = undefined;
                    const len = try engine.recv(conn, &buf);
                    std.log.info("Received: {s}", .{buf[0..len]});
                },
                .closed => {
                    std.log.info("Connection closed", .{});
                    return;
                },
                .err => {
                    std.log.err("Connection error: {}", .{ev.err.?});
                    return;
                },
                else => {},
            }
        }
    }
}
```

## IPv6 示例

### IPv6 UDP 服务器

```zig
const std = @import("std");
const zlink = @import("zlink");

pub fn ipv6UdpServer(allocator: std.mem.Allocator, port: u16) !void {
    var config = zlink.defaultConfig();
    config.ipv6_addr = .{ 0, 0, 0, 0, 0, 0, 0, 1 }; // ::1

    var engine = try zlink.Engine.init(allocator, config);
    defer engine.deinit();

    // 创建 IPv6 UDP socket
    const conn = try engine.openUdp6(port);
    std.log.info("IPv6 UDP server listening on port {}", .{port});

    // ... 处理逻辑同 IPv4
}
```

### IPv6 TCP 服务器

```zig
const std = @import("std");
const zlink = @import("zlink");

pub fn ipv6TcpServer(allocator: std.mem.Allocator, port: u16) !void {
    var config = zlink.defaultConfig();
    config.ipv6_addr = .{ 0, 0, 0, 0, 0, 0, 0, 1 }; // ::1

    var engine = try zlink.Engine.init(allocator, config);
    defer engine.deinit();

    // 创建 IPv6 监听器
    const listener = try engine.listen6(port);
    std.log.info("IPv6 TCP server listening on port {}", .{port});

    // ... 处理逻辑同 IPv4
}
```

## 配置选项

### 网络接口配置

```zig
var config = zlink.defaultConfig();

// 设置 MAC 地址
config.iface.mac = .{ 0x00, 0x11, 0x22, 0x33, 0x44, 0x55 };

// 设置 IPv4 地址
config.iface.ipv4_addr = 0xC0A80001; // 192.168.0.1

// 设置 IPv6 地址
config.ipv6_addr = .{ 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 1 };
```

### 内存配置

```zig
// 内存池大小
config.memory.pool_size = 1024;

// 缓冲区大小
config.memory.buffer_size = 2048;
```

### 表容量配置

```zig
// 最大会话数
config.tables.max_sessions = 4096;

// 哈希表大小
config.tables.table_size = 1024;
```

### 定时器配置

```zig
// TCP 初始 RTO (毫秒)
config.timers.tcp_init_rto_ms = 1000;

// TCP TIME_WAIT 超时 (毫秒)
config.timers.tcp_time_wait_ms = 60000;
```

## 性能优化

### 批量处理

```zig
// 批量轮询事件
var events: [16]zlink.Event = undefined;
const count = engine.pollEvents(&events);

for (events[0..count]) |ev| {
    try handleEvent(&engine, ev);
}
```

### 零拷贝发送

```zig
// 使用引用计数缓冲区
const buffer = try zlink.Buffer.init(allocator, data);
defer buffer.deinit();

// 发送时不拷贝数据
_ = try engine.sendBuffer(conn, buffer);
```

### 统计信息

```zig
// 启用统计
var config = zlink.defaultConfig();
config.enable_stats = true;

// 获取统计信息
const stats = engine.getStats();
std.log.info("RX: {} frames, {} bytes", .{ stats.rx_frames, stats.rx_bytes });
std.log.info("TX: {} frames, {} bytes", .{ stats.tx_frames, stats.tx_bytes });
```

## 错误处理

### 常见错误

```zig
const zlink = @import("zlink");

fn example(engine: *zlink.Engine) void {
    const result = engine.connect(0xC0A80001, 80);

    if (result) |conn| {
        std.log.info("Connected: {}", .{conn});
    } else |err| {
        switch (err) {
            error.Invalid => std.log.err("Invalid parameters", .{}),
            error.NoMem => std.log.err("Out of memory", .{}),
            error.NotFound => std.log.err("Not found", .{}),
            error.WouldBlock => std.log.err("Would block", .{}),
            error.NotSupported => std.log.err("Not supported", .{}),
            error.Closed => std.log.err("Already closed", .{}),
            error.Timeout => std.log.err("Operation timed out", .{}),
        }
    }
}
```

### 超时处理

```zig
// 设置连接超时
const conn = engine.connect(remote_ip, remote_port) catch |err| {
    if (err == error.Timeout) {
        std.log.warn("Connection timeout", .{});
    }
    return err;
};
```

## 调试

### 启用调试模式

```zig
var config = zlink.defaultConfig();
config.debug_mode = true;
```

### 日志级别

```zig
// 设置日志级别
std.log.scoped(.zlink).level = .debug;
```

## 测试

### 单元测试

```bash
zig build test-unit
```

### 集成测试

```bash
zig build test-integration
```

### 性能测试

```bash
zig build test-perf
```

### 全部测试

```bash
zig build test-all
```

## 常见问题

### Q: 如何处理大量连接？

A: 调整 `config.tables.max_sessions` 增加会话容量。

### Q: 如何避免内存泄漏？

A: 确保调用 `engine.deinit()` 释放资源，使用 `std.testing.allocator` 进行测试。

### Q: 如何支持多线程？

A: 当前版本为单线程设计，多线程支持计划在未来版本中添加。

### Q: 如何集成到现有项目？

A: 将 zlink 作为 Zig 依赖添加到 `build.zig.zon`，然后在 `build.zig` 中添加依赖。

## 下一步

- 阅读 [API 文档](03_api.md) 了解详细接口
- 阅读 [架构文档](02_architecture.md) 了解内部实现
- 查看 `tests/` 目录中的测试用例
- 查看 `examples/` 目录中的示例代码
