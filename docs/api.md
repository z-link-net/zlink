# zlink API 文档

> **License**: Apache License 2.0

## 概述

zlink 是一个轻量级网络协议栈，提供 L2-L4 层协议处理能力。本文档描述公共 API 接口及其使用方法。

## 参数调优指引

- 参数分层与导出边界: [tuning.md](file:///root/zlink/docs/tuning.md)
- 运行边界与资源限制: [limits.md](file:///root/zlink/docs/limits.md)
- 架构说明: [architecture.md](file:///root/zlink/docs/architecture.md)
- 使用指南: [guide.md](file:///root/zlink/docs/guide.md)

## API 稳定性分类

| 分类 | 含义 | 变更策略 |
|------|------|----------|
| `FROZEN` | 冻结接口，永不变更 | 仅修复安全漏洞 |
| `STABLE` | 稳定接口，向后兼容 | 提前 2 个版本通知弃用 |
| `DEPRECATED` | 弃用接口，即将移除 | 提供迁移路径 |
| `INTERNAL` | 内部接口，不保证兼容 | 仅限内部使用 |

## 核心类型

### Engine

主协议引擎，管理所有协议状态和事件。

```zig
const zlink = @import("zlink");

// 初始化引擎
var engine = try zlink.Engine.init(allocator, zlink.defaultConfig());
defer engine.deinit();

// 推进协议时间
try engine.advance(now_ns);

// 轮询事件
while (engine.pollEvent()) |ev| {
    switch (ev.typ) {
        .accept_ready => // 处理新连接
        .connected => // 连接已建立
        .recv_ready => // 有数据可读
        .send_ready => // 可发送数据
        .closed => // 连接已关闭
        .reset => // 连接被重置
        .err => // 错误发生
    }
}
```

**稳定性**: `STABLE`

### ConnHandle

连接句柄，代表一个已建立的连接。

```zig
const conn = try engine.openUdp(12345);
const conn = try engine.connect(remote_ip, remote_port);
```

**稳定性**: `FROZEN`

### ListenerHandle

监听器句柄，代表一个 TCP 监听器。

```zig
const listener = try engine.listen(80);
const conn = try engine.accept(listener);
```

**稳定性**: `FROZEN`

## UDP API

### openUdp

创建 UDP 连接句柄。

```zig
pub fn openUdp(self: *Engine, local_port: Port) Error!ConnHandle
```

**参数**:
- `local_port`: 本地端口号

**返回**: 连接句柄

**稳定性**: `STABLE`

### openUdp6

创建 IPv6 UDP 连接句柄。

```zig
pub fn openUdp6(self: *Engine, local_port: Port) Error!ConnHandle
```

**稳定性**: `STABLE`

### sendTo

发送 UDP 数据。

```zig
pub fn sendTo(self: *Engine, conn: ConnHandle, dst_ip: Ipv4Addr, dst_port: Port, data: []const u8) Error!usize
```

**参数**:
- `conn`: 连接句柄
- `dst_ip`: 目标 IP 地址
- `dst_port`: 目标端口
- `data`: 待发送数据

**返回**: 发送的字节数

**稳定性**: `STABLE`

### send

发送 UDP 数据（使用预设目标）。

```zig
pub fn send(self: *Engine, conn: ConnHandle, data: []const u8) Error!usize
```

**稳定性**: `STABLE`

## TCP API

### listen

创建 TCP 监听器。

```zig
pub fn listen(self: *Engine, local_port: Port) Error!ListenerHandle
```

**参数**:
- `local_port`: 本地监听端口

**返回**: 监听器句柄

**稳定性**: `STABLE`

### listen6

创建 IPv6 TCP 监听器。

```zig
pub fn listen6(self: *Engine, local_port: Port) Error!ListenerHandle
```

**稳定性**: `STABLE`

### accept

接受新连接。

```zig
pub fn accept(self: *Engine, listener: ListenerHandle) Error!ConnHandle
```

**参数**:
- `listener`: 监听器句柄

**返回**: 新连接句柄

**稳定性**: `STABLE`

### connect

发起 TCP 连接。

```zig
pub fn connect(self: *Engine, remote_ip: Ipv4Addr, remote_port: Port) Error!ConnHandle
```

**参数**:
- `remote_ip`: 目标 IP 地址
- `remote_port`: 目标端口

**返回**: 连接句柄

**注意**: 连接是异步的，需要轮询 `connected` 事件确认连接建立

**稳定性**: `STABLE`

### connect6

发起 IPv6 TCP 连接。

```zig
pub fn connect6(self: *Engine, remote_port: Port) Error!ConnHandle
```

**稳定性**: `STABLE`

### close

关闭连接。

```zig
pub fn close(self: *Engine, conn: ConnHandle) Error!void
```

**参数**:
- `conn`: 连接句柄

**稳定性**: `STABLE`

### abort

中止连接（发送 RST）。

```zig
pub fn abort(self: *Engine, conn: ConnHandle) Error!void
```

**稳定性**: `STABLE`

## 事件系统

### EventType

事件类型枚举。

```zig
pub const EventType = enum(u8) {
    accept_ready,  // TCP 监听器收到 SYN 包
    connected,     // TCP 连接已建立
    recv_ready,    // 有数据可读
    send_ready,    // 可发送数据
    closed,        // 连接已关闭
    reset,         // 连接被重置
    err,           // 错误发生
};
```

### Event

事件结构体。

```zig
pub const Event = struct {
    typ: EventType,
    conn: ?ConnHandle = null,
    listener: ?ListenerHandle = null,
    l3_proto: ?EventL3Proto = null,
    l4_proto: ?EventL4Proto = null,
    readable_bytes: u32 = 0,
    writable_bytes: u32 = 0,
    err: ?Error = null,
};
```

### pollEvent

轮询下一个事件。

```zig
pub fn pollEvent(self: *Engine) ?Event
```

**返回**: 下一个事件，或 `null` 表示无事件

**稳定性**: `STABLE`

### pollEvents

批量轮询事件。

```zig
pub fn pollEvents(self: *Engine, out: []Event) usize
```

**参数**:
- `out`: 事件输出缓冲区

**返回**: 实际事件数量

**稳定性**: `STABLE`

## 帧处理

### ingestFrame

接收并处理网络帧。

```zig
pub fn ingestFrame(self: *Engine, frame: Frame) Error!void
```

**参数**:
- `frame`: 网络帧数据

**稳定性**: `STABLE`

### writeNextTx

获取下一个待发送帧。

```zig
pub fn writeNextTx(self: *Engine, out: []u8) Error!usize
```

**参数**:
- `out`: 输出缓冲区

**返回**: 写入的字节数

**稳定性**: `STABLE`

## 配置

### Config

引擎配置结构体。

```zig
pub const Config = struct {
    iface: Iface,           // 网络接口配置
    ipv6_addr: ?Ipv6Addr,   // IPv6 地址
    memory: MemoryConfig,   // 内存配置
    tables: TableConfig,    // 表容量配置
    timers: TimerConfig,    // 定时器配置
    enable_stats: bool,     // 启用统计
    debug_mode: bool,       // 调试模式
};
```

### defaultConfig

获取默认配置。

```zig
pub fn defaultConfig() Config
```

**稳定性**: `STABLE`

## 错误处理

### Error

错误类型枚举。

```zig
pub const Error = error{
    Invalid,      // 无效数据
    NoMem,        // 内存不足
    NotFound,     // 未找到
    WouldBlock,   // 非阻塞操作
    NotSupported, // 不支持
    Closed,       // 已关闭
    Timeout,      // 超时
};
```

## 性能统计

### Stats

统计信息结构体。

```zig
pub const Stats = struct {
    rx_frames: u64,    // 接收帧数
    tx_frames: u64,    // 发送帧数
    rx_bytes: u64,     // 接收字节数
    tx_bytes: u64,     // 发送字节数
    rx_errors: u64,    // 接收错误数
    tx_errors: u64,    // 发送错误数
};
```

### getStats

获取统计信息。

```zig
pub fn getStats(self: *const Engine) Stats
```

**稳定性**: `STABLE`

## 定时器

### advance

推进协议时间。

```zig
pub fn advance(self: *Engine, now_ns: u64) Error!void
```

**参数**:
- `now_ns`: 当前时间戳（纳秒）

**稳定性**: `STABLE`

### nextDeadline

获取下一个截止时间。

```zig
pub fn nextDeadline(self: *const Engine) ?u64
```

**返回**: 下一个截止时间（纳秒），或 `null` 表示无定时器

**稳定性**: `STABLE`

### scheduleCustomDeadline

调度自定义定时器。

```zig
pub fn scheduleCustomDeadline(self: *Engine, deadline_ns: u64, value: u64) Error!void
```

**参数**:
- `deadline_ns`: 截止时间（纳秒）
- `value`: 自定义值

**稳定性**: `STABLE`
