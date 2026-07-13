# zlink API 文档

> 文档状态：stable  
> 适用分支：main  
> 校对范围：`docs/03_api.md`、`src/lib.zig`、`src/core/engine.zig`、`src/core/config.zig`  
> 最近校对时间：2026-04-07T15:40:00Z

## 概述

`zlink` 是一个轻量级协议栈核心库，提供 L2-L4 协议处理能力。本文档描述当前公开 API 边界及其推荐用法。

## 相关文档

- [01_guide.md](01_guide.md)
- [02_architecture.md](02_architecture.md)
- [05_limits.md](05_limits.md)
- [11_tuning.md](11_tuning.md)

## API 稳定性分类

| 分类 | 含义 | 策略 |
|---|---|---|
| `FROZEN` | 冻结接口 | 不接受破坏性变更 |
| `STABLE` | 稳定公共 API | 允许向后兼容演进 |
| `INTERNAL` | 内部接口 | 不保证兼容性 |

## 核心类型

### Engine

主协议引擎，负责：

- 协议状态推进
- 会话与监听器管理
- 事件派发
- 待发送帧管理
- 定时器驱动

> 非测试构建中，推荐使用 `Engine.initWithCc()` 注入拥塞控制。  
> `Engine.init()` 仅适用于测试场景。

```zig
pub fn initWithCc(
    allocator: std.mem.Allocator,
    cfg: Config,
    cc: CongestionControl,
) Error!Engine

pub fn initWithFull(
    allocator: std.mem.Allocator,
    cfg: Config,
    cc: CongestionControl,
    platform: Platform,
) Error!Engine

pub fn deinit(self: *Engine) void
pub fn advance(self: *Engine, now_ns: u64) Error!void
pub fn pollEvent(self: *Engine) ?Event
pub fn pollEvents(self: *Engine, out: []Event) usize
```

**稳定性**：`STABLE`

### ConnHandle

表示一个已建立或已创建的连接句柄。

```zig
const conn = try engine.openUdp(12345);
const conn2 = try engine.connect(remote_ip, remote_port);
```

**稳定性**：`FROZEN`

### ListenerHandle

表示一个 TCP 监听器句柄。

```zig
const listener = try engine.listen(80);
const conn = try engine.accept(listener);
```

**稳定性**：`FROZEN`

## UDP API

### openUdp

创建一个 UDP 连接句柄。

```zig
pub fn openUdp(self: *Engine, local_port: Port) Error!ConnHandle
```

**参数**：
- `local_port`：本地端口号

**返回**：
- 连接句柄

**稳定性**：`STABLE`

### openUdp6

创建一个 IPv6 UDP 连接句柄。

```zig
pub fn openUdp6(self: *Engine, local_port: Port) Error!ConnHandle
```

**参数**：
- `local_port`：本地端口号

**返回**：
- 连接句柄

**稳定性**：`STABLE`

### sendTo

向显式指定的 IPv4 目标发送 UDP 数据报。

```zig
pub fn sendTo(
    self: *Engine,
    conn: ConnHandle,
    dst_ip: Ipv4Addr,
    dst_port: Port,
    data: []const u8,
) Error!usize
```

**参数**：
- `conn`：连接句柄
- `dst_ip`：目标 IPv4 地址
- `dst_port`：目标端口
- `data`：负载数据

**返回**：
- 已接受的字节数

**稳定性**：`STABLE`

### sendTo6

向显式指定的 IPv6 目标发送 UDP 数据报。

```zig
pub fn sendTo6(
    self: *Engine,
    conn: ConnHandle,
    dst_ip: Ipv6Addr,
    dst_port: Port,
    data: []const u8,
) Error!usize
```

**参数**：
- `conn`：连接句柄
- `dst_ip`：目标 IPv6 地址
- `dst_port`：目标端口
- `data`：负载数据

**返回**：
- 已接受的字节数

**稳定性**：`STABLE`

### send

通过已存在的会话发送数据。

```zig
pub fn send(self: *Engine, conn: ConnHandle, data: []const u8) Error!usize
```

**说明**：
- 对 UDP 会话，使用会话中已经记录的对端地址与端口。
- 对 TCP 会话，当前这是一个 copy-in 发送接口。
- 若 TCP 发送窗口或拥塞控制当前不允许发送，可能返回 `WouldBlock`。

**稳定性**：`STABLE`

## TCP API

### listen

创建一个 TCP 监听器。

```zig
pub fn listen(self: *Engine, local_port: Port) Error!ListenerHandle
```

**参数**：
- `local_port`：本地监听端口

**返回**：
- 监听器句柄

**稳定性**：`STABLE`

### listen6

创建一个 IPv6 TCP 监听器。

```zig
pub fn listen6(self: *Engine, local_port: Port) Error!ListenerHandle
```

**参数**：
- `local_port`：本地监听端口

**返回**：
- 监听器句柄

**稳定性**：`STABLE`

### accept

接受一个待处理的 TCP 连接。

```zig
pub fn accept(self: *Engine, listener: ListenerHandle) Error!ConnHandle
```

**参数**：
- `listener`：监听器句柄

**返回**：
- 已接受连接的句柄

**稳定性**：`STABLE`

### connect

发起一个 IPv4 TCP 出站连接。

```zig
pub fn connect(self: *Engine, remote_ip: Ipv4Addr, remote_port: Port) Error!ConnHandle
```

**参数**：
- `remote_ip`：目标 IPv4 地址
- `remote_port`：目标端口

**返回**：
- 连接句柄

**说明**：
- 连接建立是异步的。
- 需要轮询 `connected` 事件确认连接建立完成。

**稳定性**：`STABLE`

### connect6

发起一个 IPv6 TCP 出站连接。

```zig
pub fn connect6(self: *Engine, remote_ip: Ipv6Addr, remote_port: Port) Error!ConnHandle
```

**参数**：
- `remote_ip`：目标 IPv6 地址
- `remote_port`：目标端口

**返回**：
- 连接句柄

**稳定性**：`STABLE`

### close

关闭连接。

```zig
pub fn close(self: *Engine, conn: ConnHandle) Error!void
```

**参数**：
- `conn`：连接句柄

**稳定性**：`STABLE`

### abort

中止连接，并在适用时发送 RST。

```zig
pub fn abort(self: *Engine, conn: ConnHandle) Error!void
```

**参数**：
- `conn`：连接句柄

**稳定性**：`STABLE`

## 事件系统

### EventType

```zig
pub const EventType = enum(u8) {
    accept_ready,
    connected,
    recv_ready,
    send_ready,
    closed,
    reset,
    err,
};
```

### Event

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

**返回**：
- 下一个事件；若当前无事件则返回 `null`

**稳定性**：`STABLE`

### pollEvents

批量轮询多个事件。

```zig
pub fn pollEvents(self: *Engine, out: []Event) usize
```

**参数**：
- `out`：事件输出缓冲区

**返回**：
- 实际写入的事件数量

**稳定性**：`STABLE`

## 帧处理

### ingestBatch

接收并处理一批原始网络帧。配合高性能驱动（如 DPDK, AF_XDP）使用。

```zig
pub fn ingestBatch(self: *Engine, frames: []const *PacketBuf, now_ns: u64) void
```

**参数**：
- `frames`：`PacketBuf` 指针数组
- `now_ns`：当前纳秒时间戳

**说明**：
- 内部采用 AVX-512 向量化解析优化。
- 会自动处理 L2 解析、L3/L4 分发以及会话匹配。
- 采用零拷贝设计，`PacketBuf` 应从 `Engine.pool` 分配。

**稳定性**：`STABLE`

### peekTx

查看当前待发送帧元数据。

```zig
pub fn peekTx(self: *const Engine) ?TxFrameMeta
```

**返回**：
- 待发送帧元数据；若当前无待发送帧则返回 `null`

**稳定性**：`STABLE`

### writeNextTx

将下一个待发送帧序列化到调用方提供的缓冲区。

```zig
pub fn writeNextTx(self: *Engine, out: []u8) Error!usize
```

**参数**：
- `out`：输出缓冲区

**返回**：
- 写入的字节数

**说明**：
- `writeNextTx()` 是兼容性序列化接口。
- 更适合测试与简单集成。
- 若 TX 使用链式 `sendBuf` 结构，上层应优先直接消费引擎持有的待发送缓冲。

**稳定性**：`STABLE`

## 配置

### Config

```zig
pub const Config = struct {
    iface: Iface,
    ipv6_addr: ?Ipv6Addr = null,
    memory: MemoryConfig = .{},
    tables: TableConfig = .{},
    timers: TimerConfig = .{},
    tcp: TcpConfig = .{},
    reassembly: ReassemblyConfig = .{},
    hash_seed: ?[16]u8 = null,
    enable_stats: bool = true,
    debug_mode: bool = false,
    single_threaded: bool = true,
    offload: OffloadConfig = .{},
    zero_copy: bool = false,
}
```
```

### defaultConfig

```zig
pub fn defaultConfig() Config
```

**稳定性**：`STABLE`

## 错误处理

### Error

```zig
pub const Error = error{
    Invalid,
    NoMem,
    NotFound,
    AlreadyExists,
    Timeout,
    Closed,
    Reset,
    NotSupported,
    ArpIncomplete,
    QueueFull,
    WouldBlock,
};
```

## 统计信息

### Stats

```zig
pub const Stats = struct {
    rx_frames: u64 = 0,
    tx_frames: u64 = 0,
    dropped_frames: u64 = 0,
    udp_datagrams: u64 = 0,
    tcp_segments: u64 = 0,
    rx_dropped_unsupported_proto: u64 = 0,
    rx_dropped_invalid_frame: u64 = 0,
    rx_dropped_checksum_fail: u64 = 0,
    tx_dropped_queue_full: u64 = 0,
    pool_alloc_failures: u64 = 0,
    rx_ring_alloc_failures: u64 = 0,
    session_lookup_hits: u64 = 0,
    session_lookup_misses: u64 = 0,
    listener_lookup_hits: u64 = 0,
    listener_lookup_misses: u64 = 0,
    max_exact_collision_chain: u32 = 0,
    max_listener_collision_chain: u32 = 0,
    avg_exact_bucket_depth_x100: u32 = 0,
    avg_listener_bucket_depth_x100: u32 = 0,
    tx_ring_depth: u32 = 0,
    event_queue_depth: u32 = 0,
    event_queue_dropped: u64 = 0,
    rx_queue_dropped: u64 = 0,
    rx_queue_cleared_packets: u64 = 0,
    reassembly_dropped: u64 = 0,
    pool_available_2048: u32 = 0,
    pool_available_512: u32 = 0,
    pool_available_256: u32 = 0,
    tcp_flow_cache_hits: u64 = 0,
    tcp_flow_cache_misses: u64 = 0,
    tcp_last_flow_hits: u64 = 0,
    udp_flow_cache_hits: u64 = 0,
    udp_flow_cache_misses: u64 = 0,
}
```
```

### getStats

```zig
pub fn getStats(self: *const Engine) Stats
```

**稳定性**：`STABLE`

## 定时器

### advance

```zig
pub fn advance(self: *Engine, now_ns: u64) Error!void
```

**参数**：
- `now_ns`：当前纳秒时间戳

**稳定性**：`STABLE`