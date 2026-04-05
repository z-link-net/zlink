/// 数据分发模块
/// Data delivery module
///
/// 功能说明：
/// - 将接收到的数据分发到对应的套接字
/// - 支持UDP和TCP数据分发
/// - 管理接收队列

const core = @import("../core/types.zig");
const types = @import("types.zig");
const mem = @import("../mem/buffer.zig");

/// 接收队列条目
/// Receive queue entry
pub const RxEntry = struct {
    /// 缓冲区指针
    buf: *mem.Buffer,
    /// 负载偏移
    payload_off: u16,
    /// 负载长度
    payload_len: u16,
    /// 源IP地址
    src_ip: core.Ipv4Addr,
    /// 源端口
    src_port: core.Port,
};

/// 接收队列
/// Receive queue
pub const RxQueue = struct {
    /// 条目数组
    entries: [RX_QUEUE_SIZE]RxEntry,
    /// 头索引
    head: u16,
    /// 尾索引
    tail: u16,
    /// 元素数量
    count: u16,

    /// 接收队列大小
    /// Receive queue size
    pub const RX_QUEUE_SIZE: u16 = 256;

    /// 初始化接收队列
    /// Initialize receive queue
    pub fn init() RxQueue {
        return RxQueue{
            .entries = undefined,
            .head = 0,
            .tail = 0,
            .count = 0,
        };
    }

    /// 入队
    /// Enqueue an entry
    pub fn push(self: *RxQueue, entry: RxEntry) core.Error!void {
        if (self.count >= RX_QUEUE_SIZE) return core.Error.NoMem;

        self.entries[self.tail] = entry;
        self.tail = (self.tail + 1) % RX_QUEUE_SIZE;
        self.count += 1;
    }

    /// 出队
    /// Dequeue an entry
    pub fn pop(self: *RxQueue) ?RxEntry {
        if (self.count == 0) return null;

        const entry = self.entries[self.head];
        self.head = (self.head + 1) % RX_QUEUE_SIZE;
        self.count -= 1;
        return entry;
    }

    /// 获取队列元素数量
    /// Get queue count
    pub fn len(self: *const RxQueue) u16 {
        return self.count;
    }

    /// 检查队列是否为空
    /// Check if queue is empty
    pub fn isEmpty(self: *const RxQueue) bool {
        return self.count == 0;
    }

    /// 检查队列是否已满
    /// Check if queue is full
    pub fn isFull(self: *const RxQueue) bool {
        return self.count >= RX_QUEUE_SIZE;
    }

    /// 清空队列
    /// Clear queue
    pub fn clear(self: *RxQueue) void {
        self.head = 0;
        self.tail = 0;
        self.count = 0;
    }
};

/// 连接接收队列别名
/// Connection receive queue alias
pub const ConnRxQueue = RxQueue;

/// 连接接收条目别名
/// Connection receive entry alias
pub const ConnRxEntry = RxEntry;

/// 最大套接字数量
/// Maximum number of sockets
pub const MAX_SOCKETS: usize = 1024;

/// 连接接收队列表（全局状态）
/// Connection receive queue table (global state)
///
/// @deprecated 该全局变量破坏 Engine 实例隔离语义
/// @migration 后续应迁入 Engine 结构体：
///   1. 在 Engine 中添加字段：conn_rx_queues: []ConnRxQueue
///   2. 修改所有函数签名，添加 queue 参数
///   3. 更新调用点通过 engine.conn_rx_queues 访问
///
/// 当前保留原因：
/// - 单实例场景下工作正常
/// - 修改影响范围大（api.zig, udp.zig, tcp.zig, tcp/input.zig）
/// - 需要配合 Session ID 到 Engine 实例的映射机制
///
/// 风险提示：
/// - 多 Engine 实例场景下数据会互相污染
/// - 禁止在多实例场景下使用该模块
pub var conn_rx_queues: [MAX_SOCKETS]ConnRxQueue = [_]ConnRxQueue{ConnRxQueue.init()} ** MAX_SOCKETS;

/// 过渡期别名：当前实现仍有 socket 语义调用点
/// Transitional alias for current socket-oriented call sites
/// @deprecated 使用 engine.conn_rx_queues 替代
pub const socket_rx_queues = &conn_rx_queues;

/// 分发UDP数据到连接
/// Deliver UDP data to connection
pub fn udp(sock: types.SocketId, buf: *mem.Buffer) void {
    if (sock == types.SOCKET_ID_INVALID or sock >= MAX_SOCKETS) return;

    var queue = &conn_rx_queues[sock];

    const entry = RxEntry{
        .buf = buf,
        .payload_off = 0,
        .payload_len = buf.len,
        .src_ip = 0,
        .src_port = 0,
    };

    queue.push(entry) catch {};
}

/// 通过连接句柄分发UDP数据
/// Deliver UDP data by connection handle
pub fn udpHandle(handle: types.ConnHandle, buf: *mem.Buffer) void {
    if (!handle.isValid()) return;
    udp(@intCast(handle.slot), buf);
}

/// 分发TCP数据到连接
/// Deliver TCP data to connection
pub fn tcp(sock: types.SocketId, buf: *mem.Buffer, payload_off: u16, payload_len: u16) void {
    if (sock == types.SOCKET_ID_INVALID or sock >= MAX_SOCKETS) return;

    var queue = &conn_rx_queues[sock];

    const entry = RxEntry{
        .buf = buf,
        .payload_off = payload_off,
        .payload_len = payload_len,
        .src_ip = 0,
        .src_port = 0,
    };

    queue.push(entry) catch {};
}

/// 通过连接句柄分发TCP数据
/// Deliver TCP data by connection handle
pub fn tcpHandle(handle: types.ConnHandle, buf: *mem.Buffer, payload_off: u16, payload_len: u16) void {
    if (!handle.isValid()) return;
    tcp(@intCast(handle.slot), buf, payload_off, payload_len);
}

/// 从连接接收队列获取数据
/// Receive data from connection receive queue
pub fn recvFromQueue(sock: types.SocketId) ?RxEntry {
    if (sock == types.SOCKET_ID_INVALID or sock >= MAX_SOCKETS) return null;

    var queue = &conn_rx_queues[sock];
    return queue.pop();
}

/// 通过连接句柄从接收队列获取数据
/// Receive data from queue by connection handle
pub fn recvFromConn(handle: types.ConnHandle) ?ConnRxEntry {
    if (!handle.isValid()) return null;
    return recvFromQueue(@intCast(handle.slot));
}

/// 获取连接接收队列长度
/// Get connection receive queue length
pub fn queueLen(sock: types.SocketId) u16 {
    if (sock == types.SOCKET_ID_INVALID or sock >= MAX_SOCKETS) return 0;

    return conn_rx_queues[sock].len();
}

/// 通过连接句柄获取接收队列长度
/// Get receive queue length by connection handle
pub fn queueLenConn(handle: types.ConnHandle) u16 {
    if (!handle.isValid()) return 0;
    return queueLen(@intCast(handle.slot));
}

/// 初始化连接接收队列
/// Initialize connection receive queue
pub fn initQueue(sock: types.SocketId) void {
    if (sock == types.SOCKET_ID_INVALID or sock >= MAX_SOCKETS) return;

    conn_rx_queues[sock] = ConnRxQueue.init();
}

/// 清空连接接收队列
/// Clear connection receive queue
pub fn clearQueue(sock: types.SocketId) void {
    if (sock == types.SOCKET_ID_INVALID or sock >= MAX_SOCKETS) return;

    conn_rx_queues[sock].clear();
}

/// 通过连接句柄清空接收队列
/// Clear receive queue by connection handle
pub fn clearConnQueue(handle: types.ConnHandle) void {
    if (!handle.isValid()) return;
    clearQueue(@intCast(handle.slot));
}

test "rx queue operations" {
    const testing = @import("std").testing;

    var queue = RxQueue.init();

    try testing.expect(queue.isEmpty());
    try testing.expectEqual(@as(u16, 0), queue.len());

    var data: [64]u8 = undefined;
    var buf = mem.Buffer{
        .data = &data,
        .head = 64,
        .len = 0,
        .capacity = 64,
        .owner_core = 0,
        .refcnt = 1,
        .flags = .{},
    };

    const entry = RxEntry{
        .buf = &buf,
        .payload_off = 0,
        .payload_len = 10,
        .src_ip = 0xC0A80101,
        .src_port = 80,
    };

    try queue.push(entry);
    try testing.expect(!queue.isEmpty());
    try testing.expectEqual(@as(u16, 1), queue.len());

    const popped = queue.pop();
    try testing.expect(popped != null);
    try testing.expectEqual(@as(u16, 10), popped.?.payload_len);
    try testing.expect(queue.isEmpty());
}
