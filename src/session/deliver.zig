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

/// 套接字接收队列表
/// Socket receive queue table
pub var socket_rx_queues: [MAX_SOCKETS]RxQueue = [_]RxQueue{RxQueue.init()} ** MAX_SOCKETS;

/// 最大套接字数量
/// Maximum number of sockets
pub const MAX_SOCKETS: usize = 1024;

/// 分发UDP数据到套接字
/// Deliver UDP data to socket
pub fn udp(sock: types.SocketId, buf: *mem.Buffer) void {
    if (sock == types.SOCKET_ID_INVALID or sock >= MAX_SOCKETS) return;

    var queue = &socket_rx_queues[sock];

    const entry = RxEntry{
        .buf = buf,
        .payload_off = 0,
        .payload_len = buf.len,
        .src_ip = 0,
        .src_port = 0,
    };

    queue.push(entry) catch {};
}

/// 分发TCP数据到套接字
/// Deliver TCP data to socket
pub fn tcp(sock: types.SocketId, buf: *mem.Buffer, payload_off: u16, payload_len: u16) void {
    if (sock == types.SOCKET_ID_INVALID or sock >= MAX_SOCKETS) return;

    var queue = &socket_rx_queues[sock];

    const entry = RxEntry{
        .buf = buf,
        .payload_off = payload_off,
        .payload_len = payload_len,
        .src_ip = 0,
        .src_port = 0,
    };

    queue.push(entry) catch {};
}

/// 从套接字接收队列获取数据
/// Receive data from socket receive queue
pub fn recvFromQueue(sock: types.SocketId) ?RxEntry {
    if (sock == types.SOCKET_ID_INVALID or sock >= MAX_SOCKETS) return null;

    var queue = &socket_rx_queues[sock];
    return queue.pop();
}

/// 获取套接字接收队列长度
/// Get socket receive queue length
pub fn queueLen(sock: types.SocketId) u16 {
    if (sock == types.SOCKET_ID_INVALID or sock >= MAX_SOCKETS) return 0;

    return socket_rx_queues[sock].len();
}

/// 初始化套接字接收队列
/// Initialize socket receive queue
pub fn initQueue(sock: types.SocketId) void {
    if (sock == types.SOCKET_ID_INVALID or sock >= MAX_SOCKETS) return;

    socket_rx_queues[sock] = RxQueue.init();
}

/// 清空套接字接收队列
/// Clear socket receive queue
pub fn clearQueue(sock: types.SocketId) void {
    if (sock == types.SOCKET_ID_INVALID or sock >= MAX_SOCKETS) return;

    socket_rx_queues[sock].clear();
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
