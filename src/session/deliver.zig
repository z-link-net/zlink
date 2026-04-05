/// 数据分发模块
/// Data delivery module
///
/// 功能说明：
/// - 管理 Engine 内部连接接收队列
/// - 对接收到的数据执行 copy-in
/// - 提供按 socket/handle 访问的队列工具
const std = @import("std");
const core = @import("../core/types.zig");
const types = @import("types.zig");

pub const RxEntry = struct {
    data: []u8,
    src_ip: core.Ipv4Addr,
    src_port: core.Port,
};

pub const RxQueue = struct {
    entries: [RX_QUEUE_SIZE]RxEntry,
    head: u16,
    tail: u16,
    count: u16,

    pub const RX_QUEUE_SIZE: u16 = 256;

    pub fn init() RxQueue {
        return RxQueue{
            .entries = undefined,
            .head = 0,
            .tail = 0,
            .count = 0,
        };
    }

    pub fn pushOwned(self: *RxQueue, entry: RxEntry) core.Error!void {
        if (self.count >= RX_QUEUE_SIZE) return core.Error.NoMem;
        self.entries[self.tail] = entry;
        self.tail = (self.tail + 1) % RX_QUEUE_SIZE;
        self.count += 1;
    }

    pub fn pop(self: *RxQueue) ?RxEntry {
        if (self.count == 0) return null;
        const entry = self.entries[self.head];
        self.head = (self.head + 1) % RX_QUEUE_SIZE;
        self.count -= 1;
        return entry;
    }

    pub fn peek(self: *const RxQueue) ?*const RxEntry {
        if (self.count == 0) return null;
        return &self.entries[self.head];
    }

    pub fn len(self: *const RxQueue) u16 {
        return self.count;
    }

    pub fn isEmpty(self: *const RxQueue) bool {
        return self.count == 0;
    }

    pub fn clear(self: *RxQueue, allocator: std.mem.Allocator) void {
        while (self.pop()) |entry| {
            allocator.free(entry.data);
        }
        self.head = 0;
        self.tail = 0;
        self.count = 0;
    }
};

pub const ConnRxQueue = RxQueue;
pub const ConnRxEntry = RxEntry;

pub const MAX_SOCKETS: usize = 1024;

fn enqueue(
    allocator: std.mem.Allocator,
    queues: []ConnRxQueue,
    sock: types.SocketId,
    payload: []const u8,
    src_ip: core.Ipv4Addr,
    src_port: core.Port,
) core.Error!void {
    if (sock == types.SOCKET_ID_INVALID or sock >= MAX_SOCKETS) return;

    const owned = allocator.alloc(u8, payload.len) catch return core.Error.NoMem;
    errdefer allocator.free(owned);
    @memcpy(owned, payload);

    try queues[sock].pushOwned(.{
        .data = owned,
        .src_ip = src_ip,
        .src_port = src_port,
    });
}

pub fn enqueueToSocket(
    allocator: std.mem.Allocator,
    queues: []ConnRxQueue,
    sock: types.SocketId,
    payload: []const u8,
) core.Error!void {
    return enqueue(allocator, queues, sock, payload, 0, 0);
}

pub fn enqueueToConn(
    allocator: std.mem.Allocator,
    queues: []ConnRxQueue,
    handle: types.ConnHandle,
    payload: []const u8,
) core.Error!void {
    if (!handle.isValid()) return;
    return enqueue(allocator, queues, @intCast(handle.slot), payload, 0, 0);
}

pub fn recvFromQueue(queues: []ConnRxQueue, sock: types.SocketId) ?RxEntry {
    if (sock == types.SOCKET_ID_INVALID or sock >= MAX_SOCKETS) return null;
    return queues[sock].pop();
}

pub fn recvFromConn(queues: []ConnRxQueue, handle: types.ConnHandle) ?ConnRxEntry {
    if (!handle.isValid()) return null;
    return recvFromQueue(queues, @intCast(handle.slot));
}

pub fn peekFromQueue(queues: []ConnRxQueue, sock: types.SocketId) ?*const RxEntry {
    if (sock == types.SOCKET_ID_INVALID or sock >= MAX_SOCKETS) return null;
    return queues[sock].peek();
}

pub fn peekFromConn(queues: []ConnRxQueue, handle: types.ConnHandle) ?*const ConnRxEntry {
    if (!handle.isValid()) return null;
    return peekFromQueue(queues, @intCast(handle.slot));
}

pub fn queueLen(queues: []ConnRxQueue, sock: types.SocketId) u16 {
    if (sock == types.SOCKET_ID_INVALID or sock >= MAX_SOCKETS) return 0;
    return queues[sock].len();
}

pub fn queueLenConn(queues: []ConnRxQueue, handle: types.ConnHandle) u16 {
    if (!handle.isValid()) return 0;
    return queueLen(queues, @intCast(handle.slot));
}

pub fn clearQueue(allocator: std.mem.Allocator, queues: []ConnRxQueue, sock: types.SocketId) void {
    if (sock == types.SOCKET_ID_INVALID or sock >= MAX_SOCKETS) return;
    queues[sock].clear(allocator);
}

pub fn clearConnQueue(allocator: std.mem.Allocator, queues: []ConnRxQueue, handle: types.ConnHandle) void {
    if (!handle.isValid()) return;
    clearQueue(allocator, queues, @intCast(handle.slot));
}

pub fn clearAllQueues(allocator: std.mem.Allocator, queues: []ConnRxQueue) void {
    for (queues) |*queue| {
        queue.clear(allocator);
    }
}

test "rx queue operations" {
    const testing = std.testing;

    var queue = RxQueue.init();
    try testing.expect(queue.isEmpty());
    try testing.expectEqual(@as(u16, 0), queue.len());

    const owned = try testing.allocator.dupe(u8, "hello");
    try queue.pushOwned(.{
        .data = owned,
        .src_ip = 0xC0A80101,
        .src_port = 80,
    });

    try testing.expect(!queue.isEmpty());
    try testing.expectEqual(@as(u16, 1), queue.len());
    try testing.expect(queue.peek() != null);

    const popped = queue.pop();
    try testing.expect(popped != null);
    defer testing.allocator.free(popped.?.data);
    try testing.expectEqualStrings("hello", popped.?.data);
    try testing.expect(queue.isEmpty());
}
