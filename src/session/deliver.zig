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

const buffer_mod = @import("../mem/buffer.zig");

pub const RxEntry = struct {
    pkt: *buffer_mod.PacketBuf,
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

    pub fn clear(self: *RxQueue, pool: anytype) void {
        while (self.pop()) |entry| {
            pool.free(entry.pkt);
        }
        self.head = 0;
        self.tail = 0;
        self.count = 0;
    }
};

pub const ConnRxQueue = RxQueue;
pub const ConnRxEntry = RxEntry;

fn validSock(queues: []ConnRxQueue, sock: types.SocketId) bool {
    return sock != types.SOCKET_ID_INVALID and sock < queues.len;
}

pub fn enqueuePacket(
    queues: []ConnRxQueue,
    sock: types.SocketId,
    pkt: *buffer_mod.PacketBuf,
    src_ip: core.Ipv4Addr,
    src_port: core.Port,
) core.Error!void {
    if (!validSock(queues, sock)) return;

    try queues[sock].pushOwned(.{
        .pkt = pkt,
        .src_ip = src_ip,
        .src_port = src_port,
    });
}

pub fn enqueuePacketToConn(
    queues: []ConnRxQueue,
    handle: types.ConnHandle,
    pkt: *buffer_mod.PacketBuf,
) core.Error!void {
    if (!handle.isValid()) return;
    return enqueuePacket(queues, @intCast(handle.slot), pkt, 0, 0);
}

pub fn recvFromQueue(queues: []ConnRxQueue, sock: types.SocketId) ?RxEntry {
    if (!validSock(queues, sock)) return null;
    return queues[sock].pop();
}

pub fn recvFromConn(queues: []ConnRxQueue, handle: types.ConnHandle) ?ConnRxEntry {
    if (!handle.isValid()) return null;
    return recvFromQueue(queues, @intCast(handle.slot));
}

pub fn peekFromQueue(queues: []ConnRxQueue, sock: types.SocketId) ?*const RxEntry {
    if (!validSock(queues, sock)) return null;
    return queues[sock].peek();
}

pub fn peekFromConn(queues: []ConnRxQueue, handle: types.ConnHandle) ?*const ConnRxEntry {
    if (!handle.isValid()) return null;
    return peekFromQueue(queues, @intCast(handle.slot));
}

pub fn queueLen(queues: []ConnRxQueue, sock: types.SocketId) u16 {
    if (!validSock(queues, sock)) return 0;
    return queues[sock].len();
}

pub fn queueLenConn(queues: []ConnRxQueue, handle: types.ConnHandle) u16 {
    if (!handle.isValid()) return 0;
    return queueLen(queues, @intCast(handle.slot));
}

pub fn clearQueue(pool: anytype, queues: []ConnRxQueue, sock: types.SocketId) void {
    if (!validSock(queues, sock)) return;
    queues[sock].clear(pool);
}

pub fn clearConnQueue(pool: anytype, queues: []ConnRxQueue, handle: types.ConnHandle) void {
    if (!handle.isValid()) return;
    clearQueue(pool, queues, @intCast(handle.slot));
}

pub fn clearAllQueues(pool: anytype, queues: []ConnRxQueue) void {
    for (queues) |*queue| {
        queue.clear(pool);
    }
}

test "rx queue operations" {
    const testing = std.testing;

    var queue = RxQueue.init();
    try testing.expect(queue.isEmpty());
    try testing.expectEqual(@as(u16, 0), queue.len());

    const pkt = try testing.allocator.create(buffer_mod.PacketBuf);
    defer testing.allocator.destroy(pkt);
    pkt.* = .{
        .buf_addr = @constCast("hello".ptr),
        .buf_len = 5,
        .data_off = 0,
        .data_len = 5,
        .owner_core = 0,
        .refcnt = 1,
        .ol_flags = 0,
        .next = null,
        .l2_len = 0,
        .l3_len = 0,
        .l4_len = 0,
        .seq = 0,
        .tx_time_ns = 0,
    };

    try queue.pushOwned(.{
        .pkt = pkt,
        .src_ip = 0xC0A80101,
        .src_port = 80,
    });

    try testing.expect(!queue.isEmpty());
    try testing.expectEqual(@as(u16, 1), queue.len());
    try testing.expect(queue.peek() != null);

    const popped = queue.pop();
    try testing.expect(popped != null);
    try testing.expectEqualStrings("hello", popped.?.pkt.head());
    try testing.expect(queue.isEmpty());
}
