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
const swallowed = @import("../utils/swallowed.zig");

pub const RxEntry = struct {
    pkt: *buffer_mod.PacketBuf,
    src_ip: core.Ipv4Addr,
    src_port: core.Port,
};

pub const RxQueue = struct {
    allocator: ?std.mem.Allocator,
    entries: []RxEntry,
    capacity: u16,
    head: u16,
    tail: u16,
    count: u16,
    total_bytes: u32 = 0,
    dropped_no_mem: u64,
    cleared_packets: u64,
    lock: std.atomic.Value(bool) = std.atomic.Value(bool).init(false),
    single_threaded: bool = true,

    pub const DEFAULT_RX_QUEUE_SIZE: u16 = 256;

        /// 初始化 RxQueue（使用默认容量和空分配器）
    pub fn init() RxQueue {
        return initWithCapacity(null, DEFAULT_RX_QUEUE_SIZE, null);
    }

        /// 使用指定分配器和容量初始化 RxQueue
    pub fn initWithAllocator(allocator: std.mem.Allocator, capacity: u16) core.Error!RxQueue {
        if (capacity == 0) return core.Error.Invalid;
        const entries = allocator.alloc(RxEntry, capacity) catch return core.Error.NoMem;
        return initWithCapacity(allocator, capacity, entries);
    }

    fn initWithCapacity(allocator: ?std.mem.Allocator, capacity: u16, entries: ?[]RxEntry) RxQueue {
        return RxQueue{
            .allocator = allocator,
            .entries = entries orelse &[_]RxEntry{},
            .capacity = capacity,
            .head = 0,
            .tail = 0,
            .count = 0,
            .total_bytes = 0,
            .dropped_no_mem = 0,
            .cleared_packets = 0,
            .lock = std.atomic.Value(bool).init(false),
            .single_threaded = true,
        };
    }

    fn acquire(self: *const RxQueue) void {
        if (self.single_threaded) return;
        var spins: usize = 0;
        while (@constCast(&self.lock).cmpxchgWeak(false, true, .acquire, .monotonic) != null) {
            spins += 1;
            if (spins < 64) {
                std.atomic.spinLoopHint();
            } else if (spins < 512) {
                std.atomic.spinLoopHint();
            } else {
                std.Thread.yield() catch {
                    swallowed.note(.thread_yield);
                };
                spins = 0;
            }
        }
    }

    fn release(self: *const RxQueue) void {
        if (self.single_threaded) return;
        @constCast(&self.lock).store(false, .release);
    }

        /// 释放 RxQueue 占用的内存并清空队列
    pub fn deinit(self: *RxQueue) void {
        self.acquire();
        defer self.release();
        if (self.allocator) |allocator| {
            allocator.free(self.entries);
        }
        self.allocator = null;
        self.entries = &[_]RxEntry{};
        self.capacity = 0;
        self.head = 0;
        self.tail = 0;
        @atomicStore(u16, &self.count, 0, .release);
        @atomicStore(u32, &self.total_bytes, 0, .release);
        self.dropped_no_mem = 0;
        self.cleared_packets = 0;
    }

        /// 入队一个数据包到队列尾部（队列满时丢弃并返回 NoMem）
    pub fn pushOwned(self: *RxQueue, entry: RxEntry) core.Error!void {
        self.acquire();
        defer self.release();
        if (self.count >= self.capacity) {
            self.dropped_no_mem += 1;
            return core.Error.NoMem;
        }
        self.entries[self.tail] = entry;
        self.tail = (self.tail + 1) % self.capacity;
        @atomicStore(u32, &self.total_bytes, self.total_bytes +% entry.pkt.data_len, .release);
        @atomicStore(u16, &self.count, self.count + 1, .release);
    }

        /// 从队列头部弹出一个数据包
    pub fn pop(self: *RxQueue) ?RxEntry {
        self.acquire();
        defer self.release();
        if (self.count == 0) return null;
        const entry = self.entries[self.head];
        self.head = (self.head + 1) % self.capacity;
        @atomicStore(u32, &self.total_bytes, self.total_bytes -% entry.pkt.data_len, .release);
        @atomicStore(u16, &self.count, self.count - 1, .release);
        return entry;
    }

        /// 查看队列头部数据包（不移除）
    pub fn peek(self: *const RxQueue) ?*const RxEntry {
        self.acquire();
        defer self.release();
        if (self.count == 0) return null;
        return &self.entries[self.head];
    }

        /// 获取当前队列中的元素数量（无锁原子读，避免打断生产/消费）
    pub fn len(self: *const RxQueue) u16 {
        return @atomicLoad(u16, &self.count, .acquire);
    }

        /// 获取当前队列中的总可读字节数（无锁原子读）
    pub fn totalBytes(self: *const RxQueue) u32 {
        return @atomicLoad(u32, &self.total_bytes, .acquire);
    }

        /// 检查队列是否为空（无锁原子读）
    pub fn isEmpty(self: *const RxQueue) bool {
        return self.len() == 0;
    }

        /// 清空队列并释放所有数据包到内存池
    pub fn clear(self: *RxQueue, pool: anytype) void {
        self.acquire();
        defer self.release();
        var cleared: u64 = 0;
        while (self.count > 0) {
            const entry = self.entries[self.head];
            self.head = (self.head + 1) % self.capacity;
            self.count -= 1;
            pool.free(entry.pkt);
            cleared += 1;
        }
        self.cleared_packets += cleared;
        self.head = 0;
        self.tail = 0;
        self.count = 0;
        self.total_bytes = 0;
    }
};

pub const ConnRxQueue = RxQueue;
pub const ConnRxEntry = RxEntry;

fn validSock(queues: []ConnRxQueue, sock: types.SocketId) bool {
    return sock > 0 and sock < queues.len;
}

    /// 向指定 Socket 的接收队列入队一个数据包（含源 IP 和源端口）
pub fn enqueuePacket(
    queues: []ConnRxQueue,
    sock: types.SocketId,
    pkt: *buffer_mod.PacketBuf,
    src_ip: core.Ipv4Addr,
    src_port: core.Port,
) core.Error!void {
    if (!validSock(queues, sock)) return core.Error.Invalid;

    try queues[sock].pushOwned(.{
        .pkt = pkt,
        .src_ip = src_ip,
        .src_port = src_port,
    });
}

    /// 向指定连接句柄的接收队列入队一个数据包（无源地址信息）
pub fn enqueuePacketToConn(
    queues: []ConnRxQueue,
    handle: types.ConnHandle,
    pkt: *buffer_mod.PacketBuf,
) core.Error!void {
    if (!handle.isValid()) return core.Error.Invalid;
    return enqueuePacket(queues, @intCast(handle.slot), pkt, 0, 0);
}

    /// 从指定 Socket 的接收队列弹出一个数据包
pub fn recvFromQueue(queues: []ConnRxQueue, sock: types.SocketId) ?RxEntry {
    if (!validSock(queues, sock)) return null;
    return queues[sock].pop();
}

    /// 从指定连接句柄的接收队列弹出一个数据包
pub fn recvFromConn(queues: []ConnRxQueue, handle: types.ConnHandle) ?ConnRxEntry {
    if (!handle.isValid()) return null;
    return recvFromQueue(queues, @intCast(handle.slot));
}

    /// 查看指定 Socket 接收队列的头部数据包（不移除）
pub fn peekFromQueue(queues: []ConnRxQueue, sock: types.SocketId) ?*const RxEntry {
    if (!validSock(queues, sock)) return null;
    return queues[sock].peek();
}

    /// 查看指定连接句柄接收队列的头部数据包（不移除）
pub fn peekFromConn(queues: []ConnRxQueue, handle: types.ConnHandle) ?*const ConnRxEntry {
    if (!handle.isValid()) return null;
    return peekFromQueue(queues, @intCast(handle.slot));
}

    /// 获取指定 Socket 接收队列的长度
pub fn queueLen(queues: []ConnRxQueue, sock: types.SocketId) u16 {
    if (!validSock(queues, sock)) return 0;
    return queues[sock].len();
}

    /// 获取指定连接句柄接收队列的长度
pub fn queueLenConn(queues: []ConnRxQueue, handle: types.ConnHandle) u16 {
    if (!handle.isValid()) return 0;
    return queueLen(queues, @intCast(handle.slot));
}

    /// 获取指定 Socket 接收队列的总可读字节数
pub fn queueTotalBytes(queues: []ConnRxQueue, sock: types.SocketId) u32 {
    if (!validSock(queues, sock)) return 0;
    return queues[sock].totalBytes();
}

    /// 获取指定连接句柄接收队列的总可读字节数
pub fn queueTotalBytesConn(queues: []ConnRxQueue, handle: types.ConnHandle) u32 {
    if (!handle.isValid()) return 0;
    return queueTotalBytes(queues, @intCast(handle.slot));
}

    /// 清空指定 Socket 的接收队列
pub fn clearQueue(pool: anytype, queues: []ConnRxQueue, sock: types.SocketId) void {
    if (!validSock(queues, sock)) return;
    queues[sock].clear(pool);
}

    /// 清空指定连接句柄的接收队列
pub fn clearConnQueue(pool: anytype, queues: []ConnRxQueue, handle: types.ConnHandle) void {
    if (!handle.isValid()) return;
    clearQueue(pool, queues, @intCast(handle.slot));
}

    /// 清空所有接收队列
pub fn clearAllQueues(pool: anytype, queues: []ConnRxQueue) void {
    for (queues) |*queue| {
        queue.clear(pool);
    }
}

    /// 释放所有接收队列占用的内存
pub fn deinitAllQueues(queues: []ConnRxQueue) void {
    for (queues) |*queue| {
        queue.deinit();
    }
}

test "deliver: rx queue operations" {
    const testing = std.testing;

    var queue = try RxQueue.initWithAllocator(testing.allocator, 8);
    defer queue.deinit();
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

test "deliver: rx queue rejects push when full" {
    const testing = std.testing;
    const capacity: u16 = 8;

    var queue = try RxQueue.initWithAllocator(testing.allocator, capacity);
    defer queue.deinit();
    const packets = try testing.allocator.alloc(*buffer_mod.PacketBuf, capacity);
    defer testing.allocator.free(packets);
    defer {
        for (packets) |pkt| testing.allocator.destroy(pkt);
    }

    for (packets, 0..) |*pkt_slot, i| {
        const pkt = try testing.allocator.create(buffer_mod.PacketBuf);
        pkt.* = .{
            .buf_addr = @constCast("x".ptr),
            .buf_len = 1,
            .data_off = 0,
            .data_len = 1,
            .owner_core = 0,
            .refcnt = 1,
            .ol_flags = 0,
            .next = null,
            .l2_len = 0,
            .l3_len = 0,
            .l4_len = 0,
            .seq = @intCast(i),
            .tx_time_ns = 0,
        };
        pkt_slot.* = pkt;
        try queue.pushOwned(.{
            .pkt = pkt,
            .src_ip = 0,
            .src_port = 0,
        });
    }

    try testing.expectEqual(capacity, queue.len());

    const extra_pkt = try testing.allocator.create(buffer_mod.PacketBuf);
    defer testing.allocator.destroy(extra_pkt);
    extra_pkt.* = .{
        .buf_addr = @constCast("y".ptr),
        .buf_len = 1,
        .data_off = 0,
        .data_len = 1,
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

    try testing.expectError(core.Error.NoMem, queue.pushOwned(.{
        .pkt = extra_pkt,
        .src_ip = 0,
        .src_port = 0,
    }));
    try testing.expectEqual(capacity, queue.len());
}

test "deliver: rx queue uses configured capacity" {
    const testing = std.testing;

    var queue = try RxQueue.initWithAllocator(testing.allocator, 4);
    defer queue.deinit();

    try testing.expectEqual(@as(u16, 4), queue.capacity);
}

test "deliver: rx queue clear frees entries and resets state" {
    const testing = std.testing;

    const FakePool = struct {
        freed: usize = 0,

        fn free(self: *@This(), pkt: *buffer_mod.PacketBuf) void {
            _ = pkt;
            self.freed += 1;
        }
    };

    var queue = try RxQueue.initWithAllocator(testing.allocator, 8);
    defer queue.deinit();
    const packets = try testing.allocator.alloc(*buffer_mod.PacketBuf, 3);
    defer testing.allocator.free(packets);
    defer {
        for (packets) |pkt| testing.allocator.destroy(pkt);
    }

    for (packets, 0..) |*pkt_slot, i| {
        const pkt = try testing.allocator.create(buffer_mod.PacketBuf);
        pkt.* = .{
            .buf_addr = @constCast("abc".ptr),
            .buf_len = 3,
            .data_off = 0,
            .data_len = 3,
            .owner_core = 0,
            .refcnt = 1,
            .ol_flags = 0,
            .next = null,
            .l2_len = 0,
            .l3_len = 0,
            .l4_len = 0,
            .seq = @intCast(i),
            .tx_time_ns = 0,
        };
        pkt_slot.* = pkt;
        try queue.pushOwned(.{
            .pkt = pkt,
            .src_ip = @intCast(i),
            .src_port = @intCast(i),
        });
    }

    var pool = FakePool{};
    queue.clear(&pool);

    try testing.expectEqual(@as(usize, 3), pool.freed);
    try testing.expect(queue.isEmpty());
    try testing.expectEqual(@as(u16, 0), queue.len());
    try testing.expectEqual(@as(u16, 0), queue.head);
    try testing.expectEqual(@as(u16, 0), queue.tail);
}
