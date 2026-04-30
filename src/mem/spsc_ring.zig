const std = @import("std");
const buffer_mod = @import("buffer.zig");
const types = @import("../core/types.zig");

pub const SpscRing = struct {
    buffer: [*]*buffer_mod.PacketBuf,
    capacity: u32,
    mask: u32,
    thread_safe: bool = true,

    // 强制按 Cacheline 分离读写指针，防止伪共享
    head: u32 align(64), // 生产者写入位置 (Engine 维护)
    tail: u32 align(64), // 消费者读取位置 (App 维护)

    pub fn init(allocator: std.mem.Allocator, capacity: u32) types.Error!SpscRing {
        return initWithOpt(allocator, capacity, true);
    }

    pub fn initWithOpt(allocator: std.mem.Allocator, capacity: u32, thread_safe: bool) types.Error!SpscRing {
        // capacity 必须是 2 的幂
        if (!std.math.isPowerOfTwo(capacity)) {
            return types.Error.Invalid;
        }

        const buf = allocator.alloc(*buffer_mod.PacketBuf, capacity) catch return types.Error.NoMem;
        return SpscRing{
            .buffer = buf.ptr,
            .capacity = capacity,
            .mask = capacity - 1,
            .thread_safe = thread_safe,
            .head = 0,
            .tail = 0,
        };
    }

    pub fn deinit(self: *SpscRing, allocator: std.mem.Allocator) void {
        allocator.free(self.buffer[0..self.capacity]);
    }

    pub fn push(self: *SpscRing, pkt: *buffer_mod.PacketBuf) bool {
        const current_head = @atomicLoad(u32, &self.head, .monotonic);
        const current_tail = @atomicLoad(u32, &self.tail, .acquire);

        if (current_head - current_tail >= self.capacity) return false; // 队列满

        self.buffer[current_head & self.mask] = pkt;
        @atomicStore(u32, &self.head, current_head + 1, .release);
        return true;
    }

    // App 端调用此方法获取底层数据的直接指针
    pub fn pop(self: *SpscRing) ?*buffer_mod.PacketBuf {
        const current_tail = @atomicLoad(u32, &self.tail, .monotonic);
        const current_head = @atomicLoad(u32, &self.head, .acquire);

        if (current_tail == current_head) return null; // 队列空

        const pkt = self.buffer[current_tail & self.mask];
        @atomicStore(u32, &self.tail, current_tail + 1, .release);
        return pkt;
    }

    pub fn depth(self: *const SpscRing) u32 {
        const current_head = @atomicLoad(u32, &self.head, .acquire);
        const current_tail = @atomicLoad(u32, &self.tail, .acquire);
        return current_head - current_tail;
    }
};
