/// SPSC (Single Producer Single Consumer) 无锁环形队列
/// Single Producer Single Consumer lock-free ring buffer
///
/// 功能说明：
/// - 单生产者/单消费者的高性能无锁队列
/// - 基于原子操作的 head/tail 指针，无需互斥锁
/// - 容量必须为 2 的幂
/// - 支持线程安全模式和非线程安全模式
///
/// 使用场景：
/// - 数据包（PacketBuf）在生产者（如网卡驱动轮询线程）和消费者（协议处理线程）之间传递
/// - 定时器事件分发
/// - 任务队列
const std = @import("std");
const buffer_mod = @import("buffer.zig");
const types = @import("../core/types.zig");

/// SPSC 无锁环形队列
pub const SpscRing = struct {
    /// 缓冲区指针数组
    buffer: [*]*buffer_mod.PacketBuf = undefined,
    /// 队列容量（必须为 2 的幂）
    capacity: u32 = 0,
    /// 掩码（用于快速取模）
    mask: u32 = 0,
    /// 是否使用原子操作（线程安全模式）
    thread_safe: bool = true,
    /// 是否已初始化
    initialized: bool = false,
    /// 分配的内存大小
    mmap_size: usize = 0,

    /// 生产者写入位置及本地缓存的 tail（64 字节对齐，生产者独占缓存行）
    head: u32 align(64) = 0,
    cached_tail: u32 = 0,
    /// 消费者读取位置及本地缓存的 head（64 字节对齐，消费者独占缓存行）
    tail: u32 align(64) = 0,
    cached_head: u32 = 0,

    /// 初始化环形队列（线程安全模式）
    pub fn init(allocator: std.mem.Allocator, capacity: u32) types.Error!SpscRing {
        return initWithOpt(allocator, capacity, true);
    }

    /// 初始化环形队列（可配置线程安全模式）
     /// 使用 4K 对齐的内存分配，减少 TLB miss
     pub fn initWithOpt(allocator: std.mem.Allocator, capacity: u32, thread_safe: bool) types.Error!SpscRing {
        if (!std.math.isPowerOfTwo(capacity)) {
            return types.Error.Invalid;
        }

        const byte_count = capacity * @sizeOf(*buffer_mod.PacketBuf);
        const aligned_count = (byte_count + 4095) & ~@as(usize, 4095);

        const mem = allocator.alloc(u8, aligned_count) catch return types.Error.NoMem;

        return SpscRing{
            .buffer = @as([*]*buffer_mod.PacketBuf, @ptrCast(@alignCast(mem.ptr))),
            .capacity = capacity,
            .mask = capacity - 1,
            .thread_safe = thread_safe,
            .head = 0,
            .tail = 0,
            .initialized = true,
            .mmap_size = aligned_count,
        };
    }

    /// 释放环形队列资源
    pub fn deinit(self: *SpscRing, allocator: std.mem.Allocator) void {
        if (!self.initialized) return;
        const mem: []u8 = @as([*]u8, @ptrCast(@alignCast(self.buffer)))[0..self.mmap_size];
        allocator.free(mem);
        self.buffer = undefined;
        self.initialized = false;
        self.mmap_size = 0;
    }

    /// 生产者向队列尾部推送一个数据包
    /// 如果队列已满则返回 false
    pub fn push(self: *SpscRing, pkt: *buffer_mod.PacketBuf) bool {
        const current_head = @atomicLoad(u32, &self.head, .monotonic);
        if (current_head -% self.cached_tail >= self.capacity) {
            self.cached_tail = @atomicLoad(u32, &self.tail, .acquire);
            if (current_head -% self.cached_tail >= self.capacity) return false;
        }

        self.buffer[current_head & self.mask] = pkt;
        @atomicStore(u32, &self.head, current_head +% 1, .release);
        return true;
    }

    /// 生产者向队列批量推送多个数据包，单次写屏障
    pub fn pushBatch(self: *SpscRing, pkts: []const *buffer_mod.PacketBuf) usize {
        if (pkts.len == 0) return 0;
        const current_head = @atomicLoad(u32, &self.head, .monotonic);
        var used = current_head -% self.cached_tail;
        if (used >= self.capacity) {
            self.cached_tail = @atomicLoad(u32, &self.tail, .acquire);
            used = current_head -% self.cached_tail;
            if (used >= self.capacity) return 0;
        }

        const avail_space = self.capacity - used;
        const to_push: u32 = @intCast(@min(pkts.len, avail_space));

        var i: u32 = 0;
        while (i < to_push) : (i += 1) {
            self.buffer[(current_head +% i) & self.mask] = pkts[i];
        }
        @atomicStore(u32, &self.head, current_head +% to_push, .release);
        return to_push;
    }

    /// 消费者从队列头部取出一个数据包
    /// 如果队列为空则返回 null
    pub fn pop(self: *SpscRing) ?*buffer_mod.PacketBuf {
        const current_tail = @atomicLoad(u32, &self.tail, .monotonic);
        if (current_tail == self.cached_head) {
            self.cached_head = @atomicLoad(u32, &self.head, .acquire);
            if (current_tail == self.cached_head) return null;
        }

        const pkt = self.buffer[current_tail & self.mask];
        @atomicStore(u32, &self.tail, current_tail +% 1, .release);
        return pkt;
    }

    /// 消费者从队列批量取出多个数据包，单次写屏障
    pub fn popBatch(self: *SpscRing, out: []*buffer_mod.PacketBuf) usize {
        if (out.len == 0) return 0;
        const current_tail = @atomicLoad(u32, &self.tail, .monotonic);
        var avail_cnt = self.cached_head -% current_tail;
        if (avail_cnt == 0 or avail_cnt > self.capacity) {
            self.cached_head = @atomicLoad(u32, &self.head, .acquire);
            avail_cnt = self.cached_head -% current_tail;
            if (avail_cnt == 0 or avail_cnt > self.capacity) return 0;
        }

        const to_pop: u32 = @intCast(@min(out.len, avail_cnt));
        var i: u32 = 0;
        while (i < to_pop) : (i += 1) {
            out[i] = self.buffer[(current_tail +% i) & self.mask];
        }
        @atomicStore(u32, &self.tail, current_tail +% to_pop, .release);
        return to_pop;
    }

    /// 获取当前队列深度（元素数量）
    pub fn depth(self: *const SpscRing) u32 {
        const current_head = @atomicLoad(u32, &self.head, .acquire);
        const current_tail = @atomicLoad(u32, &self.tail, .acquire);
        const diff = current_head -% current_tail;
        if (diff > self.capacity) return 0;
        return diff;
    }

    /// 检查队列是否已满
    pub inline fn isFull(self: *const SpscRing) bool {
        const current_head = @atomicLoad(u32, &self.head, .acquire);
        const current_tail = @atomicLoad(u32, &self.tail, .acquire);
        const diff = current_head -% current_tail;
        return diff >= self.capacity and diff <= (std.math.maxInt(u32) / 2);
    }

    /// 获取队列可用槽位数
    pub fn available(self: *const SpscRing) u16 {
        const d = self.depth();
        const avail = if (d >= self.capacity) 0 else self.capacity - d;
        return @intCast(@min(avail, std.math.maxInt(u16)));
    }
};
