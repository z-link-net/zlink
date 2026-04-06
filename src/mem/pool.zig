/// 内存池模块
/// Memory pool module for buffer management
///
/// 功能说明：
/// - 高效的缓冲区内存池管理
/// - 支持多核CPU的内存分配
/// - 避免频繁的内存分配/释放开销
///
/// 性能特点：
/// - 时间复杂度: O(1) 分配和释放
/// - 内存分配: 预分配固定大小内存块
/// - 并发安全: 每个核心独立的内存池
const std = @import("std");
const core = @import("../core/types.zig");
const buffer = @import("buffer.zig");

/// 内存池配置常量
/// Memory pool configuration constants
pub const POOL_SIZE = 4096;
pub const BUFFER_SIZE = 2048;
pub const BUFFER_ALIGN = 64;

/// 内存池结构
/// Memory pool structure
pub const Pool = struct {
    /// 内存分配器
    allocator: std.mem.Allocator,
    /// 缓冲区存储区域
    buffers: []BufferSlot,
    /// 空闲缓冲区链表头
    free_head: ?u32,
    /// 统计信息：已分配数量
    allocated_count: u32,
    /// 所属核心ID
    owner_core: core.CoreId,

    /// 缓冲区槽位
    /// Buffer slot containing metadata and data
    const BufferSlot = struct {
        /// 缓冲区元数据
        meta: buffer.Buffer,
        /// 实际数据存储
        data: [BUFFER_SIZE]u8 align(BUFFER_ALIGN),
        /// 下一个空闲槽位索引
        next_free: ?u32,
    };

    /// 初始化内存池
    /// Initialize memory pool
    /// 参数 allocator: 内存分配器
    /// 参数 owner: 所属核心ID
    /// 返回: 初始化后的内存池实例
    pub fn init(allocator: std.mem.Allocator, owner: core.CoreId) core.Error!Pool {
        const slots = allocator.alloc(BufferSlot, POOL_SIZE) catch {
            return core.Error.NoMem;
        };

        for (slots, 0..) |*slot, i| {
            slot.meta = buffer.Buffer{
                .buf_addr = @ptrCast(&slot.data),
                .data_off = BUFFER_SIZE,
                .data_len = 0,
                .buf_len = BUFFER_SIZE,
                .owner_core = owner,
                .refcnt = 0,
                .ol_flags = 0,
                .next = null,
                .l2_len = 0,
                .l3_len = 0,
                .l4_len = 0,
                .seq = 0,
            };
            slot.next_free = if (i < POOL_SIZE - 1) @as(u32, @intCast(i + 1)) else null;
        }

        return Pool{
            .allocator = allocator,
            .buffers = slots,
            .free_head = 0,
            .allocated_count = 0,
            .owner_core = owner,
        };
    }

    /// 释放内存池资源
    /// Deinitialize memory pool
    pub fn deinit(self: *Pool) void {
        self.allocator.free(self.buffers);
        self.buffers = undefined;
        self.free_head = null;
    }

    /// 分配一个缓冲区
    /// Allocate a buffer from the pool
    /// 参数 owner: 缓冲区所属核心ID
    /// 返回: 分配的缓冲区指针
    pub fn alloc(self: *Pool, owner: core.CoreId) core.Error!*buffer.Buffer {
        const idx = self.free_head orelse return core.Error.NoMem;

        const slot = &self.buffers[idx];
        self.free_head = slot.next_free;
        self.allocated_count += 1;

        slot.meta.owner_core = owner;
        slot.meta.data_off = BUFFER_SIZE;
        slot.meta.data_len = 0;
        slot.meta.refcnt = 1;
        slot.meta.ol_flags = 0;
        slot.meta.next = null;
        slot.meta.l2_len = 0;
        slot.meta.l3_len = 0;
        slot.meta.l4_len = 0;
        slot.meta.seq = 0;

        return &slot.meta;
    }

    /// 释放一个缓冲区
    /// Free a buffer back to the pool
    /// 参数 buf: 要释放的缓冲区指针
    pub fn free(self: *Pool, buf: *buffer.Buffer) void {
        if (buf.refcnt > 1) {
            buf.refcnt -= 1;
            return;
        }

        const slot_ptr: *BufferSlot = @alignCast(@fieldParentPtr("meta", buf));
        const offset = @intFromPtr(slot_ptr) - @intFromPtr(self.buffers.ptr);
        const idx = offset / @sizeOf(BufferSlot);

        const slot = &self.buffers[idx];

        slot.next_free = self.free_head;
        self.free_head = @intCast(idx);
        self.allocated_count -= 1;

        buf.refcnt = 0;
    }

    /// 增加缓冲区引用计数
    /// Increment buffer reference count
    /// 参数 buf: 缓冲区指针
    pub fn ref(self: *Pool, buf: *buffer.Buffer) void {
        _ = self;
        buf.refcnt += 1;
    }

    /// 获取可用缓冲区数量
    /// Get available buffer count
    /// 返回: 可用缓冲区数量
    pub fn available(self: *const Pool) u32 {
        return POOL_SIZE - self.allocated_count;
    }

    /// 查找缓冲区对应的槽位索引
    /// Find slot index for a buffer
    /// 参数 buf: 缓冲区指针
    /// 返回: 槽位索引或null
    fn findSlotIndex(self: *const Pool, buf: *const buffer.Buffer) ?usize {
        const buf_ptr: usize = @intFromPtr(buf);
        const base_ptr: usize = @intFromPtr(self.buffers.ptr);
        const slot_size = @sizeOf(BufferSlot);

        if (buf_ptr < base_ptr) return null;

        const offset = buf_ptr - base_ptr;
        if (offset % slot_size != 0) return null;

        const idx = offset / slot_size;
        if (idx >= self.buffers.len) return null;

        return idx;
    }
};

test "pool alloc and free" {
    const testing = std.testing;

    var pool = try Pool.init(testing.allocator, 0);
    defer pool.deinit();

    const buf1 = try pool.alloc(0);
    try testing.expectEqual(@as(u16, 1), buf1.refcnt);
    try testing.expectEqual(@as(u32, POOL_SIZE - 1), pool.available());

    const buf2 = try pool.alloc(0);
    try testing.expectEqual(@as(u32, POOL_SIZE - 2), pool.available());

    pool.free(buf1);
    try testing.expectEqual(@as(u32, POOL_SIZE - 1), pool.available());

    pool.free(buf2);
    try testing.expectEqual(@as(u32, POOL_SIZE), pool.available());
}

test "pool reference counting" {
    const testing = std.testing;

    var pool = try Pool.init(testing.allocator, 0);
    defer pool.deinit();

    const buf = try pool.alloc(0);
    pool.ref(buf);
    try testing.expectEqual(@as(u16, 2), buf.refcnt);

    pool.free(buf);
    try testing.expectEqual(@as(u16, 1), buf.refcnt);

    pool.free(buf);
    try testing.expectEqual(@as(u32, POOL_SIZE), pool.available());
}
