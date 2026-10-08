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
const linux = std.os.linux;

/// 默认内存池配置常量（缺省回退值，可在配置中覆盖）
pub const DEFAULT_POOL_SIZE_2048: u32 = 32768; // 默认数据包缓冲池大小
pub const DEFAULT_POOL_SIZE_512: u32 = 32768; // 小包缓冲池大小
pub const DEFAULT_POOL_SIZE_256: u32 = 32768; // 控制报文缓冲池大小

pub const POOL_SIZE_2048 = DEFAULT_POOL_SIZE_2048;
pub const POOL_SIZE_512 = DEFAULT_POOL_SIZE_512;
pub const POOL_SIZE_256 = DEFAULT_POOL_SIZE_256;

pub const BUFFER_SIZE_2048 = 2048;
pub const BUFFER_SIZE_512 = 512;
pub const BUFFER_SIZE_256 = 256;

pub const BUFFER_ALIGN = 64;

const DynamicBufferSlot2048 = struct {
    meta: buffer.Buffer,
    data: [BUFFER_SIZE_2048]u8 align(BUFFER_ALIGN),
    next_free: ?u32,
    _padding: [computeDynamicPadding(BUFFER_SIZE_2048)]u8 = undefined,
};

const DynamicBufferSlot512 = struct {
    meta: buffer.Buffer,
    data: [BUFFER_SIZE_512]u8 align(BUFFER_ALIGN),
    next_free: ?u32,
    _padding: [computeDynamicPadding(BUFFER_SIZE_512)]u8 = undefined,
};

const DynamicBufferSlot256 = struct {
    meta: buffer.Buffer,
    data: [BUFFER_SIZE_256]u8 align(BUFFER_ALIGN),
    next_free: ?u32,
    _padding: [computeDynamicPadding(BUFFER_SIZE_256)]u8 = undefined,
};

fn computeDynamicPadding(comptime s: u16) usize {
    const total = @sizeOf(buffer.Buffer) + s + 4;
    const aligned = ((total + BUFFER_ALIGN - 1) / BUFFER_ALIGN) * BUFFER_ALIGN;
    return aligned - total;
}

fn slotTypeForSize(comptime size: u16) type {
    return switch (size) {
        BUFFER_SIZE_2048 => DynamicBufferSlot2048,
        BUFFER_SIZE_512 => DynamicBufferSlot512,
        BUFFER_SIZE_256 => DynamicBufferSlot256,
        else => @compileError("unsupported slab size"),
    };
}

fn dynamicInitSlab(comptime size: u16, allocator: std.mem.Allocator, owner: core.CoreId, count: u32) core.Error!SlabAllocator(size, 1) {
    var slab = SlabAllocator(size, 1).initEmpty(allocator, owner);
    if (count == 0) {
        slab.buffers = &.{};
        slab.initialized = true;
        slab.free_head = null;
        slab.allocated_count = 0;
        slab.mmap_size = 0;
        return slab;
    }

    const Slot = slotTypeForSize(size);
    const byte_count = @as(usize, count) * @sizeOf(Slot);
    const aligned_count = (byte_count + 4095) & ~@as(usize, 4095);
    const ptr = linux.mmap(
        null,
        aligned_count,
        linux.PROT{ .READ = true, .WRITE = true },
        linux.MAP{ .TYPE = .PRIVATE, .ANONYMOUS = true },
        -1,
        0,
    );
    if (ptr == std.math.maxInt(usize)) return core.Error.NoMem;

    const raw_slots: []Slot = @as([*]Slot, @ptrFromInt(ptr))[0..count];
    const slots: []SlabAllocator(size, 1).BufferSlot = @ptrCast(raw_slots);

    for (slots, 0..) |*slot, i| {
        slot.meta = buffer.Buffer.init(@ptrCast(&slot.data));
        slot.meta.data_off = size;
        slot.meta.buf_len = size;
        slot.meta.owner_core = owner;
        slot.meta.refcnt = 0;
        slot.next_free = if (i + 1 < count) @as(u32, @intCast(i + 1)) else null;
    }

    slab.buffers = slots;
    slab.free_head = 0;
    slab.allocated_count = 0;
    slab.initialized = true;
    slab.mmap_size = aligned_count;
    return slab;
}

/// Slab 分配器类，复用同一种管理逻辑但具有不同大小
fn SlabAllocator(comptime size: u16, comptime pool_size: u32) type {
    return struct {
        const Self = @This();

        allocator: std.mem.Allocator,
        buffers: []BufferSlot,
        free_head: ?u32,
        allocated_count: u32,
        owner_core: core.CoreId,
        initialized: bool,
        mmap_size: usize,
        // 诊断计数器：累积 alloc/free 总数，用于区分统计 bug 和真实 double-free
        total_allocs: u64 = 0,
        total_frees: u64 = 0,
        lock: std.atomic.Value(bool) = std.atomic.Value(bool).init(false),

        fn acquireLock(self: *Self) void {
            var spins: usize = 0;
            while (self.lock.cmpxchgWeak(false, true, .acquire, .monotonic) != null) {
                spins += 1;
                if (spins < 64) {
                    std.atomic.spinLoopHint();
                } else {
                    std.Thread.yield() catch {};
                    spins = 0;
                }
            }
        }

        fn releaseLock(self: *Self) void {
            self.lock.store(false, .release);
        }

        const BufferSlot = struct {
            meta: buffer.Buffer,
            data: [size]u8 align(BUFFER_ALIGN),
            next_free: ?u32,
            _padding: [computePadding(size)]u8 = undefined,

            fn computePadding(comptime s: u16) usize {
                const total = @sizeOf(buffer.Buffer) + s + 4;
                const aligned = ((total + BUFFER_ALIGN - 1) / BUFFER_ALIGN) * BUFFER_ALIGN;
                return aligned - total;
            }
        };

        /// 初始化内存池（分配并初始化所有 slab 层级）
        pub fn init(allocator: std.mem.Allocator, owner: core.CoreId) core.Error!Self {
            var self = initEmpty(allocator, owner);
            try self.ensureInit();
            return self;
        }

        /// 初始化空内存池（仅分配元数据，不预分配缓冲区）
        pub fn initEmpty(allocator: std.mem.Allocator, owner: core.CoreId) Self {
            return Self{
                .allocator = allocator,
                .buffers = &.{},
                .free_head = null,
                .allocated_count = 0,
                .owner_core = owner,
                .initialized = false,
                .mmap_size = 0,
                .lock = std.atomic.Value(bool).init(false),
            };
        }

        fn ensureInit(self: *Self) core.Error!void {
            if (self.initialized) return;
            const byte_count = pool_size * @sizeOf(BufferSlot);
            const aligned_count = (byte_count + 4095) & ~@as(usize, 4095);

            const ptr = linux.mmap(
                null,
                aligned_count,
                linux.PROT{ .READ = true, .WRITE = true },
                linux.MAP{ .TYPE = .PRIVATE, .ANONYMOUS = true },
                -1,
                0,
            );
            if (ptr == std.math.maxInt(usize)) return core.Error.NoMem;

            const slots: []BufferSlot = @as([*]BufferSlot, @ptrFromInt(ptr))[0..pool_size];

            for (slots, 0..) |*slot, i| {
                slot.meta = buffer.Buffer.init(@ptrCast(&slot.data));
                slot.meta.data_off = size;
                slot.meta.buf_len = size;
                slot.meta.owner_core = self.owner_core;
                slot.meta.refcnt = 0;
                slot.next_free = if (i < pool_size - 1) @as(u32, @intCast(i + 1)) else null;
            }

            self.buffers = slots;
            self.free_head = 0;
            self.allocated_count = 0;
            self.initialized = true;
            self.mmap_size = aligned_count;
        }

        /// 释放内存池占用的所有内存
        pub fn deinit(self: *Self) void {
            if (!self.initialized) return;
            _ = linux.munmap(@ptrCast(self.buffers.ptr), self.mmap_size);
            self.buffers = undefined;
            self.free_head = null;
            self.initialized = false;
            self.mmap_size = 0;
        }

        /// 从内存池分配一个缓冲区（自动选择合适大小的 slab）
        pub fn alloc(self: *Self, owner: core.CoreId) core.Error!*buffer.Buffer {
            self.acquireLock();
            defer self.releaseLock();
            try self.ensureInit();
            const idx = self.free_head orelse return core.Error.NoMem;

            const slot = &self.buffers[idx];
            self.free_head = slot.next_free;
            self.allocated_count += 1;
            self.total_allocs += 1;

            slot.meta.buf_addr = @ptrCast(&slot.data);
            slot.meta.buf_len = size;
            slot.meta.owner_core = owner;
            slot.meta.data_off = size;
            slot.meta.data_len = 0;
            slot.meta.refcnt = 1;
            slot.meta.ol_flags = 0;
            slot.meta.next = null;
            slot.meta.l2_len = 0;
            slot.meta.l3_len = 0;
            slot.meta.l4_len = 0;
            slot.meta.seq = 0;
            slot.meta.tx_time_ns = 0;
            slot.meta.free_cb = null;
            slot.meta.free_ctx = null;

            return &slot.meta;
        }

        /// 从内存池快速分配缓冲区（无错误处理的内联版本）
        pub fn allocFast(self: *Self) core.Error!*buffer.Buffer {
            self.acquireLock();
            defer self.releaseLock();
            try self.ensureInit();
            const idx = self.free_head orelse return core.Error.NoMem;

            const slot = &self.buffers[idx];
            self.free_head = slot.next_free;
            self.allocated_count += 1;
            self.total_allocs += 1;

            slot.meta.buf_addr = @ptrCast(&slot.data);
            slot.meta.buf_len = size;
            slot.meta.owner_core = self.owner_core;
            slot.meta.data_off = size;
            slot.meta.data_len = 0;
            slot.meta.refcnt = 1;
            slot.meta.ol_flags = 0;
            slot.meta.next = null;
            slot.meta.l2_len = 0;
            slot.meta.l3_len = 0;
            slot.meta.l4_len = 0;
            slot.meta.seq = 0;
            slot.meta.tx_time_ns = 0;
            slot.meta.free_cb = null;
            slot.meta.free_ctx = null;

            return &slot.meta;
        }

        /// 批量分配缓冲区（预分配 count 个缓冲区到目标数组）
        pub fn allocBatch(self: *Self, out: []*buffer.Buffer) usize {
            self.acquireLock();
            defer self.releaseLock();
            self.ensureInit() catch return 0;
            var i: usize = 0;
            while (i < out.len) : (i += 1) {
                const idx = self.free_head orelse break;
                const slot = &self.buffers[idx];
                self.free_head = slot.next_free;
                self.allocated_count += 1;
                self.total_allocs += 1;

                slot.meta.buf_addr = @ptrCast(&slot.data);
                slot.meta.buf_len = size;
                slot.meta.owner_core = self.owner_core;
                slot.meta.data_off = size;
                slot.meta.data_len = 0;
                slot.meta.refcnt = 1;
                slot.meta.ol_flags = 0;
                slot.meta.next = null;
                slot.meta.l2_len = 0;
                slot.meta.l3_len = 0;
                slot.meta.l4_len = 0;
                slot.meta.seq = 0;
                slot.meta.tx_time_ns = 0;
                slot.meta.free_cb = null;
                slot.meta.free_ctx = null;
                out[i] = &slot.meta;
            }
            return i;
        }

        /// 批量释放缓冲区（将 count 个缓冲区归还到池中）
        pub fn freeBatch(self: *Self, bufs: []const *buffer.Buffer) void {
            if (!self.initialized) return;
            self.acquireLock();
            defer self.releaseLock();
            for (bufs) |buf| {
                buf.refcnt = 0;
                const slot_ptr: *BufferSlot = @alignCast(@fieldParentPtr("meta", buf));
                const slot_addr = @intFromPtr(slot_ptr);
                const base_addr = @intFromPtr(self.buffers.ptr);
                const end_addr = base_addr + self.buffers.len * @sizeOf(BufferSlot);
                if (slot_addr < base_addr or slot_addr >= end_addr) {
                    const cb_addr = if (buf.free_cb) |cb| @intFromPtr(cb) else 0;
                    const ctx_addr = if (buf.free_ctx) |ctx| @intFromPtr(ctx) else 0;
                    std.log.err("freeBatch out of bounds: slot_addr=0x{x} base_addr=0x{x} end_addr=0x{x} len={} size={} pool_owner={} buf_owner={} | buf_addr=0x{x} buf_len={} data_off={} data_len={} refcnt={} owner_core={} free_cb=0x{x} free_ctx=0x{x}", .{ slot_addr, base_addr, end_addr, self.buffers.len, size, self.owner_core, buf.owner_core, @intFromPtr(buf.buf_addr), buf.buf_len, buf.data_off, buf.data_len, buf.refcnt, buf.owner_core, cb_addr, ctx_addr });
                    continue;
                }
                const offset = slot_addr - base_addr;
                const idx = offset / @sizeOf(BufferSlot);

                const slot = &self.buffers[idx];
                slot.next_free = self.free_head;
                self.free_head = @intCast(idx);
                self.allocated_count -|= 1;
                self.total_frees += 1;
            }
        }

        /// 释放单个缓冲区，归还到所属 slab
        pub fn free(self: *Self, buf: *buffer.Buffer) void {
            if (!self.initialized) return;
            self.acquireLock();
            defer self.releaseLock();
            const slot_ptr: *BufferSlot = @alignCast(@fieldParentPtr("meta", buf));
            const slot_addr = @intFromPtr(slot_ptr);
            const base_addr = @intFromPtr(self.buffers.ptr);
            const end_addr = base_addr + self.buffers.len * @sizeOf(BufferSlot);
            if (slot_addr < base_addr or slot_addr >= end_addr) {
                const cb_addr = if (buf.free_cb) |cb| @intFromPtr(cb) else 0;
                const ctx_addr = if (buf.free_ctx) |ctx| @intFromPtr(ctx) else 0;
                std.log.err("free out of bounds: slot_addr=0x{x} base_addr=0x{x} end_addr=0x{x} len={} size={} pool_owner={} buf_owner={} | buf_addr=0x{x} buf_len={} data_off={} data_len={} refcnt={} owner_core={} free_cb=0x{x} free_ctx=0x{x}", .{ slot_addr, base_addr, end_addr, self.buffers.len, size, self.owner_core, buf.owner_core, @intFromPtr(buf.buf_addr), buf.buf_len, buf.data_off, buf.data_len, buf.refcnt, buf.owner_core, cb_addr, ctx_addr });
                return;
            }
            const offset = slot_addr - base_addr;
            const idx = offset / @sizeOf(BufferSlot);

            const slot = &self.buffers[idx];
            slot.next_free = self.free_head;
            self.free_head = @intCast(idx);
            self.allocated_count -|= 1;
            self.total_frees += 1;
        }

        /// 根据数据指针归还对应缓冲区
        pub fn freeDataPtr(self: *Self, data_ptr: [*]u8) bool {
            if (!self.initialized) return false;
            const base_addr = @intFromPtr(self.buffers.ptr);
            const data_addr = @intFromPtr(data_ptr);
            const end_addr = base_addr + self.buffers.len * @sizeOf(BufferSlot);
            if (data_addr < base_addr or data_addr >= end_addr) return false;
            const idx = (data_addr - base_addr) / @sizeOf(BufferSlot);
            self.free(&self.buffers[idx].meta);
            return true;
        }

        /// 获取内存池中当前可用缓冲区数量
        pub fn available(self: *const Self) u32 {
            if (!self.initialized) return @intCast(self.buffers.len);
            const capacity: u32 = @intCast(self.buffers.len);
            // Diagnostics must not bring down the daemon when a concurrent
            // owner exposes a transient accounting mismatch.  A negative
            // availability is reported as zero; allocation/free accounting
            // remains visible through total_allocs/total_frees.
            return if (self.allocated_count >= capacity)
                0
            else
                capacity - self.allocated_count;
        }

        /// 检查指定指针是否属于本内存池管理
        pub fn contains(self: *const Self, buf: *const buffer.Buffer) bool {
            if (!self.initialized) return false;
            const buf_ptr: usize = @intFromPtr(buf);
            const base_ptr: usize = @intFromPtr(self.buffers.ptr);
            const end_ptr: usize = base_ptr + self.buffers.len * @sizeOf(BufferSlot);
            return buf_ptr >= base_ptr and buf_ptr < end_ptr;
        }

        pub fn containsDataPtr(self: *const Self, data_ptr: [*]const u8) bool {
            if (!self.initialized) return false;
            const data_addr: usize = @intFromPtr(data_ptr);
            const base_ptr: usize = @intFromPtr(self.buffers.ptr);
            const end_ptr: usize = base_ptr + self.buffers.len * @sizeOf(BufferSlot);
            return data_addr >= base_ptr and data_addr < end_ptr;
        }
    };
}

/// 分级内存池结构
/// Multi-slab memory pool structure
pub const Pool = struct {
    slab_2048: SlabAllocator(BUFFER_SIZE_2048, 1),
    slab_512: SlabAllocator(BUFFER_SIZE_512, 1),
    slab_256: SlabAllocator(BUFFER_SIZE_256, 1),
    owner_core: core.CoreId,
    packet_headroom: u16,

    /// 初始化内存池
    pub fn init(allocator: std.mem.Allocator, owner: core.CoreId) core.Error!Pool {
        return initWithConfig(allocator, owner, .{
            .pool_size_2048 = POOL_SIZE_2048,
            .pool_size_512 = POOL_SIZE_512,
            .pool_size_256 = POOL_SIZE_256,
            .packet_headroom = 128,
        });
    }

    /// 根据配置初始化三级 Slab 内存池
    pub fn initWithConfig(allocator: std.mem.Allocator, owner: core.CoreId, memory_cfg: anytype) core.Error!Pool {
        const slab_2048 = try dynamicInitSlab(BUFFER_SIZE_2048, allocator, owner, memory_cfg.pool_size_2048);
        errdefer {
            if (slab_2048.mmap_size > 0) {
                _ = linux.munmap(@ptrCast(slab_2048.buffers.ptr), slab_2048.mmap_size);
            }
        }
        const slab_512 = try dynamicInitSlab(BUFFER_SIZE_512, allocator, owner, memory_cfg.pool_size_512);
        errdefer {
            if (slab_512.mmap_size > 0) {
                _ = linux.munmap(@ptrCast(slab_512.buffers.ptr), slab_512.mmap_size);
            }
        }
        const slab_256 = try dynamicInitSlab(BUFFER_SIZE_256, allocator, owner, memory_cfg.pool_size_256);
        errdefer {
            if (slab_256.mmap_size > 0) {
                _ = linux.munmap(@ptrCast(slab_256.buffers.ptr), slab_256.mmap_size);
            }
        }

        return Pool{
            .slab_2048 = slab_2048,
            .slab_512 = slab_512,
            .slab_256 = slab_256,
            .owner_core = owner,
            .packet_headroom = memory_cfg.packet_headroom,
        };
    }

    /// 释放内存池资源
    pub fn deinit(self: *Pool) void {
        self.slab_2048.deinit();
        self.slab_512.deinit();
        self.slab_256.deinit();
    }

    /// 检查缓冲区是否由本内存池分配
    pub fn contains(self: *const Pool, buf: *const buffer.Buffer) bool {
        return self.slab_2048.contains(buf) or self.slab_512.contains(buf) or self.slab_256.contains(buf);
    }

    /// 检查数据指针是否由本内存池管理
    pub fn containsDataPtr(self: *const Pool, data_ptr: [*]const u8) bool {
        return self.slab_2048.containsDataPtr(data_ptr) or self.slab_512.containsDataPtr(data_ptr) or self.slab_256.containsDataPtr(data_ptr);
    }

    /// 根据数据指针归还缓冲区
    pub fn freeDataPtr(self: *Pool, data_ptr: [*]u8) bool {
        if (self.slab_2048.containsDataPtr(data_ptr)) return self.slab_2048.freeDataPtr(data_ptr);
        if (self.slab_512.containsDataPtr(data_ptr)) return self.slab_512.freeDataPtr(data_ptr);
        if (self.slab_256.containsDataPtr(data_ptr)) return self.slab_256.freeDataPtr(data_ptr);
        return false;
    }

    fn ownsDataInSlab(comptime size: u16, slab: *const SlabAllocator(size, 1), buf: *const buffer.Buffer) bool {
        const data_ptr = @intFromPtr(buf.buf_addr);
        const base_ptr = @intFromPtr(slab.buffers.ptr);
        const end_ptr = base_ptr + slab.buffers.len * @sizeOf(SlabAllocator(size, 1).BufferSlot);

        return data_ptr >= base_ptr and data_ptr < end_ptr;
    }

    fn validateDataInSlab(comptime size: u16, slab: *const SlabAllocator(size, 1), buf: *const buffer.Buffer) bool {
        if (!slab.initialized or slab.buffers.len == 0) return false;

        const slot_type = SlabAllocator(size, 1).BufferSlot;
        const stride = @sizeOf(slot_type);
        const meta_field_offset = @offsetOf(slot_type, "meta");
        const data_field_offset = @offsetOf(slot_type, "data");
        const base_ptr = @intFromPtr(slab.buffers.ptr);
        const end_ptr = base_ptr + slab.buffers.len * stride;
        const meta_ptr = @intFromPtr(buf);
        if (meta_ptr < base_ptr + meta_field_offset or meta_ptr >= end_ptr + meta_field_offset) return false;
        const slot_ptr = meta_ptr - meta_field_offset;
        if (slot_ptr < base_ptr or slot_ptr >= end_ptr) return false;
        const slot_offset = slot_ptr - base_ptr;
        if (slot_offset % stride != 0) return false;
        const slot_index = slot_offset / stride;
        if (slot_index >= slab.buffers.len) return false;

        const slot = &slab.buffers[slot_index];
        if (@intFromPtr(&slot.meta) != meta_ptr) return false;
        if (buf.refcnt == 0) return false;
        if (@intFromPtr(buf.buf_addr) != slot_ptr + data_field_offset) return false;
        if (buf.buf_len != size) return false;
        if (buf.data_off > buf.buf_len or buf.data_len > buf.buf_len - buf.data_off) return false;
        return true;
    }

    /// Validate both PacketBuf metadata identity and its complete data range.
    /// A pointer into a slab allocation is not sufficient: metadata must be
    /// the exact slot metadata, buf_addr the exact slot data start, and the
    /// requested range must remain inside that slot.
    pub fn validatePacketData(self: *const Pool, buf: *const buffer.Buffer) bool {
        return validateDataInSlab(BUFFER_SIZE_2048, &self.slab_2048, buf) or
            validateDataInSlab(BUFFER_SIZE_512, &self.slab_512, buf) or
            validateDataInSlab(BUFFER_SIZE_256, &self.slab_256, buf);
    }

    /// Legacy ownership check retained for ABI paths that validate only the
    /// backing data pointer. App recv paths must use validatePacketData.
    pub fn ownsPacketData(self: *const Pool, buf: *const buffer.Buffer) bool {
        return ownsDataInSlab(BUFFER_SIZE_2048, &self.slab_2048, buf) or
            ownsDataInSlab(BUFFER_SIZE_512, &self.slab_512, buf) or
            ownsDataInSlab(BUFFER_SIZE_256, &self.slab_256, buf);
    }

    /// 分配一个合适大小的缓冲区
    /// 参数 owner: 缓冲区所属核心ID
    /// 参数 requested_size: 期望分配的数据区大小
    pub fn alloc(self: *Pool, owner: core.CoreId, requested_size: u16) core.Error!*buffer.Buffer {
        const needed = requested_size + self.packet_headroom;
        if (needed <= BUFFER_SIZE_256) {
            if (self.slab_256.alloc(owner)) |buf| {
                return buf;
            } else |_| {} // fallback to larger slab
        }

        if (needed <= BUFFER_SIZE_512) {
            if (self.slab_512.alloc(owner)) |buf| {
                return buf;
            } else |_| {} // fallback to larger slab
        }

        if (needed <= BUFFER_SIZE_2048) {
            return self.slab_2048.alloc(owner);
        }

        return core.Error.NoMem;
    }

    /// 快速分配缓冲区（无边界检查的 alloc 内联版本）
    pub fn allocFast(self: *Pool, requested_size: u16) core.Error!*buffer.Buffer {
        const needed = requested_size + self.packet_headroom;
        if (needed <= BUFFER_SIZE_256) {
            if (self.slab_256.allocFast()) |buf| {
                return buf;
            } else |_| {}
        }

        if (needed <= BUFFER_SIZE_512) {
            if (self.slab_512.allocFast()) |buf| {
                return buf;
            } else |_| {}
        }

        if (needed <= BUFFER_SIZE_2048) {
            return self.slab_2048.allocFast();
        }

        return core.Error.NoMem;
    }

    /// 批量分配缓冲区到目标切片
    pub fn allocBatch(self: *Pool, requested_size: u16, out: []*buffer.Buffer) usize {
        const needed = requested_size + self.packet_headroom;
        if (needed <= BUFFER_SIZE_256) {
            return self.slab_256.allocBatch(out);
        } else if (needed <= BUFFER_SIZE_512) {
            return self.slab_512.allocBatch(out);
        } else if (needed <= BUFFER_SIZE_2048) {
            return self.slab_2048.allocBatch(out);
        }
        return 0;
    }

    /// 批量归还缓冲区到空闲链表
    pub fn freeBatch(self: *Pool, bufs: []const *buffer.Buffer) void {
        for (bufs) |buf| {
            if (buf.refcnt == 0) continue;
            if (buf.refcnt > 1) {
                buf.refcnt -= 1;
                continue;
            }

            if (buf.free_cb) |cb| {
                cb(buf);
                continue;
            }

            buf.refcnt = 0;

            if (ownsDataInSlab(BUFFER_SIZE_2048, &self.slab_2048, buf)) {
                self.slab_2048.free(buf);
                continue;
            }

            if (ownsDataInSlab(BUFFER_SIZE_512, &self.slab_512, buf)) {
                self.slab_512.free(buf);
                continue;
            }

            if (ownsDataInSlab(BUFFER_SIZE_256, &self.slab_256, buf)) {
                self.slab_256.free(buf);
                continue;
            }

            const slab_size = buf.buf_len;
            if (slab_size == BUFFER_SIZE_2048) {
                self.slab_2048.free(buf);
            } else if (slab_size == BUFFER_SIZE_512) {
                self.slab_512.free(buf);
            } else if (slab_size == BUFFER_SIZE_256) {
                self.slab_256.free(buf);
            }
        }
    }

    /// 释放一个缓冲区
    pub fn free(self: *Pool, buf: *buffer.Buffer) void {
        if (buf.refcnt == 0) return;
        if (buf.refcnt > 1) {
            buf.refcnt -= 1;
            return;
        }

        if (buf.free_cb) |cb| {
            cb(buf);
            return;
        }

        buf.refcnt = 0;

        if (ownsDataInSlab(BUFFER_SIZE_2048, &self.slab_2048, buf)) {
            self.slab_2048.free(buf);
            return;
        }

        if (ownsDataInSlab(BUFFER_SIZE_512, &self.slab_512, buf)) {
            self.slab_512.free(buf);
            return;
        }

        if (ownsDataInSlab(BUFFER_SIZE_256, &self.slab_256, buf)) {
            self.slab_256.free(buf);
            return;
        }

        if (buf.buf_len == BUFFER_SIZE_2048) {
            self.slab_2048.free(buf);
        } else if (buf.buf_len == BUFFER_SIZE_512) {
            self.slab_512.free(buf);
        } else if (buf.buf_len == BUFFER_SIZE_256) {
            self.slab_256.free(buf);
        }
    }

    /// 增加缓冲区引用计数
    pub fn ref(self: *Pool, buf: *buffer.Buffer) void {
        _ = self;
        if (buf.refcnt == 0) return;
        buf.refcnt +|= 1;
    }

    /// 获取默认可用缓冲区数量 (向下兼容接口，返回最大的 2048 slab 余量)
    pub fn available(self: *const Pool) u32 {
        return self.slab_2048.available();
    }

    /// 获取 2048 字节 slab 层级的可用块数
    pub fn available2048(self: *const Pool) u32 {
        return self.slab_2048.available();
    }

    /// 获取 512 字节 slab 层级的可用块数
    pub fn available512(self: *const Pool) u32 {
        return self.slab_512.available();
    }

    /// 获取 256 字节 slab 层级的可用块数
    pub fn available256(self: *const Pool) u32 {
        return self.slab_256.available();
    }

    /// Slab 诊断信息
    pub const SlabDiag = struct {
        total_allocs: u64,
        total_frees: u64,
        live: u64,
        available: u32,
        pool_size: u32,
    };

    pub fn slabDiag2048(self: *const Pool) SlabDiag {
        return .{
            .total_allocs = self.slab_2048.total_allocs,
            .total_frees = self.slab_2048.total_frees,
            .live = self.slab_2048.total_allocs -| self.slab_2048.total_frees,
            .available = self.slab_2048.available(),
            .pool_size = @intCast(self.slab_2048.buffers.len),
        };
    }

    pub fn slabDiag512(self: *const Pool) SlabDiag {
        return .{
            .total_allocs = self.slab_512.total_allocs,
            .total_frees = self.slab_512.total_frees,
            .live = self.slab_512.total_allocs -| self.slab_512.total_frees,
            .available = self.slab_512.available(),
            .pool_size = @intCast(self.slab_512.buffers.len),
        };
    }

    pub fn slabDiag256(self: *const Pool) SlabDiag {
        return .{
            .total_allocs = self.slab_256.total_allocs,
            .total_frees = self.slab_256.total_frees,
            .live = self.slab_256.total_allocs -| self.slab_256.total_frees,
            .available = self.slab_256.available(),
            .pool_size = @intCast(self.slab_256.buffers.len),
        };
    }
};

test "pool alloc and free" {
    const testing = std.testing;

    var pool = try Pool.init(testing.allocator, 0);
    defer pool.deinit();

    // 分配一个 256 大小的（预留 128 + req = 128 -> fallback 256）
    const buf1 = try pool.alloc(0, 0);
    try testing.expectEqual(@as(u16, 1), buf1.refcnt);
    try testing.expectEqual(@as(u16, 256), buf1.buf_len);

    // 分配一个 512 大小的（预留 128 + 300 = 428 -> fallback 512）
    const buf2 = try pool.alloc(0, 300);
    try testing.expectEqual(@as(u16, 512), buf2.buf_len);

    // 分配一个 2048 大小的
    const buf3 = try pool.alloc(0, 1500);
    try testing.expectEqual(@as(u16, 2048), buf3.buf_len);

    pool.free(buf1);
    pool.free(buf2);
    pool.free(buf3);
}

test "packet validation rejects metadata aliases slot interiors and cross-boundary ranges" {
    const testing = std.testing;
    var pool = try Pool.initWithConfig(testing.allocator, 0, .{
        .pool_size_2048 = 0,
        .pool_size_512 = 0,
        .pool_size_256 = 2,
        .packet_headroom = 0,
    });
    defer pool.deinit();

    const buf = try pool.alloc(0, 32);
    try testing.expect(pool.validatePacketData(buf));

    const slot_addr = @intFromPtr(buf);
    const middle_metadata: *const buffer.Buffer = @ptrFromInt(slot_addr + @alignOf(buffer.Buffer));
    try testing.expect(!pool.validatePacketData(middle_metadata));

    const slot_data: [*]u8 = @ptrCast(&pool.slab_256.buffers[0].data);
    const data_alias = @intFromPtr(slot_data) + 1;
    var aliased = buf.*;
    aliased.buf_addr = @ptrFromInt(data_alias);
    try testing.expect(!pool.validatePacketData(&aliased));

    aliased.buf_addr = slot_data;
    aliased.data_off = aliased.buf_len - 1;
    aliased.data_len = 2;
    try testing.expect(!pool.validatePacketData(&aliased));

    pool.free(buf);
}

test "pool reference counting" {
    const testing = std.testing;

    var pool = try Pool.init(testing.allocator, 0);
    defer pool.deinit();

    const buf = try pool.alloc(0, 1500);
    pool.ref(buf);
    try testing.expectEqual(@as(u16, 2), buf.refcnt);

    pool.free(buf);
    try testing.expectEqual(@as(u16, 1), buf.refcnt);

    pool.free(buf);
}
