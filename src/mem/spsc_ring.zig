const std = @import("std");
const buffer_mod = @import("buffer.zig");
const types = @import("../core/types.zig");
const linux = std.os.linux;

pub const SpscRing = struct {
    buffer: [*]*buffer_mod.PacketBuf = undefined,
    capacity: u32 = 0,
    mask: u32 = 0,
    thread_safe: bool = true,
    initialized: bool = false,
    mmap_size: usize = 0,

    head: u32 align(64) = 0,
    tail: u32 align(64) = 0,

    pub fn init(allocator: std.mem.Allocator, capacity: u32) types.Error!SpscRing {
        return initWithOpt(allocator, capacity, true);
    }

    pub fn initWithOpt(allocator: std.mem.Allocator, capacity: u32, thread_safe: bool) types.Error!SpscRing {
        _ = allocator;
        if (!std.math.isPowerOfTwo(capacity)) {
            return types.Error.Invalid;
        }

        const byte_count = capacity * @sizeOf(*buffer_mod.PacketBuf);
        const aligned_count = (byte_count + 4095) & ~@as(usize, 4095);

        const ptr = linux.mmap(
            null,
            aligned_count,
            linux.PROT{ .READ = true, .WRITE = true },
            linux.MAP{ .TYPE = .PRIVATE, .ANONYMOUS = true },
            -1,
            0,
        );
        if (ptr == std.math.maxInt(usize)) return types.Error.NoMem;

        return SpscRing{
            .buffer = @as([*]*buffer_mod.PacketBuf, @ptrFromInt(ptr)),
            .capacity = capacity,
            .mask = capacity - 1,
            .thread_safe = thread_safe,
            .head = 0,
            .tail = 0,
            .initialized = true,
            .mmap_size = aligned_count,
        };
    }

    pub fn deinit(self: *SpscRing, allocator: std.mem.Allocator) void {
        _ = allocator;
        if (!self.initialized) return;
        _ = linux.munmap(@ptrCast(self.buffer), self.mmap_size);
        self.buffer = undefined;
        self.initialized = false;
        self.mmap_size = 0;
    }

    pub fn push(self: *SpscRing, pkt: *buffer_mod.PacketBuf) bool {
        const current_head = @atomicLoad(u32, &self.head, .monotonic);
        const current_tail = @atomicLoad(u32, &self.tail, .acquire);

        if (current_head - current_tail >= self.capacity) return false;

        self.buffer[current_head & self.mask] = pkt;
        @atomicStore(u32, &self.head, current_head + 1, .release);
        return true;
    }

    pub fn pop(self: *SpscRing) ?*buffer_mod.PacketBuf {
        const current_tail = @atomicLoad(u32, &self.tail, .monotonic);
        const current_head = @atomicLoad(u32, &self.head, .acquire);

        if (current_tail == current_head) return null;

        const pkt = self.buffer[current_tail & self.mask];
        @atomicStore(u32, &self.tail, current_tail + 1, .release);
        return pkt;
    }

    pub fn depth(self: *const SpscRing) u32 {
        const current_head = @atomicLoad(u32, &self.head, .acquire);
        const current_tail = @atomicLoad(u32, &self.tail, .acquire);
        return current_head - current_tail;
    }

    pub fn available(self: *const SpscRing) u16 {
        const d = self.depth();
        const avail = self.capacity - d;
        return @intCast(@min(avail, std.math.maxInt(u16)));
    }
};
