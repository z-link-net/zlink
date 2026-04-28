const std = @import("std");
const core = @import("types.zig");

/// 任务类型
pub const TimerTask = union(enum) {
    tcp_retransmit: u32,    // pcb_id
    tcp_keepalive: u32,
    tcp_time_wait: u32,
    session_cleanup: u32,
};

/// 简单的环形时间轮 (Single-level for now, optimized for latency)
/// 每个 Tick 代表 10ms，总共 1024 个槽位（约 10s 循环）
pub const TimingWheel = struct {
    const SLOT_COUNT = 1024;
    const TICK_MS = 10;

    allocator: std.mem.Allocator,
    slots: [SLOT_COUNT]std.ArrayListUnmanaged(TimerTask),
    current_tick: u64 = 0,
    last_process_ns: u64 = 0,

    pub fn init(allocator: std.mem.Allocator) !*TimingWheel {
        const self = try allocator.create(TimingWheel);
        self.* = .{
            .allocator = allocator,
            .slots = [_]std.ArrayListUnmanaged(TimerTask){.{}} ** SLOT_COUNT,
            .current_tick = 0,
            .last_process_ns = 0,
        };
        return self;
    }

    pub fn deinit(self: *TimingWheel) void {
        for (&self.slots) |*slot| {
            slot.deinit(self.allocator);
        }
        self.allocator.destroy(self);
    }

    /// 调度一个任务，在 delay_ms 后执行
    pub fn schedule(self: *TimingWheel, delay_ms: u64, task: TimerTask) !void {
        const ticks = delay_ms / TICK_MS;
        const target_slot = (self.current_tick + ticks) % SLOT_COUNT;
        try self.slots[target_slot].append(self.allocator, task);
    }

    /// 驱动时间轮，处理到期的任务
    pub fn tick(self: *TimingWheel, now_ns: u64, context: anytype, handler: fn (@TypeOf(context), TimerTask) void) void {
        if (self.last_process_ns == 0) {
            self.last_process_ns = now_ns;
            return;
        }

        const elapsed_ms = (now_ns - self.last_process_ns) / 1_000_000;
        const ticks_to_process = elapsed_ms / TICK_MS;

        var i: u64 = 0;
        while (i < ticks_to_process) : (i += 1) {
            const slot_idx = self.current_tick % SLOT_COUNT;
            var slot = &self.slots[slot_idx];
            
            if (slot.items.len > 0) {
                for (slot.items) |task| {
                    handler(context, task);
                }
                slot.clearRetainingCapacity();
            }
            
            self.current_tick += 1;
        }
        
        self.last_process_ns += ticks_to_process * TICK_MS * 1_000_000;
    }
};
