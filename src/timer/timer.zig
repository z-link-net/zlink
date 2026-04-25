/// 定时器模块
/// Timer module for scheduling time-based events
///
/// 功能说明：
/// - 支持定时事件调度
/// - 支持事件取消
/// - 基于分层时间轮的定时器管理
const std = @import("std");
const core = @import("../core/types.zig");
const session = @import("../session/types.zig");
const wheel_mod = @import("wheel.zig");

/// 定时器ID类型
/// Timer ID type
pub const TimerId = u32;

/// 最大定时器数量（必须是 2 的幂次）
/// 65536 = 2^16，支持位运算优化
pub const MAX_TIMERS = 65536;
comptime {
    std.debug.assert(MAX_TIMERS > 0);
    std.debug.assert((MAX_TIMERS & (MAX_TIMERS - 1)) == 0);
}

/// 定时器触发队列掩码：用于替代模运算
pub const TIMER_FIRED_MASK: u32 = MAX_TIMERS - 1;

/// 定时器事件类型
/// Timer event type
pub const Event = union(enum) {
    /// TCP重传事件
    tcp_retransmit: session.PcbId,
    /// TCP关闭超时事件
    tcp_close_timeout: session.PcbId,
    /// TCP零窗口探测 (Persist Timer)
    tcp_persist: session.PcbId,
    /// TCP空闲保活 (Keepalive Timer)
    tcp_keepalive: session.PcbId,
    /// ARP超时事件
    arp_timeout: core.Ipv4Addr,
    /// 自定义事件
    custom: u64,
};

/// 定时器条目
/// Timer entry
pub const TimerEntry = struct {
    /// 定时器ID
    id: TimerId,
    /// 截止时间 (纳秒)
    deadline_ns: u64,
    /// 事件类型
    event: Event,
    /// 是否活跃
    active: bool,
    /// 空闲链表下一个槽位
    free_next: ?u32,
};

/// 定时器结构
/// Timer structure
pub const Timer = struct {
    /// 内存分配器
    allocator: std.mem.Allocator,
    /// 定时器条目数组
    entries: []TimerEntry,
    /// 下一个定时器ID
    next_id: TimerId,
    /// 空闲条目链表头
    free_head: ?u32,
    /// 快速取消索引 (TimerId -> entry_idx)
    id_to_idx: std.AutoHashMap(TimerId, u32),
    /// 分层时间轮（高频协议事件）
    wheel: wheel_mod.TimerWheel,
    /// 每个 entry 对应的 wheel node
    wheel_nodes: []wheel_mod.TimerNode,
    /// wheel 回调上下文
    wheel_ctx: []WheelCtx,
    /// wheel 触发队列
    wheel_fired: []u32,
    wheel_fired_head: u32,
    wheel_fired_count: u32,
    wheel_next_deadline: ?u64,
    active_count: u32,

    const WheelCtx = struct {
        timer: *Timer,
        entry_idx: u32,
    };

    /// 初始化定时器
    /// Initialize timer
    /// 参数 allocator: 内存分配器
    /// 返回: 初始化后的定时器
    pub fn init(allocator: std.mem.Allocator) core.Error!Timer {
        const entries = allocator.alloc(TimerEntry, MAX_TIMERS) catch {
            return core.Error.NoMem;
        };
        const wheel_nodes = allocator.alloc(wheel_mod.TimerNode, MAX_TIMERS) catch {
            allocator.free(entries);
            return core.Error.NoMem;
        };
        const wheel_ctx = allocator.alloc(WheelCtx, MAX_TIMERS) catch {
            allocator.free(wheel_nodes);
            allocator.free(entries);
            return core.Error.NoMem;
        };

        const wheel_fired = allocator.alloc(u32, MAX_TIMERS) catch {
            allocator.free(wheel_ctx);
            allocator.free(wheel_nodes);
            allocator.free(entries);
            return core.Error.NoMem;
        };

        var id_to_idx = std.AutoHashMap(TimerId, u32).init(allocator);
        id_to_idx.ensureTotalCapacity(MAX_TIMERS) catch {
            allocator.free(wheel_fired);
            allocator.free(wheel_ctx);
            allocator.free(wheel_nodes);
            allocator.free(entries);
            return core.Error.NoMem;
        };

        for (entries, 0..) |*entry, i| {
            entry.active = false;
            entry.id = @intCast(i);
            entry.free_next = if (i + 1 < MAX_TIMERS) @intCast(i + 1) else null;
        }
        for (wheel_nodes) |*node| {
            node.* = .{
                .expires = 0,
                .action = onWheelFire,
                .ctx = undefined,
                .next = null,
            };
        }

        return Timer{
            .allocator = allocator,
            .entries = entries,
            .next_id = 0,
            .free_head = 0,
            .id_to_idx = id_to_idx,
            .wheel = wheel_mod.TimerWheel.init(0),
            .wheel_nodes = wheel_nodes,
            .wheel_ctx = wheel_ctx,
            .wheel_fired = wheel_fired,
            .wheel_fired_head = 0,
            .wheel_fired_count = 0,
            .wheel_next_deadline = null,
            .active_count = 0,
        };
    }

    /// 释放定时器资源
    /// Deinitialize timer
    pub fn deinit(self: *Timer) void {
        self.id_to_idx.deinit();
        self.allocator.free(self.wheel_fired);
        self.allocator.free(self.wheel_ctx);
        self.allocator.free(self.wheel_nodes);
        self.allocator.free(self.entries);
    }

    /// 调度定时事件
    /// Schedule a timer event
    /// 参数 deadline_ns: 截止时间 (纳秒时间戳)
    /// 参数 ev: 事件类型
    /// 返回: 定时器ID
    pub fn schedule(self: *Timer, deadline_ns: u64, ev: Event) core.Error!TimerId {
        const entry_idx = self.findFreeEntry() orelse return core.Error.NoMem;
        const entry = &self.entries[entry_idx];

        const timer_id = self.next_id;
        self.next_id +|= 1;

        entry.id = timer_id;
        entry.deadline_ns = deadline_ns;
        entry.event = ev;
        entry.active = true;
        self.id_to_idx.putAssumeCapacity(timer_id, entry_idx);

        self.wheel_ctx[entry_idx] = .{ .timer = self, .entry_idx = @intCast(entry_idx) };
        const node = &self.wheel_nodes[entry_idx];
        node.expires = nsToTickCeil(deadline_ns);
        node.ctx = &self.wheel_ctx[entry_idx];
        node.next = null;
        self.wheel.add(node);
        if (self.wheel_next_deadline == null or deadline_ns < self.wheel_next_deadline.?) {
            self.wheel_next_deadline = deadline_ns;
        }
        self.active_count += 1;

        return timer_id;
    }

    /// 取消定时器
    /// Cancel a timer
    /// 参数 id: 定时器ID
    pub fn cancel(self: *Timer, id: TimerId) void {
        if (self.id_to_idx.get(id)) |idx| {
            const entry = &self.entries[idx];
            if (entry.active and entry.id == id) {
                const deadline_ns = entry.deadline_ns;
                entry.active = false;
                self.active_count -= 1;
                _ = self.id_to_idx.remove(id);
                self.releaseEntry(idx);
                if (self.wheel_next_deadline != null and deadline_ns == self.wheel_next_deadline.?) {
                    self.recomputeWheelNextDeadline();
                }
                return;
            }
        }
    }

    /// 轮询到期事件（批处理优化版）
    /// Poll expired events (batch optimized)
    /// 参数 now_ns: 当前时间 (纳秒时间戳)
    /// 参数 out: 输出事件数组
    /// 返回: 到期事件数量
    pub fn poll(self: *Timer, now_ns: u64, out: []Event) usize {
        return pollBatch(self, now_ns, out);
    }

    /// 批量轮询到期事件
    /// Batch poll expired events
    /// 核心优化：
    /// - 一次推进时间轮，批量处理所有到期事件
    /// - 使用位运算替代模运算
    /// - 减少函数调用开销
    pub fn pollBatch(self: *Timer, now_ns: u64, out: []Event) usize {
        const now_tick = nsToTickFloor(now_ns);
        if (self.active_count == 0) {
            self.wheel.current_tick = now_tick;
            return 0;
        }

        var count: usize = 0;
        var need_recompute_wheel_deadline = false;
        self.wheel.advance(now_tick);

        // 批处理：尽可能填满 out 数组
        const batch_size = @min(out.len, self.wheel_fired_count);
        var i: usize = 0;
        while (i < batch_size) : (i += 1) {
            const idx = self.wheel_fired[self.wheel_fired_head];
            self.wheel_fired_head = (self.wheel_fired_head + 1) & TIMER_FIRED_MASK;
            self.wheel_fired_count -= 1;

            const entry = &self.entries[idx];
            if (!entry.active) continue;
            if (entry.deadline_ns > now_ns) {
                const node = &self.wheel_nodes[idx];
                node.expires = nsToTickCeil(entry.deadline_ns);
                node.next = null;
                self.wheel.add(node);
                continue;
            }

            out[count] = entry.event;
            count += 1;
            if (self.wheel_next_deadline != null and entry.deadline_ns == self.wheel_next_deadline.?) {
                need_recompute_wheel_deadline = true;
            }
            entry.active = false;
            self.active_count -= 1;
            _ = self.id_to_idx.remove(entry.id);
            self.releaseEntry(idx);
        }
        if (need_recompute_wheel_deadline) self.recomputeWheelNextDeadline();

        return count;
    }

    /// 获取下一个到期时间
    /// Get next deadline
    pub fn nextDeadline(self: *Timer) ?u64 {
        return self.wheel_next_deadline;
    }

    fn nsToTickFloor(ns: u64) u64 {
        return ns / 1_000_000;
    }

    fn nsToTickCeil(ns: u64) u64 {
        return (ns + 999_999) / 1_000_000;
    }

    fn onWheelFire(raw_ctx: *anyopaque) void {
        const ctx: *WheelCtx = @ptrCast(@alignCast(raw_ctx));
        ctx.timer.enqueueWheelFired(ctx.entry_idx);
    }

    fn enqueueWheelFired(self: *Timer, entry_idx: u32) void {
        if (self.wheel_fired_count >= MAX_TIMERS) return;
        const tail = (self.wheel_fired_head + self.wheel_fired_count) & TIMER_FIRED_MASK;
        self.wheel_fired[tail] = entry_idx;
        self.wheel_fired_count += 1;
    }

    fn releaseEntry(self: *Timer, idx: u32) void {
        self.entries[idx].free_next = self.free_head;
        self.free_head = idx;
    }

    fn recomputeWheelNextDeadline(self: *Timer) void {
        if (self.active_count == 0) {
            self.wheel_next_deadline = null;
            return;
        }
        var min_deadline: ?u64 = null;
        var found: u32 = 0;
        for (self.entries) |entry| {
            if (!entry.active) continue;
            if (min_deadline == null or entry.deadline_ns < min_deadline.?) {
                min_deadline = entry.deadline_ns;
            }
            found += 1;
            if (found >= self.active_count) break;
        }
        self.wheel_next_deadline = min_deadline;
    }

    /// 查找空闲条目
    /// Find a free entry
    fn findFreeEntry(self: *Timer) ?u32 {
        if (self.free_head) |head| {
            const idx = head;
            self.free_head = self.entries[idx].free_next;
            self.entries[idx].free_next = null;
            return idx;
        }

        return null;
    }
};

test "timer reuses freed slots in O1 free list" {
    const testing = std.testing;

    var timer = try Timer.init(testing.allocator);
    defer timer.deinit();

    var ids: [MAX_TIMERS]TimerId = undefined;
    for (0..MAX_TIMERS) |i| {
        ids[i] = try timer.schedule(@as(u64, @intCast(i + 1)) * 1_000_000, .{ .custom = @intCast(i) });
    }

    timer.cancel(ids[0]);
    const reused = try timer.schedule(9_999_000_000, .{ .custom = 999 });
    try testing.expect(reused != ids[0]);
}

test "timer schedule and poll" {
    const testing = std.testing;

    var timer = try Timer.init(testing.allocator);
    defer timer.deinit();

    var events: [10]Event = undefined;

    const id1 = try timer.schedule(2_000_000, .{ .custom = 1 });
    _ = try timer.schedule(1_000_000, .{ .custom = 2 });
    const id3 = try timer.schedule(3_000_000, .{ .custom = 3 });

    _ = id1;
    _ = id3;

    var count = timer.poll(1_000_000, &events);
    try testing.expectEqual(@as(usize, 1), count);
    try testing.expectEqual(@as(u64, 2), events[0].custom);

    count = timer.poll(2_000_000, &events);
    try testing.expectEqual(@as(usize, 1), count);
    try testing.expectEqual(@as(u64, 1), events[0].custom);

    count = timer.poll(3_000_000, &events);
    try testing.expectEqual(@as(usize, 1), count);
    try testing.expectEqual(@as(u64, 3), events[0].custom);
}

test "timer cancel" {
    const testing = std.testing;

    var timer = try Timer.init(testing.allocator);
    defer timer.deinit();

    var events: [10]Event = undefined;

    const id = try timer.schedule(1_000_000, .{ .custom = 42 });
    timer.cancel(id);

    const count = timer.poll(2_000_000, &events);
    try testing.expectEqual(@as(usize, 0), count);
}

test "timer nextDeadline with inactive entries" {
    const testing = std.testing;

    var timer = try Timer.init(testing.allocator);
    defer timer.deinit();

    // 添加多个定时器
    _ = try timer.schedule(3_000_000, .{ .custom = 1 });
    const id2 = try timer.schedule(2_000_000, .{ .custom = 2 });
    _ = try timer.schedule(4_000_000, .{ .custom = 3 });

    // 初始状态，最小的 deadline 应该是 50
    const deadline1 = timer.nextDeadline();
    try testing.expectEqual(@as(?u64, 2_000_000), deadline1);

    // 取消最小的定时器
    timer.cancel(id2);

    // 现在最小的 deadline 应该是 100
    const deadline2 = timer.nextDeadline();
    try testing.expectEqual(@as(?u64, 3_000_000), deadline2);

    // 添加一个更小的定时器
    _ = try timer.schedule(1_000_000, .{ .custom = 4 });

    // 现在最小的 deadline 应该是 25
    const deadline3 = timer.nextDeadline();
    try testing.expectEqual(@as(?u64, 1_000_000), deadline3);
}

test "timer nextDeadline ignores inactive entry" {
    const testing = std.testing;

    var timer = try Timer.init(testing.allocator);
    defer timer.deinit();

    const id1 = try timer.schedule(1_000_000, .{ .custom = 1 });
    _ = try timer.schedule(2_000_000, .{ .custom = 2 });
    timer.cancel(id1);

    const deadline = timer.nextDeadline();
    try testing.expectEqual(@as(?u64, 2_000_000), deadline);
}

test "timer wheel path for tcp_retransmit" {
    const testing = std.testing;

    var timer = try Timer.init(testing.allocator);
    defer timer.deinit();

    var events: [4]Event = undefined;
    _ = try timer.schedule(5_000_000, .{ .tcp_retransmit = 7 });

    const none = timer.poll(4_000_000, &events);
    try testing.expectEqual(@as(usize, 0), none);

    const count = timer.poll(5_000_000, &events);
    try testing.expectEqual(@as(usize, 1), count);
    try testing.expectEqual(@as(session.PcbId, 7), events[0].tcp_retransmit);
}

test "timer wheel high pressure burst remains stable" {
    const testing = std.testing;

    var timer = try Timer.init(testing.allocator);
    defer timer.deinit();

    const total: usize = 2048;
    var i: usize = 0;
    while (i < total) : (i += 1) {
        const jitter_ns: u64 = @intCast((i % 8) * 10_000);
        _ = try timer.schedule(1_000_000 + jitter_ns, .{ .tcp_retransmit = @intCast(i + 1) });
    }

    var events: [MAX_TIMERS]Event = undefined;
    const count = timer.poll(2_000_000, events[0..]);
    try testing.expectEqual(total, count);
    try testing.expectEqual(@as(?u64, null), timer.nextDeadline());
}

test "timer cancel reentry and rearm stays consistent" {
    const testing = std.testing;

    var timer = try Timer.init(testing.allocator);
    defer timer.deinit();

    const id = try timer.schedule(1_000_000, .{ .custom = 11 });
    timer.cancel(id);
    timer.cancel(id);
    _ = try timer.schedule(1_000_000, .{ .custom = 22 });

    var events: [4]Event = undefined;
    const count = timer.poll(2_000_000, events[0..]);
    try testing.expectEqual(@as(usize, 1), count);
    try testing.expectEqual(@as(u64, 22), events[0].custom);
    try testing.expectEqual(@as(?u64, null), timer.nextDeadline());
}

test "timer out-of-order scheduling still fires by deadline" {
    const testing = std.testing;

    var timer = try Timer.init(testing.allocator);
    defer timer.deinit();

    _ = try timer.schedule(3_000_000, .{ .custom = 3 });
    _ = try timer.schedule(1_000_000, .{ .custom = 1 });
    _ = try timer.schedule(2_000_000, .{ .custom = 2 });

    var events: [4]Event = undefined;

    var count = timer.poll(1_000_000, events[0..]);
    try testing.expectEqual(@as(usize, 1), count);
    try testing.expectEqual(@as(u64, 1), events[0].custom);

    count = timer.poll(2_000_000, events[0..]);
    try testing.expectEqual(@as(usize, 1), count);
    try testing.expectEqual(@as(u64, 2), events[0].custom);

    count = timer.poll(3_000_000, events[0..]);
    try testing.expectEqual(@as(usize, 1), count);
    try testing.expectEqual(@as(u64, 3), events[0].custom);
    try testing.expectEqual(@as(?u64, null), timer.nextDeadline());
}
