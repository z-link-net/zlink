/// 定时器模块
/// Timer module for scheduling time-based events
///
/// 功能说明：
/// - 支持定时事件调度
/// - 支持事件取消
/// - 基于最小堆的高效定时器管理
///
/// 性能特点：
/// - 时间复杂度: O(log n) 插入和删除
/// - 空间复杂度: O(n) n为定时器数量
const std = @import("std");
const core = @import("../core/types.zig");
const session = @import("../session/types.zig");
const wheel_mod = @import("wheel.zig");

/// 定时器ID类型
/// Timer ID type
pub const TimerId = u32;

/// 最大定时器数量
/// Maximum number of timers
pub const MAX_TIMERS = 4096;

/// 定时器事件类型
/// Timer event type
pub const Event = union(enum) {
    /// TCP重传事件
    tcp_retransmit: session.PcbId,
    /// TCP关闭超时事件
    tcp_close_timeout: session.PcbId,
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
};

/// 定时器结构
/// Timer structure
pub const Timer = struct {
    /// 内存分配器
    allocator: std.mem.Allocator,
    /// 定时器条目数组
    entries: []TimerEntry,
    /// 最小堆索引 (堆中存储entry索引)
    heap: []TimerId,
    /// 当前堆大小
    heap_size: u32,
    /// 下一个定时器ID
    next_id: TimerId,
    /// 空闲条目链表头
    free_head: ?u32,
    /// 分层时间轮（高频协议事件）
    wheel: wheel_mod.TimerWheel,
    /// 每个 entry 对应的 wheel node
    wheel_nodes: []wheel_mod.TimerNode,
    /// wheel 回调上下文
    wheel_ctx: []WheelCtx,
    /// wheel 触发队列
    wheel_fired: [MAX_TIMERS]u32,
    wheel_fired_head: u32,
    wheel_fired_count: u32,
    wheel_next_deadline: ?u64,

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
        const heap = allocator.alloc(TimerId, MAX_TIMERS) catch {
            allocator.free(entries);
            return core.Error.NoMem;
        };
        const wheel_nodes = allocator.alloc(wheel_mod.TimerNode, MAX_TIMERS) catch {
            allocator.free(heap);
            allocator.free(entries);
            return core.Error.NoMem;
        };
        const wheel_ctx = allocator.alloc(WheelCtx, MAX_TIMERS) catch {
            allocator.free(wheel_nodes);
            allocator.free(heap);
            allocator.free(entries);
            return core.Error.NoMem;
        };

        for (entries, 0..) |*entry, i| {
            entry.active = false;
            entry.id = @intCast(i);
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
            .heap = heap,
            .heap_size = 0,
            .next_id = 0,
            .free_head = null,
            .wheel = wheel_mod.TimerWheel.init(0),
            .wheel_nodes = wheel_nodes,
            .wheel_ctx = wheel_ctx,
            .wheel_fired = [_]u32{0} ** MAX_TIMERS,
            .wheel_fired_head = 0,
            .wheel_fired_count = 0,
            .wheel_next_deadline = null,
        };
    }

    /// 释放定时器资源
    /// Deinitialize timer
    pub fn deinit(self: *Timer) void {
        self.allocator.free(self.wheel_ctx);
        self.allocator.free(self.wheel_nodes);
        self.allocator.free(self.entries);
        self.allocator.free(self.heap);
    }

    /// 调度定时事件
    /// Schedule a timer event
    /// 参数 deadline_ns: 截止时间 (纳秒时间戳)
    /// 参数 ev: 事件类型
    /// 返回: 定时器ID
    pub fn schedule(self: *Timer, deadline_ns: u64, ev: Event) core.Error!TimerId {
        if (self.heap_size >= MAX_TIMERS) return core.Error.NoMem;

        const entry_idx = self.findFreeEntry() orelse return core.Error.NoMem;
        const entry = &self.entries[entry_idx];

        const timer_id = self.next_id;
        self.next_id +|= 1;

        entry.id = timer_id;
        entry.deadline_ns = deadline_ns;
        entry.event = ev;
        entry.active = true;

        switch (ev) {
            .custom => {
                const heap_idx = self.heap_size;
                self.heap[heap_idx] = @intCast(entry_idx);
                self.heap_size += 1;
                self.siftUp(heap_idx);
            },
            else => {
                self.wheel_ctx[entry_idx] = .{ .timer = self, .entry_idx = @intCast(entry_idx) };
                const node = &self.wheel_nodes[entry_idx];
                node.expires = nsToTickCeil(deadline_ns);
                node.ctx = &self.wheel_ctx[entry_idx];
                node.next = null;
                self.wheel.add(node);
                if (self.wheel_next_deadline == null or deadline_ns < self.wheel_next_deadline.?) {
                    self.wheel_next_deadline = deadline_ns;
                }
            },
        }

        return timer_id;
    }

    /// 取消定时器
    /// Cancel a timer
    /// 参数 id: 定时器ID
    pub fn cancel(self: *Timer, id: TimerId) void {
        for (self.entries, 0..) |*entry, i| {
            if (entry.active and entry.id == id) {
                const was_wheel_event = entry.event != .custom;
                const deadline_ns = entry.deadline_ns;
                entry.active = false;
                for (self.heap[0..self.heap_size], 0..) |heap_val, j| {
                    if (heap_val == i) {
                        self.removeFromHeap(j);
                        if (was_wheel_event and self.wheel_next_deadline != null and deadline_ns == self.wheel_next_deadline.?) {
                            self.recomputeWheelNextDeadline();
                        }
                        return;
                    }
                }
                if (was_wheel_event and self.wheel_next_deadline != null and deadline_ns == self.wheel_next_deadline.?) {
                    self.recomputeWheelNextDeadline();
                }
                return;
            }
        }
    }

    /// 轮询到期事件
    /// Poll expired events
    /// 参数 now_ns: 当前时间 (纳秒时间戳)
    /// 参数 out: 输出事件数组
    /// 返回: 到期事件数量
    pub fn poll(self: *Timer, now_ns: u64, out: []Event) usize {
        var count: usize = 0;
        var need_recompute_wheel_deadline = false;
        const now_tick = nsToTickFloor(now_ns);
        self.wheel.advance(now_tick);

        while (count < out.len and self.wheel_fired_count > 0) {
            const idx = self.wheel_fired[self.wheel_fired_head];
            self.wheel_fired_head = (self.wheel_fired_head + 1) % MAX_TIMERS;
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
        }
        if (need_recompute_wheel_deadline) self.recomputeWheelNextDeadline();

        while (count < out.len and self.heap_size > 0) {
            self.pruneInactiveHead();
            if (self.heap_size == 0) break;

            const min_idx = self.heap[0];
            const entry = &self.entries[min_idx];

            if (entry.deadline_ns > now_ns) break;

            out[count] = entry.event;
            count += 1;

            entry.active = false;
            self.popMin();
        }

        return count;
    }

    /// 获取下一个到期时间
    /// Get next deadline
    pub fn nextDeadline(self: *Timer) ?u64 {
        self.pruneInactiveHead();
        const heap_deadline: ?u64 = if (self.heap_size > 0) self.entries[self.heap[0]].deadline_ns else null;
        const wheel_deadline = self.wheel_next_deadline;
        if (heap_deadline == null) return wheel_deadline;
        if (wheel_deadline == null) return heap_deadline;
        return if (heap_deadline.? < wheel_deadline.?) heap_deadline else wheel_deadline;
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
        const tail = (self.wheel_fired_head + self.wheel_fired_count) % MAX_TIMERS;
        self.wheel_fired[tail] = entry_idx;
        self.wheel_fired_count += 1;
    }

    fn recomputeWheelNextDeadline(self: *Timer) void {
        var min_deadline: ?u64 = null;
        for (self.entries) |entry| {
            if (!entry.active) continue;
            if (entry.event == .custom) continue;
            if (min_deadline == null or entry.deadline_ns < min_deadline.?) {
                min_deadline = entry.deadline_ns;
            }
        }
        self.wheel_next_deadline = min_deadline;
    }

    /// 查找空闲条目
    /// Find a free entry
    fn findFreeEntry(self: *Timer) ?u32 {
        if (self.free_head) |head| {
            const idx = head;
            self.free_head = null;
            return idx;
        }

        for (self.entries, 0..) |entry, i| {
            if (!entry.active) {
                return @intCast(i);
            }
        }

        return null;
    }

    /// 从堆中移除
    /// Remove from heap
    fn removeFromHeap(self: *Timer, heap_idx: u32) void {
        if (heap_idx >= self.heap_size) return;

        self.heap_size -= 1;

        if (heap_idx < self.heap_size) {
            self.heap[heap_idx] = self.heap[self.heap_size];
            if (heap_idx > 0 and self.compare(heap_idx, (heap_idx - 1) / 2) < 0) {
                self.siftUp(heap_idx);
            } else {
                self.siftDown(heap_idx);
            }
        }
    }

    /// 弹出最小元素
    /// Pop minimum element
    fn popMin(self: *Timer) void {
        if (self.heap_size == 0) return;
        self.heap_size -= 1;

        if (self.heap_size > 0) {
            self.heap[0] = self.heap[self.heap_size];
            self.siftDown(0);
        }
    }

    fn pruneInactiveHead(self: *Timer) void {
        while (self.heap_size > 0) {
            const entry = &self.entries[self.heap[0]];
            if (entry.active) break;
            self.popMin();
        }
    }

    /// 堆上浮
    /// Heap sift up
    fn siftUp(self: *Timer, idx: u32) void {
        var i = idx;
        while (i > 0) {
            const parent = (i - 1) / 2;
            if (self.compare(i, parent) >= 0) break;

            self.swap(i, parent);
            i = parent;
        }
    }

    /// 堆下沉
    /// Heap sift down
    fn siftDown(self: *Timer, idx: u32) void {
        var i = idx;
        while (true) {
            var smallest = i;
            const left = 2 * i + 1;
            const right = 2 * i + 2;

            if (left < self.heap_size and self.compare(left, smallest) < 0) {
                smallest = left;
            }
            if (right < self.heap_size and self.compare(right, smallest) < 0) {
                smallest = right;
            }

            if (smallest == i) break;

            self.swap(i, smallest);
            i = smallest;
        }
    }

    /// 比较两个堆元素
    /// Compare two heap elements
    fn compare(self: *const Timer, a: u32, b: u32) i32 {
        const entry_a = &self.entries[self.heap[a]];
        const entry_b = &self.entries[self.heap[b]];

        if (entry_a.deadline_ns < entry_b.deadline_ns) return -1;
        if (entry_a.deadline_ns > entry_b.deadline_ns) return 1;
        return 0;
    }

    /// 交换两个堆元素
    /// Swap two heap elements
    fn swap(self: *Timer, a: u32, b: u32) void {
        const tmp = self.heap[a];
        self.heap[a] = self.heap[b];
        self.heap[b] = tmp;
    }
};

test "timer schedule and poll" {
    const testing = std.testing;

    var timer = try Timer.init(testing.allocator);
    defer timer.deinit();

    var events: [10]Event = undefined;

    const id1 = try timer.schedule(100, .{ .custom = 1 });
    _ = try timer.schedule(50, .{ .custom = 2 });
    const id3 = try timer.schedule(200, .{ .custom = 3 });

    _ = id1;
    _ = id3;

    var count = timer.poll(75, &events);
    try testing.expectEqual(@as(usize, 1), count);
    try testing.expectEqual(@as(u64, 2), events[0].custom);

    count = timer.poll(150, &events);
    try testing.expectEqual(@as(usize, 1), count);
    try testing.expectEqual(@as(u64, 1), events[0].custom);

    count = timer.poll(300, &events);
    try testing.expectEqual(@as(usize, 1), count);
    try testing.expectEqual(@as(u64, 3), events[0].custom);
}

test "timer cancel" {
    const testing = std.testing;

    var timer = try Timer.init(testing.allocator);
    defer timer.deinit();

    var events: [10]Event = undefined;

    const id = try timer.schedule(100, .{ .custom = 42 });
    timer.cancel(id);

    const count = timer.poll(200, &events);
    try testing.expectEqual(@as(usize, 0), count);
}

test "timer nextDeadline with inactive entries" {
    const testing = std.testing;

    var timer = try Timer.init(testing.allocator);
    defer timer.deinit();

    // 添加多个定时器
    _ = try timer.schedule(100, .{ .custom = 1 });
    const id2 = try timer.schedule(50, .{ .custom = 2 });
    _ = try timer.schedule(200, .{ .custom = 3 });

    // 初始状态，最小的 deadline 应该是 50
    const deadline1 = timer.nextDeadline();
    try testing.expectEqual(@as(?u64, 50), deadline1);

    // 取消最小的定时器
    timer.cancel(id2);

    // 现在最小的 deadline 应该是 100
    const deadline2 = timer.nextDeadline();
    try testing.expectEqual(@as(?u64, 100), deadline2);

    // 添加一个更小的定时器
    _ = try timer.schedule(25, .{ .custom = 4 });

    // 现在最小的 deadline 应该是 25
    const deadline3 = timer.nextDeadline();
    try testing.expectEqual(@as(?u64, 25), deadline3);
}

test "timer nextDeadline prunes inactive heap head" {
    const testing = std.testing;

    var timer = try Timer.init(testing.allocator);
    defer timer.deinit();

    _ = try timer.schedule(10, .{ .custom = 1 });
    _ = try timer.schedule(20, .{ .custom = 2 });

    const head_idx = timer.heap[0];
    timer.entries[head_idx].active = false;

    const deadline = timer.nextDeadline();
    try testing.expectEqual(@as(?u64, 20), deadline);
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
