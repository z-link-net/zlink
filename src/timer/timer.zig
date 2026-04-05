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

        for (entries, 0..) |*entry, i| {
            entry.active = false;
            entry.id = @intCast(i);
        }

        return Timer{
            .allocator = allocator,
            .entries = entries,
            .heap = heap,
            .heap_size = 0,
            .next_id = 0,
            .free_head = null,
        };
    }

    /// 释放定时器资源
    /// Deinitialize timer
    pub fn deinit(self: *Timer) void {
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

        const heap_idx = self.heap_size;
        self.heap[heap_idx] = @intCast(entry_idx);
        self.heap_size += 1;

        self.siftUp(heap_idx);

        return timer_id;
    }

    /// 取消定时器
    /// Cancel a timer
    /// 参数 id: 定时器ID
    pub fn cancel(self: *Timer, id: TimerId) void {
        for (self.entries, 0..) |*entry, i| {
            if (entry.active and entry.id == id) {
                entry.active = false;
                for (self.heap[0..self.heap_size], 0..) |heap_val, j| {
                    if (heap_val == i) {
                        self.removeFromHeap(j);
                        return;
                    }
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
        if (self.heap_size == 0) return null;
        return self.entries[self.heap[0]].deadline_ns;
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
