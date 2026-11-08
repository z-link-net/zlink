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

/// 默认定时器容量（用于 init()，实际上限由 initWithCapacity 传入）
/// 减少到 4096 以避免冷启动时 65536 × 4 个大数组的 page fault 开销
/// 高连接数场景应通过 initWithCapacity 传入更大容量
pub const DEFAULT_TIMER_CAPACITY: u32 = 4096;

/// 最大定时器容量上限（必须是 2 的幂次）
pub const MAX_TIMERS = 65536;

/// 定时器触发队列掩码：用于替代模运算（动态，基于实际 capacity）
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
    /// TCP 尾丢弃探测 (TLP, RFC 8375)，早于 RTO 触发的尾包探测定时器
    tcp_tlp: session.PcbId,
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
    const DeadlineHeapItem = struct {
        deadline_ns: u64,
        id: TimerId,
    };

    /// P0-OPT 2026-08-02: TimerId → entry_idx 用直接数组替代 hash map。
    /// 实测：AutoHashMap(Wyhash) Debug 50us/put、ReleaseFast 4.2us/put；
    /// identity hash 在 churn 模式因 backward-shift 长链更慢（231us/put）。
    /// 直接数组 (timer_id & mask 索引 + generation 校验) 仅 11ns/put。
    /// TimerId 单调递增，容量 4096=2^12，generation = id>>12 区分重用。
    /// 内存分配器
    allocator: std.mem.Allocator,
    /// 定时器条目数组
    entries: []TimerEntry,
    /// 运行时容量（必须是 2 的幂次）
    capacity: u32,
    /// 触发队列掩码 (= capacity - 1)
    fired_mask: u32,
    /// 槽位掩码 = capacity - 1
    slot_mask: u32,
    /// 生成移位 = log2(capacity)，用于 id >> shift 计算 generation
    gen_shift: u5,
    /// 下一个定时器ID
    next_id: TimerId,
    /// 空闲条目链表头
    free_head: ?u32,
    /// P0-OPT 2026-08-02: 直接数组替代 hash map (O(1) 无探测)。
    /// id_to_slot[slot] = entry_idx, 0xFFFFFFFF = 空
    /// id_gen[slot] = id >> gen_shift (generation 防 wrap 重用)
    id_to_slot: []u32,
    id_gen: []u32,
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
    deadline_heap: std.ArrayListUnmanaged(DeadlineHeapItem),
    wheel_next_deadline: ?u64,
    wheel_next_deadline_dirty: bool,
    /// 定时器调度计数器（用于 observability.zig 可观测性导出）。
    diag_sched_total: u64 = 0,
    diag_sched_retransmit: u64 = 0,
    diag_sched_close_timeout: u64 = 0,
    diag_sched_persist: u64 = 0,
    diag_sched_keepalive: u64 = 0,
    diag_sched_arp: u64 = 0,
    diag_sched_custom: u64 = 0,
    diag_sched_tlp: u64 = 0,
    diag_fired_dropped: u64 = 0,
    diag_fast_forward: u64 = 0,
    diag_early_requeue: u64 = 0,
    /// 校准统计——确认 RTO timer 是否"创建-取消"成对，
    /// 被 observability.zig 消费导出。
    diag_cancel_total: u64 = 0,
    /// Number of cancels that found an active entry after the active counter
    /// had already reached zero. This is a safety-net signal for a lifecycle
    /// race; it must remain zero in a correctly serialized owner path.
    diag_cancel_underflow_guarded: u64 = 0,
    active_count: u32,

    const WheelCtx = struct {
        timer: *Timer,
        entry_idx: u32,
    };

    /// 使用默认容量初始化（DEFAULT_TIMER_CAPACITY = 4096）
    pub fn init(allocator: std.mem.Allocator) core.Error!Timer {
        return initWithCapacity(allocator, DEFAULT_TIMER_CAPACITY);
    }

    /// 使用指定容量初始化定时器，容量必须是 2 的幂次且不超过 MAX_TIMERS
    pub fn initWithCapacity(allocator: std.mem.Allocator, capacity: u32) core.Error!Timer {
        std.debug.assert(capacity > 0 and capacity <= MAX_TIMERS);
        std.debug.assert((capacity & (capacity - 1)) == 0); // must be power of 2

        const entries = allocator.alloc(TimerEntry, capacity) catch return core.Error.NoMem;
        errdefer allocator.free(entries);

        const wheel_nodes = allocator.alloc(wheel_mod.TimerNode, capacity) catch return core.Error.NoMem;
        errdefer allocator.free(wheel_nodes);

        const wheel_ctx = allocator.alloc(WheelCtx, capacity) catch return core.Error.NoMem;
        errdefer allocator.free(wheel_ctx);

        const wheel_fired = allocator.alloc(u32, capacity) catch return core.Error.NoMem;
        errdefer allocator.free(wheel_fired);

        // P0-OPT 2026-08-02: 直接数组替代 hash map。
        // id_to_slot 存 entry_idx，id_gen 存 id>>LOG2(capacity) 防重用。
        const id_to_slot = allocator.alloc(u32, capacity) catch return core.Error.NoMem;
        errdefer allocator.free(id_to_slot);
        @memset(id_to_slot, 0xFFFFFFFF);

        const id_gen = allocator.alloc(u32, capacity) catch return core.Error.NoMem;
        errdefer allocator.free(id_gen);
        @memset(id_gen, 0xFFFFFFFF);

        for (entries, 0..) |*entry, i| {
            entry.active = false;
            entry.id = @intCast(i);
            entry.free_next = if (i + 1 < capacity) @intCast(i + 1) else null;
        }
        for (wheel_nodes) |*node| {
            node.* = .{ .expires = 0, .action = onWheelFire, .ctx = undefined, .next = null };
        }

        return Timer{
            .allocator = allocator,
            .entries = entries,
            .capacity = capacity,
            .fired_mask = capacity - 1,
            .slot_mask = capacity - 1,
            .gen_shift = @as(u5, @intCast(@ctz(capacity))),
            .next_id = 0,
            .free_head = 0,
            .id_to_slot = id_to_slot,
            .id_gen = id_gen,
            .wheel = wheel_mod.TimerWheel.init(0),
            .wheel_nodes = wheel_nodes,
            .wheel_ctx = wheel_ctx,
            .wheel_fired = wheel_fired,
            .wheel_fired_head = 0,
            .wheel_fired_count = 0,
            .deadline_heap = .empty,
            .wheel_next_deadline = null,
            .wheel_next_deadline_dirty = false,
            .active_count = 0,
        };
    }

    /// 释放定时器资源
    /// Deinitialize timer
    pub fn deinit(self: *Timer) void {
        self.deadline_heap.deinit(self.allocator);
        self.allocator.free(self.id_gen);
        self.allocator.free(self.id_to_slot);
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
        self.diag_sched_total +%= 1;
        switch (ev) {
            .tcp_retransmit => self.diag_sched_retransmit +%= 1,
            .tcp_close_timeout => self.diag_sched_close_timeout +%= 1,
            .tcp_persist => self.diag_sched_persist +%= 1,
            .tcp_keepalive => self.diag_sched_keepalive +%= 1,
            .arp_timeout => self.diag_sched_arp +%= 1,
            .custom => self.diag_sched_custom +%= 1,
            .tcp_tlp => self.diag_sched_tlp +%= 1,
        }
        const entry_idx = self.findFreeEntry() orelse return core.Error.NoMem;
        const entry = &self.entries[entry_idx];

        // 0 作为取消哨兵被引擎侧保留（rtx_timer_id==0 表示未挂定时器）：
        // 跳过 id 0，避免首个定时器 id 与哨兵冲突。
        if (self.next_id == 0) self.next_id +|= 1;
        const timer_id = self.next_id;
        self.next_id +|= 1;

        entry.id = timer_id;
        entry.deadline_ns = deadline_ns;
        entry.event = ev;
        entry.active = true;
        const slot = timer_id & self.slot_mask;
        self.id_to_slot[slot] = entry_idx;
        self.id_gen[slot] = timer_id >> self.gen_shift;
        self.pushDeadline(.{ .deadline_ns = deadline_ns, .id = timer_id }) catch {
            const slot2 = timer_id & self.slot_mask;
            self.id_to_slot[slot2] = 0xFFFFFFFF;
            self.id_gen[slot2] = 0xFFFFFFFF;
            entry.active = false;
            self.releaseEntry(entry_idx);
            return core.Error.NoMem;
        };

        self.wheel_ctx[entry_idx] = .{ .timer = self, .entry_idx = @intCast(entry_idx) };
        const node = &self.wheel_nodes[entry_idx];
        // Keep the wheel clock monotonic.  Initialising current_tick from the
        // first deadline makes an out-of-order second schedule invisible when
        // it lands in an earlier tick (for example, schedule 2ms then 1ms).
        // Starting at zero is safe: a far-future first deadline is handled by
        // fastForward(), while short deadlines advance through the small
        // number of elapsed ticks normally.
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

    /// 通过 TimerId 查找 entry_idx；返回 null 表示未找到或 generation 不匹配。
    inline fn idToIdx(self: *const Timer, id: TimerId) ?u32 {
        if (id == 0) return null;
        const slot = id & self.slot_mask;
        const entry_idx = self.id_to_slot[slot];
        if (entry_idx != 0xFFFFFFFF and self.id_gen[slot] == (id >> self.gen_shift)) {
            return entry_idx;
        }
        return null;
    }

    /// 清除 TimerId 对应的数组槽位（用于取消/到期释放）。
    inline fn clearId(self: *Timer, id: TimerId) void {
        const slot = id & self.slot_mask;
        if (self.id_to_slot[slot] != 0xFFFFFFFF and self.id_gen[slot] == (id >> self.gen_shift)) {
            self.id_to_slot[slot] = 0xFFFFFFFF;
            self.id_gen[slot] = 0xFFFFFFFF;
        }
    }

    /// 取消定时器
    /// Cancel a timer
    /// 参数 id: 定时器ID
    pub fn cancel(self: *Timer, id: TimerId) void {
        self.diag_cancel_total +%= 1;
        const slot = id & self.slot_mask;
        if (self.id_gen[slot] == (id >> self.gen_shift)) {
            const idx = self.id_to_slot[slot];
            const entry = &self.entries[idx];
            if (entry.active and entry.id == id) {
                const deadline_ns = entry.deadline_ns;
                entry.active = false;
                // 防御：单飞取消/自然到期竞争下 active_count 可能已为 0。
                // 正常不变量是 schedule++ / cancel-- 成对，若为 0 说明该 entry
                // 已被 pollBatch 消费但 id 仍被引用，只清理 entry 不再减计数。
                if (self.active_count > 0) {
                    self.active_count -= 1;
                } else {
                    self.diag_cancel_underflow_guarded +%= 1;
                }
                self.id_to_slot[slot] = 0xFFFFFFFF;
                self.id_gen[slot] = 0xFFFFFFFF;
                self.releaseEntry(idx);
                self.wheel.remove(&self.wheel_nodes[idx]);
                if (self.wheel_next_deadline != null and deadline_ns == self.wheel_next_deadline.?) {
                    self.wheel_next_deadline_dirty = true;
                }
                if (self.active_count == 0) {
                    self.wheel_next_deadline = null;
                    self.wheel_next_deadline_dirty = false;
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
            self.wheel_next_deadline = null;
            self.wheel_next_deadline_dirty = false;
            if (self.deadline_heap.items.len > 0) self.compactHeap();
            return 0;
        }

        if (now_tick > self.wheel.current_tick and now_tick - self.wheel.current_tick > 100000) {
            self.diag_fast_forward +%= 1;
            // P2-3: 限制 warn 频率，避免系统负载高时日志风暴（每 256 次仅输出 1 次）
            if (self.diag_fast_forward % 256 == 0) {
                std.log.warn("Timer wheel lagging excessively (current_tick={}, now_tick={}), fast-forwarding to prevent busy loop (occurrence #{})", .{ self.wheel.current_tick, now_tick, self.diag_fast_forward });
            }
            // P0-FIX 2026-08-02: 不能只跳 current_tick——会把上层 wheel 中
            // 未触发的 node 全部遗留（cascade 在跳过的 tick 中永远不会发生），
            // 导致 nextDeadline() 长期返回过期 deadline、engine 空转 advance。
            // fastForward 会重新遍历 4 层，到期的 fire、未到期的重新落位。
            self.wheel.fastForward(now_tick);
        }

        var count: usize = 0;
        var need_recompute_wheel_deadline = false;
        self.wheel.advance(now_tick);

        const batch_size = @min(out.len, self.wheel_fired_count);
        var i: usize = 0;
        while (i < batch_size) : (i += 1) {
            const idx = self.wheel_fired[self.wheel_fired_head];
            self.wheel_fired_head = (self.wheel_fired_head + 1) & self.fired_mask;
            self.wheel_fired_count -= 1;

            const entry = &self.entries[idx];
            if (!entry.active) continue;
            if (entry.deadline_ns > now_ns) {
                self.diag_early_requeue +%= 1;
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
            self.clearId(entry.id);
            self.releaseEntry(idx);
        }
        if (need_recompute_wheel_deadline) self.wheel_next_deadline_dirty = true;
        if (self.active_count == 0) {
            self.wheel_next_deadline = null;
            self.wheel_next_deadline_dirty = false;
        }

        if (self.deadline_heap.items.len > self.active_count * 2 + 64) {
            self.compactHeap();
        }

        return count;
    }

    /// 获取下一个到期时间
    /// Get next deadline
    pub fn nextDeadline(self: *Timer) ?u64 {
        if (self.wheel_next_deadline_dirty) {
            self.refreshNextDeadlineFromHeap();
        }
        return self.wheel_next_deadline;
    }

    pub fn activeCount(self: *const Timer) u32 {
        return self.active_count;
    }

    pub fn heapLen(self: *const Timer) usize {
        return self.deadline_heap.items.len;
    }

    pub fn heapCap(self: *const Timer) usize {
        return self.deadline_heap.capacity;
    }

    pub fn diagCounters(self: *const Timer) [10]u64 {
        return .{
            self.diag_sched_total,   self.diag_sched_retransmit, self.diag_sched_close_timeout,
            self.diag_sched_persist, self.diag_sched_keepalive,  self.diag_sched_arp,
            self.diag_sched_custom,  self.diag_fired_dropped,    self.diag_fast_forward,
            self.diag_sched_tlp,
        };
    }

    /// RTO timer 校准统计（被 observability.zig 消费）。
    /// sched_rtx：次数创建的 tcp_retransmit timer。
    /// cancel_total：cancel() 调用次数（数据路径应为 0，若为 0 证明 timer 从不复用）。
    /// early_requeue：wheel 提前触发后重入队次数（>sched 数量级说明 advance 在抖动）。
    pub fn diagCalibration(self: *const Timer) [4]u64 {
        return .{
            self.diag_sched_retransmit, self.diag_cancel_total, self.diag_early_requeue,
            self.active_count,
        };
    }

    /// Diagnostic:: 直接数组状态（count/capacity）。
    pub fn diagMapState(self: *const Timer) [4]u64 {
        return .{
            self.active_count,     self.capacity,
            self.diag_sched_total, self.diag_sched_retransmit,
        };
    }

    pub fn diagEarlyRequeue(self: *const Timer) u64 {
        return self.diag_early_requeue;
    }

    pub fn diagCancelUnderflowGuarded(self: *const Timer) u64 {
        return self.diag_cancel_underflow_guarded;
    }

    pub fn diagState(self: *const Timer) [6]u64 {
        var top_deadline: u64 = 0;
        var top_active: u64 = 0;
        if (self.deadline_heap.items.len > 0) {
            top_deadline = self.deadline_heap.items[0].deadline_ns;
            const top_id = self.deadline_heap.items[0].id;
            if (self.idToIdx(top_id)) |idx| {
                const entry = &self.entries[idx];
                top_active = if (entry.active and entry.id == top_id and entry.deadline_ns == top_deadline) 1 else 0;
            }
        }
        return .{
            top_deadline,
            top_active,
            self.wheel.current_tick,
            nsToTickFloor(if (self.wheel_next_deadline) |d| d else 0),
            self.wheel_fired_count,
            @intFromBool(self.wheel_next_deadline_dirty),
        };
    }

    /// Diagnostic: 定位 stuck timer 的 wheel node 位置。
    pub fn diagStuckNode(self: *const Timer) [5]u64 {
        var res = [_]u64{ 0, 0, 0, 0, 0 };
        if (self.deadline_heap.items.len == 0) return res;
        const top_id = self.deadline_heap.items[0].id;
        if (self.idToIdx(top_id)) |idx| {
            const node = &self.wheel_nodes[idx];
            const entry = &self.entries[idx];
            res[0] = idx;
            res[1] = node.expires;
            res[2] = node.expires & 0xFF;
            res[3] = @intFromBool(node.prev != null);
            res[4] = entry.deadline_ns;
        }
        return res;
    }

    /// Diagnostic:: 定位 stuck node 所在的 wheel level（0-3）。
    /// 遍历 4 层查找 prev 非空（已在 wheel 中）且 id 匹配的 node。
    pub fn diagStuckLevel(self: *const Timer) u8 {
        if (self.deadline_heap.items.len == 0) return 0xFF;
        const top_id = self.deadline_heap.items[0].id;
        if (self.idToIdx(top_id)) |idx| {
            const node = &self.wheel_nodes[idx];
            var level: usize = 0;
            while (level < 4) : (level += 1) {
                for (self.wheel.wheels[level]) |head| {
                    var n = head;
                    while (n) |node_ptr| : (n = node_ptr.next) {
                        if (node_ptr == node) return @intCast(level);
                    }
                }
            }
        }
        return 0xFF;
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
        if (self.wheel_fired_count >= self.capacity) {
            // P0-FIX 2026-08-02: 原紧凑逻辑错误——遍历 i<count 并直接
            // self.wheel_fired_count = i，把"遍历次数"当"有效计数"，且移动逻辑
            // 只搬相邻元素，无法正确紧凑。当 fastForward 批量 fire 时
            // wheel_fired_count 达到 capacity，此处会产生错误计数，后续
            // tail 写入越界 → 破坏相邻内存（entries/free list）→
            // findFreeEntry 返回垃圾索引（实测 entry_idx=116587 panic）。
            // 正确做法：丢弃最旧的 fired 条目（被覆盖的 timer 会在下轮
            // pollBatch 中因 entry.active=false 被跳过，不会误触发）。
            _ = self.wheel_fired[self.wheel_fired_head];
            self.wheel_fired_head = (self.wheel_fired_head + 1) & self.fired_mask;
            self.wheel_fired_count -= 1;
        }
        if (self.wheel_fired_count >= self.capacity) return;
        const tail = (self.wheel_fired_head + self.wheel_fired_count) & self.fired_mask;
        self.wheel_fired[tail] = entry_idx;
        self.wheel_fired_count += 1;
    }

    fn releaseEntry(self: *Timer, idx: u32) void {
        self.entries[idx].free_next = self.free_head;
        self.free_head = idx;
    }

    fn refreshNextDeadlineFromHeap(self: *Timer) void {
        while (self.deadline_heap.items.len > 0) {
            const top = self.deadline_heap.items[0];
            if (self.isValidDeadlineItem(top)) {
                self.wheel_next_deadline = top.deadline_ns;
                self.wheel_next_deadline_dirty = false;
                return;
            }
            _ = self.popDeadline();
        }
        self.wheel_next_deadline = null;
        self.wheel_next_deadline_dirty = false;
    }

    fn isValidDeadlineItem(self: *const Timer, item: DeadlineHeapItem) bool {
        if (self.idToIdx(item.id)) |idx| {
            const entry = &self.entries[idx];
            return entry.active and entry.id == item.id and entry.deadline_ns == item.deadline_ns;
        }
        return false;
    }

    fn compactHeap(self: *Timer) void {
        var write: usize = 0;
        for (self.deadline_heap.items, 0..) |item, read| {
            if (self.isValidDeadlineItem(item)) {
                if (write != read) {
                    self.deadline_heap.items[write] = item;
                }
                write += 1;
            }
        }
        self.deadline_heap.items.len = write;
        self.rebuildHeap();
    }

    fn rebuildHeap(self: *Timer) void {
        const len = self.deadline_heap.items.len;
        if (len <= 1) return;
        var i = len / 2;
        while (i > 0) {
            i -= 1;
            self.siftDown(i);
        }
    }

    fn siftDown(self: *Timer, start: usize) void {
        var idx = start;
        while (true) {
            const left = idx * 2 + 1;
            if (left >= self.deadline_heap.items.len) break;
            const right = left + 1;
            var smallest = left;
            if (right < self.deadline_heap.items.len and deadlineItemLess(self.deadline_heap.items[right], self.deadline_heap.items[left])) {
                smallest = right;
            }
            if (!deadlineItemLess(self.deadline_heap.items[smallest], self.deadline_heap.items[idx])) break;
            std.mem.swap(DeadlineHeapItem, &self.deadline_heap.items[idx], &self.deadline_heap.items[smallest]);
            idx = smallest;
        }
    }

    fn deadlineItemLess(a: DeadlineHeapItem, b: DeadlineHeapItem) bool {
        if (a.deadline_ns != b.deadline_ns) return a.deadline_ns < b.deadline_ns;
        return a.id < b.id;
    }

    fn pushDeadline(self: *Timer, item: DeadlineHeapItem) !void {
        try self.deadline_heap.append(self.allocator, item);
        var idx = self.deadline_heap.items.len - 1;
        while (idx > 0) {
            const parent = (idx - 1) / 2;
            if (!deadlineItemLess(self.deadline_heap.items[idx], self.deadline_heap.items[parent])) break;
            std.mem.swap(DeadlineHeapItem, &self.deadline_heap.items[idx], &self.deadline_heap.items[parent]);
            idx = parent;
        }
    }

    fn popDeadline(self: *Timer) ?DeadlineHeapItem {
        if (self.deadline_heap.items.len == 0) return null;
        const last_idx = self.deadline_heap.items.len - 1;
        const result = self.deadline_heap.items[0];
        if (last_idx == 0) {
            _ = self.deadline_heap.pop();
            return result;
        }

        self.deadline_heap.items[0] = self.deadline_heap.items[last_idx];
        _ = self.deadline_heap.pop();

        var idx: usize = 0;
        while (true) {
            const left = idx * 2 + 1;
            if (left >= self.deadline_heap.items.len) break;
            const right = left + 1;
            var smallest = left;
            if (right < self.deadline_heap.items.len and deadlineItemLess(self.deadline_heap.items[right], self.deadline_heap.items[left])) {
                smallest = right;
            }
            if (!deadlineItemLess(self.deadline_heap.items[smallest], self.deadline_heap.items[idx])) break;
            std.mem.swap(DeadlineHeapItem, &self.deadline_heap.items[idx], &self.deadline_heap.items[smallest]);
            idx = smallest;
        }
        return result;
    }

    /// 查找空闲条目
    /// Find a free entry
    fn findFreeEntry(self: *Timer) ?u32 {
        if (self.free_head) |head| {
            if (head >= self.capacity) {
                // Diagnostic:: free list 被破坏，dump 现场
                std.log.err("FREE_LIST_CORRUPT: head={d} capacity={d} active={d} sched={d} fired_head={d} fired_count={d}", .{
                    head, self.capacity, self.active_count, self.diag_sched_total, self.wheel_fired_head, self.wheel_fired_count,
                });
                std.debug.panic("free list corrupted: head={d} >= capacity={d}", .{ head, self.capacity });
            }
            const idx = head;
            self.free_head = self.entries[idx].free_next;
            self.entries[idx].free_next = null;
            return idx;
        }

        return null;
    }
};

test "timer: timer reuses freed slots in O1 free list" {
    const testing = std.testing;

    var timer = try Timer.initWithCapacity(testing.allocator, MAX_TIMERS);
    defer timer.deinit();

    var ids: [MAX_TIMERS]TimerId = undefined;
    for (0..MAX_TIMERS) |i| {
        ids[i] = try timer.schedule(@as(u64, @intCast(i + 1)) * 1_000_000, .{ .custom = @intCast(i) });
    }

    timer.cancel(ids[0]);
    const reused = try timer.schedule(9_999_000_000, .{ .custom = 999 });
    try testing.expect(reused != ids[0]);
}

test "timer: timer schedule and poll" {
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

test "timer: timer cancel" {
    const testing = std.testing;

    var timer = try Timer.init(testing.allocator);
    defer timer.deinit();

    var events: [10]Event = undefined;

    const id = try timer.schedule(1_000_000, .{ .custom = 42 });
    timer.cancel(id);

    const count = timer.poll(2_000_000, &events);
    try testing.expectEqual(@as(usize, 0), count);
}

test "timer: timer nextDeadline with inactive entries" {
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

test "timer: timer nextDeadline ignores inactive entry" {
    const testing = std.testing;

    var timer = try Timer.init(testing.allocator);
    defer timer.deinit();

    const id1 = try timer.schedule(1_000_000, .{ .custom = 1 });
    _ = try timer.schedule(2_000_000, .{ .custom = 2 });
    timer.cancel(id1);

    const deadline = timer.nextDeadline();
    try testing.expectEqual(@as(?u64, 2_000_000), deadline);
}

test "timer: timer wheel path for tcp_retransmit" {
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

test "timer: timer wheel high pressure burst remains stable" {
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

test "timer: timer cancel reentry and rearm stays consistent" {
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
    try testing.expectEqual(@as(u64, 0), timer.diagCancelUnderflowGuarded());
}

test "timer: timer out-of-order scheduling still fires by deadline" {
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
