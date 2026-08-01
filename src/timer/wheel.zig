/// 层级时间轮定时器模块
/// Hierarchical timer wheel module
///
/// 功能说明：
/// - 实现经典的层级时间轮算法 (Hashed and Hierarchical Timing Wheels)
/// - 4 层时间轮，每层 256 个槽位，总覆盖 2^32 个 tick
/// - O(1) 的定时器插入/删除/到期触发操作
/// - 基于逻辑 tick 推进，支持级联 (cascade) 降级
///
/// 层级结构：
/// - Level 0: 256 ticks, 每 tick 触发一次
/// - Level 1: 65536 ticks (256 * 256)
/// - Level 2: 16,777,216 ticks
/// - Level 3: 4,294,967,296 ticks
///
/// 算法：
/// - 定时器插入：根据到期时间与当前时间的差值，选择对应层级和槽位
/// - 到期触发：每 tick 触发 Level 0 当前槽的所有定时器
/// - 级联降级：Level 0 转完一圈时，将 Level 1 对应槽的定时器重新插入到 Level 0
const std = @import("std");

/// 时间轮每层的位数（256 个槽位）
const WHEEL_BITS = 8;
/// 每层槽位数
const WHEEL_SIZE = 1 << WHEEL_BITS;
/// 槽位掩码
const WHEEL_MASK = WHEEL_SIZE - 1;

/// 定时器节点
pub const TimerNode = struct {
    /// 绝对到期时间（逻辑 tick）
    expires: u64,
    /// 定时器到期回调函数
    action: *const fn (*anyopaque) void,
    /// 回调上下文
    ctx: *anyopaque,
    /// 单向链表 next 指针
    next: ?*TimerNode = null,
    /// 双向链表 prev 指针（指向上一节点的 next 字段地址）
    prev: ?*?*TimerNode = null,
};

/// 4 层时间轮
pub const TimerWheel = struct {
    /// 当前 tick
    current_tick: u64,
    /// 4 层定时器槽位，每层 256 个链表头
    wheels: [4][WHEEL_SIZE]?*TimerNode,

    /// 初始化时间轮
    pub fn init(start_tick: u64) TimerWheel {
        return .{
            .current_tick = start_tick,
            .wheels = [_][WHEEL_SIZE]?*TimerNode{[_]?*TimerNode{null} ** WHEEL_SIZE} ** 4,
        };
    }

    /// 插入定时器
    pub fn add(self: *TimerWheel, node: *TimerNode) void {
        const expires = node.expires;
        if (expires <= self.current_tick) {
            // 已过期：必须挂入"下一个"槽位而非当前槽——当前槽在本 tick 已触发，
            // 若挂入当前槽要等 256 tick 后才会再次触发（busy loop + 延迟 255ms）。
            self.insertNode(node, 0, (self.current_tick + 1) & WHEEL_MASK);
            return;
        }

        // P0-FIX 2026-08-01: 分层时间轮槽位计算修正（perf 实证：deadline 滞后
        // ~250ms、advance 每轮忙循环、35% CPU）。
        // 1) L1/L2/L3 槽位用 (expires>>shift)-1：原实现放进"到期所在窗口"的槽位，
        //    但级联发生在该窗口*末尾*（index0==MASK 时 cascade(slot)），定时器
        //    在到期后才被降级 → heap top 恒为过期 deadline → advance 忙循环。
        //    减一后定时器进入"前一个窗口"，级联在到期前发生，按时触发。
        // 2) L0 槽位已越过（slot <= current&mask，含级联刚降级下来的场景）时
        //    挂入下一槽：提前触发后由 pollBatch 的 early-fire 保护重新入队，
        //    deadline 仍在未来 → 不会忙循环，且在到期时刻精确触发。
        const diff = expires - self.current_tick;
        if (diff < WHEEL_SIZE) {
            const slot = expires & WHEEL_MASK;
            if (slot <= (self.current_tick & WHEEL_MASK)) {
                self.insertNode(node, 0, (self.current_tick + 1) & WHEEL_MASK);
            } else {
                self.insertNode(node, 0, slot);
            }
        } else if (diff < (1 << (WHEEL_BITS * 2))) {
            self.insertNode(node, 1, ((expires >> WHEEL_BITS) - 1) & WHEEL_MASK);
        } else if (diff < (1 << (WHEEL_BITS * 3))) {
            self.insertNode(node, 2, ((expires >> (WHEEL_BITS * 2)) - 1) & WHEEL_MASK);
        } else {
            self.insertNode(node, 3, ((expires >> (WHEEL_BITS * 3)) - 1) & WHEEL_MASK);
        }
    }

    /// 将定时器节点插入到指定层级和槽位的链表头部
    fn insertNode(self: *TimerWheel, node: *TimerNode, level: usize, index: u64) void {
        node.next = self.wheels[level][index];
        if (node.next) |next| {
            next.prev = &node.next;
        }
        self.wheels[level][index] = node;
        node.prev = &self.wheels[level][index];
    }

    /// 从时间轮中移除定时器节点
    pub fn remove(self: *TimerWheel, node: *TimerNode) void {
        _ = self;
        if (node.prev) |prev| {
            prev.* = node.next;
            if (node.next) |next| {
                next.prev = prev;
            }
            node.next = null;
            node.prev = null;
        }
    }

    /// 推进时间并触发到期定时器
    /// 每 tick 触发 Level 0 当前槽位的所有定时器，
    /// 并在 Level 0 转完一圈时执行级联降级
    pub fn advance(self: *TimerWheel, now_tick: u64) void {
        while (self.current_tick <= now_tick) {
            const tick = self.current_tick;
            const index0 = tick & WHEEL_MASK;

            // 触发 L0 层当前槽位的所有定时器
            var node = self.wheels[0][index0];
            self.wheels[0][index0] = null;
            var curr = node;
            while (curr) |n| {
                n.prev = null;
                curr = n.next;
            }
            while (node) |n| {
                const next = n.next;
                n.next = null;
                n.action(n.ctx);
                node = next;
            }

            // 进位检查：如果 L0 转完一圈，需要将 L1 的定时器降级到 L0
            if (index0 == WHEEL_MASK) {
                const shift: u6 = @intCast(1 * WHEEL_BITS);
                self.cascade(1, (tick >> shift) & WHEEL_MASK);
            }
            self.current_tick += 1;
        }
    }

    /// 级联降级：将上层（Level 1/2/3）某槽位的所有定时器重新插入到下层
    /// 当 Level 0 转完一圈（index == WHEEL_MASK）时递归触发
    fn cascade(self: *TimerWheel, level: usize, index: u64) void {
        var node = self.wheels[level][index];
        self.wheels[level][index] = null;
        var curr = node;
        while (curr) |n| {
            n.prev = null;
            curr = n.next;
        }
        while (node) |n| {
            const next = n.next;
            n.next = null;
            // 重新插入
            self.add(n);
            node = next;
        }

        if (index == WHEEL_MASK and level < 3) {
            const shift: u6 = @intCast((level + 1) * WHEEL_BITS);
            self.cascade(level + 1, (self.current_tick >> shift) & WHEEL_MASK);
        }
    }
};

test "timer wheel" {
    const testing = std.testing;

    var wheel = TimerWheel.init(0);

    var fired = false;
    const ctx = &fired;

    var node = TimerNode{
        .expires = 10,
        .action = struct {
            fn callback(c: *anyopaque) void {
                const f: *bool = @ptrCast(@alignCast(c));
                f.* = true;
            }
        }.callback,
        .ctx = ctx,
        .next = null,
    };

    wheel.add(&node);
    wheel.advance(5);
    try testing.expect(!fired);

    wheel.advance(10);
    try testing.expect(fired);
}
