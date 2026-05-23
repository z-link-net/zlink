const std = @import("std");

const WHEEL_BITS = 8; // 每层 256 个槽位
const WHEEL_SIZE = 1 << WHEEL_BITS;
const WHEEL_MASK = WHEEL_SIZE - 1;

pub const TimerNode = struct {
    expires: u64, // 绝对到期时间 (逻辑 tick)
    action: *const fn (*anyopaque) void, // 回调函数
    ctx: *anyopaque, // 闭包上下文
    next: ?*TimerNode = null,
    prev: ?*?*TimerNode = null,
};

pub const TimerWheel = struct {
    current_tick: u64,
    wheels: [4][WHEEL_SIZE]?*TimerNode, // 4 层，每层 256 槽

    // 初始化时从外层获取当前时间 (转化为 tick)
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
            // 已过期，直接挂入当前槽（稍后执行）
            self.insertNode(node, 0, self.current_tick & WHEEL_MASK);
            return;
        }

        const diff = expires - self.current_tick;
        if (diff < WHEEL_SIZE) {
            self.insertNode(node, 0, expires & WHEEL_MASK);
        } else if (diff < (1 << (WHEEL_BITS * 2))) {
            self.insertNode(node, 1, (expires >> WHEEL_BITS) & WHEEL_MASK);
        } else if (diff < (1 << (WHEEL_BITS * 3))) {
            self.insertNode(node, 2, (expires >> (WHEEL_BITS * 2)) & WHEEL_MASK);
        } else {
            self.insertNode(node, 3, (expires >> (WHEEL_BITS * 3)) & WHEEL_MASK);
        }
    }

    fn insertNode(self: *TimerWheel, node: *TimerNode, level: usize, index: u64) void {
        node.next = self.wheels[level][index];
        if (node.next) |next| {
            next.prev = &node.next;
        }
        self.wheels[level][index] = node;
        node.prev = &self.wheels[level][index];
    }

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

    /// 推进时间并触发定时器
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
