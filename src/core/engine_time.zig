/// Engine 时间管理实现
/// Engine time management implementation
///
/// 该模块封装 advance / nextDeadline / scheduleCustomDeadline 的逻辑。
///
/// 依赖边界：
/// - 只依赖 timer 模块与 event/types
/// - 不直接引用 Engine 类型
///
/// 职责范围：
/// - 轮询定时器事件并分类为 Engine 事件
/// - 维护 deadline 缓存更新通知
const types = @import("types.zig");
const timer_mod = @import("../timer/timer.zig");
const event_mod = @import("event.zig");
const deadline_mod = @import("deadline.zig");

pub const Deadline = deadline_mod.Deadline;
pub const Event = event_mod.Event;
pub const EventType = event_mod.EventType;

/// advance 的轮询结果
pub const AdvanceResult = struct {
    /// 新的 deadline（更新缓存用）
    new_deadline: Deadline,
    /// 产生的事件列表（最多 16 个）
    events: [16]Event = undefined,
    event_count: usize = 0,
    /// 原始定时器事件（用于 Engine 处理 TCP 事件）
    raw_events: [16]timer_mod.Event = undefined,
    raw_event_count: usize = 0,
};

/// 推进协议时间，返回产生的事件与新的 deadline。
///
/// 参数：
/// - `timer`: 协议定时器——调用方确保生命周期覆盖调用期
/// - `now_ns`: 当前时间戳（纳秒）
pub fn poll(timer: *timer_mod.Timer, now_ns: u64) AdvanceResult {
    return pollBounded(timer, now_ns, 16);
}

/// Bounded timer polling for callers that must yield between protocol stages.
/// The timer wheel still advances to `now_ns`; only the number of fired entries
/// materialized into this round is capped. Remaining fired entries stay queued
/// for the next poll, preserving timer ownership and event ordering.
pub fn pollBounded(timer: *timer_mod.Timer, now_ns: u64, timer_budget: usize) AdvanceResult {
    // 不使用 `AdvanceResult{ .new_deadline = undefined }` 初始化，否则 Zig 会生成 memset
    // 清零整个 AdvanceResult（约 1-2 KB，含 [16]Event 与 [16]timer_mod.Event 数组）。
    // 改为 undefined + 仅初始化必要字段，让数组保持未初始化状态。
    var result: AdvanceResult = undefined;
    result.event_count = 0;
    result.raw_event_count = 0;

    var raw_evs: [16]timer_mod.Event = undefined;
    const count = timer.pollBatch(now_ns, raw_evs[0..@min(raw_evs.len, timer_budget)]);

    var i: usize = 0;
    while (i < count) : (i += 1) {
        switch (raw_evs[i]) {
            .custom => |v| {
                result.events[result.event_count] = .{
                    .typ = .send_ready,
                    .writable_bytes = @intCast(v),
                };
                result.event_count += 1;
            },
            .tcp_retransmit, .tcp_close_timeout, .tcp_persist, .tcp_keepalive, .tcp_tlp => {
                result.raw_events[result.raw_event_count] = raw_evs[i];
                result.raw_event_count += 1;
            },
            else => {
                result.events[result.event_count] = .{
                    .typ = .err,
                    .err = types.Error.NotSupported,
                };
                result.event_count += 1;
            },
        }
    }

    result.new_deadline = timer.nextDeadline();
    return result;
}

/// 注册一次自定义 deadline 事件。
///
/// 参数：
/// - `timer`: 协议定时器
/// - `deadline_ns`: 触发时间（纳秒）
/// - `value`: 自定义负载值
///
/// 返回：注册后的最新 deadline
pub fn scheduleCustom(
    timer: *timer_mod.Timer,
    deadline_ns: u64,
    value: u64,
) types.Error!Deadline {
    _ = try timer.schedule(deadline_ns, .{ .custom = value });
    return timer.nextDeadline();
}
