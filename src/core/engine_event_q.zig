/// Engine 事件队列操作
/// Engine event queue operations
///
/// 该模块封装事件队列的核心操作逻辑。
/// 事件队列用于存储协议引擎产生的各种事件（连接、断开、数据就绪等）。
///
/// 职责范围：
/// - 事件入队（pushEvent）
/// - 事件出队（pollEvent）
/// - 批量事件出队（pollEventsBatch）
/// - 队列容量检查
const std = @import("std");
const types = @import("types.zig");
const event_mod = @import("event.zig");
const config_mod = @import("config.zig");

pub const Event = event_mod.Event;
pub const Config = config_mod.Config;

/// 事件队列最大容量
pub const MAX_PENDING_EVENTS: usize = 8192;

/// 事件队列上下文（用于操作队列）
pub const EventQueueCtx = struct {
    events: *[MAX_PENDING_EVENTS]Event,
    head: *usize,
    count: *usize,
    max_capacity: usize,
};

/// 检查事件队列是否已满
/// Check if event queue is full
pub fn isFull(ctx: *const EventQueueCtx) bool {
    return ctx.count.* >= ctx.max_capacity;
}

/// 获取当前事件数量
/// Get current event count
pub fn count(ctx: *const EventQueueCtx) usize {
    return ctx.count.*;
}

/// 入队一个事件
/// Push an event to the queue
pub fn push(ctx: *EventQueueCtx, ev: Event) types.Error!void {
    if (ctx.count.* >= ctx.max_capacity) return types.Error.NoMem;
    const tail = (ctx.head.* + ctx.count.*) % MAX_PENDING_EVENTS;
    ctx.events[tail] = ev;
    ctx.count.* += 1;
}

/// 出队一个事件
/// Pop an event from the queue
pub fn pop(ctx: *EventQueueCtx) ?Event {
    if (ctx.count.* == 0) return null;
    const ev = ctx.events[ctx.head.*];
    ctx.head.* = (ctx.head.* + 1) % MAX_PENDING_EVENTS;
    ctx.count.* -= 1;
    return ev;
}

/// 批量出队事件
/// Pop multiple events from the queue
pub fn popBatch(ctx: *EventQueueCtx, out: []Event) usize {
    var i: usize = 0;
    while (i < out.len) : (i += 1) {
        if (pop(ctx)) |ev| {
            out[i] = ev;
        } else {
            break;
        }
    }
    return i;
}

/// 清空事件队列
/// Clear all events from the queue
pub fn clear(ctx: *EventQueueCtx) void {
    ctx.head.* = 0;
    ctx.count.* = 0;
}

/// 计算事件队列容量
/// Calculate event queue capacity from config
pub fn capacityFromConfig(cfg: Config) usize {
    const configured: usize = @intCast(cfg.tables.max_events);
    return if (configured < MAX_PENDING_EVENTS) configured else MAX_PENDING_EVENTS;
}
