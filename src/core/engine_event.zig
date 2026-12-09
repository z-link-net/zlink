//! 轮询与发布引擎事件。
const std = @import("std");

/// 轮询单个事件（单线程优化版本，无锁）
pub fn pollEvent(engine: anytype, comptime max_pending_events: usize) ?@TypeOf(engine.events.pending_events[0]) {
    if (engine.events.pending_event_count == 0) return null;
    const idx = engine.events.pending_event_head;
    const ev = engine.events.pending_events[engine.events.pending_event_head];
    engine.events.pending_event_head = (engine.events.pending_event_head + 1) % max_pending_events;
    engine.events.pending_event_count -= 1;

    if (ev.conn) |conn| {
        const invalid_idx = std.math.maxInt(u32);
        if (ev.typ == .recv_ready) {
            if (conn.slot < engine.events.recv_ready_event_idx.len) {
                if (engine.events.recv_ready_event_idx[conn.slot] == idx) {
                    engine.events.recv_ready_event_idx[conn.slot] = invalid_idx;
                }
            }
        } else if (ev.typ == .send_ready) {
            if (conn.slot < engine.events.send_ready_event_idx.len) {
                if (engine.events.send_ready_event_idx[conn.slot] == idx) {
                    engine.events.send_ready_event_idx[conn.slot] = invalid_idx;
                }
            }
        }
    }
    engine.events.pending_events[idx].conn = null;
    if (ev.typ == .connected) {
        engine.perf_probe.poll_event_connected_calls += 1;
    }
    return ev;
}

/// 批量轮询事件（单线程优化版本，无锁）
pub fn pollEvents(engine: anytype, comptime max_pending_events: usize, out: anytype) usize {
    var count: usize = 0;
    while (count < out.len) : (count += 1) {
        out[count] = pollEvent(engine, max_pending_events) orelse break;
    }
    return count;
}

/// 轮询单个事件（动态分发版本，支持多线程）
pub fn pollEventDynamic(engine: anytype) ?@TypeOf(engine.events.pending_events[0]) {
    if (engine.events.pending_event_count == 0) return null;
    const idx = engine.events.pending_event_head;
    const ev = engine.events.pending_events[engine.events.pending_event_head];
    engine.events.pending_event_head = (engine.events.pending_event_head + 1) & (engine.events.pending_events.len - 1);
    engine.events.pending_event_count -= 1;

    if (ev.conn) |conn| {
        const invalid_idx = std.math.maxInt(u32);
        if (ev.typ == .recv_ready) {
            if (conn.slot < engine.events.recv_ready_event_idx.len) {
                if (engine.events.recv_ready_event_idx[conn.slot] == idx) {
                    engine.events.recv_ready_event_idx[conn.slot] = invalid_idx;
                }
            }
        } else if (ev.typ == .send_ready) {
            if (conn.slot < engine.events.send_ready_event_idx.len) {
                if (engine.events.send_ready_event_idx[conn.slot] == idx) {
                    engine.events.send_ready_event_idx[conn.slot] = invalid_idx;
                }
            }
        }
    }
    engine.events.pending_events[idx].conn = null;
    if (ev.typ == .connected) {
        engine.perf_probe.poll_event_connected_calls += 1;
    }
    return ev;
}

/// 批量轮询事件（动态分发版本，支持多线程）
pub fn pollEventsDynamic(engine: anytype, out: anytype) usize {
    var count: usize = 0;
    while (count < out.len) : (count += 1) {
        out[count] = pollEventDynamic(engine) orelse break;
    }
    return count;
}
