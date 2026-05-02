const std = @import("std");

pub fn pollEvent(engine: anytype, comptime max_pending_events: usize) ?@TypeOf(engine.events.pending_events[0]) {
    if (engine.events.pending_event_count == 0) return null;
    const idx = engine.events.pending_event_head;
    const ev = engine.events.pending_events[engine.events.pending_event_head];
    engine.events.pending_event_head = (engine.events.pending_event_head + 1) % max_pending_events;
    engine.events.pending_event_count -= 1;

    if (ev.typ == .recv_ready and ev.conn != null) {
        const conn = ev.conn.?;
        if (conn.slot < engine.events.recv_ready_event_idx.len) {
            const invalid_idx = std.math.maxInt(u32);
            if (engine.events.recv_ready_event_idx[conn.slot] == idx) {
                engine.events.recv_ready_event_idx[conn.slot] = invalid_idx;
            }
        }
    }
    return ev;
}

pub fn pollEvents(engine: anytype, comptime max_pending_events: usize, out: anytype) usize {
    var count: usize = 0;
    while (count < out.len) : (count += 1) {
        out[count] = pollEvent(engine, max_pending_events) orelse break;
    }
    return count;
}

pub fn pollEventDynamic(engine: anytype) ?@TypeOf(engine.events.pending_events[0]) {
    if (engine.events.pending_event_count == 0) return null;
    const idx = engine.events.pending_event_head;
    const ev = engine.events.pending_events[engine.events.pending_event_head];
    engine.events.pending_event_head = (engine.events.pending_event_head + 1) & (engine.events.pending_events.len - 1);
    engine.events.pending_event_count -= 1;

    if (ev.typ == .recv_ready and ev.conn != null) {
        const conn = ev.conn.?;
        if (conn.slot < engine.events.recv_ready_event_idx.len) {
            const invalid_idx = std.math.maxInt(u32);
            if (engine.events.recv_ready_event_idx[conn.slot] == idx) {
                engine.events.recv_ready_event_idx[conn.slot] = invalid_idx;
            }
        }
    }
    return ev;
}

pub fn pollEventsDynamic(engine: anytype, out: anytype) usize {
    var count: usize = 0;
    while (count < out.len) : (count += 1) {
        out[count] = pollEventDynamic(engine) orelse break;
    }
    return count;
}
