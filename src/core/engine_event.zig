pub fn pollEvent(engine: anytype, comptime max_pending_events: usize) ?@TypeOf(engine.pending_events[0]) {
    if (engine.pending_event_count == 0) return null;
    const ev = engine.pending_events[engine.pending_event_head];
    engine.pending_event_head = (engine.pending_event_head + 1) % max_pending_events;
    engine.pending_event_count -= 1;
    return ev;
}

pub fn pollEvents(engine: anytype, comptime max_pending_events: usize, out: anytype) usize {
    var count: usize = 0;
    while (count < out.len) : (count += 1) {
        out[count] = pollEvent(engine, max_pending_events) orelse break;
    }
    return count;
}
