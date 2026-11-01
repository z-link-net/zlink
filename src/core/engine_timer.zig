/// Engine 定时器管理与时间推进
/// Engine timer management and time advancement
///
/// 封装 advance / advanceBounded / advanceWithTimeBudget / nextDeadline
/// 以及 UDP 会话空闲超时 GC 逻辑。
const std = @import("std");
const types = @import("types.zig");
const deadline_mod = @import("deadline.zig");
const timer_mod = @import("../timer/timer.zig");
const time_impl = @import("engine_time.zig");
const session_api = @import("engine_session_api.zig");

const handles = @import("handles.zig");

pub const Deadline = deadline_mod.Deadline;
pub const ConnHandle = handles.ConnHandle;

/// 推进协议时间
/// Advance protocol time
pub fn advance(engine: anytype, now_ns: u64) types.Error!void {
    return advanceBounded(engine, now_ns, 16);
}

/// Advance protocol time while limiting timer events materialized into one
/// execution round.
pub fn advanceBounded(engine: anytype, now_ns: u64, timer_budget: usize) types.Error!void {
    return advanceWithTimeBudget(engine, now_ns, timer_budget, 0);
}

/// Advance with a per-call time budget. When elapsed wall-clock time
/// exceeds `time_budget_ns`, the function returns early.
pub fn advanceWithTimeBudget(engine: anytype, now_ns: u64, timer_budget: usize, time_budget_ns: u64) types.Error!void {
    const start_ts = if (time_budget_ns > 0) blk: {
        var ts: std.os.linux.timespec = undefined;
        _ = std.os.linux.clock_gettime(std.os.linux.CLOCK.MONOTONIC, &ts);
        break :blk ts;
    } else null;

    engine.last_now_ns = now_ns;

    const result = time_impl.pollBounded(&engine.timer, now_ns, @max(timer_budget, 1));

    var i: usize = 0;
    while (i < result.event_count) : (i += 1) {
        try engine.pushEvent(result.events[i]);
    }

    var j: usize = 0;
    while (j < result.raw_event_count) : (j += 1) {
        if (time_budget_ns > 0) {
            if (start_ts) |st| {
                var now_ts: std.os.linux.timespec = undefined;
                _ = std.os.linux.clock_gettime(std.os.linux.CLOCK.MONOTONIC, &now_ts);
                const elapsed = (@as(u64, @intCast(now_ts.sec)) * 1_000_000_000 + @as(u64, @intCast(now_ts.nsec))) -
                    (@as(u64, @intCast(st.sec)) * 1_000_000_000 + @as(u64, @intCast(st.nsec)));
                if (elapsed > time_budget_ns) break;
            }
        }
        try session_api.handleRawTimerEvent(engine, now_ns, result.raw_events[j]);
    }

    engine.deadline = result.new_deadline;
    engine.rx.reassembly.gc(now_ns, &engine.pool);
    engine.rx.ipv6_reassembly.gc(now_ns, &engine.pool);
    engine.arp_cache.gc(now_ns);

    // UDP Session GC (Incremental scan)
    const udp_idle_timeout = engine.cfg.tables.udp_idle_timeout_ns;
    const max_sessions = engine.sessions.udp.hot.len;
    if (max_sessions > 0 and now_ns >= engine.last_udp_gc_ns + 100 * 1_000_000) {
        engine.last_udp_gc_ns = now_ns;
        var gc_count: usize = 0;
        while (gc_count < 64) : (gc_count += 1) {
            const idx = engine.gc_udp_index;
            const next_idx = engine.gc_udp_index + 1;
            engine.gc_udp_index = if (next_idx >= max_sessions) 0 else next_idx;

            const session = &engine.sessions.udp.hot[idx];
            if (session.in_use) {
                // Wildcard/listening UDP sockets (remote_port == 0) must never be GC'd on idle.
                // Only connected/ephemeral UDP sessions (remote_port != 0) are subject to idle timeout.
                if (session.key.remote_port != 0 and now_ns > session.last_rx_ns + udp_idle_timeout) {
                    const conn = ConnHandle{ .slot = @intCast(idx + engine.sessions.udpSlotBase() + 1), .generation = session.conn_generation };
                    engine.rx.udp_rx_flow_cache.invalidate(conn);
                    engine.sessions.closeUdp(idx);
                }
            }
        }
    }
}

/// 获取下一次需要推进的 deadline
pub fn nextDeadline(engine: anytype) Deadline {
    return engine.deadline;
}
