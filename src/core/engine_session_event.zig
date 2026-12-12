//! 引擎会话事件发布。
const std = @import("std");
const types = @import("types.zig");
const handles = @import("handles.zig");
const session_types = @import("../session/types.zig");
const tcp_table = @import("../session/tcp_table.zig");
const event_mod = @import("event.zig");
const send_impl = @import("tcp/engine_send.zig");
const stats_impl = @import("engine_stats.zig");
const event_q = @import("engine_event_q.zig");
const buffer_mod = @import("../mem/buffer.zig");
const deliver_mod = @import("../session/deliver.zig");
const ethernet = @import("../l2/ethernet.zig");
const ipv4_mod = @import("../l3/ipv4.zig");
const ipv6_mod = @import("../l3/ipv6.zig");
const tcp_mod = @import("../l4/tcp/tcp.zig");
const udp_mod = @import("../l4/udp/udp.zig");
const tx_impl = @import("tx/engine_tx.zig");
const tcp_impl = @import("tcp/engine_tcp.zig");
const tcp_rtx = @import("../l4/tcp/tcp_rtx.zig");
const helpers = @import("engine_helpers.zig");
const traits_mod = @import("traits.zig");
const swallowed = @import("../utils/swallowed.zig");

const ConnHandle = handles.ConnHandle;
const ListenerHandle = handles.ListenerHandle;
const EventL3Proto = event_mod.EventL3Proto;
const EventL4Proto = event_mod.EventL4Proto;
const TxFrameMeta = event_mod.TxFrameMeta;

/// 推送事件到 Engine 事件队列
/// 将事件插入到环形事件队列中。
/// 支持 recv_ready 事件合并（同一连接的多批数据合并为一个事件，减少轮询次数）。
/// critical 事件（closed/reset/err）在队列满时优先覆盖 recv_ready 事件。
///
/// 参数：
/// - self: Engine 实例
/// - ev: 待推送的事件
pub fn pushEvent(self: anytype, ev: event_mod.Event) types.Error!void {
    switch (ev.typ) {
        .recv_ready => self.perf_probe.push_event_recv_ready_calls += 1,
        .send_ready => self.perf_probe.push_event_send_ready_calls += 1,
        .connected => self.perf_probe.push_event_connected_calls += 1,
        else => {},
    }
    const invalid_idx = std.math.maxInt(u32);
    const pending_len = self.events.pending_events.len;
    const pending_mask: usize = pending_len - 1;

    const is_critical = switch (ev.typ) {
        .closed, .reset, .err => true,
        else => false,
    };

    const clearRecvReadyIndex = struct {
        fn clear(self_ref: anytype, idx: usize, invalid: u32) void {
            const pending = self_ref.events.pending_events[idx];
            if (pending.typ != .recv_ready or pending.conn == null) return;
            const conn = pending.conn.?;
            if (conn.slot >= self_ref.events.recv_ready_event_idx.len) return;
            if (self_ref.events.recv_ready_event_idx[conn.slot] == @as(u32, @intCast(idx))) {
                self_ref.events.recv_ready_event_idx[conn.slot] = invalid;
            }
        }
    }.clear;

    if (ev.conn) |conn| {
        if (conn.slot < self.events.recv_ready_event_idx.len) {
            if (ev.typ == .recv_ready) {
                const cached_idx = self.events.recv_ready_event_idx[conn.slot];
                if (cached_idx != invalid_idx) {
                    if (cached_idx >= pending_len) {
                        self.events.recv_ready_event_idx[conn.slot] = invalid_idx;
                    } else {
                        const pending = &self.events.pending_events[cached_idx];
                        if (pending.typ == .recv_ready and pending.conn != null and pending.conn.?.slot == conn.slot and pending.conn.?.generation == conn.generation) {
                            pending.readable_bytes +|= ev.readable_bytes;
                            return;
                        }
                        self.events.recv_ready_event_idx[conn.slot] = invalid_idx;
                    }
                }
            } else if (ev.typ == .send_ready and ev.l4_proto == .tcp) {
                const cached_idx = self.events.send_ready_event_idx[conn.slot];
                if (cached_idx != invalid_idx) {
                    if (cached_idx >= pending_len) {
                        self.events.send_ready_event_idx[conn.slot] = invalid_idx;
                    } else {
                        const pending = &self.events.pending_events[cached_idx];
                        if (pending.typ == .send_ready and pending.conn != null and pending.conn.?.slot == conn.slot and pending.conn.?.generation == conn.generation) {
                            pending.writable_bytes +|= ev.writable_bytes;
                            return;
                        }
                        self.events.send_ready_event_idx[conn.slot] = invalid_idx;
                    }
                }
            }
        }
    }

    var ctx = event_q.EventQueueCtx{
        .events = self.events.pending_events,
        .head = &self.events.pending_event_head,
        .count = &self.events.pending_event_count,
        .max_capacity = event_q.capacityFromConfig(self.cfg),
    };
    if (is_critical and event_q.isFull(&ctx)) {
        if (ev.conn) |conn| {
            if (conn.slot < self.events.recv_ready_event_idx.len) {
                const cached_idx = self.events.recv_ready_event_idx[conn.slot];
                if (cached_idx != invalid_idx) {
                    if (cached_idx >= pending_len) {
                        self.events.recv_ready_event_idx[conn.slot] = invalid_idx;
                    } else {
                        const pending = &self.events.pending_events[cached_idx];
                        if (pending.typ == .recv_ready and pending.conn != null and pending.conn.?.slot == conn.slot and pending.conn.?.generation == conn.generation) {
                            pending.* = ev;
                            self.events.recv_ready_event_idx[conn.slot] = invalid_idx;
                            return;
                        }
                    }
                }
            }
        }

        if (self.events.pending_event_count > 0) {
            const head_idx = self.events.pending_event_head;
            const head_ev = self.events.pending_events[head_idx];
            if (head_ev.typ == .recv_ready) {
                clearRecvReadyIndex(self, head_idx, invalid_idx);
                self.events.pending_event_head = (head_idx + 1) & pending_mask;
                self.events.pending_event_count -%= 1;
            }
        }
    }

    event_q.push(&ctx, ev) catch {
        self.stats.event_queue_dropped += 1;
        return types.Error.NoMem;
    };

    const tail = (self.events.pending_event_head + self.events.pending_event_count -% 1) & pending_mask;
    if (ev.conn) |conn| {
        if (conn.slot < self.events.recv_ready_event_idx.len) {
            if (ev.typ == .recv_ready) {
                self.events.recv_ready_event_idx[conn.slot] = @intCast(tail);
            } else if (ev.typ == .send_ready and ev.l4_proto == .tcp) {
                self.events.send_ready_event_idx[conn.slot] = @intCast(tail);
            }
        }
    }
}

test "engine_session_api: pushEvent preserves closed when queue is full of recv_ready" {
    const testing = std.testing;
    const engine_mod = @import("engine.zig");
    const config_mod = @import("config.zig");

    var cfg = config_mod.defaultConfig();
    cfg.tables.max_events = 1;

    var engine = try engine_mod.Engine.init(testing.allocator, cfg);
    defer engine.deinit();

    const conn = ConnHandle{ .slot = 1, .generation = 1 };
    try pushEvent(&engine, .{
        .typ = .recv_ready,
        .conn = conn,
        .l3_proto = .ipv4,
        .l4_proto = .tcp,
        .readable_bytes = 64,
    });
    try pushEvent(&engine, .{
        .typ = .closed,
        .conn = conn,
        .l3_proto = .ipv4,
        .l4_proto = .tcp,
    });

    const ev = engine.pollEvent() orelse return error.TestUnexpectedResult;
    try testing.expectEqual(event_mod.EventType.closed, ev.typ);
    try testing.expect(ev.conn != null);
    try testing.expectEqual(conn.slot, ev.conn.?.slot);
}

test "engine_session_api: pushEvent ignores invalid cached recv_ready index" {
    const testing = std.testing;
    const engine_mod = @import("engine.zig");
    const config_mod = @import("config.zig");

    var cfg = config_mod.defaultConfig();
    cfg.tables.max_events = 8;

    var engine = try engine_mod.Engine.init(testing.allocator, cfg);
    defer engine.deinit();

    const conn = ConnHandle{ .slot = 1, .generation = 1 };
    engine.events.recv_ready_event_idx[conn.slot] = 0xFFFFFF00;

    try pushEvent(&engine, .{
        .typ = .recv_ready,
        .conn = conn,
        .l3_proto = .ipv4,
        .l4_proto = .tcp,
        .readable_bytes = 32,
    });

    const ev = engine.pollEvent() orelse return error.TestUnexpectedResult;
    try testing.expectEqual(event_mod.EventType.recv_ready, ev.typ);
    try testing.expectEqual(@as(u16, conn.slot), ev.conn.?.slot);
    const invalid_idx = std.math.maxInt(u32);
    try testing.expectEqual(invalid_idx, engine.events.recv_ready_event_idx[conn.slot]);
}

test "engine_session_api: pushEvent coalesces recv_ready readable_bytes for same conn" {
    const testing = std.testing;
    const engine_mod = @import("engine.zig");
    const config_mod = @import("config.zig");

    var cfg = config_mod.defaultConfig();
    cfg.tables.max_events = 8;

    var engine = try engine_mod.Engine.init(testing.allocator, cfg);
    defer engine.deinit();

    const conn = ConnHandle{ .slot = 1, .generation = 1 };
    try pushEvent(&engine, .{
        .typ = .recv_ready,
        .conn = conn,
        .l3_proto = .ipv4,
        .l4_proto = .tcp,
        .readable_bytes = 4,
    });
    try pushEvent(&engine, .{
        .typ = .recv_ready,
        .conn = conn,
        .l3_proto = .ipv4,
        .l4_proto = .tcp,
        .readable_bytes = 1000,
    });

    const ev = engine.pollEvent() orelse return error.TestUnexpectedResult;
    try testing.expectEqual(event_mod.EventType.recv_ready, ev.typ);
    try testing.expect(ev.conn != null);
    try testing.expectEqual(conn.slot, ev.conn.?.slot);
    try testing.expectEqual(@as(u32, 1004), ev.readable_bytes);
}
