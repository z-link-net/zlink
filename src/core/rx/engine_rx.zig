/// Engine 接收路径实现
/// Engine RX path implementation
///
/// 该模块封装数据包接收路径中的协议匹配与分类逻辑，以及入向批处理流水线入口。
/// 依赖边界：
/// - 依赖各协议模块（UDP、TCP、ICMPv6）的解析函数
/// - 依赖 SessionTable 完成连接查找
/// - 不直接引用 Engine 类型
const std = @import("std");
const builtin = @import("builtin");
const core = @import("../types.zig");
const types = @import("../types.zig");
const buffer_mod = @import("../../mem/buffer.zig");
const session_table_mod = @import("../../session/table.zig");
const ethernet = @import("../../l2/ethernet.zig");
const ipv4_mod = @import("../../l3/ipv4.zig");
const ipv6_mod = @import("../../l3/ipv6.zig");
const udp_mod = @import("../../l4/udp/udp.zig");
const tcp_mod = @import("../../l4/tcp/tcp.zig");
const icmpv6_mod = @import("../../l3/icmpv6.zig");
const event_mod = @import("../event.zig");
const session_types = @import("../../session/types.zig");
const tcp_impl = @import("../tcp/engine_tcp.zig");
const batch_mod = @import("../batch.zig");
pub const engine_rx_batch = @import("engine_rx_batch.zig");
pub const engine_rx_frame = @import("engine_rx_frame.zig");
pub const engine_rx_parser = @import("engine_rx_parser.zig");

pub const EventL3Proto = event_mod.EventL3Proto;
pub const EventL4Proto = event_mod.EventL4Proto;
pub const EventType = event_mod.EventType;
pub const processFrameBatch = engine_rx_batch.processFrameBatch;
pub const processFrame = engine_rx_frame.processFrame;

inline fn monotonicNowNs() u64 {
    var ts: std.c.timespec = .{ .sec = 0, .nsec = 0 };
    const rc = std.c.clock_gettime(std.c.CLOCK.MONOTONIC, &ts);
    return if (rc == 0)
        @intCast(@as(u64, @intCast(ts.sec)) * 1_000_000_000 + @as(u64, @intCast(ts.nsec)))
    else
        0;
}

/// 接收处理上下文
pub const RxCtx = struct {
    sessions: *session_table_mod.SessionTable,
    tx_meta: *?@import("../event.zig").TxFrameMeta,
};

/// 从外部数据切片构造一个借用的 Buffer（不分配内存）
pub fn borrowedBuffer(data: []const u8) buffer_mod.Buffer {
    return buffer_mod.Buffer{
        .buf_addr = @constCast(data.ptr),
        .data_off = 0,
        .data_len = @intCast(data.len),
        .buf_len = @intCast(data.len),
        .owner_core = 0,
        .refcnt = 1,
        .ol_flags = 0,
        .next = null,
        .l2_len = 0,
        .l3_len = 0,
        .l4_len = 0,
        .seq = 0,
    };
}

/// 从现有 Buffer 切出一个子 Buffer（浅拷贝，共享同一内存区域）
pub fn subBuffer(buf: *const buffer_mod.Buffer, offset: u16, len: u16) buffer_mod.Buffer {
    return buffer_mod.Buffer{
        .buf_addr = buf.buf_addr,
        .data_off = buf.data_off + offset,
        .data_len = len,
        .buf_len = buf.buf_len,
        .owner_core = buf.owner_core,
        .refcnt = 1,
        .ol_flags = buf.ol_flags,
        .next = null,
        .l2_len = buf.l2_len,
        .l3_len = buf.l3_len,
        .l4_len = buf.l4_len,
        .seq = buf.seq,
    };
}

pub const UdpMatchResult = struct {
    matched_conn: ?@import("../../session/types.zig").ConnHandle,
    payload_len: u16,
};

pub const TcpMatchResult = struct {
    event_type: EventType,
    matched_conn: ?@import("../../session/types.zig").ConnHandle,
    matched_listener: ?@import("../../session/types.zig").ListenerHandle,
    payload_len: u16,
    syn_rx_exact_match_ns: u64 = 0,
    syn_rx_listener_lookup_ns: u64 = 0,
    syn_rx_tx_meta_build_ns: u64 = 0,
};

pub const Icmpv6MatchResult = struct {
    payload_len: u16,
};

pub fn handleUdp(
    ctx: RxCtx,
    l3_proto: EventL3Proto,
    buf: *buffer_mod.Buffer,
) types.Error!UdpMatchResult {
    const udp = try udp_mod.parse(buf);
    const family: session_types.AddressFamily = switch (l3_proto) {
        .ipv4, .arp => .ipv4,
        .ipv6 => .ipv6,
    };
    const matched = ctx.sessions.findUdpByLocalPortUnified(udp.hdr.dst_port, family);
    return UdpMatchResult{
        .matched_conn = if (matched) |session| session.connHandle() else null,
        .payload_len = udp.payload_len,
    };
}

pub fn handleTcpParsed(
    ctx: RxCtx,
    l3_proto: EventL3Proto,
    src_ip: types.Ipv4Addr,
    dst_ip: types.Ipv4Addr,
    tcp: tcp_mod.TcpView,
) types.Error!TcpMatchResult {
    const probe_enabled = builtin.mode == .Debug;
    if (probe_enabled) std.log.debug("handleTcpParsed: tcp.flags=0x{x} dst_port={}", .{ tcp.flags, tcp.hdr.dst_port });
    const family: session_types.AddressFamily = switch (l3_proto) {
        .ipv4, .arp => .ipv4,
        .ipv6 => .ipv6,
    };

    var syn_rx_exact_match_ns: u64 = 0;
    var syn_rx_listener_lookup_ns: u64 = 0;
    var syn_rx_tx_meta_build_ns: u64 = 0;

    const is_pure_syn = (tcp.flags & tcp_mod.TCP_FLAG_SYN) != 0 and (tcp.flags & tcp_mod.TCP_FLAG_ACK) == 0;

    const exact_match_t0 = if (probe_enabled and !is_pure_syn) monotonicNowNs() else 0;
    const exact_match = if (!is_pure_syn)
        if (family == .ipv4)
            ctx.sessions.findTcpConnForPacketFamily(dst_ip, tcp.hdr.dst_port, src_ip, tcp.hdr.src_port, family, null)
        else
            ctx.sessions.findTcpConnByLocalPortFamily(tcp.hdr.dst_port, family)
    else
        null;
    if (probe_enabled and !is_pure_syn and (tcp.flags & tcp_mod.TCP_FLAG_SYN) != 0) {
        syn_rx_exact_match_ns = monotonicNowNs() - exact_match_t0;
    }

    if ((tcp.flags & tcp_mod.TCP_FLAG_RST) != 0) {
        return TcpMatchResult{
            .event_type = .reset,
            .matched_conn = if (exact_match) |s| s.connHandle() else null,
            .matched_listener = null,
            .payload_len = tcp.payload_len,
            .syn_rx_exact_match_ns = syn_rx_exact_match_ns,
            .syn_rx_listener_lookup_ns = syn_rx_listener_lookup_ns,
            .syn_rx_tx_meta_build_ns = syn_rx_tx_meta_build_ns,
        };
    }

    if ((tcp.flags & tcp_mod.TCP_FLAG_FIN) != 0 and tcp.payload_len == 0) {
        ctx.tx_meta.* = .{
            .frame_len = ethernet.ETH_HDR_SIZE + ipv4_mod.IPV4_HDR_MIN_SIZE + tcp_mod.TCP_HDR_MIN_SIZE,
            .payload_len = 0,
            .l3_proto = l3_proto,
            .l4_proto = .tcp,
            .src_port = tcp.hdr.dst_port,
            .dst_port = tcp.hdr.src_port,
            .tcp_flags = tcp_mod.TCP_FLAG_ACK,
        };
        return TcpMatchResult{
            .event_type = .closed,
            .matched_conn = if (exact_match) |s| s.connHandle() else null,
            .matched_listener = null,
            .payload_len = tcp.payload_len,
            .syn_rx_exact_match_ns = syn_rx_exact_match_ns,
            .syn_rx_listener_lookup_ns = syn_rx_listener_lookup_ns,
            .syn_rx_tx_meta_build_ns = syn_rx_tx_meta_build_ns,
        };
    }

    if ((tcp.flags & tcp_mod.TCP_FLAG_SYN) != 0 and (tcp.flags & tcp_mod.TCP_FLAG_ACK) == 0) {
        const listener_lookup_t0 = if (probe_enabled) monotonicNowNs() else 0;
        const listener_session = ctx.sessions.findTcpListenerUnified(tcp.hdr.dst_port, family);
        if (probe_enabled) std.log.debug("handleTcpParsed: findTcpListenerUnified dst_port={} family={s} -> listener_session={any}", .{
            tcp.hdr.dst_port,
            @tagName(family),
            listener_session != null,
        });
        if (probe_enabled) {
            syn_rx_listener_lookup_ns = monotonicNowNs() - listener_lookup_t0;
        }
        if (listener_session) |listener| {
            const tx_meta_build_t0 = if (probe_enabled) monotonicNowNs() else 0;
            ctx.tx_meta.* = .{
                .frame_len = ethernet.ETH_HDR_SIZE + ipv4_mod.IPV4_HDR_MIN_SIZE + tcp_mod.TCP_HDR_MIN_SIZE,
                .payload_len = 0,
                .l3_proto = l3_proto,
                .l4_proto = .tcp,
                .src_port = tcp.hdr.dst_port,
                .dst_port = tcp.hdr.src_port,
                .tcp_flags = tcp_mod.TCP_FLAG_SYN | tcp_mod.TCP_FLAG_ACK,
            };
            if (probe_enabled) {
                syn_rx_tx_meta_build_ns = monotonicNowNs() - tx_meta_build_t0;
            }
            return TcpMatchResult{
                .event_type = .accept_ready,
                .matched_conn = null,
                .matched_listener = listener.listenerHandle(),
                .payload_len = tcp.payload_len,
                .syn_rx_exact_match_ns = syn_rx_exact_match_ns,
                .syn_rx_listener_lookup_ns = syn_rx_listener_lookup_ns,
                .syn_rx_tx_meta_build_ns = syn_rx_tx_meta_build_ns,
            };
        }
    }

    if ((tcp.flags & tcp_mod.TCP_FLAG_SYN) != 0 and (tcp.flags & tcp_mod.TCP_FLAG_ACK) != 0) {
        const syn_ack_match = if (exact_match) |s|
            s
        else if (family == .ipv4)
            ctx.sessions.findTcpConnForPacketUnified(dst_ip, tcp.hdr.dst_port, src_ip, tcp.hdr.src_port, family, null, null)
        else
            ctx.sessions.findTcpConnByLocalPortFamily(tcp.hdr.dst_port, family);
        ctx.tx_meta.* = .{
            .frame_len = ethernet.ETH_HDR_SIZE + ipv4_mod.IPV4_HDR_MIN_SIZE + tcp_mod.TCP_HDR_MIN_SIZE,
            .payload_len = 0,
            .l3_proto = l3_proto,
            .l4_proto = .tcp,
            .src_port = tcp.hdr.dst_port,
            .dst_port = tcp.hdr.src_port,
            .tcp_flags = tcp_mod.TCP_FLAG_ACK,
        };
        return TcpMatchResult{
            .event_type = .connected,
            .matched_conn = if (syn_ack_match) |s| s.connHandle() else null,
            .matched_listener = null,
            .payload_len = tcp.payload_len,
            .syn_rx_exact_match_ns = syn_rx_exact_match_ns,
            .syn_rx_listener_lookup_ns = syn_rx_listener_lookup_ns,
            .syn_rx_tx_meta_build_ns = syn_rx_tx_meta_build_ns,
        };
    }

    const event_type: EventType = .recv_ready;

    return TcpMatchResult{
        .event_type = event_type,
        .matched_conn = if (exact_match) |s| s.connHandle() else null,
        .matched_listener = null,
        .payload_len = tcp.payload_len,
        .syn_rx_exact_match_ns = syn_rx_exact_match_ns,
        .syn_rx_listener_lookup_ns = syn_rx_listener_lookup_ns,
        .syn_rx_tx_meta_build_ns = syn_rx_tx_meta_build_ns,
    };
}

pub fn handleTcp(
    ctx: RxCtx,
    l3_proto: EventL3Proto,
    src_ip: types.Ipv4Addr,
    dst_ip: types.Ipv4Addr,
    buf: *buffer_mod.Buffer,
) types.Error!TcpMatchResult {
    const tcp = try tcp_mod.parse(buf);
    return handleTcpParsed(ctx, l3_proto, src_ip, dst_ip, tcp);
}

pub fn handleIcmpv6(
    buf: *buffer_mod.Buffer,
) types.Error!Icmpv6MatchResult {
    _ = try icmpv6_mod.parse(buf);
    return Icmpv6MatchResult{ .payload_len = @intCast(buf.data_len) };
}

pub fn cleanupUnprocessedBatch(self: anytype, frames: []const *buffer_mod.PacketBuf, processed_count: usize) void {
    const start = @min(processed_count, frames.len);
    var i = start;
    while (i < frames.len) : (i += 1) {
        var first_occurrence = true;
        // Processed-prefix entries remain owned by the successful prefix.
        // Scan from zero so an aliased pointer is never freed as suffix data.
        var previous: usize = 0;
        while (previous < i) : (previous += 1) {
            if (frames[previous] == frames[i]) {
                first_occurrence = false;
                break;
            }
        }
        if (first_occurrence) self.pool.free(frames[i]);
    }
}

pub fn ingestBatch(self: anytype, frames: []const *buffer_mod.PacketBuf, now_ns: u64) void {
    self.last_now_ns = now_ns;
    var valid_frames: [batch_mod.BATCH_SIZE]*buffer_mod.PacketBuf = undefined;
    var valid_count: usize = 0;

    for (frames, 0..) |pkt, i| {
        if (i + 2 < frames.len) {
            @prefetch(frames[i + 2].buf_addr, .{ .cache = .data, .rw = .read, .locality = 3 });
        }

        if (pkt.data_off > pkt.buf_len or pkt.data_len > pkt.buf_len - pkt.data_off) {
            self.stats.rx_dropped_invalid_frame += 1;
            const sample = engine_rx_batch.mutated_rx_fallback_diag.fetchAdd(1, .monotonic);
            if (pkt.data_len != 0 and sample < 8) {
                std.log.debug("DIAG ingestBatch: invalid PacketBuf bounds data_off={} data_len={} buf_len={} refcnt={} owner_core={} lease_queue={} lease_generation={} lease_id={} free_cb={} free_ctx=0x{x} bytes={x}", .{
                    pkt.data_off,
                    pkt.data_len,
                    pkt.buf_len,
                    pkt.refcnt,
                    pkt.owner_core,
                    pkt.lease_queue,
                    pkt.lease_generation,
                    pkt.lease_id,
                    pkt.free_cb != null,
                    if (pkt.free_ctx) |ctx| @intFromPtr(ctx) else 0,
                    pkt.buf_addr[0..@min(@as(usize, 16), @as(usize, pkt.buf_len))],
                });
            }
            self.pool.free(pkt);
            continue;
        }

        if (pkt.data_len < 14 + 20) {
            self.stats.rx_dropped_invalid_frame += 1;
            const sample = engine_rx_batch.mutated_rx_fallback_diag.fetchAdd(1, .monotonic);
            if (pkt.data_len != 0 and sample < 8) {
                std.log.debug("DIAG ingestBatch: short PacketBuf before L2 fallback data_off={} data_len={} buf_len={} refcnt={} owner_core={} lease_queue={} lease_generation={} lease_id={} free_cb={} free_ctx=0x{x} bytes={x}", .{
                    pkt.data_off,
                    pkt.data_len,
                    pkt.buf_len,
                    pkt.refcnt,
                    pkt.owner_core,
                    pkt.lease_queue,
                    pkt.lease_generation,
                    pkt.lease_id,
                    pkt.free_cb != null,
                    if (pkt.free_ctx) |ctx| @intFromPtr(ctx) else 0,
                    pkt.buf_addr[pkt.data_off .. pkt.data_off + @min(@as(usize, 16), @as(usize, pkt.data_len))],
                });
            }
            self.pool.free(pkt);
            continue;
        }

        valid_frames[valid_count] = pkt;
        valid_count += 1;

        if (valid_count == batch_mod.BATCH_SIZE) {
            var processed_count: usize = 0;
            engine_rx_batch.processFrameBatch(self, valid_frames[0..valid_count], &processed_count) catch |err| {
                cleanupUnprocessedBatch(self, valid_frames[0..valid_count], processed_count);
                std.log.debug("ingestBatch: processFrameBatch failed (batch full), err={s}, processed={d}, dropping suffix={d} frames", .{ @errorName(err), processed_count, valid_count - @min(processed_count, valid_count) });
                self.stats.dropped_frames += 1;
                self.stats.rx_dropped_batch_fail += 1;
            };
            valid_count = 0;
        }
    }

    if (valid_count > 0) {
        var processed_count: usize = 0;
        engine_rx_batch.processFrameBatch(self, valid_frames[0..valid_count], &processed_count) catch |err| {
            cleanupUnprocessedBatch(self, valid_frames[0..valid_count], processed_count);
            std.log.debug("ingestBatch: processFrameBatch failed (tail), err={s}, processed={d}, dropping suffix={d} frames", .{ @errorName(err), processed_count, valid_count - @min(processed_count, valid_count) });
            self.stats.dropped_frames += 1;
            self.stats.rx_dropped_batch_fail += 1;
        };
    }
}

test "engine_rx: batch suffix cleanup releases only unprocessed unique packets" {
    const testing = std.testing;
    const Engine = @import("../engine.zig").Engine;
    const config_mod = @import("../config.zig");
    var engine = try Engine.init(testing.allocator, config_mod.defaultConfig());
    defer engine.deinit();

    const first = try engine.pool.alloc(engine.pool.owner_core, 0);
    const second = try engine.pool.alloc(engine.pool.owner_core, 0);
    const suffix = try engine.pool.alloc(engine.pool.owner_core, 0);
    const before = engine.pool.slabDiag256().live;
    const frames = [_]*buffer_mod.PacketBuf{ first, second, second, suffix, first, suffix };

    cleanupUnprocessedBatch(&engine, frames[0..], 2);

    try testing.expectEqual(before - 1, engine.pool.slabDiag256().live);
    engine.pool.free(first);
    engine.pool.free(second);
    try testing.expectEqual(before - 3, engine.pool.slabDiag256().live);
}

test "engine_rx: batch suffix cleanup clamps processed count and conserves every unique packet" {
    const Engine = @import("../engine.zig").Engine;
    const config_mod = @import("../config.zig");
    var engine = try Engine.init(std.testing.allocator, config_mod.defaultConfig());
    defer engine.deinit();
    const cases = [_]struct { processed: usize, released: usize }{
        .{ .processed = 0, .released = 3 },
        .{ .processed = 1, .released = 2 },
        .{ .processed = 2, .released = 1 },
        .{ .processed = 5, .released = 0 },
        .{ .processed = 100, .released = 0 },
    };
    for (cases) |case| {
        const first = try engine.pool.alloc(engine.pool.owner_core, 0);
        const second = try engine.pool.alloc(engine.pool.owner_core, 0);
        const third = try engine.pool.alloc(engine.pool.owner_core, 0);
        const before = engine.pool.slabDiag256().live;
        const frames = [_]*buffer_mod.PacketBuf{ first, second, first, third, third };
        cleanupUnprocessedBatch(&engine, &frames, case.processed);
        try std.testing.expectEqual(before - case.released, engine.pool.slabDiag256().live);
        if (case.processed >= 1) engine.pool.free(first);
        if (case.processed >= 2) engine.pool.free(second);
        if (case.processed >= 4) engine.pool.free(third);
        try std.testing.expectEqual(before - 3, engine.pool.slabDiag256().live);
    }
    const before_empty = engine.pool.slabDiag256().live;
    cleanupUnprocessedBatch(&engine, &.{}, 0);
    cleanupUnprocessedBatch(&engine, &.{}, 100);
    try std.testing.expectEqual(before_empty, engine.pool.slabDiag256().live);
}
