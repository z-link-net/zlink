const std = @import("std");
const builtin = @import("builtin");
const core = @import("types.zig");
const types = @import("types.zig");
const buffer_mod = @import("../mem/buffer.zig");
const session_table_mod = @import("../session/table.zig");
const ethernet = @import("../l2/ethernet.zig");
const ipv4_mod = @import("../l3/ipv4.zig");
const ipv6_mod = @import("../l3/ipv6.zig");
const udp_mod = @import("../l4/udp/udp.zig");
const tcp_mod = @import("../l4/tcp/tcp.zig");
const icmpv6_mod = @import("../l3/icmpv6.zig");
const event_mod = @import("event.zig");
const session_types = @import("../session/types.zig");
const tcp_impl = @import("engine_tcp.zig");

pub const EventL3Proto = event_mod.EventL3Proto;
pub const EventL4Proto = event_mod.EventL4Proto;
pub const EventType = event_mod.EventType;

pub const RxCtx = struct {
    sessions: *session_table_mod.SessionTable,
    tx_meta: *?@import("event.zig").TxFrameMeta,
};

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
    matched_conn: ?@import("../session/types.zig").ConnHandle,
    payload_len: u16,
};

pub const TcpMatchResult = struct {
    event_type: EventType,
    matched_conn: ?@import("../session/types.zig").ConnHandle,
    matched_listener: ?@import("../session/types.zig").ListenerHandle,
    payload_len: u16,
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
    const matched = if (family == .ipv6)
        ctx.sessions.findUdpByLocalPort6(udp.hdr.dst_port)
    else
        ctx.sessions.findUdpByLocalPortFamily(udp.hdr.dst_port, family);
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
    const family: session_types.AddressFamily = switch (l3_proto) {
        .ipv4, .arp => .ipv4,
        .ipv6 => .ipv6,
    };

    const exact_match = if (family == .ipv4)
        ctx.sessions.findTcpConnForPacketFamily(dst_ip, tcp.hdr.dst_port, src_ip, tcp.hdr.src_port, family, null)
    else
        ctx.sessions.findTcpConnByLocalPortFamily(tcp.hdr.dst_port, family);

    if ((tcp.flags & tcp_mod.TCP_FLAG_RST) != 0) {
        return TcpMatchResult{
            .event_type = .reset,
            .matched_conn = if (exact_match) |s| s.connHandle() else null,
            .matched_listener = null,
            .payload_len = tcp.payload_len,
        };
    }

    if ((tcp.flags & tcp_mod.TCP_FLAG_FIN) != 0) {
        ctx.tx_meta.* = .{
            .frame_len = ethernet.ETH_HDR_SIZE + ipv4_mod.IPV4_HDR_MIN_SIZE + tcp_mod.TCP_HDR_MIN_SIZE,
            .payload_len = 0,
            .l3_proto = l3_proto,
            .l4_proto = .tcp,
            .src_port = tcp.hdr.dst_port,
            .dst_port = tcp.hdr.src_port,
            .tcp_flags = tcp_mod.TCP_FLAG_ACK | tcp_mod.TCP_FLAG_FIN,
        };
        return TcpMatchResult{
            .event_type = .closed,
            .matched_conn = if (exact_match) |s| s.connHandle() else null,
            .matched_listener = null,
            .payload_len = tcp.payload_len,
        };
    }

    if ((tcp.flags & tcp_mod.TCP_FLAG_SYN) != 0 and (tcp.flags & tcp_mod.TCP_FLAG_ACK) == 0) {
        const listener_session = if (family == .ipv6)
            ctx.sessions.findTcpListenerByLocalPort6(tcp.hdr.dst_port)
        else
            ctx.sessions.findTcpListenerByLocalPortFamily(tcp.hdr.dst_port, family);
        if (listener_session) |listener| {
            ctx.tx_meta.* = .{
                .frame_len = ethernet.ETH_HDR_SIZE + ipv4_mod.IPV4_HDR_MIN_SIZE + tcp_mod.TCP_HDR_MIN_SIZE,
                .payload_len = 0,
                .l3_proto = l3_proto,
                .l4_proto = .tcp,
                .src_port = tcp.hdr.dst_port,
                .dst_port = tcp.hdr.src_port,
                .tcp_flags = tcp_mod.TCP_FLAG_SYN | tcp_mod.TCP_FLAG_ACK,
            };
            return TcpMatchResult{
                .event_type = .accept_ready,
                .matched_conn = null,
                .matched_listener = listener.listenerHandle(),
                .payload_len = tcp.payload_len,
            };
        }
    }

    if ((tcp.flags & tcp_mod.TCP_FLAG_SYN) != 0 and (tcp.flags & tcp_mod.TCP_FLAG_ACK) != 0) {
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
            .matched_conn = if (exact_match) |s| s.connHandle() else null,
            .matched_listener = null,
            .payload_len = tcp.payload_len,
        };
    }

    const event_type: EventType = if (tcp.payload_len > 0)
        .recv_ready
    else if ((tcp.flags & tcp_mod.TCP_FLAG_ACK) != 0)
        .connected
    else
        .recv_ready;

    return TcpMatchResult{
        .event_type = event_type,
        .matched_conn = if (exact_match) |s| s.connHandle() else null,
        .matched_listener = null,
        .payload_len = tcp.payload_len,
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
