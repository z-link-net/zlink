/// Engine 接收路径实现
/// Engine RX path implementation
///
/// 该模块封装 ingestFrame 的内部实现逻辑，与 Engine 主文件分离。
/// 所有函数均为包内可见（非 pub），由 engine.zig 调用。
///
/// 依赖边界：
/// - 只依赖协议模块与 buffer 模块
/// - 不直接引用 Engine 类型（通过拆散的字段参数传入）
/// - 不持有任何状态，所有状态由 engine.zig 管理
///
/// 职责范围：
/// - L2 以太网帧解析入口
/// - L3 IPv4/IPv6 分发
/// - L4 UDP/TCP/ICMPv6 占位处理
/// - 统计计数递增通知
///
/// 注意：
/// - 所有"会话匹配 → 推事件"的逻辑目前仍属于占位实现
/// - 在阶段六协议补完后这里应演进为真实协议状态推进
const std = @import("std");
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
var tcp_rx_diag_budget: usize = 256;

fn logTcpRxDiag(comptime fmt: []const u8, args: anytype) void {
    _ = fmt;
    _ = args;
    _ = &tcp_rx_diag_budget;
}

pub const EventL3Proto = event_mod.EventL3Proto;
pub const EventL4Proto = event_mod.EventL4Proto;
pub const EventType = event_mod.EventType;

/// RX 路径上下文（engine.zig 传入的最小字段集合）
pub const RxCtx = struct {
    sessions: *session_table_mod.SessionTable,
    tx_meta: *?@import("event.zig").TxFrameMeta,
};

/// 借用缓冲区（从外部 slice 创建不拥有的 Buffer 视图）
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

/// 从现有缓冲区创建子缓冲区视图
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

/// UDP 占位处理结果
pub const UdpMatchResult = struct {
    matched_conn: ?@import("../session/types.zig").ConnHandle,
    payload_len: u16,
};

/// TCP 占位处理结果
pub const TcpMatchResult = struct {
    event_type: EventType,
    matched_conn: ?@import("../session/types.zig").ConnHandle,
    matched_listener: ?@import("../session/types.zig").ListenerHandle,
    payload_len: u16,
};

/// ICMPv6 占位处理结果
pub const Icmpv6MatchResult = struct {
    payload_len: u16,
};

/// 处理 UDP 帧（占位实现）
/// 返回会话匹配结果，由 engine.zig 推事件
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
    const matched = ctx.sessions.findUdpByLocalPortFamily(udp.hdr.dst_port, family);
    return UdpMatchResult{
        .matched_conn = if (matched) |session| session.connHandle() else null,
        .payload_len = udp.payload_len,
    };
}

/// 处理 TCP 帧（占位实现）
/// 返回分类结果，由 engine.zig 推事件
pub fn handleTcp(
    ctx: RxCtx,
    l3_proto: EventL3Proto,
    src_ip: types.Ipv4Addr,
    dst_ip: types.Ipv4Addr,
    buf: *buffer_mod.Buffer,
) types.Error!TcpMatchResult {
    const tcp = try tcp_mod.parse(buf);
    logTcpRxDiag(
        "tcp_rx flags=0x{x} src_port={d} dst_port={d} src_ip=0x{x} dst_ip=0x{x} payload={d}\n",
        .{ tcp.flags, tcp.hdr.src_port, tcp.hdr.dst_port, src_ip, dst_ip, tcp.payload_len },
    );
    const family: session_types.AddressFamily = switch (l3_proto) {
        .ipv4, .arp => .ipv4,
        .ipv6 => .ipv6,
    };

    const exact_match = if (family == .ipv4)
        ctx.sessions.findTcpConnForPacketFamily(dst_ip, tcp.hdr.dst_port, src_ip, tcp.hdr.src_port, family)
    else
        ctx.sessions.findTcpConnByLocalPortFamily(tcp.hdr.dst_port, family);

    // RST → reset 事件
    if ((tcp.flags & tcp_mod.TCP_FLAG_RST) != 0) {
        return TcpMatchResult{
            .event_type = .reset,
            .matched_conn = if (exact_match) |s| s.connHandle() else null,
            .matched_listener = null,
            .payload_len = tcp.payload_len,
        };
    }

    // FIN → closed 事件
    if ((tcp.flags & tcp_mod.TCP_FLAG_FIN) != 0) {
        // Respond to FIN with ACK+FIN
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

    // SYN（无 ACK）→ accept_ready 事件（查 listener）
    if ((tcp.flags & tcp_mod.TCP_FLAG_SYN) != 0 and (tcp.flags & tcp_mod.TCP_FLAG_ACK) == 0) {
        logTcpRxDiag("tcp_rx syn branch dst_port={d} family={s}\n", .{ tcp.hdr.dst_port, @tagName(family) });
        if (ctx.sessions.findTcpListenerByLocalPortFamily(tcp.hdr.dst_port, family)) |listener_session| {
            logTcpRxDiag("tcp_rx listener hit dst_port={d}\n", .{tcp.hdr.dst_port});
            // Server responds to SYN with SYN-ACK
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
                .matched_listener = listener_session.listenerHandle(),
                .payload_len = tcp.payload_len,
            };
        }
        logTcpRxDiag("tcp_rx listener miss dst_port={d}\n", .{tcp.hdr.dst_port});
    }

    // SYN-ACK → connected 事件
    if ((tcp.flags & tcp_mod.TCP_FLAG_SYN) != 0 and (tcp.flags & tcp_mod.TCP_FLAG_ACK) != 0) {
        // Client responds to SYN-ACK with ACK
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

    // ACK 或数据帧 → recv_ready 或 connected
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

/// 处理 ICMPv6 帧（占位实现）
pub fn handleIcmpv6(
    buf: *buffer_mod.Buffer,
) types.Error!Icmpv6MatchResult {
    _ = try icmpv6_mod.parse(buf);
    return Icmpv6MatchResult{ .payload_len = @intCast(buf.data_len) };
}
