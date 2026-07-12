/// Engine 接收路径实现
/// Engine RX path implementation
///
/// 该模块封装数据包接收路径中的协议匹配与分类逻辑。
/// 接收到的数据包经过 L3/L4 协议解析后，由本模块完成会话查找与事件分类。
///
/// 依赖边界：
/// - 依赖各协议模块（UDP、TCP、ICMPv6）的解析函数
/// - 依赖 SessionTable 完成连接查找
/// - 不直接引用 Engine 类型
///
/// 职责范围：
/// - UDP 数据包匹配与连接查找
/// - TCP 数据包匹配（精确匹配、监听器匹配、SYN/SYN-ACK/FIN/RST 分类）
/// - ICMPv6 数据包解析
/// - Buffer 子分片工具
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

inline fn monotonicNowNs() u64 {
    // 使用 vDSO 加速（std.c.clock_gettime），避免 raw syscall 的 entry/exit 开销
    var ts: std.c.timespec = .{ .sec = 0, .nsec = 0 };
    const rc = std.c.clock_gettime(std.c.CLOCK.MONOTONIC, &ts);
    return if (rc == 0)
        @intCast(@as(u64, @intCast(ts.sec)) * 1_000_000_000 + @as(u64, @intCast(ts.nsec)))
    else
        0;
}

/// 接收处理上下文
/// 封装接收路径所需的 SessionTable 引用和发送元数据指针。
/// 由 engine.zig 在调用处构造，避免直接引用 Engine 类型。
pub const RxCtx = struct {
    /// 会话表引用，用于查找连接
    sessions: *session_table_mod.SessionTable,
    /// 待发送帧元数据指针（Engine 的 pending_tx），接收路径可在此预填 SYN-ACK/FIN 等控制包元数据
    tx_meta: *?@import("event.zig").TxFrameMeta,
};

/// 从外部数据切片构造一个借用的 Buffer（不分配内存）
/// 用于将用户传入的测试数据或外部数据包装为 Buffer 进行协议解析。
/// 返回的 Buffer 不拥有数据所有权，调用方需保证 data 在 Buffer 生命周期内有效。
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
/// offset: 相对原 Buffer data_off 的偏移量
/// len: 子 Buffer 的数据长度
/// 用于协议解析时逐层剥离头部（如 L2→L3→L4 的逐层视图）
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

/// UDP 匹配结果
/// 包含查找到的连接句柄和 UDP 负载长度
pub const UdpMatchResult = struct {
    /// 匹配到的 UDP 连接句柄，匹配失败时为 null
    matched_conn: ?@import("../session/types.zig").ConnHandle,
    /// UDP 负载长度
    payload_len: u16,
};

/// TCP 匹配结果
/// 包含事件类型、匹配到的连接句柄和监听器句柄、负载长度以及 SYN 接收性能探针数据
pub const TcpMatchResult = struct {
    /// 匹配结果对应的事件类型（connected/accept_ready/closed/reset/recv_ready）
    event_type: EventType,
    /// 精确匹配到的 TCP 连接句柄（SYN 包可能为 null）
    matched_conn: ?@import("../session/types.zig").ConnHandle,
    /// 匹配到的 TCP 监听器句柄（仅 accept_ready 事件有此值）
    matched_listener: ?@import("../session/types.zig").ListenerHandle,
    /// TCP 负载长度
    payload_len: u16,
    /// SYN 接收路径精确匹配耗时（调试探针）
    syn_rx_exact_match_ns: u64 = 0,
    /// SYN 接收路径监听器查找耗时（调试探针）
    syn_rx_listener_lookup_ns: u64 = 0,
    /// SYN 接收路径发送元数据构建耗时（调试探针）
    syn_rx_tx_meta_build_ns: u64 = 0,
};

/// ICMPv6 匹配结果
/// 目前仅包含负载长度信息
pub const Icmpv6MatchResult = struct {
    /// ICMPv6 负载长度
    payload_len: u16,
};

/// 处理 UDP 数据包：解析 UDP 头部并按目标端口查找匹配的连接
///
/// 参数：
/// - ctx: 接收上下文（含会话表引用）
/// - l3_proto: L3 协议类型（IPv4/IPv6）
/// - buf: 待解析的数据包缓冲区
///
/// 返回：UDP 匹配结果（连接句柄 + 负载长度）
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

/// 处理已解析的 TCP 数据包：根据 TCP 标志位分类并查找匹配的连接或监听器
/// 这是 TCP 接收路径的核心分类函数，包含以下分支逻辑：
/// - RST 标志 → reset 事件
/// - FIN 标志 → closed 事件（预填 ACK 发送元数据）
/// - 纯 SYN（无 ACK）→ 查找监听器，尝试入队 pending accept，返回 accept_ready
/// - SYN-ACK → 查找精确匹配的连接，返回 connected 事件
/// - 其他数据包 → 返回 recv_ready 事件
///
/// 参数：
/// - ctx: 接收上下文
/// - l3_proto: L3 协议类型
/// - src_ip/dst_ip: 源目 IP 地址
/// - tcp: 已解析的 TCP 视图
///
/// 返回：TCP 匹配结果（事件类型 + 连接/监听器句柄 + 负载长度 + 探针数据）
pub fn handleTcpParsed(
    ctx: RxCtx,
    l3_proto: EventL3Proto,
    src_ip: types.Ipv4Addr,
    dst_ip: types.Ipv4Addr,
    tcp: tcp_mod.TcpView,
) types.Error!TcpMatchResult {
    const probe_enabled = builtin.mode == .Debug;
    const family: session_types.AddressFamily = switch (l3_proto) {
        .ipv4, .arp => .ipv4,
        .ipv6 => .ipv6,
    };

    var syn_rx_exact_match_ns: u64 = 0;
    var syn_rx_listener_lookup_ns: u64 = 0;
    var syn_rx_tx_meta_build_ns: u64 = 0;

    // 纯 SYN 包尚未建立任何连接，精确匹配必定失败，跳过以节省时间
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

    if ((tcp.flags & tcp_mod.TCP_FLAG_FIN) != 0) {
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
        std.log.debug("DIAG handleTcpParsed: SYN listener lookup for port {} returned listener_session={}, family={any}", .{
            tcp.hdr.dst_port, listener_session != null, family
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

    const event_type: EventType = if (tcp.payload_len > 0)
        .recv_ready
    else
        .recv_ready;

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

/// 处理 TCP 数据包（先解析再分类的便捷封装）
/// 先调用 tcp_mod.parse 解析 TCP 头部，再委托给 handleTcpParsed 进行分类。
///
/// 参数：
/// - ctx: 接收上下文
/// - l3_proto: L3 协议类型
/// - src_ip/dst_ip: 源目 IP 地址
/// - buf: 待解析的数据包缓冲区
///
/// 返回：TCP 匹配结果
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

/// 处理 ICMPv6 数据包：解析 ICMPv6 头部并返回匹配结果
///
/// 参数：
/// - buf: 待解析的数据包缓冲区
///
/// 返回：ICMPv6 匹配结果（含负载长度）
pub fn handleIcmpv6(
    buf: *buffer_mod.Buffer,
) types.Error!Icmpv6MatchResult {
    _ = try icmpv6_mod.parse(buf);
    return Icmpv6MatchResult{ .payload_len = @intCast(buf.data_len) };
}
