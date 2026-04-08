/// Engine TCP 处理实现
/// Engine TCP handling implementation
///
/// 该模块封装 TCP 协议处理的核心逻辑，与 Engine 主文件分离。
/// 所有函数均为包内可见（非 pub），由 engine.zig 调用。
///
/// 依赖边界：
/// - 只依赖协议模块与 buffer 模块
/// - 不直接引用 Engine 类型（通过拆散的字段参数传入）
/// - 不持有任何状态，所有状态由 engine.zig 管理
///
/// 职责范围：
/// - TCP SYN Cookie 验证与生成
/// - TCP 快速路径处理
/// - TCP 状态机推进
/// - TCP 控制包构造
const std = @import("std");
const types = @import("types.zig");
const buffer_mod = @import("../mem/buffer.zig");
const session_table_mod = @import("../session/table.zig");
const session_types = @import("../session/types.zig");
const tcp_mod = @import("../tcp/tcp.zig");
const ipv4_mod = @import("../l3/ipv4.zig");
const ipv6_mod = @import("../l3/ipv6.zig");
const ethernet = @import("../l2/ethernet.zig");
const event_mod = @import("event.zig");

pub const EventL3Proto = event_mod.EventL3Proto;
pub const EventL4Proto = event_mod.EventL4Proto;
pub const EventType = event_mod.EventType;

/// TCP 处理上下文（engine.zig 传入的最小字段集合）
pub const TcpCtx = struct {
    allocator: std.mem.Allocator,
    pool: *buffer_mod.Pool,
    tx_ring: *@import("../mem/spsc_ring.zig").SpscRing,
    timer: *@import("../timer/timer.zig").Timer,
    sessions: *session_table_mod.SessionTable,
    cfg: @import("config.zig").Config,
    stats: *event_mod.Stats,
    cc: @import("traits.zig").CongestionControl,
    last_now_ns: u64,
    pending_tx: *?event_mod.TxFrameMeta,
};

/// TCP 快速路径结果
pub const TcpFastPathResult = struct {
    handled: bool,
    event_type: ?EventType,
    matched_conn: ?session_types.ConnHandle,
    delivered: u32,
};

/// 生成 SYN-ACK 响应
pub fn generateSynAck(
    ctx: TcpCtx,
    src_ip: u32,
    dst_ip: u32,
    src_port: types.Port,
    dst_port: types.Port,
    peer_mac: types.MacAddr,
    tcp_ack: u32,
    packet_headroom: u16,
) ?*buffer_mod.PacketBuf {
    const tcp_syn_cookie = @import("../tcp/tcp_syn_cookie.zig");
    const cookie = tcp_syn_cookie.SynCookie.init();
    const slot = tcp_syn_cookie.SynCookie.getTimestampSlot(ctx.last_now_ns);
    const isn = cookie.generate(src_ip, dst_ip, src_port, dst_port, slot);

    var syn_ack = ctx.pool.alloc(0, 0) catch return null;
    syn_ack.data_off = packet_headroom;
    syn_ack.data_len = 0;

    tcp_mod.write(syn_ack, .{
        .src_port = dst_port,
        .dst_port = src_port,
        .seq_num = isn,
        .ack_num = tcp_ack,
        .data_offset_flags = tcp_mod.buildOffsetFlags(5, tcp_mod.TCP_FLAG_SYN | tcp_mod.TCP_FLAG_ACK),
        .window = ctx.cfg.tcp.default_ctrl_window,
        .checksum = 0,
        .urgent_ptr = 0,
    }) catch {
        ctx.pool.free(syn_ack);
        return null;
    };

    ipv4_mod.write(syn_ack, ipv4_mod.buildHeader(dst_ip, src_ip, @intFromEnum(types.Proto.tcp), tcp_mod.TCP_HDR_MIN_SIZE)) catch {
        ctx.pool.free(syn_ack);
        return null;
    };

    ethernet.buildFrame(syn_ack, peer_mac, ctx.cfg.iface.mac, ethernet.ETHER_TYPE_IPV4) catch {
        ctx.pool.free(syn_ack);
        return null;
    };

    return syn_ack;
}

/// 验证 SYN Cookie ACK
pub fn verifySynCookieAck(
    tcp: tcp_mod.TcpParseResult,
    src_ip: u32,
    dst_ip: u32,
    now_ns: u64,
) bool {
    const tcp_syn_cookie = @import("../tcp/tcp_syn_cookie.zig");
    const cookie = tcp_syn_cookie.SynCookie.init();
    return cookie.verify(tcp.ack_num, src_ip, dst_ip, tcp.hdr.src_port, tcp.hdr.dst_port, now_ns);
}

/// 处理 TCP ACK（更新窗口和 RTT）
pub fn processTcpAck(
    session: *session_table_mod.Session,
    tcp: tcp_mod.TcpParseResult,
    pool: *buffer_mod.Pool,
    timer: *@import("../timer/timer.zig").Timer,
    cc: @import("traits.zig").CongestionControl,
    tx_ring: *@import("../mem/spsc_ring.zig").SpscRing,
    stats: *event_mod.Stats,
    now_ns: u64,
    persist_interval_ns: u64,
    pcb_id: u32,
) ?u64 {
    const tcp_rtx = @import("../tcp/tcp_rtx.zig");
    const prev_snd_una = session.tcp_ctrl.snd_una;
    const prev_snd_wnd = session.tcp_ctrl.snd_wnd;

    const scaled_window = if (session.tcp_ctrl.wscale_ok)
        @as(u32, tcp.window) << @as(u5, @intCast(session.tcp_ctrl.snd_wscale))
    else
        @as(u32, tcp.window);
    session.tcp_ctrl.snd_wnd = scaled_window;

    if (tcp.sack_permitted) {
        session.tcp_ctrl.sack_permitted = true;
    }
    if (tcp.sack_blocks_len > 0) {
        session.tcp_ctrl.recv_sack_blocks_len = tcp.sack_blocks_len;
        @memcpy(session.tcp_ctrl.recv_sack_blocks[0..tcp.sack_blocks_len], tcp.sack_blocks[0..tcp.sack_blocks_len]);
    } else {
        session.tcp_ctrl.recv_sack_blocks_len = 0;
    }

    if (scaled_window == 0 and prev_snd_wnd > 0) {
        _ = timer.schedule(now_ns + persist_interval_ns, .{ .tcp_persist = pcb_id }) catch {};
    }

    const rtt_ns = tcp_rtx.ackRtx(&session.tcp_ctrl, tcp.ack_num, pool, now_ns);
    if (tcp_rtx.maybeFastRetransmit(&session.tcp_ctrl, tcp.ack_num, pool, now_ns)) |rtx_pkt| {
        cc.on_loss(cc.ctx);
        pool.ref(rtx_pkt);
        if (!tx_ring.push(rtx_pkt)) {
            pool.free(rtx_pkt);
            stats.tx_dropped_queue_full += 1;
        } else {
            stats.tx_frames += 1;
        }
    }
    if (tcp.ack_num > prev_snd_una) {
        cc.on_ack(cc.ctx, rtt_ns, tcp.ack_num - prev_snd_una);
    }

    return rtt_ns;
}

/// 插入 OOO 数据并尝试交付
pub fn insertAndDeliverOoo(
    session: *session_table_mod.Session,
    buf: *buffer_mod.PacketBuf,
    tcp: tcp_mod.TcpParseResult,
    pool: *buffer_mod.Pool,
    ring: *@import("../mem/spsc_ring.zig").SpscRing,
    max_ooo_bytes: u32,
) u32 {
    const tcp_ooo = @import("../tcp/tcp_ooo.zig");
    tcp_ooo.insertOoo(&session.tcp_ctrl, buf, tcp.seq_num, pool, max_ooo_bytes);
    return tcp_ooo.deliverOoo(&session.tcp_ctrl, ring);
}

/// 构造 TCP 控制包
pub fn buildTcpControlPacket(
    pool: *buffer_mod.Pool,
    cfg: @import("config.zig").Config,
    l3_proto: EventL3Proto,
    src_port: types.Port,
    dst_port: types.Port,
    src_ip: u32,
    dst_ip: u32,
    peer_mac: types.MacAddr,
    ack_num: u32,
    flags: u8,
    packet_headroom: u16,
) ?*buffer_mod.PacketBuf {
    var ctrl = pool.alloc(0, 0) catch return null;
    ctrl.data_off = packet_headroom;
    ctrl.data_len = 0;

    tcp_mod.write(ctrl, .{
        .src_port = src_port,
        .dst_port = dst_port,
        .seq_num = 0,
        .ack_num = ack_num + 1,
        .data_offset_flags = tcp_mod.buildOffsetFlags(5, flags),
        .window = cfg.tcp.default_ctrl_window,
        .checksum = 0,
        .urgent_ptr = 0,
    }) catch {
        pool.free(ctrl);
        return null;
    };

    switch (l3_proto) {
        .ipv4 => {
            ipv4_mod.write(ctrl, ipv4_mod.buildHeader(dst_ip, src_ip, @intFromEnum(types.Proto.tcp), tcp_mod.TCP_HDR_MIN_SIZE)) catch {
                pool.free(ctrl);
                return null;
            };
        },
        .ipv6, .arp => {
            pool.free(ctrl);
            return null;
        },
    }

    ethernet.buildFrame(ctrl, peer_mac, cfg.iface.mac, ethernet.ETHER_TYPE_IPV4) catch {
        pool.free(ctrl);
        return null;
    };

    return ctrl;
}

/// 更新 TCP PAWS 时间戳
pub fn updatePawsTimestamp(
    session: *session_table_mod.Session,
    tcp: tcp_mod.TcpParseResult,
    now_ns: u64,
) void {
    if (session.tcp_ctrl.ts_enabled and tcp.tsval != null and
        tcp_mod.seqLe(tcp.seq_num, session.tcp_ctrl.rcv_nxt) and
        tcp_mod.seqLe(session.tcp_ctrl.rcv_nxt, tcp.seq_num +% tcp.payload_len))
    {
        session.tcp_ctrl.ts_recent = tcp.tsval.?;
        session.tcp_ctrl.ts_recent_update = now_ns;
    }
}

/// 检查 PAWS 是否需要丢弃
pub fn shouldDropForPaws(
    session: *const session_table_mod.Session,
    tcp: tcp_mod.TcpParseResult,
) bool {
    if (session.tcp_ctrl.ts_enabled and tcp.tsval != null) {
        if (tcp_mod.seqLt(tcp.tsval.?, session.tcp_ctrl.ts_recent) and
            (tcp.flags & tcp_mod.TCP_FLAG_RST) == 0)
        {
            return true;
        }
    }
    return false;
}

/// 推进 TCP 状态机（FIN 处理）
pub fn advanceTcpStateOnFin(
    session: *session_table_mod.Session,
    tcp: tcp_mod.TcpParseResult,
) void {
    if ((tcp.flags & tcp_mod.TCP_FLAG_FIN) == 0) return;

    if (session.tcp_state == .established) {
        session.tcp_state = .close_wait;
    } else if (session.tcp_state == .fin_wait_1) {
        if ((tcp.flags & tcp_mod.TCP_FLAG_ACK) != 0) {
            session.tcp_state = .time_wait;
        } else {
            session.tcp_state = .closing;
        }
    } else if (session.tcp_state == .fin_wait_2) {
        session.tcp_state = .time_wait;
    }
}
