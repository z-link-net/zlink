//! TCP 初始化辅助。
const std = @import("std");
const types = @import("../types.zig");
const session_table_mod = @import("../../session/table.zig");
const tcp_mod = @import("../../l4/tcp/tcp.zig");
const helpers = @import("../engine_helpers.zig");
const event_mod = @import("../event.zig");
const tcp_control = @import("tcp_control.zig");
const tcp_fastpath = @import("tcp_fastpath.zig");

const EventL3Proto = event_mod.EventL3Proto;
const acceptWithSynCookie = tcp_control.acceptWithSynCookie;
const buildAckTemplate = tcp_control.buildAckTemplate;
const updateFastPathMask = tcp_fastpath.updateFastPathMask;
const initPassiveTcpParams = tcp_fastpath.initPassiveTcpParams;

pub inline fn pendingAcceptLimit(cfg_limit: u32) u16 {
    return @intCast(@min(cfg_limit, std.math.maxInt(u16)));
}

/// 两种第三 ACK 共用建连初始化；数据交付、accept 通知和收包归还仍由各分支处理。
pub fn initSynCookieSession(
    self: anytype,
    session: *session_table_mod.Session,
    l3_proto: EventL3Proto,
    src_ip: u32,
    dst_ip: u32,
    src_ip6: ?types.Ipv6Addr,
    dst_ip6: ?types.Ipv6Addr,
    peer_mac: types.MacAddr,
    tcp: tcp_mod.TcpView,
    peer_wscale: ?u8,
) *session_table_mod.TcpSession {
    _ = dst_ip6;
    const tcp_ctrl = self.sessions.getTcpCtrl(session);
    session.last_rx_ns = self.last_now_ns;
    // 先指向第三 ACK 的起始序号；携带的数据由后续接收路径推进，不能提前跳过。
    tcp_ctrl.rcv_nxt = tcp.seq_num;
    tcp_ctrl.snd_nxt = tcp.ack_num;
    tcp_ctrl.snd_una = tcp.ack_num;
    tcp_ctrl.dst_mac = peer_mac;
    if (self.cfg.tcp.enable_sack) {
        tcp_ctrl.sack_permitted = true;
    }
    if ((tcp.flags & (tcp_mod.TCP_FLAG_ECE | tcp_mod.TCP_FLAG_CWR)) != 0) {
        tcp_ctrl.ecn_enabled = true;
    }
    tcp_ctrl.rto = @as(u64, self.cfg.timers.tcp_init_rto_ms) * 1_000_000;
    initPassiveTcpParams(self.cfg, l3_proto == .ipv6, tcp_ctrl, tcp.hdr.window, peer_wscale);
    session.snd_wnd = tcp_ctrl.snd_wnd;
    if (l3_proto == .ipv6) {
        session.addr_family = .ipv6;
        session.key.family = .ipv6;
        const s6 = src_ip6 orelse [_]u8{0} ** 16;
        tcp_ctrl.remote_ip6 = s6;
        session.key.remote_port = tcp.hdr.src_port;
        self.sessions.unbindTcpV6Wildcard(session);
        self.sessions.bindTcpV6Exact(session, [_]u8{0} ** 16, s6, tcp.hdr.src_port);
    } else {
        self.sessions.removeIfWildcard(session);
        session.key.remote_ip = src_ip;
        session.key.remote_port = tcp.hdr.src_port;
        self.sessions.bindPendingTcpConnTuple(session, dst_ip, src_ip, tcp.hdr.src_port);
    }

    const accept_tr = acceptWithSynCookie(session);
    if (accept_tr.new_state == .established) {
        self.dos_protector.decrementHalfOpen();
    } else {
        std.log.debug("SYN_COOKIE: accept transition returned non-established state={s}", .{@tagName(accept_tr.new_state)});
    }
    session.state = if (accept_tr.new_state == .established) .established else .syn_received;
    tcp_ctrl.initCc(self.cc.algo, self.cfg.tcp.default_mss, self.last_now_ns, self.cfg.tcp.init_cwnd_segments);
    if (l3_proto == .ipv4) {
        self.sessions.promotePendingTcpConnTuple(session);
    }
    updateFastPathMask(session, tcp_ctrl);
    buildAckTemplate(self, session, l3_proto);
    return tcp_ctrl;
}
