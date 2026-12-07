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

const countActiveUdpSessions = @import("engine_session_shared.zig").countActiveUdpSessions;
const countActiveListeners = @import("engine_session_shared.zig").countActiveListeners;
const countActiveTcpConnections = @import("engine_session_shared.zig").countActiveTcpConnections;
const pushEvent = @import("engine_session_event.zig").pushEvent;
const setPendingTx = @import("engine_session_tx.zig").setPendingTx;

/// 打开 UDP 套接字（IPv4）
/// 创建一个 UDP 连接句柄，绑定到指定本地端口。
/// 如果活跃 UDP 会话数已达上限，返回 NoMem 错误。
pub fn openUdp(self: anytype, local_port: types.Port) types.Error!ConnHandle {
    if (countActiveUdpSessions(self) >= self.cfg.tables.max_udp_sessions) return types.Error.NoMem;
    return self.sessions.createUdpHandle(local_port);
}

/// 打开 UDP 套接字（IPv6）
/// 创建一个 IPv6 UDP 连接句柄，绑定到指定本地端口。
pub fn openUdp6(self: anytype, local_port: types.Port) types.Error!ConnHandle {
    if (countActiveUdpSessions(self) >= self.cfg.tables.max_udp_sessions) return types.Error.NoMem;
    return self.sessions.createUdpHandleV6(local_port);
}

/// 创建 TCP 监听器（IPv4）
/// 在指定本地端口上创建 TCP 监听器，用于接受入站连接。
/// 如果同端口已有 IPv4 监听器则复用；如果活跃监听器数已达上限，返回 NoMem。
pub fn listen(self: anytype, local_port: types.Port) types.Error!ListenerHandle {
    // 如果同端口已有 IPv4 listener，复用而不是新建（防止同一端口重复绑定导致 accept 归属错乱）
    if (self.sessions.findTcpListenerByLocalPortFamily(local_port, .ipv4)) |existing| {
        if (existing.state == .listening) return existing.listenerHandle();
    }
    if (countActiveListeners(self) >= self.cfg.tables.max_listeners) return types.Error.NoMem;
    return self.sessions.createTcpListenerHandle(local_port);
}

/// 创建 TCP 监听器（IPv6）
/// 在指定本地端口上创建 IPv6 TCP 监听器。
pub fn listen6(self: anytype, local_port: types.Port) types.Error!ListenerHandle {
    // 如果同端口已有 IPv6 listener，复用而不是新建
    if (self.sessions.findTcpListenerByLocalPortFamily(local_port, .ipv6)) |existing| {
        if (existing.state == .listening) return existing.listenerHandle();
    }
    if (countActiveListeners(self) >= self.cfg.tables.max_listeners) return types.Error.NoMem;
    return self.sessions.createTcpListenerHandleV6(local_port);
}

/// 创建预接受的 TCP 连接句柄（用于 accept 路径）
/// 分配一个新的 TCP 连接句柄，用于存储从监听器 accept 的连接。
pub fn createAcceptedTcp(self: anytype, local_port: types.Port) types.Error!ConnHandle {
    if (countActiveTcpConnections(self) >= self.cfg.tables.max_tcp_conn) return types.Error.NoMem;
    // 外部显式预创建 accepted conn 时无 queue 上下文，使用 0 作为默认值；
    // 实际 RX 路径的 queue id 在 accept() 从 PendingAccept 取出后写入。
    const conn = try self.sessions.createAcceptedTcpHandle(local_port, 0);
    if (self.sessions.getByConnHandle(conn)) |session| {
        self.sessions.getTcpCtrl(session).is_accepted = true;
    }
    return conn;
}

/// 设置 TCP 接收序列号（rcv_nxt）
/// 用于 accept 路径设置预接受连接的期望接收序列号。
pub fn setTcpRecvNext(self: anytype, conn: ConnHandle, rcv_nxt: u32) types.Error!void {
    const session = self.sessions.getByConnHandle(conn) orelse return types.Error.NotFound;
    if (session.key.proto != .tcp) return types.Error.NotSupported;
    self.sessions.getTcpCtrl(session).rcv_nxt = rcv_nxt;
    session.fast_path_expected = rcv_nxt;
}

pub fn queuePendingAccept(self: anytype, listener: ListenerHandle, pending: tcp_table.TcpSession.PendingAccept) bool {
    const session = self.sessions.getByListenerHandle(listener) orelse return false;
    const listener_ctrl = self.sessions.getTcpCtrl(session);
    const limit: u32 = @min(
        self.cfg.tables.max_pending_accepts,
        @as(u32, tcp_table.TcpSession.MAX_PENDING_ACCEPTS),
    );
    return listener_ctrl.enqueuePendingAccept(pending, limit);
}

/// 将监听器上的 pending accept 入队，并推送 accept_ready 事件。
pub fn queuePendingAcceptAndNotify(self: anytype, listener: ListenerHandle, pending: tcp_table.TcpSession.PendingAccept, l3_proto: EventL3Proto) bool {
    if (!queuePendingAccept(self, listener, pending)) return false;
    pushEvent(self, .{
        .typ = .accept_ready,
        .conn = null,
        .listener = listener,
        .l3_proto = l3_proto,
        .l4_proto = .tcp,
        .readable_bytes = 0,
    }) catch return false;
    return true;
}

fn finalizeAcceptedConn(self: anytype, accepted: anytype, pending: tcp_table.TcpSession.PendingAccept, family: session_types.AddressFamily) void {
    self.sessions.finalizeAcceptedTcpConn(accepted, pending, self.last_now_ns);
    const tcp_ctrl = self.sessions.getTcpCtrl(accepted);
    tcp_ctrl.initCc(self.cc.algo, self.cfg.tcp.default_mss, self.last_now_ns, self.cfg.tcp.init_cwnd_segments);
    if (family == .ipv4) {
        tcp_impl.updateFastPathMask(accepted, tcp_ctrl);
        tcp_impl.buildAckTemplate(self, accepted, .ipv4);
    }
    const conn = accepted.connHandle();
    if (conn.slot < self.rx.conn_rx_queues.len) {
        const queue_bytes = self.rx.conn_rx_queues[conn.slot].total_bytes;
        if (queue_bytes > 0) {
            pushEvent(self, .{
                .typ = .recv_ready,
                .conn = conn,
                .listener = null,
                .l3_proto = switch (family) {
                    .ipv4 => .ipv4,
                    .ipv6 => .ipv6,
                },
                .l4_proto = .tcp,
                .readable_bytes = queue_bytes,
            }) catch {
                swallowed.note(.event_push);
            };
        }
    }
}

/// 检查监听器是否有待接受的连接
pub fn hasPendingAccept(self: anytype, listener: ListenerHandle) bool {
    const session = self.sessions.getByListenerHandle(listener) orelse return false;
    const listener_ctrl = self.sessions.getTcpCtrl(session);
    return listener_ctrl.hasAnyPendingAccept();
}

/// 从监听器中弹出最早的有效 pending accept 请求，分配 TCP 连接句柄并设置连接参数。
/// 遇到已被对端关闭/超时的失效连接时跳过并继续弹出下一个，避免单条陈旧连接阻塞全队。
/// 如果监听器没有有效 pending 连接或 TCP 连接已达上限，返回错误。
pub fn accept(self: anytype, listener: ListenerHandle) types.Error!ConnHandle {
    const session = self.sessions.getByListenerHandle(listener) orelse return types.Error.NotFound;
    if (countActiveTcpConnections(self) >= self.cfg.tables.max_tcp_conn) return types.Error.NoMem;
    const listener_ctrl = self.sessions.getTcpCtrl(session);
    while (listener_ctrl.popPendingAccept()) |pending| {
        const conn = if (pending.conn_id.slot != 0)
            pending.conn_id
        else switch (session.addr_family) {
            .ipv4 => try self.sessions.createAcceptedTcpHandle(session.key.local_port, pending.rx_queue_id),
            .ipv6 => try self.sessions.createAcceptedTcpHandleV6(session.key.local_port, pending.rx_queue_id),
        };

        const accepted = self.sessions.getByConnHandle(conn) orelse continue;
        finalizeAcceptedConn(self, accepted, pending, session.addr_family);
        return conn;
    }
    return types.Error.NotFound;
}

/// 发起 TCP 连接（IPv4）
/// 主动打开一个 TCP 连接到指定的远程 IP 和端口。
/// 内部步骤：分配连接句柄 → 绑定接口 IP → 设置 pending TX（SYN）→ 状态迁移到 SYN_SENT → 调度重传定时器。
pub fn connect(self: anytype, remote_ip: types.Ipv4Addr, remote_port: types.Port) types.Error!ConnHandle {
    if (countActiveTcpConnections(self) >= self.cfg.tables.max_tcp_conn) return types.Error.NoMem;
    const conn = try self.sessions.connectTcpHandle(remote_ip, remote_port);
    const session = self.sessions.getByConnHandle(conn) orelse return types.Error.NotFound;

    // Unbind the old wildcard local IP (0.0.0.0) key
    const h_old = self.sessions.tcp.hashKey(session.key, self.sessions.hash_seed);
    self.sessions.tcp.unbind(session, h_old);

    // Bind with the correct interface IP
    self.sessions.bindTcpConnTuple(session, self.cfg.iface.ip, remote_ip, remote_port);

    if (self.arp_cache.getNoLru(remote_ip)) |entry| {
        if (entry.state == .reachable) {
            self.sessions.getTcpCtrl(session).dst_mac = entry.mac;
        }
    }

    setPendingTx(self, send_impl.buildTcpSynMeta(
        self.cfg,
        .ipv4,
        session.key.local_port,
        remote_port,
        remote_ip,
        null,
    ), null);

    const transition = tcp_impl.beginActiveOpen(session);
    session.tcp_state = transition.new_state;
    const timeout_ns = @as(u64, self.cfg.timers.tcp_init_rto_ms) * 1_000_000;
    const tcp_ctrl = self.sessions.getTcpCtrl(session);
    if (tcp_ctrl.rtx_timer_id != 0) self.timer.cancel(tcp_ctrl.rtx_timer_id);
    tcp_ctrl.rtx_timer_id = self.timer.schedule(self.last_now_ns + timeout_ns, .{ .tcp_retransmit = session.pcb_id }) catch 0;
    return conn;
}

/// 发起 TCP 连接（IPv6）
/// 主动打开一个 IPv6 TCP 连接到指定的远程 IPv6 地址和端口。
pub fn connect6(self: anytype, remote_ip: types.Ipv6Addr, remote_port: types.Port) types.Error!ConnHandle {
    if (countActiveTcpConnections(self) >= self.cfg.tables.max_tcp_conn) return types.Error.NoMem;
    const conn = try self.sessions.connectTcpHandleV6(remote_ip, remote_port);
    const session = self.sessions.getByConnHandle(conn) orelse return types.Error.NotFound;

    setPendingTx(self, send_impl.buildTcpSynMeta(
        self.cfg,
        .ipv6,
        session.key.local_port,
        remote_port,
        null,
        remote_ip,
    ), null);

    const transition = tcp_impl.beginActiveOpen(session);
    session.tcp_state = transition.new_state;
    const timeout_ns = @as(u64, self.cfg.timers.tcp_init_rto_ms) * 1_000_000;
    const tcp_ctrl6 = self.sessions.getTcpCtrl(session);
    if (tcp_ctrl6.rtx_timer_id != 0) self.timer.cancel(tcp_ctrl6.rtx_timer_id);
    tcp_ctrl6.rtx_timer_id = self.timer.schedule(self.last_now_ns + timeout_ns, .{ .tcp_retransmit = session.pcb_id }) catch 0;
    return conn;
}
