//! 引擎会话共享辅助函数。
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
const dos_protection = @import("dos_protection.zig");

const ConnHandle = handles.ConnHandle;
const ListenerHandle = handles.ListenerHandle;
const EventL3Proto = event_mod.EventL3Proto;
const EventL4Proto = event_mod.EventL4Proto;
const TxFrameMeta = event_mod.TxFrameMeta;

pub inline fn probeNow(self: anytype) u64 {
    return if (self.cfg.debug_mode) self.perfNowNs() else 0;
}

pub inline fn probeRecord(self: anytype, bucket: anytype, elapsed: u64) void {
    if (self.cfg.debug_mode) {
        _ = bucket.fetchAdd(elapsed, .monotonic);
    }
}

/// 统计活跃非监听会话数（TCP 连接 + UDP 会话）
/// 用于在创建新连接前检查资源上限。
pub fn countActiveNonListenerSessions(self: anytype) u32 {
    return stats_impl.countActiveNonListenerSessions(&self.sessions);
}

pub fn countActiveUdpSessions(self: anytype) u32 {
    return stats_impl.countActiveUdpSessions(&self.sessions);
}

/// 统计活跃 TCP 连接数（当前已建立的 TCP 连接总数）
pub fn countActiveTcpConnections(self: anytype) u32 {
    return stats_impl.countActiveTcpConnections(&self.sessions);
}

pub fn countActiveListeners(self: anytype) u32 {
    return stats_impl.countActiveListeners(&self.sessions);
}

/// 从会话信息推导 L3 协议类型（IPv4/IPv6）
pub fn sessionL3Proto(session: anytype) EventL3Proto {
    return switch (session.addr_family) {
        .ipv4 => .ipv4,
        .ipv6 => .ipv6,
    };
}

/// 从会话信息推导 L4 协议类型（TCP/UDP）
pub fn sessionL4Proto(session: anytype) EventL4Proto {
    return switch (session.key.proto) {
        .tcp => .tcp,
        .udp => .udp,
        else => unreachable,
    };
}

pub fn sessionLocalPort(session: anytype) types.Port {
    return session.key.local_port;
}

pub fn sessionRemotePort(session: anytype) types.Port {
    return session.key.remote_port;
}

pub fn sessionRemoteIpv4(session: anytype) ?types.Ipv4Addr {
    return if (session.addr_family == .ipv4) session.key.remote_ip else null;
}

pub fn sessionRemoteIpv6(self: anytype, session: anytype) ?types.Ipv6Addr {
    return if (session.addr_family == .ipv6) self.sessions.getTcpCtrl(session).remote_ip6 else null;
}

pub fn udpSessionRemoteIpv6(self: anytype, session: anytype) ?types.Ipv6Addr {
    return if (session.addr_family == .ipv6) self.sessions.getUdpCtrl(session).remote_ip6 else null;
}

pub fn sessionLocalIpv4(session: anytype) types.Ipv4Addr {
    return session.key.local_ip;
}

pub fn sessionRemoteIpv4OrZero(session: anytype) types.Ipv4Addr {
    return sessionRemoteIpv4(session) orelse 0;
}

/// 尝试使用 TCP 模板构建帧（快速路径）
/// 利用预构建的 ACK 模板，只更新变长字段（IP Total Len、TCP seq/ack），
/// 避免完整的头部序列化开销。
pub fn tryBuildTemplatedTcpFrame(self: anytype, session: anytype, meta: TxFrameMeta, payload: []const u8, buf: *buffer_mod.PacketBuf) bool {
    const tcp_ctrl = self.sessions.getTcpCtrl(session);
    if (!tcp_ctrl.ack_template_valid or meta.l3_proto != .ipv4) return false;

    const frame = buf.buf_addr[0..meta.frame_len];
    @memcpy(frame[0..54], tcp_ctrl.ack_template[0..]);
    @memcpy(frame[54..], payload);

    std.mem.writeInt(u16, frame[16..18], @as(u16, @intCast(meta.frame_len - 14)), .big);
    std.mem.writeInt(u32, frame[38..42], meta.tcp_seq_num, .big);
    std.mem.writeInt(u32, frame[42..46], meta.tcp_ack_num, .big);
    frame[47] = meta.tcp_flags;

    if (!self.cfg.offload.tx_tcp_checksum) {
        const tcp_off = 14 + 20;
        std.mem.writeInt(u16, frame[tcp_off + 16 ..][0..2], 0, .big);
        const src_ip = std.mem.readInt(u32, frame[14 + 12 ..][0..4], .big);
        const dst_ip = std.mem.readInt(u32, frame[14 + 16 ..][0..4], .big);
        const tcp_len: u16 = @intCast(meta.frame_len - tcp_off);
        const raw_csum = ~tcp_mod.checksumIpv4(src_ip, dst_ip, tcp_len, frame[tcp_off..meta.frame_len]);
        const tcp_checksum = if (raw_csum == 0) 0xFFFF else raw_csum;
        std.mem.writeInt(u16, frame[tcp_off + 16 ..][0..2], tcp_checksum, .big);
    }
    if (!self.cfg.offload.tx_ip_checksum) {
        frame[24] = 0;
        frame[25] = 0;
        const ip_hdr_len: u16 = @intCast((frame[14] & 0x0F) * 4);
        const ip_checksum = ipv4_mod.computeChecksumBytes(frame[14 .. 14 + ip_hdr_len]);
        std.mem.writeInt(u16, frame[24..26], ip_checksum, .big);
    }

    buf.data_off = 0;
    buf.data_len = meta.frame_len;
    buf.next = null;
    return true;
}

/// 尝试使用 UDP 模板构建帧（快速路径）
/// 利用预构建的 UDP 模板（Eth + IPv4 + UDP 头部 42 字节），
/// 只更新变长字段（IP Total Len、UDP Len、Checksum），避免完整序列化。
pub fn tryBuildTemplatedUdpFrame(self: anytype, session: anytype, meta: TxFrameMeta, payload: []const u8, buf: *buffer_mod.PacketBuf) bool {
    const udp_ctrl = self.sessions.getUdpCtrl(session);
    if (!udp_ctrl.tx_template_valid or meta.l3_proto != .ipv4) return false;
    if (udp_ctrl.remote_ip != meta.dst_ip or udp_ctrl.remote_port != meta.dst_port) return false;

    const frame = buf.buf_addr[0..meta.frame_len];
    @memcpy(frame[0..42], &udp_ctrl.tx_template);
    @memcpy(frame[42..], payload);

    std.mem.writeInt(u16, frame[16..18], @as(u16, @intCast(meta.frame_len - 14)), .big);
    const udp_len: u16 = udp_mod.UDP_HDR_SIZE + meta.payload_len;
    std.mem.writeInt(u16, frame[38..40], udp_len, .big);

    if (!self.cfg.offload.tx_udp_checksum) {
        const src_ip = std.mem.readInt(u32, frame[26..30], .big);
        const dst_ip_raw = std.mem.readInt(u32, frame[30..34], .big);
        const raw_csum: u16 = ~udp_mod.checksumIpv4(src_ip, dst_ip_raw, udp_len, frame[34..meta.frame_len]);
        const udp_checksum: u16 = if (raw_csum == 0) 0xFFFF else raw_csum;
        std.mem.writeInt(u16, frame[40..42], udp_checksum, .big);
    } else {
        std.mem.writeInt(u16, frame[40..42], 0, .big);
    }

    if (!self.cfg.offload.tx_ip_checksum) {
        frame[24] = 0;
        frame[25] = 0;
        const ip_checksum = ipv4_mod.computeChecksumBytes(frame[14..34]);
        std.mem.writeInt(u16, frame[24..26], ip_checksum, .big);
    }

    buf.data_off = 0;
    buf.data_len = meta.frame_len;
    buf.next = null;
    return true;
}

/// 构建 UDP TX 模板（42 字节固定头部）
/// 预构建以太网 + IPv4 + UDP 头部模板，加速后续同目标 UDP 数据包的发送。
pub fn buildUdpTxTemplate(udp_ctrl: anytype, session: anytype, dst_ip: u32, dst_port: u16, dst_mac: [6]u8, cfg: anytype) void {
    var tpl: [42]u8 = [_]u8{0} ** 42;

    @memcpy(tpl[0..6], &dst_mac);
    @memcpy(tpl[6..12], &cfg.iface.mac);
    std.mem.writeInt(u16, tpl[12..14], 0x0800, .big);

    tpl[14] = 0x45;
    tpl[15] = 0;
    std.mem.writeInt(u16, tpl[16..18], 0, .big);
    std.mem.writeInt(u16, tpl[18..20], 0, .big);
    tpl[20] = 0;
    tpl[21] = 0;
    tpl[22] = 0;
    tpl[23] = 17;
    tpl[24] = 0;
    tpl[25] = 0;
    std.mem.writeInt(u32, tpl[26..30], cfg.iface.ip, .big);
    std.mem.writeInt(u32, tpl[30..34], dst_ip, .big);

    std.mem.writeInt(u16, tpl[34..36], session.key.local_port, .big);
    std.mem.writeInt(u16, tpl[36..38], dst_port, .big);
    std.mem.writeInt(u16, tpl[38..40], 0, .big);
    std.mem.writeInt(u16, tpl[40..42], 0, .big);

    const ip_checksum = ipv4_mod.computeChecksumBytes(tpl[14..34]);
    std.mem.writeInt(u16, tpl[24..26], ip_checksum, .big);

    udp_ctrl.tx_template = tpl;
    udp_ctrl.tx_template_valid = true;
}

/// 清理指定槽位的 partial RX 缓冲区
/// 用于连接关闭时释放可能残留的 partial RX 数据包。
pub fn clearPartialRxSlot(self: anytype, slot: usize) void {
    if (slot >= self.rx.partial_rx.len) return;
    if (self.rx.partial_rx[slot].pkt) |pkt| {
        self.getPool().free(pkt);
        self.rx.partial_rx[slot] = .{};
    }
}

/// 释放 TCP 会话持有的缓冲区（重传列表、OOO 列表）
/// 关闭或超时连接时调用，清理 TCP 控制块中的重传队列和乱序队列。
pub fn releaseSessionTcpBuffers(self: anytype, session: anytype) void {
    const tcp_ctrl = self.sessions.getTcpCtrl(session);
    if (tcp_ctrl.dos_per_ip_counted) {
        tcp_ctrl.dos_per_ip_counted = false;
        const key = if (session.addr_family == .ipv6)
            dos_protection.IpKey{ .ipv6 = tcp_ctrl.remote_ip6 }
        else
            dos_protection.IpKey{ .ipv4 = session.key.remote_ip };
        self.dos_protector.releaseConnectionFromIp(key);
    }
    releasePacketList(self, &tcp_ctrl.rtx_list);
    releasePacketList(self, &tcp_ctrl.ooo_list);

    for (&tcp_ctrl.ooo_slots) |*slot| {
        if (slot.*) |pkt| {
            self.getPool().free(pkt);
            slot.* = null;
        }
    }

    for (&tcp_ctrl.ooo_bitmap_slots) |*slot| {
        if (slot.*) |pkt| {
            self.getPool().free(pkt);
            slot.* = null;
        }
    }
    tcp_ctrl.ooo_bitmap = 0;
    tcp_ctrl.ooo_bitmap_base = 0;
    tcp_ctrl.ooo_bytes = 0;
}

/// 临时诊断：异常空闲/未应答连接关闭时输出连接级 RX/TX/ACK 轨迹。
pub fn diagLogTcpClose(self: anytype, session: anytype, reason: []const u8) void {
    if (!@hasField(@TypeOf(self.*), "session_diag_enabled") or !self.session_diag_enabled) return;
    const ctrl = self.sessions.getTcpCtrl(session);
    const now = self.last_now_ns;
    const idle_ns = if (now > ctrl.dbg_last_rx_payload_ns and ctrl.dbg_last_rx_payload_ns != 0) now - ctrl.dbg_last_rx_payload_ns else 0;
    const idle_ms = idle_ns / 1_000_000;
    const rx_after_send = ctrl.dbg_last_rx_payload_ns > ctrl.dbg_last_send_payload_ns;
    const unacked = session.unacked_pkts != 0 or ctrl.unacked_pkts != 0;
    if (!(idle_ms >= 300 or rx_after_send or unacked or (ctrl.dbg_rx_payloads > 0 and ctrl.dbg_sends == 0))) return;
    const last_rx_age_ms = if (ctrl.dbg_last_rx_payload_ns != 0 and now >= ctrl.dbg_last_rx_payload_ns) (now - ctrl.dbg_last_rx_payload_ns) / 1_000_000 else 0;
    const last_send_age_ms = if (ctrl.dbg_last_send_payload_ns != 0 and now >= ctrl.dbg_last_send_payload_ns) (now - ctrl.dbg_last_send_payload_ns) / 1_000_000 else 0;
    const last_ack_age_ms = if (ctrl.dbg_last_ack_ns != 0 and now >= ctrl.dbg_last_ack_ns) (now - ctrl.dbg_last_ack_ns) / 1_000_000 else 0;
    const last_event_age_ms = if (ctrl.dbg_last_event_ns != 0 and now >= ctrl.dbg_last_event_ns) (now - ctrl.dbg_last_event_ns) / 1_000_000 else 0;
    std.log.warn("TCP_SESSION_DIAG|ts_ns={d}|reason={s}|shard={d}|slot={d}|pcb={d}|rxq={d}|sport={d}|state={any}|tcp_state={any}|idle_ms={d}|rx_n={d}|dup_n={d}|ack_n={d}|send_n={d}|event_n={d}|seq={d}|flags=0x{x}|len={d}|rcv_nxt={d}|snd_nxt={d}|snd_una={d}|unacked={d}/{d}|delack={d}|rx_age_ms={d}|send_age_ms={d}|ack_age_ms={d}|event_age_ms={d}", .{
        self.last_now_ns,
        reason,
        if (@hasField(@TypeOf(self.*), "shard_idx")) self.shard_idx else 0,
        session.slot_index,
        session.pcb_id,
        ctrl.rx_queue_id,
        session.key.remote_port,
        session.state,
        session.tcp_state,
        idle_ms,
        ctrl.dbg_rx_payloads,
        ctrl.dbg_dup_rx,
        ctrl.dbg_acks,
        ctrl.dbg_sends,
        ctrl.dbg_events,
        ctrl.dbg_last_rx_seq,
        ctrl.dbg_last_rx_flags,
        ctrl.dbg_last_rx_len,
        ctrl.rcv_nxt,
        ctrl.snd_nxt,
        ctrl.snd_una,
        session.unacked_pkts,
        ctrl.unacked_pkts,
        ctrl.delayed_ack_timer_id,
        last_rx_age_ms,
        last_send_age_ms,
        last_ack_age_ms,
        last_event_age_ms,
    });
}

/// 关闭超时 TCP 连接（清理所有资源并关闭会话）
pub fn closeTimedOutTcpSession(self: anytype, session: anytype) void {
    const conn = session.connHandle();
    diagLogTcpClose(self, session, "timeout_close");
    // 单飞语义：超时关闭前取消该 pcb 仍挂起的 RTO 定时器。
    const to_ctrl = self.sessions.getTcpCtrl(session);
    if (to_ctrl.rtx_timer_id != 0) {
        self.timer.cancel(to_ctrl.rtx_timer_id);
        to_ctrl.rtx_timer_id = 0;
    }
    tcp_impl.cancelDelayedAckTimer(self, session);
    releaseSessionTcpBuffers(self, session);
    clearPartialRxSlot(self, conn.slot);
    self.rx.tcp_rx_flow_cache.invalidate(conn);
    if (conn.slot < self.rx.rx_rings.len) {
        if (self.rx.rx_rings[conn.slot]) |ring| drainRing(self, ring);
    }
    deliver_mod.clearConnQueue(self.getPool(), self.rx.conn_rx_queues, conn);
    self.sessions.close(session.socket_id);
}

/// 释放单向链表中的全部数据包
/// 遍历链表将所有节点归还给 pool。
pub fn releasePacketList(self: anytype, head: *?*buffer_mod.PacketBuf) void {
    while (head.*) |pkt| {
        head.* = pkt.next;
        pkt.next = null;
        self.getPool().free(pkt);
    }
}

/// 排空 Ring 中的所有数据包（释放到 pool）
/// 用于关闭连接或销毁 Engine 时清理 TX/RX Ring。
pub fn drainRing(self: anytype, ring: anytype) void {
    while (ring.pop()) |pkt| {
        self.getPool().free(pkt);
    }
}
