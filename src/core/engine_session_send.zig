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

const sessionL3Proto = @import("engine_session_shared.zig").sessionL3Proto;
const sessionL4Proto = @import("engine_session_shared.zig").sessionL4Proto;
const sessionLocalPort = @import("engine_session_shared.zig").sessionLocalPort;
const sessionRemotePort = @import("engine_session_shared.zig").sessionRemotePort;
const sessionRemoteIpv4 = @import("engine_session_shared.zig").sessionRemoteIpv4;
const sessionRemoteIpv6 = @import("engine_session_shared.zig").sessionRemoteIpv6;
const udpSessionRemoteIpv6 = @import("engine_session_shared.zig").udpSessionRemoteIpv6;
const probeNow = @import("engine_session_shared.zig").probeNow;
const probeRecord = @import("engine_session_shared.zig").probeRecord;
const buildUdpTxTemplate = @import("engine_session_shared.zig").buildUdpTxTemplate;
const queueTxFrameWithSession = @import("engine_session_tx.zig").queueTxFrameWithSession;
const queueTxFrame = @import("engine_session_tx.zig").queueTxFrame;
const pushEvent = @import("engine_session_event.zig").pushEvent;

/// 发送缓冲区数据（TCP/UDP）
/// 将预分配的 PacketBuf 封装头部后发送。TCP 路径支持预构建模板快速路径。
/// TCP 发送后会加入重传队列并调度超时定时器。
///
/// 参数：
/// - self: Engine 实例
/// - conn: 连接句柄
/// - data_buf: 包含待发送数据的 PacketBuf（函数内会释放）
pub fn sendBuf(self: anytype, conn: ConnHandle, data_buf: *buffer_mod.PacketBuf) types.Error!void {
    self.perf_probe.engine_send_calls += 1;
    const session = self.sessions.getByConnHandle(conn) orelse return types.Error.NotFound;
    var data_released = false;
    errdefer if (!data_released) self.getPool().free(data_buf);

    const l3_proto = sessionL3Proto(session);
    const l4_proto = sessionL4Proto(session);

    const header_len: u16 = ethernet.ETH_HDR_SIZE + send_impl.ipHeaderLen(l3_proto) + send_impl.l4HeaderLen(l4_proto);
    const payload_len = data_buf.data_len;
    const frame_len = header_len + payload_len;

    var hdr_buf: *buffer_mod.PacketBuf = undefined;

    const tcp_ctrl = if (l4_proto == .tcp) self.sessions.getTcpCtrl(session) else null;
    var tcp_flags: u8 = tcp_mod.TCP_FLAG_ACK | tcp_mod.TCP_FLAG_PSH;
    var ip_ecn: types.EcnField = .not_ect;
    if (tcp_ctrl) |ctrl| {
        if (ctrl.ecn_enabled) {
            ip_ecn = .ect_0;
            if (ctrl.ecn_echo) {
                tcp_flags |= tcp_mod.TCP_FLAG_ECE;
            }
            if (ctrl.cwr_needed) {
                tcp_flags |= tcp_mod.TCP_FLAG_CWR;
                ctrl.cwr_needed = false;
            }
        }
    }

    const meta = TxFrameMeta{
        .frame_len = frame_len,
        .payload_len = payload_len,
        .l3_proto = l3_proto,
        .l4_proto = l4_proto,
        .src_port = sessionLocalPort(session),
        .dst_port = sessionRemotePort(session),
        .dst_ip = sessionRemoteIpv4(session),
        .dst_ip6 = sessionRemoteIpv6(self, session),
        .tcp_flags = tcp_flags,
        .tcp_seq_num = self.sessions.getTcpCtrl(session).snd_nxt,
        .tcp_ack_num = self.sessions.getTcpCtrl(session).rcv_nxt,
        .ip_ecn = ip_ecn,
        .tx_ol_flags = data_buf.ol_flags,
        .dst_mac = if (l4_proto == .tcp) self.sessions.getTcpCtrl(session).dst_mac else null,
    };

    if (l4_proto == .tcp and tcp_ctrl.?.ack_template_valid and l3_proto == .ipv4) {
        // FAST PATH: 使用预构建模板
        if (data_buf.data_off >= header_len) {
            hdr_buf = data_buf;
            hdr_buf.data_off -= header_len;
        } else {
            hdr_buf = try self.getPool().allocFast(frame_len);
            @memcpy(hdr_buf.buf_addr[header_len .. header_len + payload_len], data_buf.buf_addr[data_buf.data_off .. data_buf.data_off + payload_len]);
            self.getPool().free(data_buf);
            data_released = true;
        }

        const frame = hdr_buf.buf_addr[hdr_buf.data_off .. hdr_buf.data_off + frame_len];
        @memcpy(frame[0..54], tcp_ctrl.?.ack_template[0..]);

        // 更新 IP Total Len (Offset 16)
        std.mem.writeInt(u16, frame[16..18], @as(u16, @intCast(frame_len - 14)), .big);
        std.mem.writeInt(u32, frame[38..42], meta.tcp_seq_num, .big);
        std.mem.writeInt(u32, frame[42..46], meta.tcp_ack_num, .big);
        frame[47] = meta.tcp_flags;
        if (meta.ip_ecn != .not_ect) {
            frame[15] = (frame[15] & 0xFC) | @intFromEnum(meta.ip_ecn);
        }

        if (!self.cfg.offload.tx_tcp_checksum) {
            const tcp_off = 14 + 20;
            std.mem.writeInt(u16, frame[tcp_off + 16 ..][0..2], 0, .big);
            const src_ip = std.mem.readInt(u32, frame[14 + 12 ..][0..4], .big);
            const dst_ip = std.mem.readInt(u32, frame[14 + 16 ..][0..4], .big);
            const tcp_len: u16 = @intCast(frame_len - tcp_off);
            const raw_csum = ~tcp_mod.checksumIpv4(src_ip, dst_ip, tcp_len, frame[tcp_off..frame_len]);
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

        hdr_buf.data_len = @intCast(frame_len);
    } else {
        // SLOW PATH: 使用常规序列化
        if (data_buf.data_off >= header_len) {
            hdr_buf = data_buf;
            hdr_buf.data_off -= header_len;
            const written = try tx_impl.serializeTx(hdr_buf.buf_addr[hdr_buf.data_off .. hdr_buf.data_off + hdr_buf.buf_len - hdr_buf.data_off], meta, null, self.cfg, &self.arp_cache);
            hdr_buf.data_len = @intCast(written);
        } else {
            hdr_buf = self.getPool().allocFast(frame_len) catch {
                self.stats.pool_alloc_failures += 1;
                return types.Error.NoMem;
            };
            errdefer self.getPool().free(hdr_buf);

            const written = try tx_impl.serializeTx(hdr_buf.buf_addr[0..hdr_buf.buf_len], meta, data_buf.buf_addr[data_buf.data_off .. data_buf.data_off + data_buf.data_len], self.cfg, &self.arp_cache);
            hdr_buf.data_off = 0;
            hdr_buf.data_len = @intCast(written);
            self.getPool().free(data_buf);
            data_released = true;
        }
    }

    hdr_buf.next = null;

    if (!self.tx.tx_ring.push(hdr_buf)) {
        self.stats.tx_dropped_queue_full += 1;
        self.stats.stage_tx_ring_push_fail += 1;
        self.getPool().free(hdr_buf);
        return types.Error.NoMem;
    }

    self.stats.tx_frames += 1;
    self.stats.stage_tx_ring_push_ok += 1;
    if (l4_proto == .tcp and payload_len > 0) {
        const ctrl = tcp_ctrl.?;
        const is_first = ctrl.rtx_list == null;
        buffer_mod.setTcpPayloadLenFlag(hdr_buf, payload_len);
        tcp_rtx.enqueueRtx(ctrl, hdr_buf, ctrl.snd_nxt, self.getPool(), self.last_now_ns);
        ctrl.snd_nxt +%= payload_len;
        ctrl.unacked_pkts = 0;
        session.snd_nxt = ctrl.snd_nxt;
        session.unacked_pkts = 0;

        if (is_first) {
            const rto = if (ctrl.rto > 0) ctrl.rto else @as(u64, self.cfg.timers.tcp_init_rto_ms) * 1_000_000;
            // 单飞重传定时器：避免同 pcb 重复挂载导致 timer heap 堆积。
            if (ctrl.rtx_timer_id != 0) self.timer.cancel(ctrl.rtx_timer_id);
            ctrl.rtx_timer_id = self.timer.schedule(self.last_now_ns + rto, .{ .tcp_retransmit = session.pcb_id }) catch 0;
        } else {
            // rtx_list 非空时保持已挂的 RTO 定时器不动（单飞），不再新增。
        }
    }
}

/// 发送数据（TCP/UDP 用户数据字节流）
/// 将用户数据字节流封装为帧并入队 TX Ring。
/// TCP 路径会检查发送窗口和拥塞控制窗口，支持自动分片。

/// UDP 路径直接封装并发送。
///
/// 参数：
/// - self: Engine 实例
/// - conn: 连接句柄
/// - data: 待发送的字节数据
///
/// 返回：实际发送的字节数
pub fn send(self: anytype, conn: ConnHandle, data: []const u8) types.Error!usize {
    self.perf_probe.engine_send_calls += 1;
    if (data.len == 0) return types.Error.Invalid;
    if (data.len > std.math.maxInt(u16)) return types.Error.Invalid;

    const t0 = probeNow(self);
    if (self.sessions.getByConnHandle(conn)) |session| {
        const tcp_ctrl = self.sessions.getTcpCtrl(session);
        probeRecord(self, &self.stats.send_session_lookup_ns, probeNow(self) - t0);

        const t1 = probeNow(self);
        var chunk_size = @min(data.len, tcp_ctrl.snd_wnd);
        // ZL-04: 单段不超过协商后的 MSS（本端/对端取小）
        if (tcp_ctrl.snd_mss > 0) chunk_size = @min(chunk_size, tcp_ctrl.snd_mss);

        const inflight = tcp_ctrl.snd_nxt -% tcp_ctrl.snd_una;
        const conn_cc = tcp_ctrl.getCc(self.cc);
        const cwnd_val = conn_cc.cwnd(conn_cc.ctx);
        const allowed = if (cwnd_val > inflight) cwnd_val - inflight else 0;

        chunk_size = @min(chunk_size, allowed);

        if (chunk_size == 0) {
            self.stats.stage_send_wouldblock += 1;
            return types.Error.WouldBlock;
        }
        if (!conn_cc.canSend(self.last_now_ns)) {
            self.stats.stage_send_wouldblock += 1;
            return types.Error.WouldBlock;
        }
        probeRecord(self, &self.stats.send_cwnd_ns, probeNow(self) - t1);

        const payload_len: u16 = @intCast(chunk_size);
        const l3_proto = sessionL3Proto(session);
        const frame_len = send_impl.frameLen(l3_proto, .tcp, payload_len);

        // P0-TASK7 2026-09-09: 用户态 TSO（软件 GSO 分段）。
        // offload_tx_tso 开启且逻辑发送超过 MSS 时，将 payload 切分为 MSS 帧
        // 批量入队（一次 send 调用 = N 个 TX ring 描述符）。单帧仍保持
        // ≤ MSS ≤ inline cap，后端逐帧投递；语义等价 TCP 分段，且首次
        // 破除了 exceedsInlineCap=1500 对 >1 MSS 逻辑发送的硬拒绝。
        // AF_XDP xdp_desc 无 gso_size/option 元数据通道（ixgbe 无 XDP TX TSO），
        // 故硬件直通路径不可用，软件分段是本数据平面的唯一 TSO 形态。
        // ZL-04: 软件分段同样受协商 MSS 约束
        const seg_cap: u16 = if (tcp_ctrl.snd_mss > 0)
            @min(helpers.tsoSegmentPayload(self.cfg), tcp_ctrl.snd_mss)
        else
            helpers.tsoSegmentPayload(self.cfg);
        if (self.cfg.offload.tx_tso and payload_len > seg_cap) {
            var sent: usize = 0;
            var base_seq = tcp_ctrl.snd_nxt;
            while (sent < chunk_size) : (sent += seg_cap) {
                const seg_len = @min(@as(usize, seg_cap), chunk_size - sent);
                const seg_payload: u16 = @intCast(seg_len);
                const seg_frame_len = send_impl.frameLen(l3_proto, .tcp, seg_payload);
                const is_last = sent + seg_len >= chunk_size;
                const t_flags: u8 = if (is_last)
                    tcp_mod.TCP_FLAG_ACK | tcp_mod.TCP_FLAG_PSH
                else
                    tcp_mod.TCP_FLAG_ACK;
                queueTxFrameWithSession(self, .{
                    .frame_len = seg_frame_len,
                    .payload_len = seg_payload,
                    .tx_ol_flags = buffer_mod.OL_TX_TSO,
                    .l3_proto = l3_proto,
                    .l4_proto = .tcp,
                    .src_port = sessionLocalPort(session),
                    .dst_port = sessionRemotePort(session),
                    .dst_ip = sessionRemoteIpv4(session),
                    .dst_ip6 = sessionRemoteIpv6(self, session),
                    .tcp_flags = t_flags,
                    .tcp_seq_num = base_seq,
                    .tcp_ack_num = tcp_ctrl.rcv_nxt,
                    .dst_mac = tcp_ctrl.dst_mac,
                }, conn, session, data[sent .. sent + seg_len]) catch |err| {
                    if (sent == 0) return err;
                    // Earlier frames have already advanced snd_nxt. Return
                    // their committed prefix so only the suffix is retried.
                    self.stats.tcp_tso_sends += 1;
                    self.stats.tcp_tso_segments += @intCast((sent + seg_cap - 1) / seg_cap);
                    conn_cc.onPacketSent(@intCast(sent), self.last_now_ns);
                    return sent;
                };
                base_seq +%= seg_payload;
            }
            self.stats.tcp_tso_sends += 1;
            self.stats.tcp_tso_segments += @intCast((chunk_size + seg_cap - 1) / seg_cap);
            conn_cc.onPacketSent(@intCast(chunk_size), self.last_now_ns);
            return chunk_size;
        }

        if (send_impl.exceedsInlineCap(self.cfg, payload_len)) return types.Error.NoMem;

        const t2 = probeNow(self);
        try queueTxFrameWithSession(self, .{
            .frame_len = frame_len,
            .payload_len = payload_len,
            .l3_proto = l3_proto,
            .l4_proto = .tcp,
            .src_port = sessionLocalPort(session),
            .dst_port = sessionRemotePort(session),
            .dst_ip = sessionRemoteIpv4(session),
            .dst_ip6 = sessionRemoteIpv6(self, session),
            .tcp_flags = tcp_mod.TCP_FLAG_ACK | tcp_mod.TCP_FLAG_PSH,
            .tcp_seq_num = tcp_ctrl.snd_nxt,
            .tcp_ack_num = tcp_ctrl.rcv_nxt,
            .tx_ol_flags = 0,
            .dst_mac = tcp_ctrl.dst_mac,
        }, conn, session, data[0..chunk_size]);
        const t_queue_end = probeNow(self);
        if (self.cfg.debug_mode) {
            _ = self.stats.send_queue_tx_ns.fetchAdd(t_queue_end - t2, .monotonic);
            const qt_dur = t_queue_end - t2;
            if (qt_dur < 10_000) {
                _ = self.stats.send_qt_fast.fetchAdd(1, .monotonic);
            } else if (qt_dur < 100_000) {
                _ = self.stats.send_qt_med.fetchAdd(1, .monotonic);
            } else {
                _ = self.stats.send_qt_slow.fetchAdd(1, .monotonic);
            }
            if (t_queue_end - t2 > 200_000) {
                std.log.warn("ENGINE_SEND_SLOW: conn_slot={d} gen={d} len={d} cwnd={d} inflight={d} snd_wnd={d} | queue_tx={d}us", .{
                    conn.slot,
                    conn.generation,
                    data.len,
                    cwnd_val,
                    inflight,
                    tcp_ctrl.snd_wnd,
                    (t_queue_end - t2) / 1000,
                });
            }
        }
        conn_cc.onPacketSent(@intCast(chunk_size), self.last_now_ns);
        return chunk_size;
    } else if (self.sessions.getByUdpConnHandle(conn)) |session| {
        const payload_len: u16 = @intCast(data.len);
        const l3_proto: EventL3Proto = switch (session.addr_family) {
            .ipv4 => .ipv4,
            .ipv6 => .ipv6,
        };
        const l4_proto = EventL4Proto.udp;

        const frame_len: u16 = send_impl.frameLen(l3_proto, l4_proto, payload_len);
        if (send_impl.exceedsInlineCap(self.cfg, payload_len)) return types.Error.NoMem;

        try queueTxFrame(self, .{
            .frame_len = frame_len,
            .payload_len = payload_len,
            .l3_proto = l3_proto,
            .l4_proto = l4_proto,
            .src_port = sessionLocalPort(session),
            .dst_port = sessionRemotePort(session),
            .dst_ip = sessionRemoteIpv4(session),
            .dst_ip6 = udpSessionRemoteIpv6(self, session),
        }, conn, data[0..payload_len]);
        return data.len;
    }

    return types.Error.NotFound;
}

/// P0-TASK15: build a TCP/UDP frame directly into a caller-provided external
/// buffer (a shared UMEM lend chunk), advancing protocol state without pushing
/// to the local TX ring. The caller submits the external buffer to the
/// physical QueueOwner for zero-copy DMA (`is_inside` fast path).
///
/// Retransmission safety: TCP frames are mirrored into a pool-backed packet
/// that is enqueued into the session rtx list. The external chunk is returned
/// to the lend pool once the TX completes, so rtx must reference an owned
/// copy. Only single-frame (non-TSO) sends are supported; larger payloads
/// return NoMem so the caller can fall back to the regular copy path.
///
/// Returns the total frame length (>= payload + headers) on success.
pub fn sendExternal(self: anytype, conn: ConnHandle, out_buf: []u8, payload: []const u8) types.Error!usize {
    self.perf_probe.engine_send_calls += 1;
    if (payload.len == 0) return types.Error.Invalid;
    if (payload.len > std.math.maxInt(u16)) return types.Error.Invalid;

    if (self.sessions.getByConnHandle(conn)) |session| {
        const tcp_ctrl = self.sessions.getTcpCtrl(session);
        var chunk_size = @min(payload.len, tcp_ctrl.snd_wnd);
        // ZL-04: 单段不超过协商后的 MSS（本端/对端取小）
        if (tcp_ctrl.snd_mss > 0) chunk_size = @min(chunk_size, tcp_ctrl.snd_mss);
        const inflight = tcp_ctrl.snd_nxt -% tcp_ctrl.snd_una;
        const conn_cc = tcp_ctrl.getCc(self.cc);
        const cwnd_val = conn_cc.cwnd(conn_cc.ctx);
        const allowed = if (cwnd_val > inflight) cwnd_val - inflight else 0;
        chunk_size = @min(chunk_size, allowed);
        if (chunk_size == 0) {
            self.stats.stage_send_wouldblock += 1;
            return types.Error.WouldBlock;
        }
        // A lent descriptor owns one chunk. Returning a shorter frame as
        // success would discard its unsent suffix when the chunk is returned.
        // Let the caller use the ordinary copy path for split sends instead.
        if (chunk_size < payload.len) return types.Error.NotSupported;
        if (!conn_cc.canSend(self.last_now_ns)) {
            self.stats.stage_send_wouldblock += 1;
            return types.Error.WouldBlock;
        }

        const payload_len: u16 = @intCast(chunk_size);
        const l3_proto = sessionL3Proto(session);
        // TSO needs frame segmentation; the external lend path only supports
        // one contiguous frame, so fall back to the copy path.
        // ZL-04: 外部缓冲路径同样受协商 MSS 约束
        const ext_seg_cap: u16 = if (tcp_ctrl.snd_mss > 0)
            @min(helpers.tsoSegmentPayload(self.cfg), tcp_ctrl.snd_mss)
        else
            helpers.tsoSegmentPayload(self.cfg);
        if (self.cfg.offload.tx_tso and payload_len > ext_seg_cap)
            return types.Error.NoMem;
        if (send_impl.exceedsInlineCap(self.cfg, payload_len)) return types.Error.NoMem;

        const frame_len = send_impl.frameLen(l3_proto, .tcp, payload_len);
        if (out_buf.len < frame_len) return types.Error.NoMem;

        const meta = TxFrameMeta{
            .frame_len = frame_len,
            .payload_len = payload_len,
            .tx_ol_flags = 0,
            .l3_proto = l3_proto,
            .l4_proto = .tcp,
            .src_port = sessionLocalPort(session),
            .dst_port = sessionRemotePort(session),
            .dst_ip = sessionRemoteIpv4(session),
            .dst_ip6 = sessionRemoteIpv6(self, session),
            .tcp_flags = tcp_mod.TCP_FLAG_ACK | tcp_mod.TCP_FLAG_PSH,
            .tcp_seq_num = tcp_ctrl.snd_nxt,
            .tcp_ack_num = tcp_ctrl.rcv_nxt,
            .dst_mac = tcp_ctrl.dst_mac,
        };
        // Reserve the pool mirror for retransmission before building the
        // external frame. TCP state must not advance without it: on completion
        // the chunk is returned to the lend pool and may be overwritten.
        const mirror = self.allocPacket(frame_len) catch {
            self.stats.pool_alloc_failures += 1;
            return types.Error.NoMem;
        };
        var mirror_owned = true;
        errdefer if (mirror_owned) self.getPool().free(mirror);
        // Allocation must precede serialization: the source can overlap this
        // output chunk, so a later allocation failure cannot safely retry it.
        _ = try tx_impl.serializeTx(out_buf[0..frame_len], meta, payload[0..payload_len], self.cfg, &self.arp_cache);
        mirror.data_off = 0;
        mirror.data_len = frame_len;
        mirror.l2_len = 14;
        mirror.l3_len = if (l3_proto == .ipv4) @as(u8, 20) else @as(u8, 40);
        mirror.l4_len = @intCast(if (meta.l4_proto == .tcp) @as(u8, 20) else @as(u8, 8));
        mirror.ol_flags = 0;
        mirror.seq = meta.tcp_seq_num;
        @memcpy(mirror.buf_addr[0..frame_len], out_buf[0..frame_len]);
        buffer_mod.setTcpPayloadLenFlag(mirror, payload_len);

        const is_first = tcp_ctrl.rtx_list == null;
        tcp_rtx.enqueueRtx(tcp_ctrl, mirror, meta.tcp_seq_num, self.getPool(), self.last_now_ns);
        // enqueueRtx retains its own reference. The external frame does not
        // enter the normal TX ring, so no completion will release the
        // allocator's original reference on our behalf.
        mirror_owned = false;
        self.getPool().free(mirror);
        tcp_ctrl.snd_nxt +%= payload_len;
        tcp_ctrl.unacked_pkts = 0;
        session.snd_nxt = tcp_ctrl.snd_nxt;
        session.unacked_pkts = 0;
        if (is_first) {
            const rto = if (tcp_ctrl.rto > 0) tcp_ctrl.rto else @as(u64, self.cfg.timers.tcp_init_rto_ms) * 1_000_000;
            if (tcp_ctrl.rtx_timer_id != 0) self.timer.cancel(tcp_ctrl.rtx_timer_id);
            tcp_ctrl.rtx_timer_id = self.timer.schedule(self.last_now_ns + rto, .{ .tcp_retransmit = session.pcb_id }) catch 0;
        }

        self.stats.tx_frames += 1;
        self.tx.pending_tx = meta;
        pushEvent(self, .{
            .typ = .send_ready,
            .conn = conn,
            .l3_proto = meta.l3_proto,
            .l4_proto = meta.l4_proto,
            .writable_bytes = payload_len,
        }) catch {
            // The external frame and RTX mirror are already committed. The
            // event queue accounts the drop; retrying would duplicate data.
            swallowed.note(.event_push);
        };
        conn_cc.onPacketSent(@intCast(chunk_size), self.last_now_ns);
        return frame_len;
    } else if (self.sessions.getByUdpConnHandle(conn)) |session| {
        const payload_len: u16 = @intCast(payload.len);
        if (send_impl.exceedsInlineCap(self.cfg, payload_len)) return types.Error.NoMem;
        const l3_proto: EventL3Proto = switch (session.addr_family) {
            .ipv4 => .ipv4,
            .ipv6 => .ipv6,
        };
        const frame_len = send_impl.frameLen(l3_proto, .udp, payload_len);
        if (out_buf.len < frame_len) return types.Error.NoMem;
        const meta = TxFrameMeta{
            .frame_len = frame_len,
            .payload_len = payload_len,
            .tx_ol_flags = 0,
            .l3_proto = l3_proto,
            .l4_proto = .udp,
            .src_port = sessionLocalPort(session),
            .dst_port = sessionRemotePort(session),
            .dst_ip = sessionRemoteIpv4(session),
            .dst_ip6 = udpSessionRemoteIpv6(self, session),
        };
        _ = try tx_impl.serializeTx(out_buf[0..frame_len], meta, payload[0..payload_len], self.cfg, &self.arp_cache);
        self.stats.tx_frames += 1;
        self.tx.pending_tx = meta;
        return frame_len;
    }
    return types.Error.NotFound;
}

/// Select the IPv4 neighbor for UDP. A matching explicit route wins when
/// at least as specific as the configured connected network.
pub fn udpNextHop(self: anytype, dst_ip: types.Ipv4Addr) types.Error!types.Ipv4Addr {
    const mask = self.cfg.iface.netmask;
    const inverse = ~mask;
    if (inverse & (inverse +% 1) != 0) return types.Error.Invalid;
    const connected = mask != 0 and (dst_ip & mask) == (self.cfg.iface.ip & mask);
    if (self.routes.lookup(dst_ip)) |route| {
        if (!connected or route.mask_len >= @popCount(mask)) {
            return if (route.gateway != 0) route.gateway else dst_ip;
        }
    }
    if (connected) return dst_ip;
    if (self.cfg.iface.gw) |gateway| {
        if (gateway != 0) return gateway;
    }
    // Preserve the historic direct lookup for configurations without a
    // gateway or routing entry (including the default zero netmask).
    return dst_ip;
}

/// 发送 UDP 数据报（指定目标 IP 和端口）
/// 用于 UDP 套接字向指定目标发送数据，支持 MAC 地址缓存和 TX 模板加速。
pub fn sendTo(self: anytype, conn: ConnHandle, dst_ip: types.Ipv4Addr, dst_port: types.Port, data: []const u8) types.Error!usize {
    const session = self.sessions.getByUdpConnHandle(conn) orelse {
        return types.Error.NotFound;
    };
    if (session.key.proto != .udp) return types.Error.NotSupported;
    if (data.len == 0) return types.Error.Invalid;
    if (data.len > std.math.maxInt(u16)) return types.Error.Invalid;

    const payload_len: u16 = @intCast(data.len);
    const l3_proto: EventL3Proto = switch (session.addr_family) {
        .ipv4 => .ipv4,
        .ipv6 => .ipv6,
    };

    if (send_impl.exceedsInlineCap(self.cfg, payload_len)) return types.Error.NoMem;

    const udp_ctrl = self.sessions.getUdpCtrl(session);
    const next_hop = try udpNextHop(self, dst_ip);
    const entry = self.arp_cache.getNoLru(next_hop) orelse {
        udp_ctrl.tx_template_valid = false;
        return types.Error.ArpIncomplete;
    };
    if (entry.state != .reachable or self.last_now_ns >= entry.expires_at_ns) {
        udp_ctrl.tx_template_valid = false;
        return types.Error.ArpIncomplete;
    }
    const dst_mac = entry.mac;
    const template_matches = udp_ctrl.tx_template_valid and udp_ctrl.remote_ip == dst_ip and
        udp_ctrl.remote_port == dst_port and std.mem.eql(u8, udp_ctrl.tx_template[0..6], &dst_mac);
    if (!template_matches) {
        udp_ctrl.tx_template_valid = false;
        udp_ctrl.remote_ip = dst_ip;
        udp_ctrl.remote_port = dst_port;
        udp_ctrl.dst_mac = dst_mac;
        if (session.addr_family == .ipv4) {
            buildUdpTxTemplate(udp_ctrl, session, dst_ip, dst_port, dst_mac, self.cfg);
        }
    }

    try queueTxFrame(self, .{
        .frame_len = send_impl.frameLen(l3_proto, .udp, payload_len),
        .payload_len = payload_len,
        .l3_proto = l3_proto,
        .l4_proto = .udp,
        .src_port = sessionLocalPort(session),
        .dst_port = dst_port,
        .dst_ip = dst_ip,
        .dst_ip6 = null,
        .dst_mac = dst_mac,
    }, conn, data[0..payload_len]);

    return data.len;
}

/// 发送 UDP 数据报（IPv6，指定目标 IPv6 地址和端口）
pub fn sendTo6(self: anytype, conn: ConnHandle, dst_ip: types.Ipv6Addr, dst_port: types.Port, data: []const u8) types.Error!usize {
    const session = self.sessions.getByUdpConnHandle(conn) orelse return types.Error.NotFound;
    if (session.key.proto != .udp) return types.Error.NotSupported;
    if (session.addr_family != .ipv6) return types.Error.NotSupported;
    if (data.len == 0) return types.Error.Invalid;
    if (data.len > std.math.maxInt(u16)) return types.Error.Invalid;

    const payload_len: u16 = @intCast(data.len);

    if (send_impl.exceedsInlineCap(self.cfg, payload_len)) return types.Error.NoMem;

    try queueTxFrame(self, send_impl.buildUdpMeta(
        .ipv6,
        session.key.local_port,
        dst_port,
        null,
        dst_ip,
        payload_len,
    ), null, data[0..payload_len]);

    return data.len;
}

/// 从连接接收队列读取一个数据包
/// 从指定连接的 RX 交付队列中取出一个数据包。
/// 如果队列为空，返回 WouldBlock。
pub fn recvPacket(self: anytype, conn: ConnHandle) types.Error!*buffer_mod.PacketBuf {
    const is_valid = (self.sessions.getByConnHandle(conn) != null) or (self.sessions.getByUdpConnHandle(conn) != null);
    if (!is_valid) return types.Error.NotFound;

    const session_opt = self.sessions.getByConnHandle(conn);
    const port = if (session_opt) |s| s.key.remote_port else 0;
    if (port == 20003 or port == 20006) {
        std.log.warn("[PORT_TRACK] recvPacket port={} qlen={}", .{
            port, deliver_mod.queueLenConn(self.rx.conn_rx_queues, conn),
        });
    }

    const entry = deliver_mod.recvFromConn(self.rx.conn_rx_queues, conn) orelse return types.Error.WouldBlock;
    return entry.pkt;
}

/// 批量接收数据包
/// 从连接接收队列中批量读取多个数据包，提高接收效率。
/// 返回实际读取的数据包数量，若无数据返回 WouldBlock。
pub fn recvBatch(self: anytype, conn: ConnHandle, out: []?*buffer_mod.PacketBuf) types.Error!usize {
    const is_valid = (self.sessions.getByConnHandle(conn) != null) or (self.sessions.getByUdpConnHandle(conn) != null);
    if (!is_valid) return types.Error.NotFound;
    var count: usize = 0;

    // 从稳定的连接接收队列取应用可消费数据
    while (count < out.len) {
        const entry = deliver_mod.recvFromConn(self.rx.conn_rx_queues, conn) orelse break;
        out[count] = entry.pkt;
        count += 1;
    }

    if (count == 0) return types.Error.WouldBlock;
    return count;
}

/// 释放已接收的数据包缓冲区
/// 将 recvPacket/recvBatch 返回的数据包归还给内存池。
pub fn releaseRxPacket(self: anytype, pkt: *buffer_mod.PacketBuf) void {
    self.getPool().free(pkt);
}
