//! TCP 控制路径辅助：ACK/控制包构建、PAWS、状态转换。
//! 同时负责会话查找与确认入队。

const std = @import("std");
const builtin = @import("builtin");
const types = @import("../types.zig");
const buffer_mod = @import("../../mem/buffer.zig");
const pool_mod = @import("../../mem/pool.zig");
const session_table_mod = @import("../../session/table.zig");
const session_types = @import("../../session/types.zig");
const tcp_mod = @import("../../l4/tcp/tcp.zig");
const tcp_state_mod = @import("../../l4/tcp/tcp_state.zig");
const ipv4_mod = @import("../../l3/ipv4.zig");
const ipv6_mod = @import("../../l3/ipv6.zig");
const ethernet = @import("../../l2/ethernet.zig");
const event_mod = @import("../event.zig");
const deliver_mod = @import("../../session/deliver.zig");
const traits = @import("../traits.zig");
const rx_impl = @import("../rx/engine_rx.zig");
const helpers = @import("../engine_helpers.zig");
const session_api = @import("../engine_session_api.zig");
const spsc_ring_mod = @import("../../mem/spsc_ring.zig");
const tcp_rtx = @import("../../l4/tcp/tcp_rtx.zig");
const tcp_ooo = @import("../../l4/tcp/tcp_ooo.zig");
const syn_cookie_handler = @import("tcp_syn_cookie_handler.zig");
const swallowed = @import("../../utils/swallowed.zig");

const tcp_types_mod = @import("tcp_types.zig");
const EventL3Proto = event_mod.EventL3Proto;

pub inline fn notifyLoss(cc: traits.CongestionControl, reason: traits.LossReason) void {
    if (cc.on_loss_ex) |on_loss_ex| {
        on_loss_ex(cc.ctx, reason);
    } else {
        cc.on_loss(cc.ctx);
    }
}

/// 处理 TCP ACK（更新窗口和 RTT）
pub fn processTcpAck(
    session_table: *session_table_mod.SessionTable,
    session: *session_table_mod.Session,
    tcp: tcp_mod.TcpView,
    pool: *pool_mod.Pool,
    timer: *@import("../../timer/timer.zig").Timer,
    cc: @import("../traits.zig").CongestionControl,
    tx_ring: *@import("../../mem/spsc_ring.zig").SpscRing,
    stats: *event_mod.Stats,
    now_ns: u64,
    persist_interval_ns: u64,
    pcb_id: u32,
    rfc5961_enabled: bool,
    prr_enabled: bool,
    tlp_enabled: bool,
) ?u64 {
    const tcp_ctrl = session_table.getTcpCtrl(session);
    const prev_snd_una = tcp_ctrl.snd_una;
    const prev_snd_wnd = tcp_ctrl.snd_wnd;

    // RFC 5961 §5：ACK 必须落在 [SND.UNA, SND.NXT]。ack > snd_nxt 为离路伪造候选，
    // 若照常处理会把 snd_una 推到 snd_nxt 之外造成窗口/数据错乱，故整段忽略、不改任何状态。
    if (rfc5961_enabled and tcp_mod.seqGt(tcp.ack_num, tcp_ctrl.snd_nxt)) {
        return 0;
    }

    const scaled_window = if (tcp_ctrl.wscale_ok)
        @as(u32, tcp.window) << @as(u5, @intCast(tcp_ctrl.snd_wscale))
    else
        @as(u32, tcp.window);
    // RFC 5961 §4：仅当本 ACK 推进左边界，或新右边界不小于历史高水位时才更新 snd_wnd；
    // 否则忽略 SEG.WIN，防止离路 ACK 把发送窗口恶意缩小到 0 造成停滞。默认关闭时保持原覆盖语义。
    var accepted_wnd = scaled_window;
    if (rfc5961_enabled) {
        accepted_wnd = if (rfc5961MayUpdateWindow(tcp.seq_num, tcp.ack_num, prev_snd_una, prev_snd_wnd, scaled_window)) scaled_window else prev_snd_wnd;
    }
    tcp_ctrl.snd_wnd = accepted_wnd;
    if (rfc5961_enabled) {
        const eff_right = tcp.ack_num +% accepted_wnd;
        if (tcp_mod.seqGt(eff_right, tcp_ctrl.snd_hiwat)) tcp_ctrl.snd_hiwat = eff_right;
    }

    if (tcp.sack_permitted) {
        tcp_ctrl.sack_permitted = true;
    }
    if (tcp.sack_blocks_len > 0) {
        tcp_ctrl.recv_sack_blocks_len = tcp.sack_blocks_len;
        @memcpy(tcp_ctrl.recv_sack_blocks[0..tcp.sack_blocks_len], tcp.sack_blocks[0..tcp.sack_blocks_len]);
    } else {
        tcp_ctrl.recv_sack_blocks_len = 0;
    }

    if (tcp_ctrl.recv_sack_blocks_len > 0 and tcp.ack_num > prev_snd_una) {
        var write_idx: u8 = 0;
        for (tcp_ctrl.recv_sack_blocks[0..tcp_ctrl.recv_sack_blocks_len]) |block| {
            if (tcp_mod.seqGt(block.right, tcp.ack_num)) {
                tcp_ctrl.recv_sack_blocks[write_idx] = block;
                write_idx += 1;
            }
        }
        tcp_ctrl.recv_sack_blocks_len = write_idx;
    }

    if (accepted_wnd == 0 and prev_snd_wnd > 0) {
        _ = timer.schedule(now_ns + persist_interval_ns, .{ .tcp_persist = pcb_id }) catch {
            swallowed.note(.timer_schedule);
        };
    }

    const rtt_ns = tcp_rtx.ackRtx(tcp_ctrl, tcp.ack_num, pool, now_ns);
    if (rtt_ns > 0) {
        tcp_rtx.updateRto(tcp_ctrl, rtt_ns);
    }

    const conn_cc = tcp_ctrl.getCc(cc);

    // RFC 3168 §6.1.2: 发送端收到 ECE 标志时，调用拥塞控制下调速率并标记需要发送 CWR
    if (tcp_ctrl.ecn_enabled) {
        if ((tcp.flags & tcp_mod.TCP_FLAG_ECE) != 0) {
            conn_cc.onEcn(now_ns);
            tcp_ctrl.cwr_needed = true;
        }
        if ((tcp.flags & tcp_mod.TCP_FLAG_CWR) != 0) {
            tcp_ctrl.ecn_echo = false;
        }
    }

    if (tcp_rtx.maybeFastRetransmit(tcp_ctrl, tcp.ack_num, pool, now_ns)) |rtx_pkt| {
        const pre_in_recovery = if (conn_cc.algo == .newreno) @as(*@import("../../l4/tcp/cc_newreno.zig").NewReno, @ptrCast(@alignCast(conn_cc.ctx))).in_recovery else false;
        notifyLoss(conn_cc, .dup_ack);
        if (conn_cc.algo == .newreno) {
            const newreno = @as(*@import("../../l4/tcp/cc_newreno.zig").NewReno, @ptrCast(@alignCast(conn_cc.ctx)));
            newreno.recover_seq = tcp_ctrl.snd_nxt;
            // PRR (RFC 6937 §3)：仅在刚进入恢复时快照 RecoverFS = snd_nxt - snd_una，
            // 恢复期内的额外快速重传不得重置（否则比例基准失真）。
            if (prr_enabled and !pre_in_recovery) {
                const fs = tcp_ctrl.snd_nxt -% tcp_ctrl.snd_una;
                newreno.recover_fs = if (fs >= newreno.mss) fs else newreno.mss;
            }
        }

        if (!tx_ring.push(rtx_pkt)) {
            tcp_ctrl.fast_retx_sent = false;
            pool.free(rtx_pkt);
            stats.tx_dropped_queue_full += 1;
        } else {
            stats.tx_frames += 1;
            const rto = if (tcp_ctrl.rto > 0) tcp_ctrl.rto else 50 * std.time.ns_per_ms;
            // 单飞重传定时器：先取消旧 id，再挂新 id，避免同 pcb 堆积多个定时器。
            if (tcp_ctrl.rtx_timer_id != 0) timer.cancel(tcp_ctrl.rtx_timer_id);
            tcp_ctrl.rtx_timer_id = timer.schedule(now_ns + rto, .{ .tcp_retransmit = pcb_id }) catch 0;
        }
    }
    if (tcp.ack_num > prev_snd_una) {
        const delivered: u32 = tcp.ack_num -% prev_snd_una;
        var cc_handled = false;
        // BBRv2：交付富信息（in-flight / lost / sacked）驱动三类拥塞信号。仅慢路径、仅 .bbr2。
        if (conn_cc.algo == .bbr2 and conn_cc.on_ack_info != null) {
            const pipe = tcp_ctrl.scoreboard.flightSize(tcp_ctrl.snd_una, tcp_ctrl.snd_nxt);
            const info = @import("../traits.zig").AckInfo{
                .rtt_ns = rtt_ns,
                .bytes_acked = delivered,
                .now_ns = now_ns,
                .bytes_in_flight = pipe,
                .lost_pkts = tcp_ctrl.scoreboard.loss_hole_count,
                .sacked_pkts = tcp_ctrl.scoreboard.sackedCount(),
            };
            conn_cc.on_ack_info.?(conn_cc.ctx, &info);
            cc_handled = true;
        }
        if (!cc_handled and conn_cc.algo == .newreno and prr_enabled and conn_cc.on_ack_info != null) {
            const newreno = @as(*@import("../../l4/tcp/cc_newreno.zig").NewReno, @ptrCast(@alignCast(conn_cc.ctx)));
            if (newreno.in_recovery) {
                const pipe = tcp_ctrl.scoreboard.flightSize(tcp_ctrl.snd_una, tcp_ctrl.snd_nxt);
                if (tcp_mod.seqLe(newreno.recover_seq, tcp.ack_num)) {
                    // 退出恢复：cwnd = max(ssthresh, pipe) 且不塔陷（不低于 mss）。
                    newreno.in_recovery = false;
                    newreno.recover_seq = 0;
                    newreno.cwnd = @max(newreno.ssthresh, @max(pipe, newreno.mss));
                    newreno.prr_delivered = 0;
                    newreno.recover_fs = 0;
                } else {
                    const info = @import("../traits.zig").AckInfo{
                        .rtt_ns = rtt_ns,
                        .bytes_acked = delivered,
                        .now_ns = now_ns,
                        .bytes_in_flight = pipe,
                    };
                    conn_cc.on_ack_info.?(conn_cc.ctx, &info);
                }
                cc_handled = true;
            }
        }
        if (!cc_handled) {
            if (conn_cc.algo == .newreno) {
                const newreno = @as(*@import("../../l4/tcp/cc_newreno.zig").NewReno, @ptrCast(@alignCast(conn_cc.ctx)));
                if (newreno.in_recovery and tcp_mod.seqLe(newreno.recover_seq, tcp.ack_num)) {
                    newreno.in_recovery = false;
                    newreno.recover_seq = 0;
                    newreno.cwnd = newreno.ssthresh;
                }
            }
            conn_cc.on_ack(conn_cc.ctx, rtt_ns, delivered, now_ns);
        }
        // 单飞重传定时器：向 snd_una 推进的 ACK 只需把唯一 RTO 定时器移到新
        // deadline。旧实现每个 ACK 挂一个 → timer heap 堆积。取消旧 id 再挂新 id
        // 会与自然到期（pollBatch 已消费、handleRawTimerEvent 已清 rtx_timer_id）
        // 竞争，可能 active_count 下溢。因此仅在 rtx 仍非空时重挂；rtx 清空时
        // 不取消——让定时器自然到期，handleRawTimerEvent 见 rtx_list==null 会
        // 清 rtx_timer_id 且不重调度，等价于取消。
        if (tcp_ctrl.rtx_list != null) {
            if (tcp_ctrl.rtx_timer_id != 0) timer.cancel(tcp_ctrl.rtx_timer_id);
            tcp_ctrl.rtx_timer_id = timer.schedule(now_ns + tcp_ctrl.rto, .{ .tcp_retransmit = pcb_id }) catch 0;
        }
        // TLP (RFC 8375)：推进 ACK 说明尾包已达，重置探测计数并把唯一 TLP 定时器
        // 移到新 PTO（tail-loss 检测随 ACK 前移）。rtx 清空时不取消，自然到期后
        // handleRawTimerEvent(.tcp_tlp) 见 rtx_list==null 会清 id 不升级。
        if (tlp_enabled) {
            tcp_ctrl.tlp_probes_sent = 0;
            if (tcp_ctrl.rtx_list != null) {
                const rto_min_ns: u64 = 20 * std.time.ns_per_ms;
                const pto = tcp_rtx.computePtoNs(tcp_ctrl, rto_min_ns);
                if (tcp_ctrl.tlp_timer_id != 0) timer.cancel(tcp_ctrl.tlp_timer_id);
                tcp_ctrl.tlp_timer_id = timer.schedule(now_ns + pto, .{ .tcp_tlp = pcb_id }) catch 0;
            }
        }
    } else if (tcp.ack_num == prev_snd_una and tcp_ctrl.rtx_list != null) {
        // 纯重复 ACK（未推进）：若处于 PRR 恢复期，仍走 on_ack_info（delivered=0）
        // 以重算 sndcnt；否则保持旧行为。
        var dup_handled = false;
        if (conn_cc.algo == .bbr2 and conn_cc.on_ack_info != null) {
            const pipe = tcp_ctrl.scoreboard.flightSize(tcp_ctrl.snd_una, tcp_ctrl.snd_nxt);
            const info = @import("../traits.zig").AckInfo{
                .bytes_acked = 0,
                .now_ns = now_ns,
                .bytes_in_flight = pipe,
                .lost_pkts = tcp_ctrl.scoreboard.loss_hole_count,
            };
            conn_cc.on_ack_info.?(conn_cc.ctx, &info);
            dup_handled = true;
        }
        if (!dup_handled and conn_cc.algo == .newreno and prr_enabled and conn_cc.on_ack_info != null) {
            const newreno = @as(*@import("../../l4/tcp/cc_newreno.zig").NewReno, @ptrCast(@alignCast(conn_cc.ctx)));
            if (newreno.in_recovery) {
                const pipe = tcp_ctrl.scoreboard.flightSize(tcp_ctrl.snd_una, tcp_ctrl.snd_nxt);
                const info = @import("../traits.zig").AckInfo{
                    .bytes_acked = 0,
                    .now_ns = now_ns,
                    .bytes_in_flight = pipe,
                };
                conn_cc.on_ack_info.?(conn_cc.ctx, &info);
                dup_handled = true;
            }
        }
        if (!dup_handled) conn_cc.on_ack(conn_cc.ctx, 0, 0, now_ns);
    }

    session.snd_una = tcp_ctrl.snd_una;
    session.snd_nxt = tcp_ctrl.snd_nxt;
    session.snd_wnd = tcp_ctrl.snd_wnd;
    session.snd_hiwat = tcp_ctrl.snd_hiwat;
    session.last_ack = tcp_ctrl.last_ack;
    session.dup_ack_cnt = tcp_ctrl.dup_ack_cnt;

    return rtt_ns;
}

/// 插入 OOO 数据并尝试交付
pub fn insertAndDeliverOoo(
    session_table: *session_table_mod.SessionTable,
    session: *session_table_mod.Session,
    buf: *buffer_mod.PacketBuf,
    tcp: tcp_mod.TcpView,
    queue: *deliver_mod.RxQueue,
    pool: *pool_mod.Pool,
    max_ooo_bytes: u32,
    mode: @import("../config.zig").OooMode,
) u32 {
    const tcp_ctrl = session_table.getTcpCtrl(session);
    const delivered = tcp_ooo.processRxData(tcp_ctrl, buf, tcp.seq_num, queue, pool, max_ooo_bytes, mode);
    session.rcv_nxt = tcp_ctrl.rcv_nxt;
    session.fast_path_expected = tcp_ctrl.rcv_nxt;
    session.has_ooo = (tcp_ctrl.ooo_bytes > 0 or tcp_ctrl.ooo_list != null);
    return delivered;
}

/// 构造 TCP 控制包
pub fn buildTcpControlPacket(
    pool: *pool_mod.Pool,
    cfg: @import("../config.zig").Config,
    l3_proto: EventL3Proto,
    src_port: types.Port,
    dst_port: types.Port,
    src_ip: u32,
    dst_ip: u32,
    peer_mac: types.MacAddr,
    seq_num: u32,
    ack_num: u32,
    flags: u8,
    packet_headroom: u16,
) ?*buffer_mod.PacketBuf {
    return buildTcpControlPacketWithOptions(pool, cfg, l3_proto, src_port, dst_port, src_ip, dst_ip,
        peer_mac, seq_num, ack_num, flags, packet_headroom, &.{});
}

/// 构造带 TCP 选项的控制包
pub fn buildTcpControlPacketWithOptions(
    pool: *pool_mod.Pool,
    cfg: @import("../config.zig").Config,
    l3_proto: EventL3Proto,
    src_port: types.Port,
    dst_port: types.Port,
    src_ip: u32,
    dst_ip: u32,
    peer_mac: types.MacAddr,
    seq_num: u32,
    ack_num: u32,
    flags: u8,
    packet_headroom: u16,
    options: []const u8,
) ?*buffer_mod.PacketBuf {
    var ctrl = pool.alloc(pool.owner_core, 0) catch return null;
    ctrl.data_off = packet_headroom;
    ctrl.data_len = 0;

    const opt_len_padded = (options.len + 3) & ~@as(usize, 3);
    const tcp_hdr_len: u8 = @intCast(tcp_mod.TCP_HDR_MIN_SIZE + opt_len_padded);
    const data_offset_words: u8 = tcp_hdr_len / 4;

    tcp_mod.writeWithOptions(ctrl, .{
        .src_port = src_port,
        .dst_port = dst_port,
        .seq_num = seq_num,
        .ack_num = ack_num,
        .data_offset_flags = tcp_mod.buildOffsetFlags(data_offset_words, flags),
        .window = cfg.tcp.default_ctrl_window,
        .checksum = 0,
        .urgent_ptr = 0,
    }, options) catch {
        pool.free(ctrl);
        return null;
    };

    switch (l3_proto) {
        .ipv4 => {
            ipv4_mod.write(ctrl, ipv4_mod.buildHeader(src_ip, dst_ip, @intFromEnum(types.Proto.tcp), tcp_hdr_len)) catch {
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

    if (!cfg.offload.tx_tcp_checksum and l3_proto == .ipv4) {
        const frame = ctrl.buf_addr[ctrl.data_off .. ctrl.data_off + ctrl.data_len];
        const tcp_off = 14 + 20;
        std.mem.writeInt(u16, frame[tcp_off + 16 ..][0..2], 0, .big);
        const raw_csum = ~tcp_mod.checksumIpv4(src_ip, dst_ip, tcp_hdr_len, frame[tcp_off .. tcp_off + tcp_hdr_len]);
        const tcp_checksum = if (raw_csum == 0) 0xFFFF else raw_csum;
        std.mem.writeInt(u16, frame[tcp_off + 16 ..][0..2], tcp_checksum, .big);
    }

    return ctrl;
}

test "tcp_control: IPv4 FIN carries a valid software checksum" {
    var pool = try pool_mod.Pool.init(std.testing.allocator, 0);
    defer pool.deinit();
    const cfg = @import("../config.zig").Config{
        .iface = .{ .mac = .{ 2, 0, 0, 0, 0, 9 }, .ip = 0xc0000209, .netmask = 0xffffff00, .gw = null, .mtu = 1500 },
        .offload = .{ .tx_tcp_checksum = false },
    };
    const peer_ip: u32 = 0xc000020a;
    const packet = buildTcpControlPacket(&pool, cfg, .ipv4, 8080, 12345, cfg.iface.ip, peer_ip,
        .{ 2, 0, 0, 0, 0, 10 }, 1, 2, tcp_mod.TCP_FLAG_FIN | tcp_mod.TCP_FLAG_ACK, cfg.memory.packet_headroom) orelse
        return error.TestUnexpectedResult;
    defer pool.free(packet);
    const offset = packet.data_off + 14 + 20;
    const tcp = packet.buf_addr[offset..][0..tcp_mod.TCP_HDR_MIN_SIZE];
    try std.testing.expectEqual(@as(u16, 0xffff), tcp_mod.checksumIpv4(cfg.iface.ip, peer_ip, tcp_mod.TCP_HDR_MIN_SIZE, tcp));
}

/// 预构建 ACK 模板并存入 TcpSession.cold
/// 三次握手完成后调用一次，此后复用模板发送 ACK
pub fn buildAckTemplate(
    self: anytype,
    session: *session_table_mod.Session,
    l3_proto: EventL3Proto,
) void {
    // 仅支持 IPv4 快速路径
    if (l3_proto != .ipv4) return;
    const tcp_ctrl = self.sessions.getTcpCtrl(session);
    const headroom = helpers.packetHeadroom(self.cfg);

    // 借用 pool 构建一个完整 ACK 包，然后把头部字节保存到模板
    const tmp = buildTcpControlPacket(
        self.getPool(),
        self.cfg,
        l3_proto,
        session.key.local_port,
        session.key.remote_port,
        session.key.local_ip,
        session.key.remote_ip,
        tcp_ctrl.dst_mac,
        tcp_ctrl.snd_nxt,
        tcp_ctrl.rcv_nxt,
        tcp_mod.TCP_FLAG_ACK,
        headroom,
    ) orelse return;

    // 拷贝头部字节到模板（Eth 14B + IP 20B + TCP 20B = 54B）
    const frame = tmp.buf_addr[tmp.data_off .. tmp.data_off + tmp.data_len];
    if (frame.len == 54) {
        @memcpy(tcp_ctrl.ack_template[0..], frame[0..54]);
        tcp_ctrl.ack_template_valid = true;
        tcp_ctrl.ack_template_headroom = headroom;
    }
    self.pool.free(tmp);
}

/// 利用预构建模板发送 ACK，仅更新 ack_num 字段
/// 比 enqueueTcpControlPacket 节省完整头部构建开销（约 6 次内存写 + 字节序转换）
inline fn diagNoteAck(self: anytype, tcp_ctrl: anytype) void {
    if (@hasField(@TypeOf(self.*), "session_diag_enabled") and self.session_diag_enabled) {
        tcp_ctrl.dbg_last_ack_ns = self.last_now_ns;
        tcp_ctrl.dbg_acks +%= 1;
    }
}

pub fn enqueueTemplatedAck(
    self: anytype,
    session: *session_table_mod.Session,
    l3_proto: EventL3Proto,
    seq_num: u32,
    ack_num: u32,
) void {
    const tcp_ctrl = self.sessions.getTcpCtrl(session);
    diagNoteAck(self, tcp_ctrl);

    // 模板有效才走快速路径
    if (tcp_ctrl.ack_template_valid and l3_proto == .ipv4) {
        if (self.tx.tx_ring.isFull()) {
            self.stats.tx_dropped_queue_full += 1;
            return;
        }
        const pkt = self.pool.allocFast(54) catch return;
        const headroom = tcp_ctrl.ack_template_headroom;
        if (headroom >= 54) {
            pkt.data_off = headroom - 54;
            pkt.data_len = 54;
            pkt.next = null;
            pkt.seq = 0;
            pkt.tx_time_ns = 0;

            // 写入模板（54 字节批量复制，编译器会生成 SIMD store）
            const frame = pkt.buf_addr[pkt.data_off .. pkt.data_off + 54];
            @memcpy(frame, tcp_ctrl.ack_template[0..]);

            // 更新 TCP seq_num（模板偏移 14+20+4=38）和 ack_num（+40 偏移 42）
            // TCP header 布局: src_port(2) dst_port(2) seq(4) ack(4) ...
            const tcp_off = 14 + 20;
            std.mem.writeInt(u32, frame[tcp_off + 4 ..][0..4], seq_num, .big);
            std.mem.writeInt(u32, frame[tcp_off + 8 ..][0..4], ack_num, .big);
            const ack_flags: u8 = if (session.ecn_enabled and session.ecn_echo)
                (tcp_mod.TCP_FLAG_ACK | tcp_mod.TCP_FLAG_ECE)
            else
                tcp_mod.TCP_FLAG_ACK;
            frame[tcp_off + 13] = ack_flags;
            const win: u32 = if (session.wscale_ok)
                session.rcv_wnd >> @as(u5, @intCast(@min(session.rcv_wscale, 14)))
            else
                session.rcv_wnd;
            std.mem.writeInt(u16, frame[tcp_off + 14 ..][0..2], @intCast(@min(win, 65535)), .big);

            if (!self.cfg.offload.tx_tcp_checksum) {
                std.mem.writeInt(u16, frame[tcp_off + 16 ..][0..2], 0, .big);
                const src_ip = std.mem.readInt(u32, frame[14 + 12 ..][0..4], .big);
                const dst_ip = std.mem.readInt(u32, frame[14 + 16 ..][0..4], .big);
                const raw_csum = ~tcp_mod.checksumIpv4(src_ip, dst_ip, 20, frame[tcp_off..54]);
                const tcp_checksum = if (raw_csum == 0) 0xFFFF else raw_csum;
                std.mem.writeInt(u16, frame[tcp_off + 16 ..][0..2], tcp_checksum, .big);
            }

            if (!self.tx.tx_ring.push(pkt)) {
                self.pool.free(pkt);
                self.stats.tx_dropped_queue_full += 1;
            } else {
                self.stats.tx_frames += 1;
            }
            return;
        }
        self.pool.free(pkt);
    }

    if (l3_proto == .ipv6) {
        if (self.tx.tx_ring.isFull()) {
            self.stats.tx_dropped_queue_full += 1;
            return;
        }
        const pkt = self.pool.allocFast(74) catch return;
        const headroom = helpers.packetHeadroom(self.cfg);
        if (headroom >= 74) {
            pkt.data_off = headroom - 74;
            pkt.data_len = 74;
            pkt.next = null;
            pkt.seq = 0;
            pkt.tx_time_ns = 0;
            const frame = pkt.buf_addr[pkt.data_off .. pkt.data_off + 74];
            @memcpy(frame[0..6], tcp_ctrl.dst_mac[0..6]);
            @memcpy(frame[6..12], self.cfg.iface.mac[0..6]);
            std.mem.writeInt(u16, frame[12..14], ethernet.ETHER_TYPE_IPV6, .big);
            frame[14] = 0x60;
            frame[15] = 0;
            frame[16] = 0;
            frame[17] = 0;
            std.mem.writeInt(u16, frame[18..20], 20, .big);
            frame[20] = ipv6_mod.IPV6_NEXT_TCP;
            frame[21] = 64;
            const src_ip6 = self.cfg.ipv6_addr orelse [_]u8{0} ** 16;
            @memcpy(frame[22..38], src_ip6[0..]);
            @memcpy(frame[38..54], tcp_ctrl.remote_ip6[0..]);
            const tcp_off = 54;
            std.mem.writeInt(u16, frame[tcp_off .. tcp_off + 2], session.key.local_port, .big);
            std.mem.writeInt(u16, frame[tcp_off + 2 .. tcp_off + 4], session.key.remote_port, .big);
            std.mem.writeInt(u32, frame[tcp_off + 4 .. tcp_off + 8], seq_num, .big);
            std.mem.writeInt(u32, frame[tcp_off + 8 .. tcp_off + 12], ack_num, .big);
            const ack_flags: u8 = if (session.ecn_enabled and session.ecn_echo)
                (tcp_mod.TCP_FLAG_ACK | tcp_mod.TCP_FLAG_ECE)
            else
                tcp_mod.TCP_FLAG_ACK;
            std.mem.writeInt(u16, frame[tcp_off + 12 .. tcp_off + 14], tcp_mod.buildOffsetFlags(5, ack_flags), .big);
            const win: u32 = if (session.wscale_ok)
                session.rcv_wnd >> @as(u5, @intCast(@min(session.rcv_wscale, 14)))
            else
                session.rcv_wnd;
            std.mem.writeInt(u16, frame[tcp_off + 14 .. tcp_off + 16], @intCast(@min(win, 65535)), .big);
            std.mem.writeInt(u16, frame[tcp_off + 16 .. tcp_off + 18], 0, .big);
            std.mem.writeInt(u16, frame[tcp_off + 18 .. tcp_off + 20], 0, .big);
            if (!self.cfg.offload.tx_tcp_checksum) {
                const raw_csum = ~tcp_mod.checksumIpv6(src_ip6, tcp_ctrl.remote_ip6, 20, frame[tcp_off .. tcp_off + 20]);
                const tcp_checksum = if (raw_csum == 0) 0xFFFF else raw_csum;
                std.mem.writeInt(u16, frame[tcp_off + 16 .. tcp_off + 18], tcp_checksum, .big);
            }
            if (!self.tx.tx_ring.push(pkt)) {
                self.pool.free(pkt);
                self.stats.tx_dropped_queue_full += 1;
            } else {
                self.stats.tx_frames += 1;
            }
            return;
        }
        self.pool.free(pkt);
        return;
    }

    // 回退到完整构建
    const fallback_flags: u8 = if (tcp_ctrl.ecn_enabled and tcp_ctrl.ecn_echo)
        (tcp_mod.TCP_FLAG_ACK | tcp_mod.TCP_FLAG_ECE)
    else
        tcp_mod.TCP_FLAG_ACK;
    enqueueTcpControlPacket(
        self,
        l3_proto,
        session.key.local_port,
        session.key.remote_port,
        session.key.local_ip,
        session.key.remote_ip,
        tcp_ctrl.dst_mac,
        seq_num,
        ack_num -% 1,
        fallback_flags,
    );
}

/// 构造并发送携带 RFC 2018 SACK 选项的 ACK
pub fn enqueueSackAck(
    self: anytype,
    session: *session_table_mod.Session,
    l3_proto: EventL3Proto,
    seq_num: u32,
    ack_num: u32,
) void {
    const tcp_ctrl = self.sessions.getTcpCtrl(session);
    var blocks: [4]tcp_mod.SackBlock = undefined;
    const num_blocks = tcp_ooo.collectSackBlocks(tcp_ctrl, &blocks);
    if (num_blocks == 0) {
        enqueueTemplatedAck(self, session, l3_proto, seq_num, ack_num);
        return;
    }

    var opt_buf: [40]u8 = undefined;
    const opt_len = tcp_mod.buildSackOptionAligned(blocks[0..num_blocks], &opt_buf);
    diagNoteAck(self, tcp_ctrl);

    if (self.tx.tx_ring.isFull()) {
        self.stats.tx_dropped_queue_full += 1;
        return;
    }
    const sack_ack_flags: u8 = if (tcp_ctrl.ecn_enabled and tcp_ctrl.ecn_echo)
        (tcp_mod.TCP_FLAG_ACK | tcp_mod.TCP_FLAG_ECE)
    else
        tcp_mod.TCP_FLAG_ACK;
    if (buildTcpControlPacketWithOptions(
        self.getPool(),
        self.cfg,
        l3_proto,
        session.key.local_port,
        session.key.remote_port,
        session.key.local_ip,
        session.key.remote_ip,
        tcp_ctrl.dst_mac,
        seq_num,
        ack_num,
        sack_ack_flags,
        helpers.packetHeadroom(self.cfg),
        opt_buf[0..opt_len],
    )) |ctrl| {
        if (!self.tx.tx_ring.push(ctrl)) {
            self.pool.free(ctrl);
            self.stats.tx_dropped_queue_full += 1;
        } else {
            self.stats.tx_frames += 1;
        }
    }
}

/// 更新 TCP PAWS 时间戳
pub fn updatePawsTimestamp(
    session_table: *session_table_mod.SessionTable,
    session: *session_table_mod.Session,
    tcp: tcp_mod.TcpView,
    now_ns: u64,
) void {
    const tcp_ctrl = session_table.getTcpCtrl(session);
    if (tcp_ctrl.ts_enabled and tcp.tsval != null and
        tcp_mod.seqLe(tcp.seq_num, tcp_ctrl.rcv_nxt) and
        tcp_mod.seqLe(tcp_ctrl.rcv_nxt, tcp.seq_num +% tcp.payload_len))
    {
        tcp_ctrl.ts_recent = tcp.tsval.?;
        tcp_ctrl.ts_recent_update = now_ns;
    }
}

/// 取消并清零会话的延时 ACK 上限定时器（关闭/重置路径调用，避免 pcb 复用后误触发）。
pub inline fn cancelDelayedAckTimer(self: anytype, session: *session_table_mod.Session) void {
    const tcp_ctrl = self.sessions.getTcpCtrl(session);
    if (tcp_ctrl.delayed_ack_timer_id != 0) {
        self.timer.cancel(tcp_ctrl.delayed_ack_timer_id);
        tcp_ctrl.delayed_ack_timer_id = 0;
    }
}

/// 检查 PAWS 是否需要丢弃
pub fn shouldDropForPaws(
    session_table: *const session_table_mod.SessionTable,
    session: *const session_table_mod.Session,
    tcp: tcp_mod.TcpView,
    now_ns: u64,
) bool {
    const tcp_ctrl = session_table.getTcpCtrlConst(session);
    if (tcp_ctrl.ts_enabled and tcp.tsval != null) {
        const paws_expired = (now_ns -% tcp_ctrl.ts_recent_update) > 24 * std.time.ns_per_s;
        if (!paws_expired and
            tcp_mod.seqLt(tcp.tsval.?, tcp_ctrl.ts_recent) and
            (tcp.flags & tcp_mod.TCP_FLAG_RST) == 0)
        {
            return true;
        }
    }
    return false;
}

/// 推进 TCP 状态机（FIN/关闭处理）
pub fn advanceTcpStateOnFin(
    session: *session_table_mod.Session,
    tcp: tcp_mod.TcpView,
) tcp_state_mod.StateTransition {
    const input = tcp_state_mod.Input{ .flags = tcp.flags };
    const transition = tcp_state_mod.transition(session.tcp_state, input);
    session.tcp_state = transition.new_state;
    return transition;
}

/// 主动打开（Active Open）：将 TCP 状态从 CLOSED 迁移到 SYN_SENT
/// 由 connect() 调用，触发三次握手的开始
pub fn beginActiveOpen(session: *session_table_mod.Session) tcp_state_mod.StateTransition {
    const transition = tcp_state_mod.transition(session.tcp_state, .{ .active_open = true });
    session.tcp_state = transition.new_state;
    return transition;
}

/// 发起本地关闭：根据当前状态执行关闭状态迁移
/// 由 close() 调用，决定是否需要发送 FIN 等后续动作
pub fn beginLocalClose(state: session_types.TcpState) tcp_state_mod.StateTransition {
    return tcp_state_mod.transition(state, .{ .close_requested = true });
}

/// 使用 SYN Cookie 接受连接：SYN_RECEIVED → ESTABLISHED
/// 收到有效的 Cookie ACK 后调用，完成三次握手的状态迁移
pub fn acceptWithSynCookie(session: *session_table_mod.Session) tcp_state_mod.StateTransition {
    const transition = tcp_state_mod.transition(.syn_received, .{ .flags = tcp_mod.TCP_FLAG_ACK });
    session.tcp_state = transition.new_state;
    return transition;
}

/// 处理 SYN_RECEIVED 状态下的 ACK 包：SYN_RECEIVED → ESTABLISHED
/// 收到三次握手中的第三次握手 ACK 后调用
pub fn handleSynReceivedAck(session: *session_table_mod.Session, tcp: tcp_mod.TcpView) tcp_state_mod.StateTransition {
    const transition = tcp_state_mod.transition(.syn_received, .{ .flags = tcp.flags });
    session.tcp_state = transition.new_state;
    return transition;
}

/// 处理 SYN_SENT 状态下的 SYN-ACK 包：SYN_SENT → ESTABLISHED
/// 主动打开方收到对端的 SYN-ACK 后调用，完成三次握手
pub fn handleSynSentSynAck(session: *session_table_mod.Session, _: tcp_mod.TcpView) tcp_state_mod.StateTransition {
    const transition = tcp_state_mod.transition(.syn_sent, .{ .flags = tcp_mod.TCP_FLAG_SYN | tcp_mod.TCP_FLAG_ACK });
    session.tcp_state = transition.new_state;
    return transition;
}

/// 处理 FIN_WAIT_1/FIN_WAIT_2/CLOSING/LAST_ACK 状态下的 FIN/ACK 包
/// 推进被动关闭方的状态机迁移
pub fn handleFinWaitAck(session: *session_table_mod.Session, tcp: tcp_mod.TcpView) tcp_state_mod.StateTransition {
    const transition = tcp_state_mod.transition(session.tcp_state, .{ .flags = tcp.flags });
    session.tcp_state = transition.new_state;
    return transition;
}

/// 入队 TCP 控制包到 TX Ring
/// 构造并发送 TCP 控制包（如纯 ACK、RST、FIN），不包含应用层负载。
/// 使用 self: anytype 避免与 engine.zig 的循环依赖。
pub fn enqueueTcpControlPacket(
    self: anytype,
    l3_proto: EventL3Proto,
    src_port: types.Port,
    dst_port: types.Port,
    src_ip: u32,
    dst_ip: u32,
    peer_mac: types.MacAddr,
    seq_num: u32,
    ack_num: u32,
    flags: u8,
) void {
    if (self.tx.tx_ring.isFull()) {
        self.stats.tx_dropped_queue_full += 1;
        return;
    }
    if (buildTcpControlPacket(
        self.getPool(),
        self.cfg,
        l3_proto,
        src_port,
        dst_port,
        src_ip,
        dst_ip,
        peer_mac,
        seq_num,
        ack_num,
        flags,
        helpers.packetHeadroom(self.cfg),
    )) |ctrl| {
        if (!self.tx.tx_ring.push(ctrl)) {
            self.pool.free(ctrl);
            self.stats.tx_dropped_queue_full += 1;
        } else {
            self.stats.tx_frames += 1;
        }
    }
}

pub fn maybeBindTupleFromPacket(
    sessions: *session_table_mod.SessionTable,
    session: *session_table_mod.Session,
    family: session_types.AddressFamily,
    src_ip: u32,
    dst_ip: u32,
    src_port: types.Port,
) void {
    if (family != .ipv4) return;
    if (session.key.remote_port != 0 and session.key.remote_ip != 0) return;
    sessions.bindTcpConnTuple(session, dst_ip, src_ip, src_port);
}

pub fn perfNowNs(platform: traits.Platform) u64 {
    return platform.get_time_ns(platform.ctx);
}

pub inline fn probeEnabled() bool {
    return builtin.mode == .Debug;
}

pub inline fn probeNow(platform: traits.Platform, debug_mode: bool) u64 {
    return if (probeEnabled() and debug_mode) perfNowNs(platform) else 0;
}

pub inline fn probeAdd(platform: traits.Platform, debug_mode: bool, bucket: *u64, started_ns: u64) void {
    if (probeEnabled() and debug_mode) {
        bucket.* += perfNowNs(platform) - started_ns;
    }
}

/// 统一 TCP 连接查找（带性能探针）
/// 按优先级依次尝试：
/// 1. 精确四元组匹配（tuple）
/// 2. Pending 连接匹配
/// 3. 通配符连接匹配（仅本地端口）
/// IPv6 路径额外尝试 IPv6 四元组匹配。
/// 所有查找分支均记录耗时与调用次数（调试模式下）。
pub fn findTcpConnForPacketUnifiedWithProbe(
    self: anytype,
    local_ip: u32,
    local_port: types.Port,
    remote_ip: u32,
    remote_port: types.Port,
    family: session_types.AddressFamily,
    opt_hash: ?u32,
    remote_ip6: ?types.Ipv6Addr,
    debug_mode: bool,
) ?*session_table_mod.TcpSessionEntry {
    if (family == .ipv4) {
        const tuple_t0 = probeNow(self.platform, debug_mode);
        if (self.sessions.findTcpConnByTupleFamily(local_ip, local_port, remote_ip, remote_port, family, opt_hash)) |s| {
            probeAdd(self.platform, debug_mode, &self.perf_probe.tcp_session_lookup_tuple_ns, tuple_t0);
            if (probeEnabled() and debug_mode) self.perf_probe.tcp_session_lookup_tuple_calls += 1;
            return s;
        }
        probeAdd(self.platform, debug_mode, &self.perf_probe.tcp_session_lookup_tuple_ns, tuple_t0);
        if (probeEnabled() and debug_mode) self.perf_probe.tcp_session_lookup_tuple_calls += 1;

        const pending_t0 = probeNow(self.platform, debug_mode);
        if (self.sessions.findPendingTcpConnByTupleFamily(local_ip, local_port, remote_ip, remote_port, family, opt_hash)) |s| {
            probeAdd(self.platform, debug_mode, &self.perf_probe.tcp_session_lookup_pending_ns, pending_t0);
            if (probeEnabled() and debug_mode) self.perf_probe.tcp_session_lookup_pending_calls += 1;
            return s;
        }
        probeAdd(self.platform, debug_mode, &self.perf_probe.tcp_session_lookup_pending_ns, pending_t0);
        if (probeEnabled() and debug_mode) self.perf_probe.tcp_session_lookup_pending_calls += 1;

        const wildcard_t0 = probeNow(self.platform, debug_mode);
        const wildcard = self.sessions.findTcpWildcardConnByLocalPortFamily(local_port, family);
        probeAdd(self.platform, debug_mode, &self.perf_probe.tcp_session_lookup_wildcard_ns, wildcard_t0);
        if (probeEnabled() and debug_mode) self.perf_probe.tcp_session_lookup_wildcard_calls += 1;
        return wildcard;
    }

    if (remote_ip6) |ip6| {
        const ipv6_tuple_t0 = probeNow(self.platform, debug_mode);
        if (self.sessions.findTcpConnByTuple6(local_port, ip6, remote_port)) |s| {
            probeAdd(self.platform, debug_mode, &self.perf_probe.tcp_session_lookup_ipv6_tuple_ns, ipv6_tuple_t0);
            if (probeEnabled() and debug_mode) self.perf_probe.tcp_session_lookup_ipv6_tuple_calls += 1;
            return s;
        }
        if (self.sessions.findTcpConnByTuple6(local_port, [_]u8{0} ** 16, remote_port)) |s| {
            probeAdd(self.platform, debug_mode, &self.perf_probe.tcp_session_lookup_ipv6_tuple_ns, ipv6_tuple_t0);
            if (probeEnabled() and debug_mode) self.perf_probe.tcp_session_lookup_ipv6_tuple_calls += 1;
            return s;
        }
        probeAdd(self.platform, debug_mode, &self.perf_probe.tcp_session_lookup_ipv6_tuple_ns, ipv6_tuple_t0);
        if (probeEnabled() and debug_mode) self.perf_probe.tcp_session_lookup_ipv6_tuple_calls += 1;
    }

    const wildcard_t0 = probeNow(self.platform, debug_mode);
    const wildcard = self.sessions.findTcpWildcardConnByLocalPortFamily(local_port, family);
    probeAdd(self.platform, debug_mode, &self.perf_probe.tcp_session_lookup_wildcard_ns, wildcard_t0);
    if (probeEnabled() and debug_mode) self.perf_probe.tcp_session_lookup_wildcard_calls += 1;
    return wildcard;
}

pub fn queueReadableBytes(self: anytype, conn: session_types.ConnHandle) u32 {
    return deliver_mod.queueTotalBytesConn(self.rx.conn_rx_queues, conn);
}

/// RFC 5961 §4 窗口更新启发式：判定是否接受 SEG.WIN 去更新 SND.WND。
/// 满足以下任一即接受：
///   1) SEG.ACK > SND.UNA（ACK 推进左边界）；
///   2) SEG.SEQ + MAX(SND.WND, SEG.WIN) >= SND.UNA + SND.WND（右边界未倒退）。
/// 当 SEG.SEQ == SND.UNA 时条件 2 恒成立，因此正常的流控缩小（含缩到 0）仍被 honored；
/// 只有离路伪造（seq 远离、ack 不推进）才会被忽略，防止窗口被恶意缩小。
pub inline fn rfc5961MayUpdateWindow(seg_seq: u32, seg_ack: u32, snd_una: u32, old_wnd: u32, new_wnd: u32) bool {
    if (tcp_mod.seqGt(seg_ack, snd_una)) return true;
    const lhs = seg_seq +% @max(old_wnd, new_wnd);
    const rhs = snd_una +% old_wnd;
    return !tcp_mod.seqLt(lhs, rhs);
}

/// RFC 5961 challenge ACK 速率限制（每秒窗口令牌桶）。命中返回 true 并消耗一个令牌。
/// rate_per_s == 0 表示不限速。
pub fn challengeAllowed(ctrl: *session_table_mod.TcpSession, rate_per_s: u32, now_ns: u64) bool {
    if (rate_per_s == 0) return true;
    if (now_ns >= ctrl.challenge_win_start_ns + std.time.ns_per_s) {
        ctrl.challenge_win_start_ns = now_ns;
        ctrl.challenge_cnt = 0;
    }
    if (ctrl.challenge_cnt >= rate_per_s) return false;
    ctrl.challenge_cnt += 1;
    return true;
}
