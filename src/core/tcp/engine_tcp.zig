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
const rx_impl = @import("../rx/engine_rx.zig");
const helpers = @import("../engine_helpers.zig");
const session_api = @import("../engine_session_api.zig");
const spsc_ring_mod = @import("../../mem/spsc_ring.zig");
const tcp_rtx = @import("../../l4/tcp/tcp_rtx.zig");
const tcp_ooo = @import("../../l4/tcp/tcp_ooo.zig");
const deliver_mod = @import("../../session/deliver.zig");
const traits = @import("../traits.zig");
const tcp_types_mod = @import("tcp_types.zig");
const syn_cookie_handler = @import("tcp_syn_cookie_handler.zig");
const swallowed = @import("../../utils/swallowed.zig");

pub const EventL3Proto = event_mod.EventL3Proto;
pub const EventL4Proto = event_mod.EventL4Proto;
pub const EventType = event_mod.EventType;

// 共享类型从 tcp_types.zig 委托
pub const TcpCtx = tcp_types_mod.TcpCtx;
pub const TcpFastPathResult = tcp_types_mod.TcpFastPathResult;

// SYN_COOKIE_DIAG 采样计数器已移除——日志已降级为 debug 级且有 Debug 守卫

/// Emit a TCP event without turning a post-ownership notification failure
/// into a PacketBuf error. TCP delivery resolves buffer ownership before
/// events are emitted, so a full event queue must not reclaim the buffer.
fn pushEventBestEffort(self: anytype, ev: event_mod.Event) void {
    session_api.pushEvent(self, ev) catch |err| {
        std.log.debug("handleTcpRx: pushEvent failed after PacketBuf ownership settled, err={s}", .{@errorName(err)});
    };
}

// Fast Path Mask bit definitions
// When session.fast_path_mask == FP_MASK_STABLE (or FP_MASK_STABLE_SACK), hot-path is eligible.
// FP_MASK_STABLE      — no SACK, no timestamps, no rtx queue (baseline connections)
// FP_MASK_STABLE_SACK — SACK negotiated, but no timestamps, no rtx queue
// Both masks admit the same hot-path logic; only the SACK-ACK response differs.
pub const FP_BIT_ESTABLISHED: u32 = 1 << 0;
pub const FP_BIT_NO_TS: u32 = 1 << 1;
pub const FP_BIT_NO_SACK: u32 = 1 << 2;
pub const FP_BIT_NO_RTX: u32 = 1 << 3;
/// Classic (no-SACK, no-TS) fast path — all 4 bits set.
pub const FP_MASK_STABLE: u32 = FP_BIT_ESTABLISHED | FP_BIT_NO_TS | FP_BIT_NO_SACK | FP_BIT_NO_RTX;
/// SACK-capable (no-TS) fast path — FP_BIT_NO_SACK absent.
/// Modern OS stacks always negotiate SACK; without this mask they would ALWAYS
/// fall through to the slow path, causing ~18x throughput regression.
pub const FP_MASK_STABLE_SACK: u32 = FP_BIT_ESTABLISHED | FP_BIT_NO_TS | FP_BIT_NO_RTX;

/// Return true when the session mask qualifies for the no-timestamp hot path
/// (either classic or SACK-capable variant).
inline fn isFpMaskStableNoTs(mask: u32) bool {
    // FP_MASK_STABLE (0b1111) and FP_MASK_STABLE_SACK (0b1011) both have
    // ESTABLISHED + NO_TS + NO_RTX set; they differ only in NO_SACK.
    // Checking the three common bits is equivalent to accepting both masks.
    const COMMON: u32 = FP_BIT_ESTABLISHED | FP_BIT_NO_TS | FP_BIT_NO_RTX;
    return (mask & COMMON) == COMMON;
}

inline fn pendingAcceptLimit(cfg_limit: u32) u16 {
    return @intCast(@min(cfg_limit, std.math.maxInt(u16)));
}

/// Called after any state change that could affect the fast path.
/// Cost: 4 compares + 4 bitops — far cheaper than 10+ serial checks per packet.
///
/// Header prediction (P0-TASK6 2026-09-09): fast_path_expected mirrors the
/// authoritative rcv_nxt in the HOT session entry. The data hot path compares
/// packet seq against this field FIRST (no cold TcpSession load to reject a
/// retransmit/ooo segment); only after it matches do we pay the cold-line
/// reads for window/ooo validation. Every rcv_nxt advance in a hot path must
/// bump fast_path_expected too, otherwise a stale prediction would silently
/// reject valid in-order segments.
pub inline fn updateFastPathMask(session: *session_table_mod.TcpSessionEntry, tcp_ctrl: *const session_table_mod.TcpSession) void {
    var mask: u32 = 0;
    if (session.tcp_state == .established) mask |= FP_BIT_ESTABLISHED;
    if (!tcp_ctrl.ts_enabled) mask |= FP_BIT_NO_TS;
    if (!tcp_ctrl.sack_permitted) mask |= FP_BIT_NO_SACK;
    if (tcp_ctrl.rtx_list == null) mask |= FP_BIT_NO_RTX;
    session.fast_path_mask = mask;
    if (session.rcv_nxt == 0 or tcp_mod.seqLt(session.rcv_nxt, tcp_ctrl.rcv_nxt)) {
        session.rcv_nxt = tcp_ctrl.rcv_nxt;
    }
    session.fast_path_expected = session.rcv_nxt;
    if (session.snd_nxt == 0 or tcp_mod.seqLt(session.snd_nxt, tcp_ctrl.snd_nxt)) {
        session.snd_nxt = tcp_ctrl.snd_nxt;
    }
    if (session.snd_una == 0 or tcp_mod.seqLt(session.snd_una, tcp_ctrl.snd_una)) {
        session.snd_una = tcp_ctrl.snd_una;
    }
    session.snd_wnd = tcp_ctrl.snd_wnd;
    session.snd_hiwat = tcp_ctrl.snd_hiwat;
    session.rcv_wnd = tcp_ctrl.rcv_wnd;
    session.last_ack = tcp_ctrl.last_ack;
    session.dup_ack_cnt = tcp_ctrl.dup_ack_cnt;
    session.snd_wscale = tcp_ctrl.snd_wscale;
    session.rcv_wscale = tcp_ctrl.rcv_wscale;
    session.wscale_ok = tcp_ctrl.wscale_ok;
    session.peer_mss = tcp_ctrl.peer_mss;
    session.snd_mss = tcp_ctrl.snd_mss;
    session.ecn_enabled = tcp_ctrl.ecn_enabled;
    session.ecn_echo = tcp_ctrl.ecn_echo;
    session.has_ooo = (tcp_ctrl.ooo_bytes > 0 or tcp_ctrl.ooo_list != null);
}

/// Restore the peer WS encoded in the SYN cookie before interpreting the
/// third ACK's advertised window. Cookie mode has no retained SYN state.
fn initPassiveTcpParams(cfg: helpers.Config, v6: bool, ctrl: *session_table_mod.TcpSession, peer_window: u16, peer_wscale: ?u8) void {
    const opt = helpers.synOptionLayout(cfg, v6);
    ctrl.rcv_wscale = if (opt.wscale) |ws| ws else 0;
    ctrl.wscale_ok = opt.wscale != null and peer_wscale != null;
    ctrl.snd_wscale = if (ctrl.wscale_ok) peer_wscale.? else 0;
    ctrl.peer_mss = 0;
    ctrl.snd_mss = opt.mss;
    ctrl.snd_wnd = @as(u32, peer_window) << @as(u5, @intCast(ctrl.snd_wscale));
}

/// 两种第三 ACK 共用建连初始化；数据交付、accept 通知和收包归还仍由各分支处理。
fn initSynCookieSession(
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

inline fn notifyLoss(cc: traits.CongestionControl, reason: traits.LossReason) void {
    if (cc.on_loss_ex) |on_loss_ex| {
        on_loss_ex(cc.ctx, reason);
    } else {
        cc.on_loss(cc.ctx);
    }
}

/// 克隆负载到稳定缓冲区（非零拷贝路径使用）
/// 将数据包负载从可能被回收的缓冲区复制到由 pool 分配的稳定内存中，
/// 确保交付队列中的数据在原始缓冲区释放后仍然有效。
// SYN Cookie 处理函数已迁移至 tcp_syn_cookie_handler.zig
pub const clonePayloadToStableBuffer = syn_cookie_handler.clonePayloadToStableBuffer;
pub const generateSynAck = syn_cookie_handler.generateSynAck;
pub const generateSynAckFast = syn_cookie_handler.generateSynAckFast;
pub const generateSynAckV6Fast = syn_cookie_handler.generateSynAckV6Fast;
pub const verifySynCookieAck = syn_cookie_handler.verifySynCookieAck;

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
    var ctrl = pool.alloc(pool.owner_core, 0) catch return null;
    ctrl.data_off = packet_headroom;
    ctrl.data_len = 0;

    tcp_mod.write(ctrl, .{
        .src_port = src_port,
        .dst_port = dst_port,
        .seq_num = seq_num,
        .ack_num = ack_num,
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
            ipv4_mod.write(ctrl, ipv4_mod.buildHeader(src_ip, dst_ip, @intFromEnum(types.Proto.tcp), tcp_mod.TCP_HDR_MIN_SIZE)) catch {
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
pub fn enqueueTemplatedAck(
    self: anytype,
    session: *session_table_mod.Session,
    l3_proto: EventL3Proto,
    seq_num: u32,
    ack_num: u32,
) void {
    const tcp_ctrl = self.sessions.getTcpCtrl(session);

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

fn maybeBindTupleFromPacket(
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

/// Slow-path trace for handleTcpRx: 当 TCP 接收路径单次调用超过阈值时输出 SLOW 日志。
/// 与 PerfProbe 不同，PerfProbe 只在 Debug 模式生效且累计 ns；
/// SlowTrace 在 ReleaseFast 也生效，按单次调用粒度输出，携带 conn_id / tcp_state / packet_len。
const SLOW_TCP_RX_THRESHOLD_NS: u64 = 1_000_000; // 1ms

threadlocal var slow_tcp_rx_suppressed: u32 = 0;

fn slowTcpRxLog(shard_idx: u16, conn_id: u64, tcp_state: u8, packet_len: u16, tcp_flags: u8, reason: []const u8, elapsed_ns: u64) void {
    // P1-4: ReleaseFast 下跳过 SLOW 日志的 syscall 开销
    if (builtin.mode != .Debug) return;
    // Bypass suppression for long-tail events (>= 10ms) to capture anomalies
    if (elapsed_ns < 10_000_000) {
        slow_tcp_rx_suppressed +%= 1;
        if (slow_tcp_rx_suppressed > 1 and slow_tcp_rx_suppressed < 256) return;
        if (slow_tcp_rx_suppressed >= 256) slow_tcp_rx_suppressed = 0;
    }

    var cpu: u32 = 0;
    _ = std.os.linux.syscall3(std.os.linux.SYS.getcpu, @intFromPtr(&cpu), 0, 0);
    const tid = std.os.linux.gettid();
    // ts 用 clock_gettime MONOTONIC，与 zlstack 的 monotonicNowNs 同源
    var ts_val: std.os.linux.timespec = .{ .sec = 0, .nsec = 0 };
    _ = std.os.linux.clock_gettime(.MONOTONIC, &ts_val);
    const ts_ns: u64 = @as(u64, @intCast(ts_val.sec)) * 1_000_000_000 + @as(u64, @intCast(ts_val.nsec));
    std.log.warn("SLOW: ts={d} tid={d} worker={d} conn={d} stage=handleTcpRx reason={s} elapsed={d}us tcp_state={d} payload={d} flags=0x{x} cpu={d}", .{
        ts_ns, tid, shard_idx, conn_id, reason, elapsed_ns / 1000, tcp_state, packet_len, tcp_flags, cpu,
    });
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
fn findTcpConnForPacketUnifiedWithProbe(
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

fn queueReadableBytes(self: anytype, conn: session_types.ConnHandle) u32 {
    return deliver_mod.queueTotalBytesConn(self.rx.conn_rx_queues, conn);
}

/// TCP 会话接收处理结果
const SessionRxOutcome = struct {
    /// 是否需要释放原始数据包缓冲区
    free_buf: bool = true,
    /// 本次已交付的数据字节数
    delivered: u32 = 0,
    /// 触发的事件类型（如果有）
    event_type: ?EventType = null,
};

inline fn shouldFlushAckNow(self: anytype, session: *const session_table_mod.Session, force_immediate: bool) bool {
    if (force_immediate) return true;
    if (session.unacked_pkts >= 2 or session.rcv_wnd == 0) return true;
    // P0-PERF: 自适应延时 ACK（Adaptive Delayed ACK）
    // 当 TX 环为空（轻载/单请求低排队）时，立即发送纯 ACK 消除客户端开窗延迟；
    // 当 TX 环有滞留（重载/高并发排队）时，抑制独立纯 ACK 实行捎带确认，削减 50% 小包流量！
    return self.tx.tx_ring.depth() == 0;
}

inline fn noteDeliveredDataAck(self: anytype, session: *session_table_mod.Session, l3_proto: EventL3Proto, force_immediate: bool) void {
    session.unacked_pkts +%= 1;
    if (shouldFlushAckNow(self, session, force_immediate)) {
        if (session.has_ooo) {
            const tcp_ctrl = self.sessions.getTcpCtrl(session);
            if (tcp_ctrl.sack_permitted and (tcp_ctrl.ooo_list != null or tcp_ctrl.ooo_bytes > 0)) {
                enqueueSackAck(self, session, l3_proto, session.snd_nxt, session.rcv_nxt);
            } else {
                enqueueTemplatedAck(self, session, l3_proto, session.snd_nxt, session.rcv_nxt);
            }
        } else {
            enqueueTemplatedAck(self, session, l3_proto, session.snd_nxt, session.rcv_nxt);
        }
        session.unacked_pkts = 0;
    }
}

/// RFC 5961 §4 窗口更新启发式：判定是否接受 SEG.WIN 去更新 SND.WND。
/// 满足以下任一即接受：
///   1) SEG.ACK > SND.UNA（ACK 推进左边界）；
///   2) SEG.SEQ + MAX(SND.WND, SEG.WIN) >= SND.UNA + SND.WND（右边界未倒退）。
/// 当 SEG.SEQ == SND.UNA 时条件 2 恒成立，因此正常的流控缩小（含缩到 0）仍被 honored；
/// 只有离路伪造（seq 远离、ack 不推进）才会被忽略，防止窗口被恶意缩小。
inline fn rfc5961MayUpdateWindow(seg_seq: u32, seg_ack: u32, snd_una: u32, old_wnd: u32, new_wnd: u32) bool {
    if (tcp_mod.seqGt(seg_ack, snd_una)) return true;
    const lhs = seg_seq +% @max(old_wnd, new_wnd);
    const rhs = snd_una +% old_wnd;
    return !tcp_mod.seqLt(lhs, rhs);
}

/// RFC 5961 challenge ACK 速率限制（每秒窗口令牌桶）。命中返回 true 并消耗一个令牌。
/// rate_per_s == 0 表示不限速。
fn challengeAllowed(ctrl: *session_table_mod.TcpSession, rate_per_s: u32, now_ns: u64) bool {
    if (rate_per_s == 0) return true;
    if (now_ns >= ctrl.challenge_win_start_ns + std.time.ns_per_s) {
        ctrl.challenge_win_start_ns = now_ns;
        ctrl.challenge_cnt = 0;
    }
    if (ctrl.challenge_cnt >= rate_per_s) return false;
    ctrl.challenge_cnt += 1;
    return true;
}

inline fn updateScaledSendWindow(target: anytype, tcp: tcp_mod.TcpView, rfc5961_enabled: bool) void {
    const scaled_window = if (target.wscale_ok)
        @as(u32, tcp.window) << @as(u5, @intCast(target.snd_wscale))
    else
        @as(u32, tcp.window);
    if (!rfc5961_enabled) {
        target.snd_wnd = scaled_window;
        return;
    }
    // 快速路径同样遵循 §4 启发式，否则纯窗口更新 ACK（ack==snd_una）会绕过 processTcpAck 而把窗口恶意缩小。
    if (rfc5961MayUpdateWindow(tcp.seq_num, tcp.ack_num, target.snd_una, target.snd_wnd, scaled_window)) {
        target.snd_wnd = scaled_window;
    }
    const eff_right = target.snd_una +% target.snd_wnd;
    if (tcp_mod.seqGt(eff_right, target.snd_hiwat)) target.snd_hiwat = eff_right;
}

/// ACK-only hot path: single mask check replaces 10+ serial conditions.
/// Accepts FP_MASK_STABLE (no-SACK) and FP_MASK_STABLE_SACK (SACK-negotiated) so
/// that modern TCP stacks that always negotiate SACK are not permanently locked out.
inline fn isAckOnlyEstablishedHotPath(self: anytype, session: *const session_table_mod.Session, tcp: tcp_mod.TcpView, has_payload: bool, has_ack: bool) bool {
    _ = self;
    if (!has_ack or has_payload) return false;
    // Accept both STABLE and STABLE_SACK masks (established + no-TS + no-RTX).
    if (!isFpMaskStableNoTs(session.fast_path_mask)) return false;
    // per-packet volatile fields (can't precompute)
    if ((tcp.flags & (tcp_mod.TCP_FLAG_SYN | tcp_mod.TCP_FLAG_FIN | tcp_mod.TCP_FLAG_RST)) != 0) return false;
    // NOTE: tcp.sack_permitted is set ONLY on SYN/SYN-ACK options; DATA packets never
    // carry it, so checking it here would be a no-op in practice — but be safe.
    if (tcp.tsval != null or tcp.sack_blocks_len != 0) return false;
    // P1-2: 直接读取热字段 session.snd_una / snd_nxt，完全消除冷区 cache miss
    return tcp_mod.seqLe(session.snd_una, tcp.ack_num) and tcp_mod.seqLe(tcp.ack_num, session.snd_nxt);
}

/// Data hot path: header-prediction seq gate (hot field) + in-order/window validation.
/// The predicted next RX seq is mirrored in the HOT entry (fast_path_expected) so a
/// retransmit/OOO segment can be rejected with a single hot-line compare before any
/// cold TcpSession read; only after the prediction matches do we pay the cold-line
/// loads for ooo_bytes / snd window. (P0-TASK6 2026-09-09)
///
/// Accepts FP_MASK_STABLE (no-SACK) and FP_MASK_STABLE_SACK (SACK-negotiated).
/// In-order DATA packets never carry SACK-Permitted (Kind=4) options; those appear
/// only in SYN/SYN-ACK. Checking tcp.sack_permitted here was a semantic error.
inline fn isDataOnlyEstablishedHotPath(self: anytype, session: *const session_table_mod.Session, tcp: tcp_mod.TcpView, has_payload: bool, has_ack: bool) bool {
    _ = self;
    if (!has_ack or !has_payload) return false;
    // Accept both STABLE and STABLE_SACK masks.
    if (!isFpMaskStableNoTs(session.fast_path_mask)) return false;
    if ((tcp.flags & (tcp_mod.TCP_FLAG_SYN | tcp_mod.TCP_FLAG_FIN | tcp_mod.TCP_FLAG_RST)) != 0) return false;
    // tcp.sack_permitted is only parsed from SYN options, never from DATA; skip it.
    // tcp.sack_blocks_len != 0 means the peer's SACK blocks are in this packet (OOO
    // notification from the remote); reject to walk the SACK scoreboard on slow path.
    if (tcp.tsval != null or tcp.sack_blocks_len != 0) return false;
    // Header prediction: reject out-of-order / retransmitted segments with the HOT
    // mirrored expected seq only.
    if (tcp.seq_num != session.fast_path_expected) return false;
    // P1-2: 直接读取热字段 session.has_ooo / rcv_nxt / snd_una / snd_nxt，热路径完全不碰冷结构！
    if (session.has_ooo) return false;
    // payload 必须严格按序；ACK 允许在 [snd_una, snd_nxt] 窗口内（keep-alive 下
    // 请求通常携带对前一响应的确认），避免整个 HTTP 周期都走慢路径。
    return session.rcv_nxt == session.fast_path_expected and
        tcp_mod.seqLe(session.snd_una, tcp.ack_num) and tcp_mod.seqLe(tcp.ack_num, session.snd_nxt);
}

/// Timestamp DATA hot path: timestamps are common on real TCP clients, but
/// they cannot use the no-options fast-path mask.  Keep the same strict
/// in-order and window checks while preserving PAWS validation below; packets
/// with SACK/OOO or an invalid sequence remain on the general path.
/// Timestamp DATA hot path: timestamps are common on real TCP clients, but
/// they cannot use the no-options fast-path mask.  Keep the same strict
/// in-order and window checks while preserving PAWS validation below; packets
/// with SACK/OOO or an invalid sequence remain on the general path.
/// tcp.sack_permitted is never present on DATA packets (SYN-only option).
inline fn isTimestampDataHotPath(session: *const session_table_mod.Session, tcp_ctrl: *const session_table_mod.TcpSession, tcp: tcp_mod.TcpView, has_payload: bool, has_ack: bool) bool {
    if (!has_ack or !has_payload) return false;
    if (session.tcp_state != .established) return false;
    if ((tcp.flags & (tcp_mod.TCP_FLAG_SYN | tcp_mod.TCP_FLAG_FIN | tcp_mod.TCP_FLAG_RST)) != 0) return false;
    // Require timestamp option; reject if peer is sending SACK blocks (OOO notification).
    // Do NOT check tcp.sack_permitted — that field is only parsed from SYN options.
    if (tcp.tsval == null or tcp.sack_blocks_len != 0) return false;
    if (tcp_ctrl.ooo_bytes != 0) return false;
    return tcp.seq_num == tcp_ctrl.rcv_nxt and
        tcp_mod.seqLe(tcp_ctrl.snd_una, tcp.ack_num) and tcp_mod.seqLe(tcp.ack_num, tcp_ctrl.snd_nxt);
}

/// 处理已匹配会话的 TCP 数据包
/// 这是 TCP 接收路径的核心处理函数，在会话已找到后执行：
/// - 快速路径检查（ACK-only hot path / Data-only hot path）
/// - PAWS 时间戳检查
/// - TCP 状态机推进（SYN_SENT/SYN_RECEIVED/FIN_WAIT_1/LAST_ACK 等）
/// - 数据交付（零拷贝或克隆路径）
/// - OOO 数据插入与交付
/// - ACK 处理（窗口更新、RTT 计算、快速重传）
fn processMatchedSession(
    self: anytype,
    session: *session_table_mod.Session,
    conn: session_types.ConnHandle,
    l3_proto: EventL3Proto,
    family: session_types.AddressFamily,
    src_ip: u32,
    dst_ip: u32,
    peer_mac: types.MacAddr,
    tcp: tcp_mod.TcpView,
    buf: *buffer_mod.PacketBuf,
    debug_mode: bool,
    has_payload: bool,
    has_ack: bool,
    max_ooo_bytes: u32,
    persist_interval_ns: u64,
) types.Error!SessionRxOutcome {
    var outcome = SessionRxOutcome{};
    const state_t0 = probeNow(self.platform, debug_mode);

    if (tcp.hdr.src_port == 20003 or tcp.hdr.dst_port == 20003 or tcp.hdr.src_port == 20006 or tcp.hdr.dst_port == 20006) {
        std.log.warn("[PORT_TRACK] processMatchedSession port={} state={any} flags=0x{x} seq={} ack={} payload_len={}", .{
            tcp.hdr.src_port, session.tcp_state, tcp.flags, tcp.seq_num, tcp.ack_num, tcp.payload_len,
        });
    }

    self.sessions.getTcpCtrl(session).dst_mac = peer_mac;
    session.last_rx_ns = self.last_now_ns;
    maybeBindTupleFromPacket(&self.sessions, session, family, src_ip, dst_ip, tcp.hdr.src_port);

    // RFC 3168 §6.1.3: 解析 IP 层 ECN 标记并在 TCP 会话中更新 ECE/CWR 状态
    const pkt_ecn: types.EcnField = if (family == .ipv4 and buf.data_off >= 20)
        @enumFromInt(@as(u2, @truncate(buf.buf_addr[buf.data_off - 19] & 0x03)))
    else if (family == .ipv6 and buf.data_off >= 40)
        @enumFromInt(@as(u2, @truncate((std.mem.readInt(u16, buf.buf_addr[buf.data_off - 40 .. buf.data_off - 38][0..2], .big) >> 4) & 0x03)))
    else
        .not_ect;

    if (session.ecn_enabled) {
        const matched_ctrl = self.sessions.getTcpCtrl(session);
        if (pkt_ecn == .ce) {
            matched_ctrl.ecn_echo = true;
            session.ecn_echo = true;
        }
        if ((tcp.flags & tcp_mod.TCP_FLAG_CWR) != 0) {
            matched_ctrl.ecn_echo = false;
            session.ecn_echo = false;
        }
    }

    // RST 处理：立即清理会话所有资源，释放重传队列和乱序队列中的缓冲区。
    // 不清理会导致 rtx_list 中的 PacketBuf 永久泄漏（slab live 计数持续增长）。
    if ((tcp.flags & tcp_mod.TCP_FLAG_RST) != 0) {
        if (debug_mode) std.log.info("[TCP_CLOSE] path=rst_received conn_slot={} tcp_state={any} flags=0x{x}\n", .{ conn.slot, session.tcp_state, tcp.flags });
        // 单飞语义：RST 终止前取消 RTO 定时器，避免 timer heap 遗留死元素。
        const rst_ctrl = self.sessions.getTcpCtrl(session);
        // RFC 5961 §3.3：RST 仅当 seq 落在接收窗口 [rcv_nxt, rcv_nxt+rcv_wnd) 才可信；
        // 离路伪造的盲 RST 直接丢弃（不终止连接），并按速率上限回一个 challenge ACK。
        if (self.cfg.tcp.enable_rfc5961) {
            const win: u32 = @max(rst_ctrl.rcv_wnd, 1);
            const in_window = tcp_mod.seqGe(tcp.seq_num, rst_ctrl.rcv_nxt) and
                tcp_mod.seqLt(tcp.seq_num, rst_ctrl.rcv_nxt +% win);
            if (!in_window) {
                if (challengeAllowed(rst_ctrl, self.cfg.tcp.challenge_ack_rate_per_s, self.last_now_ns)) {
                    enqueueTcpControlPacket(
                        self,
                        l3_proto,
                        session.key.local_port,
                        session.key.remote_port,
                        session.key.local_ip,
                        session.key.remote_ip,
                        peer_mac,
                        rst_ctrl.snd_nxt,
                        rst_ctrl.rcv_nxt,
                        tcp_mod.TCP_FLAG_ACK,
                    );
                }
                self.pool.free(buf);
                probeAdd(self.platform, debug_mode, &self.perf_probe.tcp_state_path_ns, state_t0);
                outcome.free_buf = false;
                return outcome;
            }
        }
        if (rst_ctrl.rtx_timer_id != 0) {
            self.timer.cancel(rst_ctrl.rtx_timer_id);
            rst_ctrl.rtx_timer_id = 0;
        }
        session_api.releaseSessionTcpBuffers(self, session);
        session_api.clearPartialRxSlot(self, conn.slot);
        self.rx.tcp_rx_flow_cache.invalidate(conn);
        if (conn.slot < self.rx.rx_rings.len) {
            if (self.rx.rx_rings[conn.slot]) |ring| session_api.drainRing(self, ring);
        }
        deliver_mod.clearConnQueue(self.getPool(), self.rx.conn_rx_queues, conn);
        self.sessions.close(session.socket_id);
        self.pool.free(buf);
        probeAdd(self.platform, debug_mode, &self.perf_probe.tcp_state_path_ns, state_t0);
        outcome.free_buf = false;
        return outcome;
    }

    if (isAckOnlyEstablishedHotPath(self, session, tcp, has_payload, has_ack)) {
        updateScaledSendWindow(session, tcp, self.cfg.tcp.enable_rfc5961);
        self.sessions.getTcpCtrl(session).snd_wnd = session.snd_wnd;
        // keep-alive 下纯 ACK 通常确认上一响应：必须推进 snd_una、释放 rtx 并
        // 收缩 RTO 定时器，否则 rtx_list 永不清理、重复 ACK 慢路径计数堆积。
        if (tcp.ack_num != session.snd_una or (session.ecn_enabled and (tcp.flags & (tcp_mod.TCP_FLAG_ECE | tcp_mod.TCP_FLAG_CWR)) != 0)) {
            _ = processTcpAck(
                &self.sessions,
                session,
                tcp,
                self.getPool(),
                &self.timer,
                self.cc,
                &self.tx.tx_ring,
                &self.stats,
                self.last_now_ns,
                persist_interval_ns,
                session.pcb_id,
                self.cfg.tcp.enable_rfc5961,
                self.cfg.tcp.enable_prr,
                self.cfg.tcp.enable_tlp,
            );
        }
        self.pool.free(buf);
        probeAdd(self.platform, debug_mode, &self.perf_probe.tcp_state_path_ns, state_t0);
        outcome.free_buf = false;
        return outcome;
    }

    const is_data_hot = isDataOnlyEstablishedHotPath(self, session, tcp, has_payload, has_ack);
    if (is_data_hot) {
        updateScaledSendWindow(session, tcp, self.cfg.tcp.enable_rfc5961);
        self.sessions.getTcpCtrl(session).snd_wnd = session.snd_wnd;

        const ring_t0 = probeNow(self.platform, debug_mode);
        buf.data_off += tcp.payload_offset;
        buf.data_len = tcp.payload_len;

        self.stats.stage_rx_tcp_payload += 1;
        if (self.cfg.zero_copy) {
            deliver_mod.enqueuePacketToConn(self.rx.conn_rx_queues, conn, buf) catch {
                session.rcv_wnd = 0;
                self.sessions.getTcpCtrl(session).rcv_wnd = 0;
                self.stats.dropped_frames += 1;
                self.stats.stage_deliver_drop_queue += 1;
                outcome.free_buf = true;
                probeAdd(self.platform, debug_mode, &self.perf_probe.ring_ops_ns, ring_t0);
                probeAdd(self.platform, debug_mode, &self.perf_probe.tcp_state_path_ns, state_t0);
                return outcome;
            };
            session.rcv_nxt += tcp.payload_len;
            session.fast_path_expected = session.rcv_nxt;
            self.sessions.getTcpCtrl(session).rcv_nxt = session.rcv_nxt;
            outcome.delivered = tcp.payload_len;
            outcome.free_buf = false;
        } else {
            const stable_buf = clonePayloadToStableBuffer(self.getPool(), buf) catch {
                session.rcv_wnd = 0;
                self.sessions.getTcpCtrl(session).rcv_wnd = 0;
                self.stats.dropped_frames += 1;
                self.stats.stage_deliver_drop_clone += 1;
                outcome.free_buf = true;
                probeAdd(self.platform, debug_mode, &self.perf_probe.ring_ops_ns, ring_t0);
                probeAdd(self.platform, debug_mode, &self.perf_probe.tcp_state_path_ns, state_t0);
                return outcome;
            };
            deliver_mod.enqueuePacketToConn(self.rx.conn_rx_queues, conn, stable_buf) catch {
                self.pool.free(stable_buf);
                session.rcv_wnd = 0;
                self.sessions.getTcpCtrl(session).rcv_wnd = 0;
                self.stats.dropped_frames += 1;
                self.stats.stage_deliver_drop_queue += 1;
                outcome.free_buf = true;
                probeAdd(self.platform, debug_mode, &self.perf_probe.ring_ops_ns, ring_t0);
                probeAdd(self.platform, debug_mode, &self.perf_probe.tcp_state_path_ns, state_t0);
                return outcome;
            };
            session.rcv_nxt += tcp.payload_len;
            session.fast_path_expected = session.rcv_nxt;
            self.sessions.getTcpCtrl(session).rcv_nxt = session.rcv_nxt;
            outcome.delivered = tcp.payload_len;
            outcome.free_buf = true;
        }
        self.stats.stage_deliver_ok += 1;

        // P2 阶段B 软聚合：本段命中 STABLE 数据快路径且属于某聚合运行的非末端成员时，
        // payload 已交付、rcv_nxt 已推进（零拷贝下每缓冲区仍独立入队，语义不变），但把
        // rcv_wnd 重算 / ACK 生成 / recv_ready 事件 / processTcpAck 统一延迟到运行末端成员
        // 处理（把每段簿记摊薄到每批）。rx_gro 关闭时短路，快路径零开销。
        if (self.cfg.offload.rx_gro and self.rx.gro_suppress_tail) {
            self.rx.gro_run_bytes +%= outcome.delivered;
            self.rx.gro_suppress_tail = false;
            probeAdd(self.platform, debug_mode, &self.perf_probe.ring_ops_ns, ring_t0);
            probeAdd(self.platform, debug_mode, &self.perf_probe.tcp_state_path_ns, state_t0);
            return outcome;
        }
        if (self.cfg.offload.rx_gro) {
            // 运行末端（或单段）：并入聚合总字节后清零累加器，供末端事件 readable_bytes 使用。
            // ACK 号仍由 noteDeliveredDataAck 依据当前 rcv_nxt（已含全段）生成，与逐段一致。
            outcome.delivered +%= self.rx.gro_run_bytes;
            self.rx.gro_run_bytes = 0;
        }

        {
            const queue_len = deliver_mod.queueLenConn(self.rx.conn_rx_queues, conn);
            const scaled_wnd = self.flow_ctrl.scaleWindowBytes(self.cfg.tcp.max_rx_window_bytes, self.cfg.tables.max_rx_frames_per_conn, queue_len);
            session.rcv_wnd = scaled_wnd;
            noteDeliveredDataAck(self, session, l3_proto, !self.cfg.tcp.enable_delayed_ack);
        }
        // keep-alive 请求携带对上一响应的确认：推进 snd_una、释放 rtx 并收缩 RTO。
        // 若不处理，rtx_list 永远非空导致 timer/重传状态不健康。
        if (tcp.ack_num != session.snd_una) {
            _ = processTcpAck(
                &self.sessions,
                session,
                tcp,
                self.getPool(),
                &self.timer,
                self.cc,
                &self.tx.tx_ring,
                &self.stats,
                self.last_now_ns,
                persist_interval_ns,
                session.pcb_id,
                self.cfg.tcp.enable_rfc5961,
                self.cfg.tcp.enable_prr,
                self.cfg.tcp.enable_tlp,
            );
        }

        probeAdd(self.platform, debug_mode, &self.perf_probe.ring_ops_ns, ring_t0);
        probeAdd(self.platform, debug_mode, &self.perf_probe.tcp_state_path_ns, state_t0);
        if (debug_mode) {
            const qrb = queueReadableBytes(self, conn);
            if (qrb == 0 and self.stats.payload_no_readable_log_tick % 16 == 0) {
                const ctrl = self.sessions.getTcpCtrl(session);
                std.log.debug("TCP_DIAG hotpath qrb=0 conn_slot={} state={any} seq={d} rcv_nxt={d} payload_len={d} queue_len={d}", .{
                    conn.slot,                                              session.tcp_state, tcp.seq_num, ctrl.rcv_nxt, tcp.payload_len,
                    deliver_mod.queueLenConn(self.rx.conn_rx_queues, conn),
                });
            }
            self.stats.payload_no_readable_log_tick +%= 1;
            if (qrb > 0) outcome.event_type = .recv_ready;
        } else {
            outcome.event_type = .recv_ready;
        }
        return outcome;
    }

    const paws_drop = shouldDropForPaws(&self.sessions, session, tcp, self.last_now_ns);
    if (paws_drop) {
        self.pool.free(buf);
        enqueueTcpControlPacket(self, l3_proto, session.key.local_port, session.key.remote_port, session.key.local_ip, session.key.remote_ip, peer_mac, self.sessions.getTcpCtrl(session).snd_nxt, self.sessions.getTcpCtrl(session).rcv_nxt, tcp_mod.TCP_FLAG_ACK);
        probeAdd(self.platform, debug_mode, &self.perf_probe.tcp_state_path_ns, state_t0);
        outcome.free_buf = false;
        return outcome;
    }

    updatePawsTimestamp(&self.sessions, session, tcp, self.last_now_ns);

    const tcp_ctrl = self.sessions.getTcpCtrl(session);
    if (isTimestampDataHotPath(session, tcp_ctrl, tcp, has_payload, has_ack)) {
        updateScaledSendWindow(tcp_ctrl, tcp, self.cfg.tcp.enable_rfc5961);
        session.snd_wnd = tcp_ctrl.snd_wnd;
        const ring_t0 = probeNow(self.platform, debug_mode);
        buf.data_off += tcp.payload_offset;
        buf.data_len = tcp.payload_len;

        self.stats.stage_rx_tcp_payload += 1;
        if (self.cfg.zero_copy) {
            deliver_mod.enqueuePacketToConn(self.rx.conn_rx_queues, conn, buf) catch {
                tcp_ctrl.rcv_wnd = 0;
                self.stats.dropped_frames += 1;
                self.stats.stage_deliver_drop_queue += 1;
                outcome.free_buf = true;
                probeAdd(self.platform, debug_mode, &self.perf_probe.ring_ops_ns, ring_t0);
                probeAdd(self.platform, debug_mode, &self.perf_probe.tcp_state_path_ns, state_t0);
                return outcome;
            };
            tcp_ctrl.rcv_nxt += tcp.payload_len;
            session.rcv_nxt = tcp_ctrl.rcv_nxt;
            session.fast_path_expected = tcp_ctrl.rcv_nxt;
            outcome.delivered = tcp.payload_len;
            outcome.free_buf = false;
        } else {
            const stable_buf = clonePayloadToStableBuffer(self.getPool(), buf) catch {
                tcp_ctrl.rcv_wnd = 0;
                self.stats.dropped_frames += 1;
                self.stats.stage_deliver_drop_clone += 1;
                outcome.free_buf = true;
                probeAdd(self.platform, debug_mode, &self.perf_probe.ring_ops_ns, ring_t0);
                probeAdd(self.platform, debug_mode, &self.perf_probe.tcp_state_path_ns, state_t0);
                return outcome;
            };
            deliver_mod.enqueuePacketToConn(self.rx.conn_rx_queues, conn, stable_buf) catch {
                self.pool.free(stable_buf);
                tcp_ctrl.rcv_wnd = 0;
                self.stats.dropped_frames += 1;
                self.stats.stage_deliver_drop_queue += 1;
                outcome.free_buf = true;
                probeAdd(self.platform, debug_mode, &self.perf_probe.ring_ops_ns, ring_t0);
                probeAdd(self.platform, debug_mode, &self.perf_probe.tcp_state_path_ns, state_t0);
                return outcome;
            };
            tcp_ctrl.rcv_nxt += tcp.payload_len;
            session.rcv_nxt = tcp_ctrl.rcv_nxt;
            session.fast_path_expected = tcp_ctrl.rcv_nxt;
            outcome.delivered = tcp.payload_len;
            outcome.free_buf = true;
        }

        self.stats.stage_deliver_ok += 1;
        tcp_ctrl.rcv_wnd = self.flow_ctrl.scaleWindowBytes(self.cfg.tcp.max_rx_window_bytes, self.cfg.tables.max_rx_frames_per_conn, deliver_mod.queueLenConn(self.rx.conn_rx_queues, conn));
        noteDeliveredDataAck(self, session, l3_proto, !self.cfg.tcp.enable_delayed_ack);
        if (tcp.ack_num != tcp_ctrl.snd_una) {
            _ = processTcpAck(
                &self.sessions,
                session,
                tcp,
                self.getPool(),
                &self.timer,
                self.cc,
                &self.tx.tx_ring,
                &self.stats,
                self.last_now_ns,
                persist_interval_ns,
                session.pcb_id,
                self.cfg.tcp.enable_rfc5961,
                self.cfg.tcp.enable_prr,
                self.cfg.tcp.enable_tlp,
            );
        }
        probeAdd(self.platform, debug_mode, &self.perf_probe.ring_ops_ns, ring_t0);
        probeAdd(self.platform, debug_mode, &self.perf_probe.tcp_state_path_ns, state_t0);
        if (queueReadableBytes(self, conn) > 0) outcome.event_type = .recv_ready;
        return outcome;
    }

    // P0-TASK6 2026-09-09: 移除遗留 fast_candidate 重复块。该块无条件投递
    // payload 但不校验 seq==rcv_nxt 也不推进 rcv_nxt，在弱乱序/首次数据段上
    // 会导致数据流错位（交付重复或乱序段且 ACK 不前进）。现在由上方的
    // isDataOnlyEstablishedHotPath（严格 in-order + 头部预测）与 timestamp
    // hot path、以及下方通用慢路径（含 insertAndDeliverOoo 正确推进 rcv_nxt）
    // 完整覆盖，保证快速路径只有一条且语义严格。

    const prev_state = session.tcp_state;

    if (session.tcp_state == .syn_sent) {
        if ((tcp.flags & tcp_mod.TCP_FLAG_SYN) != 0 and has_ack) {
            const transition = handleSynSentSynAck(session, tcp);
            const ctrl = self.sessions.getTcpCtrl(session);
            ctrl.rcv_nxt = tcp.seq_num +% 1;
            ctrl.snd_una = tcp.ack_num;
            ctrl.snd_nxt = tcp.ack_num;
            // RFC 3168 §6.1.1: 客户端收到服务端的 SYN-ACK，若置 ECE（未置 CWR）则 ECN 协商成功
            if ((tcp.flags & tcp_mod.TCP_FLAG_ECE) != 0 and (tcp.flags & tcp_mod.TCP_FLAG_CWR) == 0) {
                ctrl.ecn_enabled = true;
            }
            // ZL-03 / ZL-04: 主动打开的握手参数一次性收敛（WS / 初始发送窗口 / MSS）。
            // 状态全部来自 helpers.synOptionLayout，与 SYN 中实际写出的选项同源。
            {
                const opt = helpers.synOptionLayout(self.cfg, l3_proto == .ipv6);
                // RFC 7323 §2.2: 只有本端 SYN 真的携带了 WS，对端 SYN-ACK 的 WS 才有效
                if (opt.wscale) |local_ws| {
                    ctrl.rcv_wscale = local_ws;
                    if (tcp.wscale) |peer_ws| {
                        ctrl.snd_wscale = peer_ws;
                        ctrl.wscale_ok = true;
                    }
                }
                // 对端 MSS 决定本端单段上限；未通告时按本端 MSS
                ctrl.peer_mss = tcp.mss orelse 0;
                ctrl.snd_mss = if (ctrl.peer_mss > 0) @min(opt.mss, ctrl.peer_mss) else opt.mss;
                // SYN-ACK 的窗口是连接的初始发送窗口
                const synack_window = if (ctrl.wscale_ok)
                    @as(u32, tcp.window) << @as(u5, @intCast(ctrl.snd_wscale))
                else
                    @as(u32, tcp.window);
                ctrl.snd_wnd = if (tcp.window > 0) synack_window else self.cfg.tcp.default_ctrl_window;
            }
            if (transition.send_ack) {
                enqueueTcpControlPacket(self, l3_proto, session.key.local_port, session.key.remote_port, session.key.local_ip, session.key.remote_ip, peer_mac, ctrl.snd_nxt, tcp.seq_num +% 1, tcp_mod.TCP_FLAG_ACK);
            }
            if (transition.notify_established) {
                outcome.event_type = .connected;
                ctrl.initCc(self.cc.algo, self.cfg.tcp.default_mss, self.last_now_ns, self.cfg.tcp.init_cwnd_segments);
            }
            // 状态迁移到 established，立即刷新快速路径 mask 和构建 ACK 模板
            updateFastPathMask(session, ctrl);
            buildAckTemplate(self, session, l3_proto);
        }
    } else if (session.tcp_state == .syn_received and has_ack) {
        const transition = handleSynReceivedAck(session, tcp);
        self.sessions.getTcpCtrl(session).snd_una = tcp.ack_num;
        self.sessions.getTcpCtrl(session).snd_nxt = tcp.ack_num;
        // Preserve pre-seeded rcv_nxt (tests and pre-accepted conn path may set it explicitly).
        if (self.sessions.getTcpCtrl(session).rcv_nxt == 0) {
            self.sessions.getTcpCtrl(session).rcv_nxt = tcp.seq_num;
        }
        // ZL-03 / ZL-04: 被动打开握手完成时的窗口缩放与 MSS 收敛。
        // ACK 中不会重发 WS/MSS，因此对端参数按未知处理（保守：不缩放对端窗口）。
        initPassiveTcpParams(self.cfg, l3_proto == .ipv6, self.sessions.getTcpCtrl(session), tcp.window, null);
        if (transition.notify_established) {
            self.sessions.promotePendingTcpConnTuple(session);
            self.sessions.getTcpCtrl(session).initCc(self.cc.algo, self.cfg.tcp.default_mss, self.last_now_ns, self.cfg.tcp.init_cwnd_segments);
            self.sessions.getTcpCtrl(session).rcv_wnd = self.cfg.tcp.max_rx_window_bytes;
        }
        if (!has_payload and transition.notify_established) outcome.event_type = .connected;
        // 状态迁移到 established，立即刷新快速路径 mask 和构建 ACK 模板
        updateFastPathMask(session, self.sessions.getTcpCtrl(session));
        buildAckTemplate(self, session, l3_proto);
    }

    if (prev_state == .fin_wait_1 and has_ack and (tcp.flags & tcp_mod.TCP_FLAG_FIN) == 0) {
        _ = handleFinWaitAck(session, tcp);
        session.fast_path_mask = 0; // 非 established，使 fast path 失效
    }

    if (prev_state == .last_ack and has_ack and (tcp.flags & tcp_mod.TCP_FLAG_FIN) == 0) {
        const transition = handleFinWaitAck(session, tcp);
        if (transition.notify_closed) {
            if (debug_mode) std.log.info("[TCP_CLOSE] path=last_ack_ack conn_slot={} prev_state={any} new_state={any} flags=0x{x}\n", .{ conn.slot, prev_state, session.tcp_state, tcp.flags });
            pushEventBestEffort(self, .{
                .typ = .closed,
                .conn = conn,
                .listener = null,
                .l3_proto = l3_proto,
                .l4_proto = .tcp,
                .readable_bytes = 0,
            });
            session_api.releaseSessionTcpBuffers(self, session);
            // The connection RX queue is indexed by the reusable session slot.
            // Drain it before closing the session, otherwise queued PacketBufs
            // survive slot reuse and a later recvPacket() can observe a freed
            // Engine-pool entry (refcnt=0).
            deliver_mod.clearConnQueue(self.getPool(), self.rx.conn_rx_queues, conn);
            self.sessions.close(session.socket_id);
            self.pool.free(buf);
            probeAdd(self.platform, debug_mode, &self.perf_probe.tcp_state_path_ns, state_t0);
            outcome.free_buf = false;
            return outcome;
        }
    }

    if (has_ack) {
        _ = processTcpAck(
            &self.sessions,
            session,
            tcp,
            self.getPool(),
            &self.timer,
            self.cc,
            &self.tx.tx_ring,
            &self.stats,
            self.last_now_ns,
            persist_interval_ns,
            session.pcb_id,
            self.cfg.tcp.enable_rfc5961,
            self.cfg.tcp.enable_prr,
            self.cfg.tcp.enable_tlp,
        );
    }

    if (has_payload) {
        const ring_t0 = probeNow(self.platform, debug_mode);
        buf.data_off += tcp.payload_offset;
        buf.data_len = tcp.payload_len;
        const stable_buf = if (self.cfg.zero_copy) buf else clonePayloadToStableBuffer(self.getPool(), buf) catch {
            outcome.free_buf = true;
            return outcome;
        };
        outcome.delivered = insertAndDeliverOoo(
            &self.sessions,
            session,
            stable_buf,
            tcp,
            &self.rx.conn_rx_queues[@intCast(conn.slot)],
            self.getPool(),
            max_ooo_bytes,
            self.cfg.tcp.ooo_mode,
        );
        outcome.free_buf = !self.cfg.zero_copy;
        self.sessions.getTcpCtrl(session).rcv_wnd = self.flow_ctrl.scaleWindowBytes(self.cfg.tcp.max_rx_window_bytes, self.cfg.tables.max_rx_frames_per_conn, deliver_mod.queueLenConn(self.rx.conn_rx_queues, conn));
        session.fast_path_expected = self.sessions.getTcpCtrl(session).rcv_nxt;
        if ((tcp.flags & tcp_mod.TCP_FLAG_FIN) == 0) {
            noteDeliveredDataAck(self, session, l3_proto, true);
        }
        probeAdd(self.platform, debug_mode, &self.perf_probe.ring_ops_ns, ring_t0);
        const readable = queueReadableBytes(self, conn);
        // DIAG 2026-08-26: 慢路径 payload 交付诊断（仅 debug_mode 时启用，避免污染热路径性能）
        if (debug_mode) {
            const dt = struct {
                threadlocal var tick: u32 = 0;
            };
            dt.tick +%= 1;
            if (dt.tick % 32 == 1) {
                const ctrl = self.sessions.getTcpCtrl(session);
                const diff = tcp.seq_num -% ctrl.rcv_nxt;
                std.log.debug("TCP_DIAG slowpath conn_slot={} diff={d} delivered={d} readable={d} seq={d} rcv_nxt={d} qlen={d}", .{
                    conn.slot,                                              diff, outcome.delivered, readable, tcp.seq_num, ctrl.rcv_nxt,
                    deliver_mod.queueLenConn(self.rx.conn_rx_queues, conn),
                });
            }
        }
        // DIAG (bounded): payload accepted but no read event produced — the
        // freeze signature. Log conn/session/tcp state with sequence numbers.
        if (debug_mode and readable == 0 and self.stats.payload_no_readable_log_tick % 64 == 0) {
            const ctrl = self.sessions.getTcpCtrl(session);
            std.log.debug("TCP_DIAG payload_no_readable conn_slot={} gen={} state={any} flags=0x{x} seq={d} ack={d} payload_len={d} delivered={d} rcv_nxt={d} rcv_wnd={d} ooo_bytes={d} l4_diag=conn_rx_cnt={d}", .{
                conn.slot,       conn.generation,   session.tcp_state,
                tcp.flags,       tcp.seq_num,       tcp.ack_num,
                tcp.payload_len, outcome.delivered, ctrl.rcv_nxt,
                ctrl.rcv_wnd,    ctrl.ooo_bytes,    deliver_mod.queueLenConn(self.rx.conn_rx_queues, conn),
            });
        }
        self.stats.payload_no_readable_log_tick +%= 1;
        if (readable > 0) {
            outcome.event_type = .recv_ready;
            outcome.delivered = readable;
        }
    }

    const fin_transition = advanceTcpStateOnFin(session, tcp);

    if ((tcp.flags & tcp_mod.TCP_FLAG_FIN) != 0 and (fin_transition.send_ack or session.tcp_state == .close_wait or session.tcp_state == .time_wait or session.tcp_state == .closing)) {
        // FIN consumes one sequence number; advance rcv_nxt before sending the ACK
        // so that ack_num == peer_seq + payload_len + 1.
        self.sessions.getTcpCtrl(session).rcv_nxt +%= 1;
        enqueueTemplatedAck(self, session, l3_proto, self.sessions.getTcpCtrl(session).snd_nxt, self.sessions.getTcpCtrl(session).rcv_nxt);
        // 对端发送 FIN 进入 close_wait 状态：启动 close_timeout 定时器（2MSL），
        // 防止应用层由于未 accept 或异常未调用 close 导致连接和 PacketBuf 在 CLOSE_WAIT 永久泄漏。
        if (session.tcp_state == .close_wait) {
            const close_timeout_ns = @as(u64, self.cfg.timers.tcp_msl_ms) * 2 * 1_000_000;
            _ = self.timer.schedule(self.last_now_ns + close_timeout_ns, .{ .tcp_close_timeout = session.pcb_id }) catch {
                swallowed.note(.timer_schedule);
            };
        }
    }

    probeAdd(self.platform, debug_mode, &self.perf_probe.tcp_state_path_ns, state_t0);
    return outcome;
}

/// TCP 快速解析元数据
/// 由 Engine 快速解析器（零拷贝路径）预解析的 TCP 字段，
/// 避免 handleTcpRx 中重复解析 TCP 头部，提升接收吞吐。
pub const TcpParsedMeta = struct {
    /// 源端口
    src_port: u16,
    /// 目标端口
    dst_port: u16,
    /// TCP 序列号
    seq_num: u32,
    /// TCP 确认号
    ack_num: u32,
    /// 接收窗口大小
    window: u16,
    /// TCP 标志位（SYN/ACK/FIN/RST 等）
    flags: u8,
    /// TCP 头部长度（字节）
    hlen: u8,
    /// 负载长度
    payload_len: u16,
    /// 流哈希值（用于连接查找加速）
    flow_hash: u32,
    /// TCP options retained by the batch parser so timestamp/SACK packets do
    /// not get reclassified as the no-options hot path.
    sack_permitted: bool = false,
    sack_blocks: [4]tcp_mod.SackBlock = [_]tcp_mod.SackBlock{.{ .left = 0, .right = 0 }} ** 4,
    sack_blocks_len: u8 = 0,
    tsval: ?u32 = null,
    tsecr: ?u32 = null,
    /// 对端 MSS / 窗口缩放（仅握手包带选项有意义）
    mss: ?u16 = null,
    wscale: ?u8 = null,
};

/// 处理 TCP 接收路径的主入口
/// 整合快速路径（flow cache、快速路径掩码检查）和慢速路径（协议解析分类、状态机推进）。
/// 处理逻辑包括：
/// 1. 如果有 meta 则使用快速解析元数据避免重复解析
/// 2. 尝试快速路径：flow cache 查找 → 快速路径处理（ACK-only / Data-only hot path）
/// 3. 回退到完整路径：协议分类 → 会话匹配 → 状态机推进 → 数据交付
///
/// 参数：
/// - self: Engine 实例（anytype 避免循环依赖）
/// - l3_proto: L3 协议类型
/// - src_ip/dst_ip: 源目 IPv4 地址
/// - peer_mac: 对端 MAC 地址
/// - buf: 数据包缓冲区
/// - meta: 可选快速解析元数据（由 Engine 预解析器提供）
/// - provided_session: 可选的预查找会话（由上层提供）
/// - src_ip6/dst_ip6: 可选的 IPv6 地址（仅 IPv6 路径使用）
pub fn handleTcpRx(
    self: anytype,
    l3_proto: EventL3Proto,
    src_ip: u32,
    dst_ip: u32,
    peer_mac: types.MacAddr,
    buf: *buffer_mod.PacketBuf,
    meta: ?TcpParsedMeta,
    provided_session: ?*session_table_mod.Session,
    src_ip6: ?types.Ipv6Addr,
    dst_ip6: ?types.Ipv6Addr,
) types.Error!void {
    const debug_mode = self.cfg.debug_mode;
    const packet_headroom = helpers.packetHeadroom(self.cfg);
    const persist_interval_ns = helpers.persistIntervalNs(self.cfg);
    const max_ooo_bytes = self.cfg.tables.max_ooo_bytes;
    const rx_fastpath_enabled = self.cfg.tcp.rx_fastpath_enabled;
    const family: session_types.AddressFamily = switch (l3_proto) {
        .ipv4, .arp => .ipv4,
        .ipv6 => .ipv6,
    };

    // ── Slow-path trace：受 debug_mode 保护，避免在极速数据面每包产生两次 clock_gettime 系统调用 ──
    const slow_t0 = if (debug_mode) perfNowNs(self.platform) else 0;
    var slow_conn_id: u64 = 0;
    var slow_tcp_state: u8 = 0;
    var slow_packet_len: u16 = 0;
    var slow_tcp_flags: u8 = 0;
    var slow_reason: []const u8 = "entry";
    defer {
        if (debug_mode) {
            const elapsed = perfNowNs(self.platform) - slow_t0;
            if (elapsed >= SLOW_TCP_RX_THRESHOLD_NS) {
                slowTcpRxLog(@intCast(self.shard_idx), slow_conn_id, slow_tcp_state, slow_packet_len, slow_tcp_flags, slow_reason, elapsed);
            }
        }
    }

    var tcp: tcp_mod.TcpView = undefined;
    var fast_session: ?*session_table_mod.Session = provided_session;

    if (meta) |m| {
        // Fast path candidate from Engine
        if (fast_session == null) {
            if (m.flow_hash == self.perf_probe.last_flow_hash) {
                fast_session = self.sessions.getByConnHandle(self.perf_probe.last_conn_handle);
            } else if (family == .ipv4) {
                if (self.sessions.findTcpConnForPacketFamily(dst_ip, m.dst_port, src_ip, m.src_port, family, m.flow_hash)) |s| {
                    if (s.tcp_state == .established) {
                        fast_session = s;
                        self.perf_probe.last_flow_hash = m.flow_hash;
                        self.perf_probe.last_conn_handle = s.connHandle();
                    }
                } else if (self.sessions.findTcpWildcardConnByLocalPortFamily(m.dst_port, family)) |s| {
                    fast_session = s;
                }
            }
        }

        // Engine fast-parser provides TCP offsets/fields on top of an L2 frame.
        // Materialize a TcpView from metadata and keep buf anchored at TCP header,
        // so downstream paths can consume payload_offset exactly once.
        buf.data_off += 14 + 20;
        buf.data_len = m.hlen + m.payload_len;
        tcp = .{
            .hdr = .{
                .src_port = m.src_port,
                .dst_port = m.dst_port,
                .seq_num = m.seq_num,
                .ack_num = m.ack_num,
                .data_offset_flags = tcp_mod.buildOffsetFlags(m.hlen / 4, m.flags),
                .window = m.window,
                .checksum = 0,
                .urgent_ptr = 0,
            },
            .seq_num = m.seq_num,
            .ack_num = m.ack_num,
            .data_offset = m.hlen,
            .flags = m.flags,
            .window = m.window,
            .payload_offset = m.hlen,
            .payload_len = m.payload_len,
            .options = &[_]u8{},
            .sack_permitted = m.sack_permitted,
            .sack_blocks = m.sack_blocks,
            .sack_blocks_len = m.sack_blocks_len,
            .tsval = m.tsval,
            .tsecr = m.tsecr,
            .mss = m.mss,
            .wscale = m.wscale,
        };
    } else {
        const parse_t0 = probeNow(self.platform, debug_mode);
        // NOTE 2026-08-25: the generic slow path (processFrame ipv4 generic)
        // already advances data_off to the TCP header before calling
        // handleTcpRx, so tcp_mod.parse reads the correct header here.
        tcp = try tcp_mod.parse(buf);
        probeAdd(self.platform, debug_mode, &self.perf_probe.tcp_parse_ns, parse_t0);
    }

    if ((tcp.flags & tcp_mod.TCP_FLAG_SYN) != 0) {
        self.stats.stage_rx_tcp_syn += 1;
        if (debug_mode) std.log.debug("handleTcpRx: engine=0x{x} worker={} SYN received from 0x{x}:{} to 0x{x}:{}, hlen={}, payload_len={}", .{ @intFromPtr(self), self.shard_idx, src_ip, tcp.hdr.src_port, dst_ip, tcp.hdr.dst_port, tcp.data_offset, tcp.payload_len });
    }

    const has_control_flags = (tcp.flags & (tcp_mod.TCP_FLAG_SYN | tcp_mod.TCP_FLAG_FIN | tcp_mod.TCP_FLAG_RST)) != 0;
    const has_payload = tcp.payload_len > 0;
    const has_ack = (tcp.flags & tcp_mod.TCP_FLAG_ACK) != 0;

    // P1-3: DoS 防护接入——纯 SYN 包（非 SYN-ACK）检查速率限制和半开连接上限
    // 仅在 last_now_ns > 0（运行态）且非测试环境时检查
    // 注意：测试环境通过 injectTestRx 注入帧，last_now_ns 可能为非零小值导致误杀
    if ((tcp.flags & tcp_mod.TCP_FLAG_SYN) != 0 and !has_ack and self.last_now_ns > 1_000_000_000) {
        if (!self.dos_protector.allowSyn(self.last_now_ns)) {
            if (debug_mode) std.log.debug("allowSyn FAILED: last_now_ns={} half_open={}", .{ self.last_now_ns, self.dos_protector.half_open_count });
            self.stats.tcp_dropped_dos_syn_rate_limit += 1;
            self.pool.free(buf);
            return;
        }
        self.dos_protector.incrementHalfOpen();
    }

    // 更新 slow trace 变量——tcp 解析完成，可获取 flags 和 payload_len
    slow_tcp_flags = tcp.flags;
    slow_packet_len = tcp.payload_len;
    slow_reason = "tcp_parsed";
    const ack_only_candidate = has_ack and !has_payload and !has_control_flags;
    const ctrl_t0 = probeNow(self.platform, debug_mode);
    var ctrl_ns_ptr: ?*u64 = null;
    var ctrl_calls_ptr: ?*u64 = null;
    if ((tcp.flags & tcp_mod.TCP_FLAG_RST) != 0) {
        ctrl_ns_ptr = &self.perf_probe.tcp_ctrl_rst_ns;
        ctrl_calls_ptr = &self.perf_probe.tcp_ctrl_rst_calls;
    } else if ((tcp.flags & tcp_mod.TCP_FLAG_SYN) != 0) {
        ctrl_ns_ptr = &self.perf_probe.tcp_ctrl_syn_ns;
        ctrl_calls_ptr = &self.perf_probe.tcp_ctrl_syn_calls;
    } else if ((tcp.flags & tcp_mod.TCP_FLAG_FIN) != 0) {
        ctrl_ns_ptr = &self.perf_probe.tcp_ctrl_fin_ns;
        ctrl_calls_ptr = &self.perf_probe.tcp_ctrl_fin_calls;
    } else if (has_ack and !has_payload) {
        ctrl_ns_ptr = &self.perf_probe.tcp_ctrl_ack_ns;
        ctrl_calls_ptr = &self.perf_probe.tcp_ctrl_ack_calls;
    }
    defer {
        if (ctrl_ns_ptr) |ns_ptr| {
            probeAdd(self.platform, debug_mode, ns_ptr, ctrl_t0);
            if (probeEnabled() and debug_mode and ctrl_calls_ptr != null) {
                ctrl_calls_ptr.?.* += 1;
            }
        }
    }

    if (rx_fastpath_enabled and !has_control_flags) {
        const lookup_t0 = probeNow(self.platform, debug_mode);
        var matched_fast = if (fast_session) |s| s else blk: {
            const flow_hash = if (meta) |m| m.flow_hash else null;
            if (family == .ipv4) {
                const flow_cache_t0 = probeNow(self.platform, debug_mode);
                if (self.rx.tcp_rx_flow_cache.lookup(src_ip, dst_ip, tcp.hdr.src_port, tcp.hdr.dst_port)) |cached_conn| {
                    self.stats.tcp_flow_cache_hits += 1;
                    probeAdd(self.platform, debug_mode, &self.perf_probe.tcp_session_lookup_flow_cache_ns, flow_cache_t0);
                    if (probeEnabled() and debug_mode) self.perf_probe.tcp_session_lookup_flow_cache_calls += 1;
                    if (self.sessions.getByConnHandle(cached_conn)) |s| break :blk s;
                } else {
                    self.stats.tcp_flow_cache_misses += 1;
                    probeAdd(self.platform, debug_mode, &self.perf_probe.tcp_session_lookup_flow_cache_ns, flow_cache_t0);
                    if (probeEnabled() and debug_mode) self.perf_probe.tcp_session_lookup_flow_cache_calls += 1;
                }
            }
            const unified_lookup_t0 = probeNow(self.platform, debug_mode);
            const unified = findTcpConnForPacketUnifiedWithProbe(self, dst_ip, tcp.hdr.dst_port, src_ip, tcp.hdr.src_port, family, flow_hash, src_ip6, debug_mode);
            probeAdd(self.platform, debug_mode, &self.perf_probe.tcp_session_lookup_unified_ns, unified_lookup_t0);
            if (probeEnabled() and debug_mode) self.perf_probe.tcp_session_lookup_unified_calls += 1;
            break :blk unified;
        };
        if (matched_fast) |session| {
            if (session.state == .listening) {
                matched_fast = null;
            } else if (session.tcp_state == .time_wait or session.tcp_state == .closed) {
                if ((tcp.flags & (tcp_mod.TCP_FLAG_FIN | tcp_mod.TCP_FLAG_RST)) == 0) {
                    matched_fast = null;
                }
            }
        }
        probeAdd(self.platform, debug_mode, &self.perf_probe.session_lookup_ns, lookup_t0);

        if (matched_fast) |session| {
            const conn = session.connHandle();
            if (family == .ipv4) {
                self.rx.tcp_rx_flow_cache.insert(src_ip, dst_ip, tcp.hdr.src_port, tcp.hdr.dst_port, conn);
            }
            // 更新 slow trace——fast path matched session
            slow_conn_id = @as(u64, conn.slot) | (@as(u64, conn.generation) << 32);
            slow_tcp_state = @intFromEnum(session.tcp_state);
            slow_reason = "fast_path";
            const outcome = try processMatchedSession(self, session, conn, l3_proto, family, src_ip, dst_ip, peer_mac, tcp, buf, debug_mode, has_payload, has_ack, max_ooo_bytes, persist_interval_ns);
            if (outcome.free_buf) self.pool.free(buf);
            if (outcome.event_type) |event_type| {
                if (event_type == .recv_ready and outcome.delivered == 0) return;
                if (event_type == .recv_ready and !self.sessions.getTcpCtrl(session).is_accepted) return;
                pushEventBestEffort(self, .{
                    .typ = event_type,
                    .conn = conn,
                    .listener = null,
                    .l3_proto = l3_proto,
                    .l4_proto = .tcp,
                    .readable_bytes = outcome.delivered,
                });
            }
            return;
        }

        if (ack_only_candidate) {
            // P0 fix: Don't drop pure ACKs that may be completing the 3-way handshake
            // on a listener port. These ACKs must reach the SYN cookie verification path
            // to create the pending accept entry before data packets arrive.
            const has_listener_for_port = self.sessions.findTcpListenerUnified(tcp.hdr.dst_port, family) != null;
            if (!has_listener_for_port) {
                self.pool.free(buf);
                return;
            }
            // else: let this ACK fall through to SYN cookie verification path
        }
    }

    const rx_ctx = rx_impl.RxCtx{ .sessions = &self.sessions, .tx_meta = &self.tx.pending_tx };
    if ((tcp.flags & tcp_mod.TCP_FLAG_SYN) != 0) {
        const syn_rx_classify_t0 = probeNow(self.platform, debug_mode);
        if (debug_mode) std.log.debug("about to call handleTcpParsed engine=0x{x} shard={}", .{ @intFromPtr(self), self.shard_idx });
        const result = try rx_impl.handleTcpParsed(rx_ctx, l3_proto, src_ip, dst_ip, tcp);
        if (debug_mode) std.log.debug("handleTcpRx: engine=0x{x} shard={} handleTcpParsed event_type={s}", .{ @intFromPtr(self), self.shard_idx, @tagName(result.event_type) });
        probeAdd(self.platform, debug_mode, &self.perf_probe.tcp_syn_rx_classify_ns, syn_rx_classify_t0);
        if (probeEnabled() and debug_mode) self.perf_probe.tcp_syn_rx_classify_calls += 1;
        if (probeEnabled() and debug_mode) {
            self.perf_probe.tcp_syn_rx_exact_match_ns += result.syn_rx_exact_match_ns;
            self.perf_probe.tcp_syn_rx_exact_match_calls += 1;
            self.perf_probe.tcp_syn_rx_listener_lookup_ns += result.syn_rx_listener_lookup_ns;
            self.perf_probe.tcp_syn_rx_listener_lookup_calls += 1;
            self.perf_probe.tcp_syn_rx_tx_meta_build_ns += result.syn_rx_tx_meta_build_ns;
            self.perf_probe.tcp_syn_rx_tx_meta_build_calls += 1;
        }
        if (result.event_type == .accept_ready) {
            // TCP_TW_REUSE: If a new SYN arrives for a tuple currently occupied by a
            // terminating or TIME_WAIT session, clean up the old session immediately so
            // the new connection can establish cleanly without port collision.
            if (self.cfg.timers.tcp_tw_reuse and family == .ipv4) {
                if (self.sessions.findTcpConnForPacketFamily(dst_ip, tcp.hdr.dst_port, src_ip, tcp.hdr.src_port, family, null)) |old_s| {
                    if (old_s.tcp_state == .time_wait or old_s.tcp_state == .closed or old_s.tcp_state == .fin_wait_1 or old_s.tcp_state == .fin_wait_2 or old_s.tcp_state == .last_ack or old_s.tcp_state == .closing) {
                        session_api.closeTimedOutTcpSession(self, old_s);
                    }
                }
            }
            const accept_ready_total_t0 = probeNow(self.platform, debug_mode);
            defer {
                probeAdd(self.platform, debug_mode, &self.perf_probe.tcp_syn_accept_ready_total_ns, accept_ready_total_t0);
                if (probeEnabled() and debug_mode) self.perf_probe.tcp_syn_accept_ready_total_calls += 1;
            }
            // P0 fix: zlink 使用 SYN Cookie 机制防御 SYN Flood，ISN 编码在 SYN-ACK seq_num 中
            // pending accept entry 应该只在 SYN Cookie 验证成功后（第三次握手 ACK）创建，
            // 此时才能从 tcp.ack_num 恢复正确的 snd_nxt = ISN + 1。
            // 如果在 SYN 接收路径提前创建 entry（snd_nxt=0 默认值），enqueuePendingAccept
            // 会拒绝重复 entry（tcp_table.zig 行 207-216），导致 accept() 取出错误 entry。
            // 修复：移除 SYN 接收路径的 enqueuePendingAccept，只在验证成功后创建。
            const pending_enqueued = false;

            const tcp_ctx = TcpCtx{
                .allocator = self.allocator,
                .pool = self.getPool(),
                .tx_ring = &self.tx.tx_ring,
                .timer = &self.timer,
                .sessions = &self.sessions,
                .cfg = self.cfg,
                .stats = &self.stats,
                .cc = self.cc,
                .platform = self.platform,
                .syn_cookie_key = self.syn_cookie_key,
                .last_now_ns = self.last_now_ns,
                .pending_tx = &self.tx.pending_tx,
            };

            const synack_branch_t0 = probeNow(self.platform, debug_mode);
            slow_reason = "synack_gen";
            defer {
                probeAdd(self.platform, debug_mode, &self.perf_probe.tcp_syn_synack_branch_total_ns, synack_branch_t0);
                if (probeEnabled() and debug_mode) self.perf_probe.tcp_syn_synack_branch_total_calls += 1;
            }
            const synack_build_t0 = probeNow(self.platform, debug_mode);
            if (debug_mode) std.log.debug("SYN received: local_port={}, remote_ip=0x{x}:{}, event_type={any}", .{ tcp.hdr.dst_port, src_ip, tcp.hdr.src_port, result.event_type });
            const ecn_requested = (tcp.flags & (tcp_mod.TCP_FLAG_ECE | tcp_mod.TCP_FLAG_CWR)) == (tcp_mod.TCP_FLAG_ECE | tcp_mod.TCP_FLAG_CWR);
            const syn_ack = if (family == .ipv4)
                generateSynAckFast(tcp_ctx, src_ip, dst_ip, tcp.hdr.src_port, tcp.hdr.dst_port, peer_mac, tcp.seq_num + 1, packet_headroom, ecn_requested, tcp.wscale)
            else
                generateSynAckV6Fast(tcp_ctx, src_ip6.?, dst_ip6.?, tcp.hdr.src_port, tcp.hdr.dst_port, peer_mac, tcp.seq_num + 1, packet_headroom, ecn_requested, tcp.wscale);
            if (syn_ack) |syn_ack_buf| {
                if (debug_mode) std.log.debug("SYN-ACK generated successfully. Pushing to tx_ring...", .{});
                probeAdd(self.platform, debug_mode, &self.perf_probe.tcp_synack_build_ns, synack_build_t0);
                if (probeEnabled() and debug_mode) self.perf_probe.tcp_synack_build_calls += 1;
                const synack_push_t0 = probeNow(self.platform, debug_mode);
                if (!self.tx.tx_ring.push(syn_ack_buf)) {
                    std.log.err("ZLINK SYN-ACK tx_ring.push failed!", .{});
                    self.pool.free(syn_ack_buf);
                } else {
                    if (debug_mode) std.log.debug("ZLINK SYN-ACK successfully pushed to tx_ring.", .{});
                    self.stats.tx_frames += 1;
                }
                probeAdd(self.platform, debug_mode, &self.perf_probe.tcp_synack_tx_ring_push_ns, synack_push_t0);
                if (probeEnabled() and debug_mode) self.perf_probe.tcp_synack_tx_ring_push_calls += 1;
            } else {
                std.log.err("ZLINK generateSynAckFast returned null! src_port={} dst_port={} headroom={}", .{ tcp.hdr.dst_port, tcp.hdr.src_port, packet_headroom });
                probeAdd(self.platform, debug_mode, &self.perf_probe.tcp_synack_build_ns, synack_build_t0);
                if (probeEnabled() and debug_mode) self.perf_probe.tcp_synack_build_calls += 1;
            }

            self.pool.free(buf);
            // 仅在 pending 成功入队时触发 accept_ready；
            // 队满时应用层不会收到提前的通知，待 cookie ACK 验证路径再通知。
            if (pending_enqueued) {
                const accept_event_emit_t0 = probeNow(self.platform, debug_mode);
                pushEventBestEffort(self, .{
                    .typ = .accept_ready,
                    .conn = null,
                    .listener = result.matched_listener,
                    .l3_proto = l3_proto,
                    .l4_proto = .tcp,
                    .readable_bytes = tcp.payload_len,
                });
                probeAdd(self.platform, debug_mode, &self.perf_probe.tcp_syn_accept_event_emit_ns, accept_event_emit_t0);
                if (probeEnabled() and debug_mode) self.perf_probe.tcp_syn_accept_event_emit_calls += 1;
            }
            return;
        }

        if (result.matched_conn) |conn| {
            if (self.sessions.getByConnHandle(conn)) |session| {
                if (family == .ipv4) {
                    self.rx.tcp_rx_flow_cache.insert(src_ip, dst_ip, tcp.hdr.src_port, tcp.hdr.dst_port, conn);
                }
                // 更新 slow trace——SYN path matched conn
                slow_conn_id = @as(u64, conn.slot) | (@as(u64, conn.generation) << 32);
                slow_tcp_state = @intFromEnum(session.tcp_state);
                slow_reason = "syn_matched";
                const outcome = try processMatchedSession(self, session, conn, l3_proto, family, src_ip, dst_ip, peer_mac, tcp, buf, debug_mode, result.payload_len > 0, has_ack, max_ooo_bytes, persist_interval_ns);
                if (outcome.free_buf) self.pool.free(buf);
                if (outcome.event_type) |event_type| {
                    if (event_type == .recv_ready and outcome.delivered == 0) return;
                    if (event_type == .recv_ready and !self.sessions.getTcpCtrl(session).is_accepted) return;
                    pushEventBestEffort(self, .{
                        .typ = event_type,
                        .conn = conn,
                        .listener = result.matched_listener,
                        .l3_proto = l3_proto,
                        .l4_proto = .tcp,
                        .readable_bytes = if (outcome.delivered > 0) outcome.delivered else result.payload_len,
                    });
                }
                return;
            }
        }

        self.pool.free(buf);
        pushEventBestEffort(self, .{
            .typ = result.event_type,
            .conn = result.matched_conn,
            .listener = result.matched_listener,
            .l3_proto = l3_proto,
            .l4_proto = .tcp,
            .readable_bytes = result.payload_len,
        });
        return;
    }

    const result = try rx_impl.handleTcpParsed(rx_ctx, l3_proto, src_ip, dst_ip, tcp);
    var matched_conn = result.matched_conn;
    if (matched_conn) |conn| {
        if (self.sessions.getByConnHandle(conn)) |session| {
            if (session.state == .listening) {
                matched_conn = null;
            } else if (session.tcp_state == .time_wait or session.tcp_state == .closed) {
                if ((tcp.flags & (tcp_mod.TCP_FLAG_FIN | tcp_mod.TCP_FLAG_RST)) == 0) {
                    matched_conn = null;
                }
            }
        }
    }
    if (family == .ipv4 and matched_conn != null and !has_control_flags) {
        self.rx.tcp_rx_flow_cache.insert(src_ip, dst_ip, tcp.hdr.src_port, tcp.hdr.dst_port, matched_conn.?);
    }
    if (matched_conn == null) {
        const lookup_t0 = probeNow(self.platform, debug_mode);
        slow_reason = "session_lookup";
        const flow_hash = if (meta) |m| m.flow_hash else null;
        if (family == .ipv4) {
            const flow_cache_t0 = probeNow(self.platform, debug_mode);
            if (self.rx.tcp_rx_flow_cache.lookup(src_ip, dst_ip, tcp.hdr.src_port, tcp.hdr.dst_port)) |cached_conn| {
                self.stats.tcp_flow_cache_hits += 1;
                probeAdd(self.platform, debug_mode, &self.perf_probe.tcp_session_lookup_flow_cache_ns, flow_cache_t0);
                if (probeEnabled() and debug_mode) self.perf_probe.tcp_session_lookup_flow_cache_calls += 1;
                matched_conn = cached_conn;
            } else {
                self.stats.tcp_flow_cache_misses += 1;
                probeAdd(self.platform, debug_mode, &self.perf_probe.tcp_session_lookup_flow_cache_ns, flow_cache_t0);
                if (probeEnabled() and debug_mode) self.perf_probe.tcp_session_lookup_flow_cache_calls += 1;
                const unified_lookup_t0 = probeNow(self.platform, debug_mode);
                if (findTcpConnForPacketUnifiedWithProbe(self, dst_ip, tcp.hdr.dst_port, src_ip, tcp.hdr.src_port, family, flow_hash, src_ip6, debug_mode)) |session| {
                    matched_conn = session.connHandle();
                }
                probeAdd(self.platform, debug_mode, &self.perf_probe.tcp_session_lookup_unified_ns, unified_lookup_t0);
                if (probeEnabled() and debug_mode) self.perf_probe.tcp_session_lookup_unified_calls += 1;
            }
        } else {
            const unified_lookup_t0 = probeNow(self.platform, debug_mode);
            if (findTcpConnForPacketUnifiedWithProbe(self, dst_ip, tcp.hdr.dst_port, src_ip, tcp.hdr.src_port, family, flow_hash, src_ip6, debug_mode)) |session| {
                matched_conn = session.connHandle();
            }
            probeAdd(self.platform, debug_mode, &self.perf_probe.tcp_session_lookup_unified_ns, unified_lookup_t0);
            if (probeEnabled() and debug_mode) self.perf_probe.tcp_session_lookup_unified_calls += 1;
        }
        probeAdd(self.platform, debug_mode, &self.perf_probe.session_lookup_ns, lookup_t0);
    }

    // A listener match on the third handshake ACK is only a classification
    // result. Let it reach SYN-cookie verification below; only SYN itself is
    // handled by the listener fast path above.
    if (result.event_type == .accept_ready and (tcp.flags & tcp_mod.TCP_FLAG_SYN) != 0) {
        self.pool.free(buf);
        return;
    }

    if (matched_conn == null and (tcp.flags & tcp_mod.TCP_FLAG_SYN) == 0) {
        const listener_lookup_t0 = probeNow(self.platform, debug_mode);
        slow_reason = "listener_cookie";
        const listener_session = self.sessions.findTcpListenerUnified(tcp.hdr.dst_port, family);
        probeAdd(self.platform, debug_mode, &self.perf_probe.tcp_syn_listener_lookup_ns, listener_lookup_t0);
        if (probeEnabled() and debug_mode) self.perf_probe.tcp_syn_listener_lookup_calls += 1;
        if (listener_session) |listener_session_found| {
            const listener_syn_cookie_branch_t0 = probeNow(self.platform, debug_mode);
            defer {
                probeAdd(self.platform, debug_mode, &self.perf_probe.tcp_syn_listener_syn_cookie_branch_total_ns, listener_syn_cookie_branch_t0);
                if (probeEnabled() and debug_mode) self.perf_probe.tcp_syn_listener_syn_cookie_branch_total_calls += 1;
            }
            var cookie_options: ?@import("../../l4/tcp/tcp_syn_cookie.zig").SynCookie.VerifiedOptions = null;
            if (has_ack) {
                const syn_cookie_t0 = probeNow(self.platform, debug_mode);
                const cookie = @import("../../l4/tcp/tcp_syn_cookie.zig").SynCookie.init(self.syn_cookie_key, self.cfg.tcp.syn_cookie_slot_seconds, self.cfg.tcp.syn_cookie_accepted_slots);
                cookie_options = if (family == .ipv4)
                    cookie.verifyWithOptions(tcp.ack_num, src_ip, dst_ip, tcp.hdr.src_port, tcp.hdr.dst_port, self.last_now_ns)
                else
                    cookie.verifyV6WithOptions(tcp.ack_num, src_ip6.?, dst_ip6.?, tcp.hdr.src_port, tcp.hdr.dst_port, self.last_now_ns);
                probeAdd(self.platform, debug_mode, &self.perf_probe.tcp_syn_cookie_verify_ns, syn_cookie_t0);
                if (probeEnabled() and debug_mode) self.perf_probe.tcp_syn_cookie_verify_calls += 1;
            }
            const syn_cookie_ok = cookie_options != null;
            // SYN_COOKIE_DIAG：Debug 模式下采样日志（前 16 次）
            if (builtin.mode == .Debug) {
                const cookie = @import("../../l4/tcp/tcp_syn_cookie.zig").SynCookie.init(
                    self.syn_cookie_key,
                    self.cfg.tcp.syn_cookie_slot_seconds,
                    self.cfg.tcp.syn_cookie_accepted_slots,
                );
                const current_slot = cookie.getTimestampSlot(self.last_now_ns);
                const expected_current = cookie.generate(src_ip, dst_ip, tcp.hdr.src_port, tcp.hdr.dst_port, current_slot);
                std.log.debug("SYN_COOKIE_DIAG src=0x{x}:{} dst=0x{x}:{} flags=0x{x} seq={} ack={} payload={} listener_slot={} cookie_ok={}", .{
                    src_ip,
                    tcp.hdr.src_port,
                    dst_ip,
                    tcp.hdr.dst_port,
                    tcp.flags,
                    tcp.seq_num,
                    tcp.ack_num,
                    tcp.payload_len,
                    listener_session_found.slot_index,
                    syn_cookie_ok,
                });
                std.log.debug("SYN_COOKIE_DIAG clock now_ns={} slot={} slot_seconds={} accepted_slots={} expected_current={} ack_minus_one={}", .{
                    self.last_now_ns,
                    current_slot,
                    self.cfg.tcp.syn_cookie_slot_seconds,
                    self.cfg.tcp.syn_cookie_accepted_slots,
                    expected_current,
                    tcp.ack_num -% 1,
                });
            }
            if (syn_cookie_ok) {
                // P0 fix: when data arrives before accept() (e.g. HTTP GET in same RX batch as 3-way handshake),
                // create the zlink connection inline and deliver the data directly.
                if (has_payload) {
                    const listener_ctrl = self.sessions.getTcpCtrl(listener_session_found);
                    _ = listener_ctrl.removePendingAccept(
                        family,
                        dst_ip,
                        src_ip,
                        src_ip6 orelse [_]u8{0} ** 16,
                        tcp.hdr.src_port,
                    );
                    if (self.cfg.timers.tcp_tw_reuse and family == .ipv4) {
                        if (self.sessions.findTcpConnForPacketFamily(dst_ip, tcp.hdr.dst_port, src_ip, tcp.hdr.src_port, family, null)) |old_s| {
                            if (old_s.tcp_state == .time_wait or old_s.tcp_state == .closed or old_s.tcp_state == .fin_wait_1 or old_s.tcp_state == .fin_wait_2 or old_s.tcp_state == .last_ack or old_s.tcp_state == .closing) {
                                session_api.closeTimedOutTcpSession(self, old_s);
                            }
                        }
                    }
                    const conn = if (family == .ipv6)
                        self.sessions.createAcceptedTcpHandleV6(tcp.hdr.dst_port, self.current_rx_queue_id) catch |err| {
                            if (builtin.mode == .Debug) std.log.debug("SYN_COOKIE_DIAG create_data_conn_failed err={s}", .{@errorName(err)});
                            self.pool.free(buf);
                            return;
                        }
                    else
                        self.sessions.createAcceptedTcpHandle(tcp.hdr.dst_port, self.current_rx_queue_id) catch |err| {
                            if (builtin.mode == .Debug) std.log.debug("SYN_COOKIE_DIAG create_data_conn_failed err={s}", .{@errorName(err)});
                            self.pool.free(buf);
                            return;
                        };
                    if (self.sessions.getByConnHandle(conn)) |accepted_session| {
                        const tcp_ctrl = initSynCookieSession(self, accepted_session, l3_proto, src_ip, dst_ip, src_ip6, dst_ip6, peer_mac, tcp, cookie_options.?.peer_wscale);
                        const outcome = processMatchedSession(
                            self,
                            accepted_session,
                            conn,
                            l3_proto,
                            family,
                            src_ip,
                            dst_ip,
                            peer_mac,
                            tcp,
                            buf,
                            debug_mode,
                            has_payload,
                            has_ack,
                            max_ooo_bytes,
                            persist_interval_ns,
                        ) catch {
                            self.pool.free(buf);
                            return;
                        };
                        if (outcome.free_buf) self.pool.free(buf);

                        // P0-FIX 2026-08-05: 仅发出单一 accept_ready 事件，移除重复的 .connected
                        // 推送。三次握手已在 SYN Cookie ACK 时完成，session 已 established。
                        // .accept_ready 触发 app 通过 accept_conn IPC 获取 conn_id，
                        // 避免 app 同时收到 .connected + .accept_ready 导致重复处理（accepts=24 虚高）。
                        if (!session_api.queuePendingAcceptAndNotify(self, listener_session_found.listenerHandle(), .{
                            .local_ip = dst_ip,
                            .local_ip6 = dst_ip6 orelse [_]u8{0} ** 16,
                            .remote_ip = src_ip,
                            .remote_ip6 = src_ip6 orelse [_]u8{0} ** 16,
                            .remote_port = tcp.hdr.src_port,
                            .rcv_nxt = tcp_ctrl.rcv_nxt,
                            .snd_nxt = tcp_ctrl.snd_nxt,
                            .peer_mac = peer_mac,
                            .rx_queue_id = self.current_rx_queue_id,
                            .conn_id = conn,
                            .ecn_enabled = tcp_ctrl.ecn_enabled,
                        }, l3_proto)) {
                            if (!outcome.free_buf) self.pool.free(buf);
                            return;
                        }

                        if (outcome.event_type) |ev_typ| {
                            if (ev_typ == .recv_ready and !tcp_ctrl.is_accepted) {
                                // Connection has not been accepted yet; payload is buffered in queue
                            } else {
                                pushEventBestEffort(self, .{
                                    .typ = ev_typ,
                                    .conn = conn,
                                    .listener = listener_session_found.listenerHandle(),
                                    .l3_proto = l3_proto,
                                    .l4_proto = .tcp,
                                    .readable_bytes = if (outcome.delivered > 0) outcome.delivered else tcp.payload_len,
                                });
                            }
                        }
                    } else {
                        self.pool.free(buf);
                    }
                    return;
                }

                // Pure ACK (3-way handshake completion) - existing path: enqueue pending accept
                // P0-FIX 2026-08-04: 纯 ACK 也立即创建 session（不再等待 app accept_conn）。
                // 原实现只 queuePendingAcceptAndNotify，session 要等 accept_conn IPC 才创建；
                // 若 GET 在 app accept 前独立到达（非同一 RX batch），matched_conn=null
                // 再次走 cookie 验证失败被丢弃 → 连接建立后 HTTP 请求永久超时。
                // 现在：ACK 时即建 session（established），GET 到达可正常匹配；
                // pending accept 流程保留，accept_conn 可正常取出。
                {
                    const listener_ctrl = self.sessions.getTcpCtrl(listener_session_found);
                    _ = listener_ctrl.removePendingAccept(
                        family,
                        dst_ip,
                        src_ip,
                        src_ip6 orelse [_]u8{0} ** 16,
                        tcp.hdr.src_port,
                    );
                    if (self.cfg.timers.tcp_tw_reuse and family == .ipv4) {
                        if (self.sessions.findTcpConnForPacketFamily(dst_ip, tcp.hdr.dst_port, src_ip, tcp.hdr.src_port, family, null)) |old_s| {
                            if (old_s.tcp_state == .time_wait or old_s.tcp_state == .closed or old_s.tcp_state == .fin_wait_1 or old_s.tcp_state == .fin_wait_2 or old_s.tcp_state == .last_ack or old_s.tcp_state == .closing) {
                                session_api.closeTimedOutTcpSession(self, old_s);
                            }
                        }
                    }
                    const conn = if (family == .ipv6)
                        self.sessions.createAcceptedTcpHandleV6(tcp.hdr.dst_port, self.current_rx_queue_id) catch |err| {
                            if (builtin.mode == .Debug) std.log.debug("SYN_COOKIE_DIAG create_ack_conn_failed err={s}", .{@errorName(err)});
                            self.pool.free(buf);
                            return;
                        }
                    else
                        self.sessions.createAcceptedTcpHandle(tcp.hdr.dst_port, self.current_rx_queue_id) catch |err| {
                            if (builtin.mode == .Debug) std.log.debug("SYN_COOKIE_DIAG create_ack_conn_failed err={s}", .{@errorName(err)});
                            self.pool.free(buf);
                            return;
                        };
                    var conn_ecn = false;
                    if (self.sessions.getByConnHandle(conn)) |accepted_session| {
                        const tcp_ctrl = initSynCookieSession(self, accepted_session, l3_proto, src_ip, dst_ip, src_ip6, dst_ip6, peer_mac, tcp, cookie_options.?.peer_wscale);
                        conn_ecn = tcp_ctrl.ecn_enabled;
                    }
                    // P0-FIX 2026-08-05: 同 SYN Cookie + data 路径，仅 push .accept_ready
                    if (!session_api.queuePendingAcceptAndNotify(self, listener_session_found.listenerHandle(), .{
                        .local_ip = dst_ip,
                        .local_ip6 = dst_ip6 orelse [_]u8{0} ** 16,
                        .remote_ip = src_ip,
                        .remote_ip6 = src_ip6 orelse [_]u8{0} ** 16,
                        .remote_port = tcp.hdr.src_port,
                        .rcv_nxt = tcp.seq_num,
                        .snd_nxt = tcp.ack_num,
                        .peer_mac = peer_mac,
                        .rx_queue_id = self.current_rx_queue_id,
                        .conn_id = conn,
                        .ecn_enabled = conn_ecn,
                    }, l3_proto)) {
                        self.pool.free(buf);
                        return;
                    }
                }

                self.pool.free(buf);
                return;
            }

            // [REFACTOR] Converge listener flow: if port has a listener but no accepted connection
            // has been taken via accept(), we drop the packet instead of pushing a "naked payload" event.
            if (debug_mode and probeEnabled()) {
                std.log.debug("ZLINK listener packet dropped before conn match tcp_state? flags=0x{x} has_ack={} payload_len={} listener_port={}", .{
                    tcp.flags,
                    has_ack,
                    tcp.payload_len,
                    tcp.hdr.dst_port,
                });
            }
            self.pool.free(buf);
            return;
        }
    }

    if (matched_conn) |conn| {
        if (self.sessions.getByConnHandle(conn)) |session| {
            if (family == .ipv4) {
                self.rx.tcp_rx_flow_cache.insert(src_ip, dst_ip, tcp.hdr.src_port, tcp.hdr.dst_port, conn);
            }
            // 更新 slow trace——慢路径 matched conn
            slow_conn_id = @as(u64, conn.slot) | (@as(u64, conn.generation) << 32);
            slow_tcp_state = @intFromEnum(session.tcp_state);
            slow_reason = "slow_path";
            const outcome = try processMatchedSession(self, session, conn, l3_proto, family, src_ip, dst_ip, peer_mac, tcp, buf, debug_mode, result.payload_len > 0, has_ack, max_ooo_bytes, persist_interval_ns);
            if (outcome.free_buf) self.pool.free(buf);
            // 事件合并逻辑：
            // - 如果 processMatchedSession 产生了事件（如 recv_ready），优先使用它
            // - 否则，如果 handleTcpParsed 分类为 closed/reset，使用该事件
            // - 关键修复：当 data+FIN 同时到达时，先推送 recv_ready，再推送 closed
            const effective_event_type = outcome.event_type orelse switch (result.event_type) {
                .closed, .reset => result.event_type,
                else => null,
            };
            if (effective_event_type) |event_type| {
                if (event_type == .recv_ready and outcome.delivered == 0) return;
                if (debug_mode and probeEnabled() and event_type == .connected) {
                    std.log.info("ZLINK matched-session connected conn_slot={} tcp_state={any} flags=0x{x} has_ack={} payload_len={}", .{
                        conn.slot,
                        session.tcp_state,
                        tcp.flags,
                        has_ack,
                        tcp.payload_len,
                    });
                }
                if (event_type == .closed or event_type == .reset) {
                    if (debug_mode) std.log.info("[TCP_CLOSE] path=matched_session conn_slot={} event={any} state={any} flags=0x{x} payload_len={} delivered={}", .{ conn.slot, event_type, session.tcp_state, tcp.flags, tcp.payload_len, outcome.delivered });
                }
                if (event_type == .recv_ready and !self.sessions.getTcpCtrl(session).is_accepted) return;
                pushEventBestEffort(self, .{
                    .typ = event_type,
                    .conn = conn,
                    .listener = result.matched_listener,
                    .l3_proto = l3_proto,
                    .l4_proto = .tcp,
                    .readable_bytes = if (outcome.delivered > 0) outcome.delivered else result.payload_len,
                });
                // 关键修复：当 outcome 产生了 recv_ready 但 result 分类为 closed/reset 时，
                // 需要额外推送 closed/reset 事件，确保应用层知道连接已半关闭。
                // 这解决了 FIN+data 包导致 .closed 事件丢失的问题。
                if (outcome.event_type) |oe| {
                    if (oe == .recv_ready and (result.event_type == .closed or result.event_type == .reset)) {
                        pushEventBestEffort(self, .{
                            .typ = result.event_type,
                            .conn = conn,
                            .listener = result.matched_listener,
                            .l3_proto = l3_proto,
                            .l4_proto = .tcp,
                            .readable_bytes = 0,
                        });
                    }
                }
            }
            return;
        }
    }

    self.pool.free(buf);

    if (result.event_type == .recv_ready and result.payload_len == 0) {
        return;
    }

    if (result.event_type != .connected or matched_conn == null) {
        if (result.event_type == .closed or result.event_type == .reset) {
            if (debug_mode) std.log.info("[TCP_CLOSE] path=rx_classify conn_slot={} event={any} flags=0x{x} payload_len={}", .{ if (matched_conn) |c| c.slot else @as(u32, 0), result.event_type, tcp.flags, tcp.payload_len });
        }
        pushEventBestEffort(self, .{
            .typ = result.event_type,
            .conn = matched_conn,
            .listener = result.matched_listener,
            .l3_proto = l3_proto,
            .l4_proto = .tcp,
            .readable_bytes = result.payload_len,
        });
    }
}

test "engine_tcp: RFC5961 §4 window heuristic honors legit flow-control shrink but rejects blind shrink" {
    const testing = std.testing;
    // seq==una 的纯窗口更新：即使缩到 0 也应接受（正常流控关闭窗口）
    try testing.expect(rfc5961MayUpdateWindow(1000, 1000, 1000, 5000, 0));
    // ack 推进左边界：接受新窗口
    try testing.expect(rfc5961MayUpdateWindow(1000, 1200, 1000, 5000, 3000));
    // 离路伪造：seq 远小于 una、ack 不推进、右边界倒退 → 忽略 SEG.WIN
    try testing.expect(!rfc5961MayUpdateWindow(100, 1000, 1000, 5000, 10));
    // 序列号回绕边界：una 接近 maxInt，seq==una 仍接受缩窗
    const una = std.math.maxInt(u32) -% 10;
    try testing.expect(rfc5961MayUpdateWindow(una, una, una, 4000, 0));
}

test "engine_tcp: RFC5961 challenge ACK token bucket rate-limits within a one-second window" {
    const testing = std.testing;
    var ctrl: session_table_mod.TcpSession = .{};
    // 同一秒内前 100 个令牌可消耗
    var i: u32 = 0;
    while (i < 100) : (i += 1) {
        try testing.expect(challengeAllowed(&ctrl, 100, 0));
    }
    // 第 101 个在同窗口被拒绝
    try testing.expect(!challengeAllowed(&ctrl, 100, 0));
    // 进入下一秒窗口后恢复
    try testing.expect(challengeAllowed(&ctrl, 100, std.time.ns_per_s));
    // rate 0 表示不限速
    var ctrl2: session_table_mod.TcpSession = .{};
    var k: u32 = 0;
    while (k < 1000) : (k += 1) {
        try testing.expect(challengeAllowed(&ctrl2, 0, 0));
    }
}
