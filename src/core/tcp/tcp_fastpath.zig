//! TCP 快路径判定与接收处理。
const std = @import("std");
const types = @import("../types.zig");
const buffer_mod = @import("../../mem/buffer.zig");
const session_table_mod = @import("../../session/table.zig");
const session_types = @import("../../session/types.zig");
const tcp_mod = @import("../../l4/tcp/tcp.zig");
const event_mod = @import("../event.zig");
const helpers = @import("../engine_helpers.zig");
const session_api = @import("../engine_session_api.zig");
const deliver_mod = @import("../../session/deliver.zig");
const tcp_control = @import("tcp_control.zig");
const syn_cookie_handler = @import("tcp_syn_cookie_handler.zig");
const tcp_events = @import("tcp_events.zig");
const swallowed = @import("../../utils/swallowed.zig");
const diagLogTcpClose = @import("../engine_session_shared.zig").diagLogTcpClose;

const EventL3Proto = event_mod.EventL3Proto;
const EventType = event_mod.EventType;
const processTcpAck = tcp_control.processTcpAck;
const insertAndDeliverOoo = tcp_control.insertAndDeliverOoo;
const buildAckTemplate = tcp_control.buildAckTemplate;
const enqueueTemplatedAck = tcp_control.enqueueTemplatedAck;
const enqueueSackAck = tcp_control.enqueueSackAck;
const updatePawsTimestamp = tcp_control.updatePawsTimestamp;
const shouldDropForPaws = tcp_control.shouldDropForPaws;
const advanceTcpStateOnFin = tcp_control.advanceTcpStateOnFin;
const handleSynReceivedAck = tcp_control.handleSynReceivedAck;
const handleSynSentSynAck = tcp_control.handleSynSentSynAck;
const handleFinWaitAck = tcp_control.handleFinWaitAck;
const enqueueTcpControlPacket = tcp_control.enqueueTcpControlPacket;
const perfNowNs = tcp_control.perfNowNs;
const probeEnabled = tcp_control.probeEnabled;
const probeNow = tcp_control.probeNow;
const probeAdd = tcp_control.probeAdd;
const maybeBindTupleFromPacket = tcp_control.maybeBindTupleFromPacket;
const queueReadableBytes = tcp_control.queueReadableBytes;
const challengeAllowed = tcp_control.challengeAllowed;
const rfc5961MayUpdateWindow = tcp_control.rfc5961MayUpdateWindow;
const clonePayloadToStableBuffer = syn_cookie_handler.clonePayloadToStableBuffer;
const pushEventBestEffort = tcp_events.pushEventBestEffort;

// 快路径掩码位定义
// 当 session.fast_path_mask == FP_MASK_STABLE（或 FP_MASK_STABLE_SACK）时，可使用热路径。
// FP_MASK_STABLE      — 无 SACK、无时间戳、无 rtx 队列（基线连接）
// FP_MASK_STABLE_SACK — 已协商 SACK，但无时间戳、无 rtx 队列
// 两种掩码都采用相同的热路径逻辑；只有 SACK-ACK 响应不同。
pub const FP_BIT_ESTABLISHED: u32 = 1 << 0;
pub const FP_BIT_NO_TS: u32 = 1 << 1;
pub const FP_BIT_NO_SACK: u32 = 1 << 2;
pub const FP_BIT_NO_RTX: u32 = 1 << 3;
/// 经典（无 SACK、无 TS）快路径 — 全部 4 位都置位。
pub const FP_MASK_STABLE: u32 = FP_BIT_ESTABLISHED | FP_BIT_NO_TS | FP_BIT_NO_SACK | FP_BIT_NO_RTX;
/// 支持 SACK（无 TS）的快路径 — 缺少 FP_BIT_NO_SACK。
/// 现代 OS 协议栈总会协商 SACK；若没有该掩码，它们将总是
/// 落入慢路径，导致约 18 倍吞吐回退。
pub const FP_MASK_STABLE_SACK: u32 = FP_BIT_ESTABLISHED | FP_BIT_NO_TS | FP_BIT_NO_RTX;

/// 当会话掩码符合无时间戳热路径条件时返回 true
/// （经典或支持 SACK 的变体）。
pub inline fn isFpMaskStableNoTs(mask: u32) bool {
    // FP_MASK_STABLE（0b1111）和 FP_MASK_STABLE_SACK（0b1011）都设置了
    // ESTABLISHED + NO_TS + NO_RTX；它们只在 NO_SACK 上不同。
    // 检查这三个公共位等价于同时接受两种掩码。
    const COMMON: u32 = FP_BIT_ESTABLISHED | FP_BIT_NO_TS | FP_BIT_NO_RTX;
    return (mask & COMMON) == COMMON;
}

/// 在任何可能影响快路径的状态变化之后调用。
/// 开销：4 次比较 + 4 次位运算 — 远低于每包 10 多次串行检查。
///
/// 头部预测（历史任务6 2026-09-09）：fast_path_expected 镜像
/// 热会话条目中的权威 rcv_nxt。数据热路径会首先将
/// 数据包 seq 与该字段比较（无需加载冷 TcpSession 就能拒绝
/// 重传/乱序段）；只有匹配之后才付出冷缓存行
/// 读取代价来做窗口/乱序校验。热路径中每次推进 rcv_nxt 都必须
/// 同步推进 fast_path_expected，否则过时的预测会静默
/// 拒绝有效的按序数据段。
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

/// 在解释第三次 ACK 的通告窗口之前，先恢复 SYN cookie 中
/// 编码的对端 WS。Cookie 模式不保留 SYN 状态。
pub fn initPassiveTcpParams(cfg: helpers.Config, v6: bool, ctrl: *session_table_mod.TcpSession, peer_window: u16, peer_wscale: ?u8) void {
    const opt = helpers.synOptionLayout(cfg, v6);
    ctrl.rcv_wscale = if (opt.wscale) |ws| ws else 0;
    ctrl.wscale_ok = opt.wscale != null and peer_wscale != null;
    ctrl.snd_wscale = if (ctrl.wscale_ok) peer_wscale.? else 0;
    ctrl.peer_mss = 0;
    ctrl.snd_mss = opt.mss;
    ctrl.snd_wnd = @as(u32, peer_window) << @as(u5, @intCast(ctrl.snd_wscale));
}

/// TCP 会话接收处理结果
pub const SessionRxOutcome = struct {
    /// 是否需要释放原始数据包缓冲区
    free_buf: bool = true,
    /// 本次已交付的数据字节数
    delivered: u32 = 0,
    /// 触发的事件类型（如果有）
    event_type: ?EventType = null,
};

pub inline fn shouldFlushAckNow(self: anytype, session: *const session_table_mod.Session, force_immediate: bool) bool {
    if (force_immediate) return true;
    if (session.unacked_pkts >= 2 or session.rcv_wnd == 0) return true;
    // 跨进程部署下 TX 环在 ACK 决策点必然为空（响应还在应用管道里），
    // 下面的自适应启发式会退化为每请求一个独立纯 ACK。见 config.tcp.defer_pure_ack。
    if (self.cfg.tcp.defer_pure_ack) return false;
    // P0-PERF: 自适应延时 ACK（Adaptive Delayed ACK）
    // 当 TX 环为空（轻载/单请求低排队）时，立即发送纯 ACK 消除客户端开窗延迟；
    // 当 TX 环有滞留（重载/高并发排队）时，抑制独立纯 ACK 实行捎带确认，削减 50% 小包流量！
    return self.tx.tx_ring.depth() == 0;
}

pub inline fn noteDeliveredDataAck(self: anytype, session: *session_table_mod.Session, l3_proto: EventL3Proto, force_immediate: bool) void {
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
    } else {
        // 延时 ACK 上限（RFC 1122 §4.2.3.2）：本次 ACK 被推迟后，挂单飞定时器上限。
        // 若期间响应数据段搭载了 ACK（unacked_pkts 清零），定时器到期检查到 0 直接
        // 收敛；否则到期由 handleRawTimerEvent(.tcp_delayed_ack) 补发纯 ACK。
        const tcp_ctrl = self.sessions.getTcpCtrl(session);
        if (tcp_ctrl.delayed_ack_timer_id == 0) {
            const timeout_ns = @as(u64, self.cfg.tcp.delayed_ack_timeout_ms) * 1_000_000;
            tcp_ctrl.delayed_ack_timer_id = self.timer.schedule(self.last_now_ns + timeout_ns, .{ .tcp_delayed_ack = session.pcb_id }) catch 0;
        }
    }
}

pub inline fn updateScaledSendWindow(target: anytype, tcp: tcp_mod.TcpView, rfc5961_enabled: bool) void {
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

/// 仅 ACK 热路径：单次掩码检查替代 10 多个串行条件。
/// 接受 FP_MASK_STABLE（无 SACK）与 FP_MASK_STABLE_SACK（已协商 SACK），
/// 使总会协商 SACK 的现代 TCP 协议栈不会被永久排除。
pub inline fn isAckOnlyEstablishedHotPath(self: anytype, session: *const session_table_mod.Session, tcp: tcp_mod.TcpView, has_payload: bool, has_ack: bool) bool {
    _ = self;
    if (!has_ack or has_payload) return false;
    // 同时接受 STABLE 和 STABLE_SACK 掩码（established + no-TS + no-RTX）。
    if (!isFpMaskStableNoTs(session.fast_path_mask)) return false;
    // 每包易变字段（无法预计算）
    if ((tcp.flags & (tcp_mod.TCP_FLAG_SYN | tcp_mod.TCP_FLAG_FIN | tcp_mod.TCP_FLAG_RST)) != 0) return false;
    // 注意：tcp.sack_permitted 仅在 SYN/SYN-ACK 选项中设置；DATA 数据包从不
    // 携带它，因此这里检查它实际上没有作用 — 但为了安全仍保留。
    if (tcp.tsval != null or tcp.sack_blocks_len != 0) return false;
    // P1-2: 直接读取热字段 session.snd_una / snd_nxt，完全消除冷区 cache miss
    return tcp_mod.seqLe(session.snd_una, tcp.ack_num) and tcp_mod.seqLe(tcp.ack_num, session.snd_nxt);
}

/// 数据热路径：头部预测 seq 门（热字段）+ 按序/窗口校验。
/// 预测的下一个 RX seq 镜像在热条目（fast_path_expected）中，因此
/// 重传/乱序段可以在任何冷 TcpSession 读取之前用单次热缓存行比较
/// 被拒绝；只有预测匹配之后才付出冷缓存行
/// 读取代价来校验 ooo_bytes / snd 窗口。(历史任务6 2026-09-09)
///
/// 接受 FP_MASK_STABLE（无 SACK）与 FP_MASK_STABLE_SACK（已协商 SACK）。
/// 按序 DATA 数据包从不携带 SACK-Permitted（Kind=4）选项；它们只出现
/// 在 SYN/SYN-ACK 中。这里检查 tcp.sack_permitted 曾是语义错误。
pub inline fn isDataOnlyEstablishedHotPath(self: anytype, session: *const session_table_mod.Session, tcp: tcp_mod.TcpView, has_payload: bool, has_ack: bool) bool {
    _ = self;
    if (!has_ack or !has_payload) return false;
    // 同时接受 STABLE 和 STABLE_SACK 掩码。
    if (!isFpMaskStableNoTs(session.fast_path_mask)) return false;
    if ((tcp.flags & (tcp_mod.TCP_FLAG_SYN | tcp_mod.TCP_FLAG_FIN | tcp_mod.TCP_FLAG_RST)) != 0) return false;
    // tcp.sack_permitted 只从 SYN 选项解析，从不由 DATA 解析；跳过它。
    // tcp.sack_blocks_len != 0 表示本包携带对端的 SACK 块（来自远端的
    // 乱序通知）；拒绝它以便在慢路径上遍历 SACK scoreboard。
    if (tcp.tsval != null or tcp.sack_blocks_len != 0) return false;
    // 头部预测：仅用热条目中镜像的期望 seq
    // 拒绝乱序/重传数据段。
    if (tcp.seq_num != session.fast_path_expected) return false;
    // P1-2: 直接读取热字段 session.has_ooo / rcv_nxt / snd_una / snd_nxt，热路径完全不碰冷结构！
    if (session.has_ooo) return false;
    // payload 必须严格按序；ACK 允许在 [snd_una, snd_nxt] 窗口内（keep-alive 下
    // 请求通常携带对前一响应的确认），避免整个 HTTP 周期都走慢路径。
    return session.rcv_nxt == session.fast_path_expected and
        tcp_mod.seqLe(session.snd_una, tcp.ack_num) and tcp_mod.seqLe(tcp.ack_num, session.snd_nxt);
}

/// 时间戳 DATA 快路径：时间戳在真实 TCP 客户端中很常见，但
/// 它们不能使用无选项快路径掩码。在保留下方 PAWS 校验的同时，
/// 维持同样严格的有序与窗口检查；带 SACK/OOO 或无效序列号的
/// 数据包仍走通用路径。
/// 时间戳 DATA 快路径：时间戳在真实 TCP 客户端中很常见，但
/// 它们不能使用无选项快路径掩码。在保留下方 PAWS 校验的同时，
/// 维持同样严格的有序与窗口检查；带 SACK/OOO 或无效序列号的
/// 数据包仍走通用路径。
/// tcp.sack_permitted 从不出现在 DATA 数据包上（仅 SYN 选项）。
pub inline fn isTimestampDataHotPath(session: *const session_table_mod.Session, tcp_ctrl: *const session_table_mod.TcpSession, tcp: tcp_mod.TcpView, has_payload: bool, has_ack: bool) bool {
    if (!has_ack or !has_payload) return false;
    if (session.tcp_state != .established) return false;
    if ((tcp.flags & (tcp_mod.TCP_FLAG_SYN | tcp_mod.TCP_FLAG_FIN | tcp_mod.TCP_FLAG_RST)) != 0) return false;
    // 要求时间戳选项；若对端正在发送 SACK 块（乱序通知）则拒绝。
    // 不要检查 tcp.sack_permitted — 该字段只从 SYN 选项解析。
    if (tcp.tsval == null or tcp.sack_blocks_len != 0) return false;
    if (tcp_ctrl.ooo_bytes != 0) return false;
    return tcp.seq_num == tcp_ctrl.rcv_nxt and
        tcp_mod.seqLe(tcp_ctrl.snd_una, tcp.ack_num) and tcp_mod.seqLe(tcp.ack_num, tcp_ctrl.snd_nxt);
}

inline fn diagNoteEventAttempt(self: anytype, session: anytype) void {
    if (@hasField(@TypeOf(self.*), "session_diag_enabled") and self.session_diag_enabled) {
        const ctrl = self.sessions.getTcpCtrl(session);
        ctrl.dbg_last_event_ns = self.last_now_ns;
        ctrl.dbg_events +%= 1;
    }
}

/// 处理已匹配会话的 TCP 数据包
/// 这是 TCP 接收路径的核心处理函数，在会话已找到后执行：
/// - 快速路径检查（ACK-only hot path / Data-only hot path）
/// - PAWS 时间戳检查
/// - TCP 状态机推进（SYN_SENT/SYN_RECEIVED/FIN_WAIT_1/LAST_ACK 等）
/// - 数据交付（零拷贝或克隆路径）
/// - OOO 数据插入与交付
/// - ACK 处理（窗口更新、RTT 计算、快速重传）
pub fn processMatchedSession(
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

    const initial_ctrl = self.sessions.getTcpCtrl(session);
    initial_ctrl.dst_mac = peer_mac;
    session.last_rx_ns = self.last_now_ns;
    if (@hasField(@TypeOf(self.*), "session_diag_enabled") and self.session_diag_enabled and has_payload) {
        initial_ctrl.dbg_last_rx_payload_ns = self.last_now_ns;
        initial_ctrl.dbg_last_rx_seq = tcp.seq_num;
        initial_ctrl.dbg_last_rx_flags = tcp.flags;
        initial_ctrl.dbg_last_rx_len = tcp.payload_len;
        initial_ctrl.dbg_rx_payloads +%= 1;
        if (tcp_mod.seqLt(tcp.seq_num, initial_ctrl.rcv_nxt)) initial_ctrl.dbg_dup_rx +%= 1;
    }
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
        tcp_control.cancelDelayedAckTimer(self, session);
        diagLogTcpClose(self, session, "rst_rx");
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
        if (outcome.event_type == .recv_ready) diagNoteEventAttempt(self, session);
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
        if (outcome.event_type == .recv_ready) diagNoteEventAttempt(self, session);
        return outcome;
    }

    // 历史任务6 2026-09-09: 移除遗留 fast_candidate 重复块。该块无条件投递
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
        // 保留预置的 rcv_nxt（测试和预先 accept 的连接路径可能显式设置它）。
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
            // 连接 RX 队列按可复用的会话槽位索引。
            // 关闭会话前先排空它，否则排队的 PacketBuf
            // 会在槽位复用后残留，之后 recvPacket() 可能观察到已释放的
            // Engine 池条目（refcnt=0）。
            deliver_mod.clearConnQueue(self.getPool(), self.rx.conn_rx_queues, conn);
            tcp_control.cancelDelayedAckTimer(self, session);
            diagLogTcpClose(self, session, "last_ack_ack");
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
        // DIAG（有界）：载荷已接收但未产生读事件——
        // 冻结特征。记录 conn/session/tcp 状态与序列号。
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
        if (outcome.event_type == .recv_ready) diagNoteEventAttempt(self, session);
    }

    const fin_transition = advanceTcpStateOnFin(session, tcp);

    if ((tcp.flags & tcp_mod.TCP_FLAG_FIN) != 0 and (fin_transition.send_ack or session.tcp_state == .close_wait or session.tcp_state == .time_wait or session.tcp_state == .closing)) {
        // FIN 消耗一个序列号；发送 ACK 之前推进 rcv_nxt，
        // 使 ack_num == peer_seq + payload_len + 1。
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

test "tcp_fastpath: shouldFlushAckNow 门控 defer_pure_ack 且保留 RFC1122 立即 ACK 路径" {
    const testing = std.testing;
    const spsc_ring_mod = @import("../../mem/spsc_ring.zig");

    const MockCfg = struct { tcp: struct { defer_pure_ack: bool = false } };
    const MockSelf = struct {
        cfg: MockCfg,
        tx: struct { tx_ring: *spsc_ring_mod.SpscRing },
    };

    var ring = try spsc_ring_mod.SpscRing.init(testing.allocator, 8);
    defer ring.deinit(testing.allocator);
    try testing.expectEqual(@as(u32, 0), ring.depth());

    var session = std.mem.zeroes(session_table_mod.Session);
    session.rcv_wnd = 65535;
    session.unacked_pkts = 1;

    var mock = MockSelf{ .cfg = .{ .tcp = .{ .defer_pure_ack = false } }, .tx = .{ .tx_ring = &ring } };

    // TX 环为空 + 未开门控：沿用旧自适应启发式 -> 立即发独立纯 ACK。
    try testing.expect(shouldFlushAckNow(&mock, &session, false));

    // 打开门控：抑制独立纯 ACK，交由后续数据段搭载（跨进程部署的正确行为）。
    mock.cfg.tcp.defer_pure_ack = true;
    try testing.expect(!shouldFlushAckNow(&mock, &session, false));

    // force_immediate（enable_delayed_ack=false）优先级最高，门控不得覆盖。
    try testing.expect(shouldFlushAckNow(&mock, &session, true));

    // RFC 1122：每 2 个满段必须 ACK —— 门控打开时仍须立即发出。
    session.unacked_pkts = 2;
    try testing.expect(shouldFlushAckNow(&mock, &session, false));

    // 零窗口探测必须立即 ACK，否则对端无法获知窗口已打开。
    session.unacked_pkts = 1;
    session.rcv_wnd = 0;
    try testing.expect(shouldFlushAckNow(&mock, &session, false));
}
