//! Engine TCP 处理实现。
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
const dos_protection = @import("../dos_protection.zig");

pub const EventL3Proto = event_mod.EventL3Proto;
const tcp_control = @import("tcp_control.zig");
pub const processTcpAck = tcp_control.processTcpAck;
pub const insertAndDeliverOoo = tcp_control.insertAndDeliverOoo;
pub const buildTcpControlPacket = tcp_control.buildTcpControlPacket;
pub const buildTcpControlPacketWithOptions = tcp_control.buildTcpControlPacketWithOptions;
pub const buildAckTemplate = tcp_control.buildAckTemplate;
pub const enqueueTemplatedAck = tcp_control.enqueueTemplatedAck;
pub const enqueueSackAck = tcp_control.enqueueSackAck;
pub const updatePawsTimestamp = tcp_control.updatePawsTimestamp;
pub const shouldDropForPaws = tcp_control.shouldDropForPaws;
pub const advanceTcpStateOnFin = tcp_control.advanceTcpStateOnFin;
pub const beginActiveOpen = tcp_control.beginActiveOpen;
pub const beginLocalClose = tcp_control.beginLocalClose;
pub const acceptWithSynCookie = tcp_control.acceptWithSynCookie;
pub const handleSynReceivedAck = tcp_control.handleSynReceivedAck;
pub const handleSynSentSynAck = tcp_control.handleSynSentSynAck;
pub const handleFinWaitAck = tcp_control.handleFinWaitAck;
pub const enqueueTcpControlPacket = tcp_control.enqueueTcpControlPacket;
pub const cancelDelayedAckTimer = tcp_control.cancelDelayedAckTimer;
pub const perfNowNs = tcp_control.perfNowNs;
pub const probeEnabled = tcp_control.probeEnabled;
pub const probeNow = tcp_control.probeNow;
pub const probeAdd = tcp_control.probeAdd;
const notifyLoss = tcp_control.notifyLoss;
const maybeBindTupleFromPacket = tcp_control.maybeBindTupleFromPacket;
const findTcpConnForPacketUnifiedWithProbe = tcp_control.findTcpConnForPacketUnifiedWithProbe;
const queueReadableBytes = tcp_control.queueReadableBytes;
const challengeAllowed = tcp_control.challengeAllowed;
const rfc5961MayUpdateWindow = tcp_control.rfc5961MayUpdateWindow;
pub const EventL4Proto = event_mod.EventL4Proto;
pub const EventType = event_mod.EventType;

// 共享类型从 tcp_types.zig 委托
pub const TcpCtx = tcp_types_mod.TcpCtx;
pub const TcpFastPathResult = tcp_types_mod.TcpFastPathResult;

// SYN_COOKIE_DIAG 采样计数器已移除——日志已降级为 debug 级且有 Debug 守卫

// ── 拆分后的子模块 re-export，保持原有命名空间符号不变 ──
pub const pushEventBestEffort = @import("tcp_events.zig").pushEventBestEffort;
pub const SLOW_TCP_RX_THRESHOLD_NS = @import("tcp_events.zig").SLOW_TCP_RX_THRESHOLD_NS;
pub const slowTcpRxLog = @import("tcp_events.zig").slowTcpRxLog;
pub const pendingAcceptLimit = @import("tcp_init.zig").pendingAcceptLimit;
pub const initPassiveTcpParams = @import("tcp_fastpath.zig").initPassiveTcpParams;
pub const initSynCookieSession = @import("tcp_init.zig").initSynCookieSession;
pub const FP_BIT_ESTABLISHED = @import("tcp_fastpath.zig").FP_BIT_ESTABLISHED;
pub const FP_BIT_NO_TS = @import("tcp_fastpath.zig").FP_BIT_NO_TS;
pub const FP_BIT_NO_SACK = @import("tcp_fastpath.zig").FP_BIT_NO_SACK;
pub const FP_BIT_NO_RTX = @import("tcp_fastpath.zig").FP_BIT_NO_RTX;
pub const FP_MASK_STABLE = @import("tcp_fastpath.zig").FP_MASK_STABLE;
pub const FP_MASK_STABLE_SACK = @import("tcp_fastpath.zig").FP_MASK_STABLE_SACK;
pub const isFpMaskStableNoTs = @import("tcp_fastpath.zig").isFpMaskStableNoTs;
pub const updateFastPathMask = @import("tcp_fastpath.zig").updateFastPathMask;
pub const SessionRxOutcome = @import("tcp_fastpath.zig").SessionRxOutcome;
pub const shouldFlushAckNow = @import("tcp_fastpath.zig").shouldFlushAckNow;
pub const noteDeliveredDataAck = @import("tcp_fastpath.zig").noteDeliveredDataAck;
pub const updateScaledSendWindow = @import("tcp_fastpath.zig").updateScaledSendWindow;
pub const isAckOnlyEstablishedHotPath = @import("tcp_fastpath.zig").isAckOnlyEstablishedHotPath;
pub const isDataOnlyEstablishedHotPath = @import("tcp_fastpath.zig").isDataOnlyEstablishedHotPath;
pub const isTimestampDataHotPath = @import("tcp_fastpath.zig").isTimestampDataHotPath;
pub const processMatchedSession = @import("tcp_fastpath.zig").processMatchedSession;

/// 克隆负载到稳定缓冲区（非零拷贝路径使用）
/// 将数据包负载从可能被回收的缓冲区复制到由 pool 分配的稳定内存中，
/// 确保交付队列中的数据在原始缓冲区释放后仍然有效。
// SYN Cookie 处理函数已迁移至 tcp_syn_cookie_handler.zig
pub const clonePayloadToStableBuffer = syn_cookie_handler.clonePayloadToStableBuffer;
pub const generateSynAck = syn_cookie_handler.generateSynAck;
pub const generateSynAckFast = syn_cookie_handler.generateSynAckFast;
pub const generateSynAckV6Fast = syn_cookie_handler.generateSynAckV6Fast;
pub const verifySynCookieAck = syn_cookie_handler.verifySynCookieAck;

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
    /// 批量解析器保留的 TCP 选项，使带时间戳/SACK 的数据包
    /// 不会被重新归类为无选项热路径。
    sack_permitted: bool = false,
    sack_blocks: [4]tcp_mod.SackBlock = [_]tcp_mod.SackBlock{.{ .left = 0, .right = 0 }} ** 4,
    sack_blocks_len: u8 = 0,
    tsval: ?u32 = null,
    tsecr: ?u32 = null,
    /// 对端 MSS / 窗口缩放（仅握手包带选项有意义）
    mss: ?u16 = null,
    wscale: ?u8 = null,
};

/// last-flow probe 仅允许非零 flow_hash 命中：generic parser 未计算哈希时
/// flow_hash=0 只是哨兵，不能与未初始化的 last_flow_hash 或其他零哈希帧碰撞。
inline fn flowProbeMatches(flow_hash: u32, last_flow_hash: u32) bool {
    return flow_hash != 0 and flow_hash == last_flow_hash;
}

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

    // ── 慢路径追踪：受 debug_mode 保护，避免在极速数据面每包产生两次 clock_gettime 系统调用 ──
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
        // 来自 Engine 的快路径候选
        if (fast_session == null) {
            if (flowProbeMatches(m.flow_hash, self.perf_probe.last_flow_hash)) {
                fast_session = self.sessions.getByConnHandle(self.perf_probe.last_conn_handle);
            } else if (family == .ipv4) {
                if (self.sessions.findTcpConnForPacketFamily(dst_ip, m.dst_port, src_ip, m.src_port, family, m.flow_hash)) |s| {
                    if (s.tcp_state == .established) {
                        fast_session = s;
                        if (m.flow_hash != 0) {
                            self.perf_probe.last_flow_hash = m.flow_hash;
                            self.perf_probe.last_conn_handle = s.connHandle();
                        }
                    }
                } else if (self.sessions.findTcpWildcardConnByLocalPortFamily(m.dst_port, family)) |s| {
                    fast_session = s;
                }
            }
        }

        // Engine 快解析器在 L2 帧之上提供 TCP 偏移/字段。
        // 根据元数据物化 TcpView，并让 buf 锚定在 TCP 头部，
        // 这样下游路径可以只消费一次 payload_offset。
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
        // 注意 2026-08-25：通用慢路径（processFrame ipv4 generic）
        // 在调用 handleTcpRx 之前已经把 data_off 推进到 TCP 头部，
        // 因此这里的 tcp_mod.parse 会读取正确的头部。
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

    // 更新慢路径追踪变量——tcp 解析完成，可获取 flags 和 payload_len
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
            // 更新慢路径追踪——快路径已匹配会话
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
            // P0 fix: 不要丢弃可能正在监听端口上完成三次握手的纯 ACK。
            // 这些 ACK 必须到达 SYN cookie 校验路径，
            // 以便在数据包到达之前创建待处理 accept 表项。
            const has_listener_for_port = self.sessions.findTcpListenerUnified(tcp.hdr.dst_port, family) != null;
            if (!has_listener_for_port) {
                self.pool.free(buf);
                return;
            }
            // 否则：让该 ACK 落入 SYN cookie 校验路径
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
            if (!self.cfg.dos.enable_syn_cookie) {
                self.stats.tcp_dropped_dos_syn_cookie_disabled += 1;
                self.pool.free(buf);
                return;
            }
            // TCP_TW_REUSE：若某个四元组被正在终止或处于 TIME_WAIT 的会话占用时
            // 收到新 SYN，立即清理旧会话，
            // 使新连接能干净建立而不发生端口冲突。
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
                // 更新慢路径追踪——SYN 路径已匹配连接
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

    // 第三次握手 ACK 上的监听器匹配只是一个分类
    // 结果。让它进入下方的 SYN-cookie 校验；只有 SYN 本身
    // 由上面的监听器快路径处理。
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
            if (!self.cfg.dos.enable_syn_cookie) {
                self.stats.tcp_dropped_dos_syn_cookie_disabled += 1;
                self.pool.free(buf);
                return;
            }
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
                // P0 fix: 当数据在 accept() 之前到达时（例如 HTTP GET 与三次握手在同一 RX 批次中），
                // 就地创建 zlink 连接并直接投递数据。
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
                    const dos_key = if (family == .ipv6)
                        dos_protection.IpKey{ .ipv6 = src_ip6 orelse [_]u8{0} ** 16 }
                    else
                        dos_protection.IpKey{ .ipv4 = src_ip };
                    if (!self.dos_protector.allowConnectionFromIp(dos_key)) {
                        self.stats.tcp_dropped_dos_conn_per_ip += 1;
                        self.pool.free(buf);
                        return;
                    }
                    const conn = if (family == .ipv6)
                        self.sessions.createAcceptedTcpHandleV6(tcp.hdr.dst_port, self.current_rx_queue_id) catch |err| {
                            self.dos_protector.releaseConnectionFromIp(dos_key);
                            if (builtin.mode == .Debug) std.log.debug("SYN_COOKIE_DIAG create_data_conn_failed err={s}", .{@errorName(err)});
                            self.pool.free(buf);
                            return;
                        }
                    else
                        self.sessions.createAcceptedTcpHandle(tcp.hdr.dst_port, self.current_rx_queue_id) catch |err| {
                            self.dos_protector.releaseConnectionFromIp(dos_key);
                            if (builtin.mode == .Debug) std.log.debug("SYN_COOKIE_DIAG create_data_conn_failed err={s}", .{@errorName(err)});
                            self.pool.free(buf);
                            return;
                        };
                    if (self.sessions.getByConnHandle(conn)) |accepted_session| {
                        const tcp_ctrl = initSynCookieSession(self, accepted_session, l3_proto, src_ip, dst_ip, src_ip6, dst_ip6, peer_mac, tcp, cookie_options.?.peer_wscale);
                        tcp_ctrl.dos_per_ip_counted = true;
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
                                // 连接尚未被 accept；载荷已缓存在队列中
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
                        self.dos_protector.releaseConnectionFromIp(dos_key);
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
                    const dos_key = if (family == .ipv6)
                        dos_protection.IpKey{ .ipv6 = src_ip6 orelse [_]u8{0} ** 16 }
                    else
                        dos_protection.IpKey{ .ipv4 = src_ip };
                    if (!self.dos_protector.allowConnectionFromIp(dos_key)) {
                        self.stats.tcp_dropped_dos_conn_per_ip += 1;
                        self.pool.free(buf);
                        return;
                    }
                    const conn = if (family == .ipv6)
                        self.sessions.createAcceptedTcpHandleV6(tcp.hdr.dst_port, self.current_rx_queue_id) catch |err| {
                            self.dos_protector.releaseConnectionFromIp(dos_key);
                            if (builtin.mode == .Debug) std.log.debug("SYN_COOKIE_DIAG create_ack_conn_failed err={s}", .{@errorName(err)});
                            self.pool.free(buf);
                            return;
                        }
                    else
                        self.sessions.createAcceptedTcpHandle(tcp.hdr.dst_port, self.current_rx_queue_id) catch |err| {
                            self.dos_protector.releaseConnectionFromIp(dos_key);
                            if (builtin.mode == .Debug) std.log.debug("SYN_COOKIE_DIAG create_ack_conn_failed err={s}", .{@errorName(err)});
                            self.pool.free(buf);
                            return;
                        };
                    var conn_ecn = false;
                    if (self.sessions.getByConnHandle(conn)) |accepted_session| {
                        const tcp_ctrl = initSynCookieSession(self, accepted_session, l3_proto, src_ip, dst_ip, src_ip6, dst_ip6, peer_mac, tcp, cookie_options.?.peer_wscale);
                        tcp_ctrl.dos_per_ip_counted = true;
                        conn_ecn = tcp_ctrl.ecn_enabled;
                    } else {
                        self.dos_protector.releaseConnectionFromIp(dos_key);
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

            // [REFACTOR] 统一监听器流程：若端口有监听器但尚未通过 accept()
            // 取出已接受的连接，则丢弃数据包，而不是推送“裸载荷”事件。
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

test "engine_tcp: zero flow_hash never matches last-flow probe cache" {
    const testing = std.testing;
    try testing.expect(!flowProbeMatches(0, 0));
    try testing.expect(!flowProbeMatches(0, 0x9E3779B1));
    try testing.expect(flowProbeMatches(0x9E3779B1, 0x9E3779B1));
    try testing.expect(!flowProbeMatches(0x9E3779B1, 0x85EBCA6B));
}
