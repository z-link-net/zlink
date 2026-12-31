//! 引擎会话生命周期管理。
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

const clearPartialRxSlot = @import("engine_session_shared.zig").clearPartialRxSlot;
const releaseSessionTcpBuffers = @import("engine_session_shared.zig").releaseSessionTcpBuffers;
const closeTimedOutTcpSession = @import("engine_session_shared.zig").closeTimedOutTcpSession;
const diagLogTcpClose = @import("engine_session_shared.zig").diagLogTcpClose;
const drainRing = @import("engine_session_shared.zig").drainRing;
const sessionL3Proto = @import("engine_session_shared.zig").sessionL3Proto;
const sessionL4Proto = @import("engine_session_shared.zig").sessionL4Proto;
const sessionLocalPort = @import("engine_session_shared.zig").sessionLocalPort;
const sessionRemotePort = @import("engine_session_shared.zig").sessionRemotePort;
const sessionRemoteIpv4 = @import("engine_session_shared.zig").sessionRemoteIpv4;
const sessionRemoteIpv6 = @import("engine_session_shared.zig").sessionRemoteIpv6;
const udpSessionRemoteIpv6 = @import("engine_session_shared.zig").udpSessionRemoteIpv6;
const sessionLocalIpv4 = @import("engine_session_shared.zig").sessionLocalIpv4;
const sessionRemoteIpv4OrZero = @import("engine_session_shared.zig").sessionRemoteIpv4OrZero;
const pushEvent = @import("engine_session_event.zig").pushEvent;
const setPendingTx = @import("engine_session_tx.zig").setPendingTx;

inline fn notifyLoss(cc: traits_mod.CongestionControl, reason: traits_mod.LossReason) void {
    if (cc.on_loss_ex) |on_loss_ex| {
        on_loss_ex(cc.ctx, reason);
    } else {
        cc.on_loss(cc.ctx);
    }
}

/// 销毁 Engine，释放所有资源
/// 清理路径：partial RX 缓冲区 → TCP 会话缓冲区 → TX Ring → RX Ring → 事件队列
/// → RX 连接交付队列 → 定时器 → 会话表 → 路由表
pub fn deinitEngine(self: anytype) void {
    for (self.rx.partial_rx, 0..) |_, slot| {
        clearPartialRxSlot(self, slot);
    }
    // 历史任务10 懒初始化语义：hot[] 分配后为 undefined，仅高水位 next_free
    // 以下的槽被 initHotOnAlloc 触碰过。裸遍历全数组会在 allocator 复用脏内存
    // 时读到残留/垃圾 in_use，继而以垃圾 slot_index 访问 cold[]（chaos kill
    // 场景实测 panic: index 2863311529 (0xAAAAAAE9) vs len 16384）。
    // 2026-10-04 Task 12.5 chaos 验收发现。
    const tcp_high_water = self.sessions.tcp.next_free;
    for (self.sessions.tcp.hot[0..tcp_high_water]) |*session| {
        if (session.in_use) releaseSessionTcpBuffers(self, session);
    }
    drainRing(self, &self.tx.tx_ring);
    for (self.rx.rx_rings) |ring_opt| {
        if (ring_opt) |ring| drainRing(self, ring);
    }
    self.tx.tx_ring.deinit(self.allocator);
    for (self.rx.rx_rings) |ring_opt| {
        if (ring_opt) |ring| {
            ring.deinit(self.allocator);
            // 不再销毁 ring，因为它属于 rx_ring_storage 的一部分
        }
    }
    self.allocator.free(self.rx.rx_rings);
    self.allocator.free(self.rx.rx_ring_storage);
    self.allocator.free(self.rx.partial_rx);
    self.allocator.free(self.events.recv_ready_event_idx);
    self.allocator.free(self.events.send_ready_event_idx);
    self.allocator.free(self.events.pending_events);
    deliver_mod.clearAllQueues(self.getPool(), self.rx.conn_rx_queues);

    deliver_mod.deinitAllQueues(self.rx.conn_rx_queues);
    self.allocator.free(self.rx.conn_rx_queues);
    self.timer.deinit();
    self.sessions.deinit();
    self.routes.deinit();
}

/// 处理原始定时器事件（TCP 重传/关闭超时/Persist/Keepalive）
/// 根据定时器事件类型执行对应的 TCP 状态处理：
/// - tcp_retransmit: 超时重传（SYN 超时或数据超时），超过最大重传次数则关闭连接
/// - tcp_close_timeout: 关闭超时（TIME_WAIT 到期），关闭连接
/// - tcp_persist: 零窗口探测（发送窗口为 0 时发送 ACK 探测）
/// - tcp_keepalive: 保活探测，超过保活次数上限则关闭连接
pub fn handleRawTimerEvent(self: anytype, now_ns: u64, raw_event: anytype) types.Error!void {
    switch (raw_event) {
        .tcp_retransmit => |pcb_id| {
            if (self.sessions.getByPcb(pcb_id)) |session| {
                // P0-LOG-FIX 2026-08-01: 仅在确实存在重传数据时记录日志。
                // 旧版在定时器空转触发（rtx_list 已空、数据已被 ACK）时也写 warn，
                // 每条都是同步 stderr write syscall —— 压测期间 14 万+ 条日志、
                // 数 MB 写入，白耗 CPU 并撑爆 /tmp/zlstackd.log。
                if (session.tcp_state == .syn_sent) {
                    const tcp_ctrl = self.sessions.getTcpCtrl(session);
                    if (tcp_ctrl.retrans_count >= self.cfg.tcp.max_retrans) {
                        std.log.err("handleRawTimerEvent: SYN_SENT timeout (retrans_count={} >= max_retrans={}), pushing .err event for pcb_id={}", .{ tcp_ctrl.retrans_count, self.cfg.tcp.max_retrans, pcb_id });
                        try pushEvent(self, .{
                            .typ = .err,
                            .conn = session.connHandle(),
                            .l3_proto = sessionL3Proto(session),
                            .l4_proto = .tcp,
                            .err = types.Error.Timeout,
                        });
                        closeTimedOutTcpSession(self, session);
                        return;
                    }
                    tcp_ctrl.retrans_count += 1;
                    const rto = if (tcp_ctrl.rto > 0) tcp_ctrl.rto * 2 else @as(u64, self.cfg.timers.tcp_init_rto_ms) * 2 * 1_000_000;
                    tcp_ctrl.rto = rto;
                    tcp_ctrl.rtx_timer_id = self.timer.schedule(now_ns + rto, .{ .tcp_retransmit = pcb_id }) catch 0;
                    const syn_meta = send_impl.buildTcpSynMeta(
                        self.cfg,
                        sessionL3Proto(session),
                        session.key.local_port,
                        session.key.remote_port,
                        if (session.addr_family == .ipv4) session.key.remote_ip else null,
                        if (session.addr_family == .ipv6) sessionRemoteIpv6(self, session) else null,
                    );
                    setPendingTx(self, syn_meta, null);
                } else if (session.tcp_state == .established or session.tcp_state == .fin_wait_1 or session.tcp_state == .closing or session.tcp_state == .last_ack) {
                    const tcp_ctrl = self.sessions.getTcpCtrl(session);
                    if (tcp_ctrl.retrans_count >= self.cfg.tcp.max_retrans) {
                        std.log.err("handleRawTimerEvent: ESTABLISHED timeout (retrans_count={} >= max_retrans={}), pushing .err event for pcb_id={}", .{ tcp_ctrl.retrans_count, self.cfg.tcp.max_retrans, pcb_id });
                        try pushEvent(self, .{
                            .typ = .err,
                            .conn = session.connHandle(),
                            .l3_proto = sessionL3Proto(session),
                            .l4_proto = .tcp,
                            .err = types.Error.Timeout,
                        });
                        closeTimedOutTcpSession(self, session);
                        return;
                    }
                    // rtx_list 已空（数据已被 ACK）时定时器空转：不重传、不重调度、不写日志。
                    if (tcp_ctrl.rtx_list == null) {
                        // 定时器已触发（pollBatch 已消费）：清除按 pcb 记录的 id，
                        // 让后续发送挂新定时器时不会去 cancel 一个已失效的 id。
                        tcp_ctrl.rtx_timer_id = 0;
                        return;
                    }
                    if (tcp_rtx.handleRtoTimeout(tcp_ctrl, self.getPool())) |rtx_pkt| {
                        // 发生超时丢包，通知拥塞控制
                        const conn_cc = tcp_ctrl.getCc(self.cc);
                        notifyLoss(conn_cc, .timeout);
                        if (!self.tx.tx_ring.push(rtx_pkt)) {
                            self.getPool().free(rtx_pkt);
                            self.stats.tx_dropped_queue_full += 1;
                        } else {
                            self.stats.tx_frames += 1;
                        }
                        // 重新调度下一次 RTO (handleRtoTimeout 内部已退避)。
                        // 单飞语义：旧 id 已被 pollBatch 消费，直接登记新 id。
                        tcp_ctrl.rtx_timer_id = self.timer.schedule(now_ns + tcp_ctrl.rto, .{ .tcp_retransmit = pcb_id }) catch 0;
                    } else {
                        tcp_ctrl.rtx_timer_id = 0;
                    }
                }
            }
        },
        .tcp_tlp => |pcb_id| {
            // TLP (RFC 8375) 尾丢弃探测：由 enable_tlp 门控（默认关）。
            if (!self.cfg.tcp.enable_tlp) return;
            if (self.sessions.getByPcb(pcb_id)) |session| {
                if (session.tcp_state != .established) return;
                const tcp_ctrl = self.sessions.getTcpCtrl(session);
                // 待发数据已被 ACK 清空：清 id 与计数，自然收敛（不升级）。
                if (tcp_ctrl.rtx_list == null) {
                    tcp_ctrl.tlp_timer_id = 0;
                    tcp_ctrl.tlp_probes_sent = 0;
                    return;
                }
                const rto_min_ns = @as(u64, self.cfg.timers.tcp_init_rto_ms) * 1_000_000;
                if (tcp_rtx.handleTlpTimeout(tcp_ctrl, self.getPool(), self.cfg.tcp.tlp_max_probes)) |probe| {
                    // 尾丢探测：重发尾段，不通知 CC、不折半 RTO、不重置 cwnd。
                    if (!self.tx.tx_ring.push(probe)) {
                        self.getPool().free(probe);
                        self.stats.tx_dropped_queue_full += 1;
                    } else {
                        self.stats.tx_frames += 1;
                    }
                    // 单飞重挂下一个 PTO（旧 id 已被 pollBatch 消费）。
                    const pto = tcp_rtx.computePtoNs(tcp_ctrl, rto_min_ns);
                    tcp_ctrl.tlp_timer_id = self.timer.schedule(now_ns + pto, .{ .tcp_tlp = pcb_id }) catch 0;
                } else {
                    // 探测次数超阈值仍无新 ACK → 升级为标准 RTO 超时处理（退避 + 通知 CC）。
                    tcp_ctrl.tlp_timer_id = 0;
                    tcp_ctrl.tlp_probes_sent = 0;
                    if (tcp_ctrl.retrans_count >= self.cfg.tcp.max_retrans) {
                        std.log.err("handleRawTimerEvent: TLP-escalated ESTABLISHED timeout (retrans_count={} >= max_retrans={}) pcb_id={}", .{ tcp_ctrl.retrans_count, self.cfg.tcp.max_retrans, pcb_id });
                        try pushEvent(self, .{
                            .typ = .err,
                            .conn = session.connHandle(),
                            .l3_proto = sessionL3Proto(session),
                            .l4_proto = .tcp,
                            .err = types.Error.Timeout,
                        });
                        closeTimedOutTcpSession(self, session);
                        return;
                    }
                    if (tcp_rtx.handleRtoTimeout(tcp_ctrl, self.getPool())) |rtx_pkt| {
                        const conn_cc = tcp_ctrl.getCc(self.cc);
                        notifyLoss(conn_cc, .timeout);
                        if (!self.tx.tx_ring.push(rtx_pkt)) {
                            self.getPool().free(rtx_pkt);
                            self.stats.tx_dropped_queue_full += 1;
                        } else {
                            self.stats.tx_frames += 1;
                        }
                        if (tcp_ctrl.rtx_timer_id != 0) self.timer.cancel(tcp_ctrl.rtx_timer_id);
                        tcp_ctrl.rtx_timer_id = self.timer.schedule(now_ns + tcp_ctrl.rto, .{ .tcp_retransmit = pcb_id }) catch 0;
                    } else {
                        tcp_ctrl.rtx_timer_id = 0;
                    }
                }
            }
        },
        .tcp_delayed_ack => |pcb_id| {
            // RFC 1122 §4.2.3.2 延迟 ACK 上限到期：若待确认计数仍非 0（响应未被发出、
            // 未能搭载 ACK），补发一条纯 ACK；若期间已被搭载或清零则自然收敛。
            if (self.sessions.getByPcb(pcb_id)) |session| {
                const tcp_ctrl = self.sessions.getTcpCtrl(session);
                tcp_ctrl.delayed_ack_timer_id = 0;
                if (session.unacked_pkts != 0) {
                    const l3_proto = sessionL3Proto(session);
                    tcp_impl.enqueueTemplatedAck(self, session, l3_proto, session.snd_nxt, session.rcv_nxt);
                    session.unacked_pkts = 0;
                }
            }
        },
        .tcp_close_timeout => |pcb_id| {
            if (self.sessions.getByPcb(pcb_id)) |session| {
                if (session.tcp_state == .time_wait or session.tcp_state == .fin_wait_1 or session.tcp_state == .fin_wait_2 or session.tcp_state == .last_ack or session.tcp_state == .closing or session.tcp_state == .close_wait) {
                    try pushEvent(self, .{
                        .typ = .closed,
                        .conn = session.connHandle(),
                        .l3_proto = sessionL3Proto(session),
                        .l4_proto = .tcp,
                    });
                    closeTimedOutTcpSession(self, session);
                }
            }
        },
        .tcp_persist => |pcb_id| {
            if (self.sessions.getByPcb(pcb_id)) |session| {
                if (session.tcp_state == .established and self.sessions.getTcpCtrl(session).snd_wnd == 0) {
                    const l3_proto = sessionL3Proto(session);
                    const l4_proto = sessionL4Proto(session);
                    setPendingTx(self, .{
                        .frame_len = ethernet.ETH_HDR_SIZE + (if (l3_proto == .ipv4) ipv4_mod.IPV4_HDR_MIN_SIZE else ipv6_mod.IPV6_HDR_SIZE) + tcp_mod.TCP_HDR_MIN_SIZE,
                        .payload_len = 0,
                        .l3_proto = l3_proto,
                        .l4_proto = l4_proto,
                        .src_port = sessionLocalPort(session),
                        .dst_port = sessionRemotePort(session),
                        .dst_ip = sessionRemoteIpv4(session),
                        .dst_ip6 = sessionRemoteIpv6(self, session),
                        .tcp_flags = tcp_mod.TCP_FLAG_ACK,
                    }, session.connHandle());
                    _ = self.timer.schedule(now_ns + helpers.persistIntervalNs(self.cfg), .{ .tcp_persist = pcb_id }) catch {
                        swallowed.note(.timer_schedule);
                    };
                }
            }
        },
        .tcp_keepalive => |pcb_id| {
            if (self.sessions.getByPcb(pcb_id)) |session| {
                const sock_opt = self.sessions.getSockOptConst(session);
                if (session.tcp_state == .established and sock_opt.keepalive) {
                    if (now_ns - session.last_rx_ns >= @as(u64, sock_opt.keepalive_idle_ms) * 1_000_000) {
                        if (self.sessions.getTcpCtrl(session).keepalive_probe_count >= sock_opt.keepalive_probes) {
                            try pushEvent(self, .{
                                .typ = .closed,
                                .conn = session.connHandle(),
                                .l3_proto = sessionL3Proto(session),
                                .l4_proto = .tcp,
                            });
                            closeTimedOutTcpSession(self, session);
                        } else {
                            const l3_proto = sessionL3Proto(session);

                            var probe_buf = self.getPool().alloc(self.getPool().owner_core, 0) catch {
                                self.stats.pool_alloc_failures += 1;
                                return types.Error.NoMem;
                            };
                            probe_buf.data_off = helpers.packetHeadroom(self.cfg);

                            try tcp_mod.write(probe_buf, .{
                                .src_port = sessionLocalPort(session),
                                .dst_port = sessionRemotePort(session),
                                .seq_num = self.sessions.getTcpCtrl(session).snd_una -% 1,
                                .ack_num = self.sessions.getTcpCtrl(session).rcv_nxt,
                                .data_offset_flags = tcp_mod.buildOffsetFlags(5, tcp_mod.TCP_FLAG_ACK),
                                .window = blk: {
                                    const ctrl = self.sessions.getTcpCtrl(session);
                                    const win: u32 = if (ctrl.wscale_ok)
                                        ctrl.rcv_wnd >> @as(u5, @intCast(@min(ctrl.rcv_wscale, 14)))
                                    else
                                        ctrl.rcv_wnd;
                                    break :blk @intCast(@min(win, 65535));
                                },
                                .checksum = 0,
                                .urgent_ptr = 0,
                            });
                            if (l3_proto == .ipv4) {
                                try ipv4_mod.write(probe_buf, ipv4_mod.buildHeader(sessionLocalIpv4(session), sessionRemoteIpv4OrZero(session), @intFromEnum(types.Proto.tcp), tcp_mod.TCP_HDR_MIN_SIZE));
                                try ethernet.buildFrame(probe_buf, self.sessions.getTcpCtrl(session).dst_mac, self.cfg.iface.mac, ethernet.ETHER_TYPE_IPV4);
                            } else {
                                const src_ip6 = self.cfg.ipv6_addr orelse [_]u8{0} ** 16;
                                try ipv6_mod.write(probe_buf, ipv6_mod.buildHeader(src_ip6, self.sessions.getTcpCtrl(session).remote_ip6, ipv6_mod.IPV6_NEXT_TCP, tcp_mod.TCP_HDR_MIN_SIZE));
                                try ethernet.buildFrame(probe_buf, self.sessions.getTcpCtrl(session).dst_mac, self.cfg.iface.mac, ethernet.ETHER_TYPE_IPV6);
                            }
                            if (!self.tx.tx_ring.push(probe_buf)) {
                                self.getPool().free(probe_buf);
                            }

                            self.sessions.getTcpCtrl(session).keepalive_probe_count += 1;
                            _ = self.timer.schedule(now_ns + @as(u64, sock_opt.keepalive_intvl_ms) * 1_000_000, .{ .tcp_keepalive = pcb_id }) catch {
                                swallowed.note(.timer_schedule);
                            };
                        }
                    } else {
                        self.sessions.getTcpCtrl(session).keepalive_probe_count = 0;
                        const next_deadline = session.last_rx_ns + @as(u64, sock_opt.keepalive_idle_ms) * 1_000_000;
                        _ = self.timer.schedule(next_deadline, .{ .tcp_keepalive = pcb_id }) catch {
                            swallowed.note(.timer_schedule);
                        };
                    }
                }
            }
        },
        else => {},
    }
}

/// 优雅关闭连接（TCP/UDP）
/// TCP：发送 FIN 包，状态迁移，调度关闭超时定时器，清理缓冲区。
/// UDP：直接关闭会话，清理队列。
pub fn close(self: anytype, conn: ConnHandle) types.Error!void {
    if (self.sessions.getByConnHandle(conn)) |session| {
        const l3_proto = sessionL3Proto(session);

        // 关闭连接前取消仍在挂起的 RTO 重传定时器，避免 timer heap 遗留死元素。
        const tcp_ctrl = self.sessions.getTcpCtrl(session);
        if (tcp_ctrl.rtx_timer_id != 0) {
            self.timer.cancel(tcp_ctrl.rtx_timer_id);
            tcp_ctrl.rtx_timer_id = 0;
        }
        tcp_impl.cancelDelayedAckTimer(self, session);

        const transition = tcp_impl.beginLocalClose(session.tcp_state);
        session.tcp_state = transition.new_state;
        session.fast_path_mask = 0;

        tcp_impl.enqueueTcpControlPacket(
            self,
            l3_proto,
            session.key.local_port,
            session.key.remote_port,
            session.key.local_ip,
            session.key.remote_ip,
            self.sessions.getTcpCtrl(session).dst_mac,
            self.sessions.getTcpCtrl(session).snd_nxt,
            self.sessions.getTcpCtrl(session).rcv_nxt,
            tcp_mod.TCP_FLAG_FIN | tcp_mod.TCP_FLAG_ACK,
        );
        // FIN 消耗一个序列号；推进 snd_nxt，以便客户端的
        // ACK（ack_num == 我方旧 snd_nxt + 1）会被接受而不会触发 RST。
        self.sessions.getTcpCtrl(session).snd_nxt +%= 1;
        session.snd_nxt = self.sessions.getTcpCtrl(session).snd_nxt;

        const close_timeout_ns = @as(u64, self.cfg.timers.tcp_msl_ms) * 2 * 1_000_000;
        _ = self.timer.schedule(self.last_now_ns + close_timeout_ns, .{ .tcp_close_timeout = session.pcb_id }) catch {
            // 若定时器调度失败（例如容量已满），立即关闭，避免会话永久停留在 TIME_WAIT 而泄漏
            closeTimedOutTcpSession(self, session);
            return;
        };

        clearPartialRxSlot(self, conn.slot);
        self.rx.tcp_rx_flow_cache.invalidate(conn);
        releaseSessionTcpBuffers(self, session);
        if (conn.slot < self.rx.rx_rings.len) {
            if (self.rx.rx_rings[conn.slot]) |ring| drainRing(self, ring);
        }
        deliver_mod.clearConnQueue(self.getPool(), self.rx.conn_rx_queues, conn);

        try pushEvent(self, .{
            .typ = .closed,
            .conn = conn,
            .l3_proto = l3_proto,
            .l4_proto = .tcp,
        });
        return;
    }

    if (self.sessions.getByUdpConnHandle(conn)) |session| {
        const l3_proto = sessionL3Proto(session);

        clearPartialRxSlot(self, conn.slot);
        self.rx.udp_rx_flow_cache.invalidate(conn);
        self.sessions.close(session.socket_id);
        if (conn.slot < self.rx.rx_rings.len) {
            if (self.rx.rx_rings[conn.slot]) |ring| drainRing(self, ring);
        }
        deliver_mod.clearConnQueue(self.getPool(), self.rx.conn_rx_queues, conn);

        try pushEvent(self, .{
            .typ = .closed,
            .conn = conn,
            .l3_proto = l3_proto,
            .l4_proto = .udp,
        });
        return;
    }

    return types.Error.NotFound;
}

/// 强制终止连接（发送 RST）
/// TCP：发送 RST 包后直接关闭会话，不等待对端确认。
/// UDP：直接关闭会话。
pub fn abort(self: anytype, conn: ConnHandle) types.Error!void {
    if (self.sessions.getByConnHandle(conn)) |session| {
        const l3_proto = sessionL3Proto(session);

        // 强制终止前取消 RTO 重传定时器。
        const tcp_ctrl = self.sessions.getTcpCtrl(session);
        if (tcp_ctrl.rtx_timer_id != 0) {
            self.timer.cancel(tcp_ctrl.rtx_timer_id);
            tcp_ctrl.rtx_timer_id = 0;
        }
        tcp_impl.cancelDelayedAckTimer(self, session);

        tcp_impl.enqueueTcpControlPacket(
            self,
            l3_proto,
            session.key.local_port,
            session.key.remote_port,
            session.key.local_ip,
            session.key.remote_ip,
            self.sessions.getTcpCtrl(session).dst_mac,
            self.sessions.getTcpCtrl(session).snd_nxt,
            self.sessions.getTcpCtrl(session).rcv_nxt,
            tcp_mod.TCP_FLAG_RST,
        );

        diagLogTcpClose(self, session, "abort");
        clearPartialRxSlot(self, conn.slot);
        releaseSessionTcpBuffers(self, session);
        self.rx.tcp_rx_flow_cache.invalidate(conn);
        self.sessions.close(session.socket_id);
        if (conn.slot < self.rx.rx_rings.len) {
            if (self.rx.rx_rings[conn.slot]) |ring| drainRing(self, ring);
        }
        deliver_mod.clearConnQueue(self.getPool(), self.rx.conn_rx_queues, conn);

        try pushEvent(self, .{
            .typ = .reset,
            .conn = conn,
            .l3_proto = l3_proto,
            .l4_proto = .tcp,
        });
        return;
    }

    if (self.sessions.getByUdpConnHandle(conn)) |session| {
        const l3_proto = sessionL3Proto(session);

        clearPartialRxSlot(self, conn.slot);
        self.rx.udp_rx_flow_cache.invalidate(conn);
        self.sessions.close(session.socket_id);
        if (conn.slot < self.rx.rx_rings.len) {
            if (self.rx.rx_rings[conn.slot]) |ring| drainRing(self, ring);
        }
        deliver_mod.clearConnQueue(self.getPool(), self.rx.conn_rx_queues, conn);

        try pushEvent(self, .{
            .typ = .reset,
            .conn = conn,
            .l3_proto = l3_proto,
            .l4_proto = .udp,
        });
        return;
    }

    return types.Error.NotFound;
}

/// 获取套接字选项
/// 返回指定连接的 Socekt 选项（如 Keepalive 设置等）。
pub fn getSockOpt(self: anytype, conn: ConnHandle) types.Error!session_types.SockOpt {
    if (self.sessions.getByConnHandle(conn)) |session| {
        return self.sessions.getSockOptConst(session);
    }
    if (self.sessions.getByUdpConnHandle(conn)) |session| {
        return self.sessions.getSockOptUdp(session);
    }
    return types.Error.NotFound;
}

/// 设置套接字选项
/// 为指定连接设置 Socket 选项（如 Keepalive、超时等）。
pub fn setSockOpt(self: anytype, conn: ConnHandle, opt: session_types.SockOpt) types.Error!void {
    if (self.sessions.getByConnHandle(conn)) |session| {
        self.sessions.setSockOpt(session, opt);
        return;
    }
    if (self.sessions.getByUdpConnHandle(conn)) |session| {
        self.sessions.setSockOptUdp(session, opt);
        return;
    }
    return types.Error.NotFound;
}

/// 获取本地地址信息（IP 和端口）
/// 返回指定连接的本地地址信息。
pub fn getSockName(self: anytype, conn: ConnHandle) types.Error!session_types.SockAddr {
    if (self.sessions.getByConnHandle(conn)) |session| {
        return session_types.SockAddr{
            .ip = sessionLocalIpv4(session),
            .port = sessionLocalPort(session),
        };
    }
    if (self.sessions.getByUdpConnHandle(conn)) |session| {
        return session_types.SockAddr{
            .ip = sessionLocalIpv4(session),
            .port = sessionLocalPort(session),
        };
    }
    return types.Error.NotFound;
}

/// 获取远端地址信息（IP 和端口）
/// 返回指定连接的远端地址信息。
pub fn getPeerName(self: anytype, conn: ConnHandle) types.Error!session_types.SockAddr {
    if (self.sessions.getByConnHandle(conn)) |session| {
        return session_types.SockAddr{
            .ip = sessionRemoteIpv4OrZero(session),
            .port = sessionRemotePort(session),
        };
    }
    if (self.sessions.getByUdpConnHandle(conn)) |session| {
        return session_types.SockAddr{
            .ip = sessionRemoteIpv4OrZero(session),
            .port = sessionRemotePort(session),
        };
    }
    return types.Error.NotFound;
}

/// 获取双栈远端地址（TCP/UDP 通用；IPv6 返回 family=10 + 网络序字节）。
pub fn getPeerAddr(self: anytype, conn: ConnHandle) types.Error!types.PeerAddr {
    if (self.sessions.getByConnHandle(conn)) |session| {
        if (session.addr_family == .ipv6) {
            return .{
                .family = 10,
                .ip6 = sessionRemoteIpv6(self, session) orelse [_]u8{0} ** 16,
                .port = sessionRemotePort(session),
            };
        }
        return .{
            .family = 2,
            .ip4 = sessionRemoteIpv4OrZero(session),
            .port = sessionRemotePort(session),
        };
    }
    if (self.sessions.getByUdpConnHandle(conn)) |session| {
        if (session.addr_family == .ipv6) {
            return .{
                .family = 10,
                .ip6 = udpSessionRemoteIpv6(self, session) orelse [_]u8{0} ** 16,
                .port = sessionRemotePort(session),
            };
        }
        return .{
            .family = 2,
            .ip4 = sessionRemoteIpv4OrZero(session),
            .port = sessionRemotePort(session),
        };
    }
    return types.Error.NotFound;
}

/// 获取 TCP 连接状态
/// 返回指定连接的当前 TCP 状态（如 ESTABLISHED、CLOSE_WAIT 等）。
pub fn getTcpState(self: anytype, conn: ConnHandle) types.Error!session_types.TcpState {
    const session = self.sessions.getByConnHandle(conn) orelse return types.Error.NotFound;
    return session.tcp_state;
}
