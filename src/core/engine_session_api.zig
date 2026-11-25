/// Engine 会话公开 API 实现下沉
/// Engine session public API implementation extraction
///
/// 说明：
/// - 该模块承载 Engine 的会话/发送/接收/关闭相关实现体
/// - Engine 结构体中的 pub fn 仅保留薄封装（wrapper）
/// - 通过 `self: anytype` 避免 engine.zig 与本文件的循环依赖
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

pub const ConnHandle = handles.ConnHandle;
pub const ListenerHandle = handles.ListenerHandle;
pub const EventL3Proto = event_mod.EventL3Proto;
pub const EventL4Proto = event_mod.EventL4Proto;
pub const TxFrameMeta = event_mod.TxFrameMeta;

inline fn notifyLoss(cc: traits_mod.CongestionControl, reason: traits_mod.LossReason) void {
    if (cc.on_loss_ex) |on_loss_ex| {
        on_loss_ex(cc.ctx, reason);
    } else {
        cc.on_loss(cc.ctx);
    }
}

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

/// 统计活跃非监听会话数（TCP 连接 + UDP 会话）
/// 用于在创建新连接前检查资源上限。
pub fn countActiveNonListenerSessions(self: anytype) u32 {
    return stats_impl.countActiveNonListenerSessions(&self.sessions);
}

/// 销毁 Engine，释放所有资源
/// 清理路径：partial RX 缓冲区 → TCP 会话缓冲区 → TX Ring → RX Ring → 事件队列
/// → RX 连接交付队列 → 定时器 → 会话表 → 路由表
pub fn deinitEngine(self: anytype) void {
    for (self.rx.partial_rx, 0..) |_, slot| {
        clearPartialRxSlot(self, slot);
    }
    // P0-TASK10 懒初始化语义：hot[] 分配后为 undefined，仅高水位 next_free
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
            // No longer destroy(ring) as it's part of rx_ring_storage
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
inline fn probeNow(self: anytype) u64 {
    return if (self.cfg.debug_mode) self.perfNowNs() else 0;
}

inline fn probeRecord(self: anytype, bucket: anytype, elapsed: u64) void {
    if (self.cfg.debug_mode) {
        _ = bucket.fetchAdd(elapsed, .monotonic);
    }
}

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
        // FIN consumes one sequence number; advance snd_nxt so the client's
        // ACK (ack_num == our_old_snd_nxt + 1) is accepted without RST.
        self.sessions.getTcpCtrl(session).snd_nxt +%= 1;
        session.snd_nxt = self.sessions.getTcpCtrl(session).snd_nxt;

        const close_timeout_ns = @as(u64, self.cfg.timers.tcp_msl_ms) * 2 * 1_000_000;
        _ = self.timer.schedule(self.last_now_ns + close_timeout_ns, .{ .tcp_close_timeout = session.pcb_id }) catch {
            // If timer scheduling fails (e.g. capacity full), close immediately rather than leaking the session forever in TIME_WAIT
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

/// 获取 TCP 连接状态
/// 返回指定连接的当前 TCP 状态（如 ESTABLISHED、CLOSE_WAIT 等）。
pub fn getTcpState(self: anytype, conn: ConnHandle) types.Error!session_types.TcpState {
    const session = self.sessions.getByConnHandle(conn) orelse return types.Error.NotFound;
    return session.tcp_state;
}

fn countActiveUdpSessions(self: anytype) u32 {
    return stats_impl.countActiveUdpSessions(&self.sessions);
}

/// 统计活跃 TCP 连接数（当前已建立的 TCP 连接总数）
pub fn countActiveTcpConnections(self: anytype) u32 {
    return stats_impl.countActiveTcpConnections(&self.sessions);
}

fn countActiveListeners(self: anytype) u32 {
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

fn sessionLocalPort(session: anytype) types.Port {
    return session.key.local_port;
}

fn sessionRemotePort(session: anytype) types.Port {
    return session.key.remote_port;
}

fn sessionRemoteIpv4(session: anytype) ?types.Ipv4Addr {
    return if (session.addr_family == .ipv4) session.key.remote_ip else null;
}

fn sessionRemoteIpv6(self: anytype, session: anytype) ?types.Ipv6Addr {
    return if (session.addr_family == .ipv6) self.sessions.getTcpCtrl(session).remote_ip6 else null;
}

fn udpSessionRemoteIpv6(self: anytype, session: anytype) ?types.Ipv6Addr {
    return if (session.addr_family == .ipv6) self.sessions.getUdpCtrl(session).remote_ip6 else null;
}

fn sessionLocalIpv4(session: anytype) types.Ipv4Addr {
    return session.key.local_ip;
}

fn sessionRemoteIpv4OrZero(session: anytype) types.Ipv4Addr {
    return sessionRemoteIpv4(session) orelse 0;
}

/// 推送事件到 Engine 事件队列
/// 将事件插入到环形事件队列中。
/// 支持 recv_ready 事件合并（同一连接的多批数据合并为一个事件，减少轮询次数）。
/// critical 事件（closed/reset/err）在队列满时优先覆盖 recv_ready 事件。
///
/// 参数：
/// - self: Engine 实例
/// - ev: 待推送的事件
pub fn pushEvent(self: anytype, ev: event_mod.Event) types.Error!void {
    switch (ev.typ) {
        .recv_ready => self.perf_probe.push_event_recv_ready_calls += 1,
        .send_ready => self.perf_probe.push_event_send_ready_calls += 1,
        .connected => self.perf_probe.push_event_connected_calls += 1,
        else => {},
    }
    const invalid_idx = std.math.maxInt(u32);
    const pending_len = self.events.pending_events.len;
    const pending_mask: usize = pending_len - 1;

    const is_critical = switch (ev.typ) {
        .closed, .reset, .err => true,
        else => false,
    };

    const clearRecvReadyIndex = struct {
        fn clear(self_ref: anytype, idx: usize, invalid: u32) void {
            const pending = self_ref.events.pending_events[idx];
            if (pending.typ != .recv_ready or pending.conn == null) return;
            const conn = pending.conn.?;
            if (conn.slot >= self_ref.events.recv_ready_event_idx.len) return;
            if (self_ref.events.recv_ready_event_idx[conn.slot] == @as(u32, @intCast(idx))) {
                self_ref.events.recv_ready_event_idx[conn.slot] = invalid;
            }
        }
    }.clear;

    if (ev.conn) |conn| {
        if (conn.slot < self.events.recv_ready_event_idx.len) {
            if (ev.typ == .recv_ready) {
                const cached_idx = self.events.recv_ready_event_idx[conn.slot];
                if (cached_idx != invalid_idx) {
                    if (cached_idx >= pending_len) {
                        self.events.recv_ready_event_idx[conn.slot] = invalid_idx;
                    } else {
                        const pending = &self.events.pending_events[cached_idx];
                        if (pending.typ == .recv_ready and pending.conn != null and pending.conn.?.slot == conn.slot and pending.conn.?.generation == conn.generation) {
                            pending.readable_bytes +|= ev.readable_bytes;
                            return;
                        }
                        self.events.recv_ready_event_idx[conn.slot] = invalid_idx;
                    }
                }
            } else if (ev.typ == .send_ready and ev.l4_proto == .tcp) {
                const cached_idx = self.events.send_ready_event_idx[conn.slot];
                if (cached_idx != invalid_idx) {
                    if (cached_idx >= pending_len) {
                        self.events.send_ready_event_idx[conn.slot] = invalid_idx;
                    } else {
                        const pending = &self.events.pending_events[cached_idx];
                        if (pending.typ == .send_ready and pending.conn != null and pending.conn.?.slot == conn.slot and pending.conn.?.generation == conn.generation) {
                            pending.writable_bytes +|= ev.writable_bytes;
                            return;
                        }
                        self.events.send_ready_event_idx[conn.slot] = invalid_idx;
                    }
                }
            }
        }
    }

    var ctx = event_q.EventQueueCtx{
        .events = self.events.pending_events,
        .head = &self.events.pending_event_head,
        .count = &self.events.pending_event_count,
        .max_capacity = event_q.capacityFromConfig(self.cfg),
    };
    if (is_critical and event_q.isFull(&ctx)) {
        if (ev.conn) |conn| {
            if (conn.slot < self.events.recv_ready_event_idx.len) {
                const cached_idx = self.events.recv_ready_event_idx[conn.slot];
                if (cached_idx != invalid_idx) {
                    if (cached_idx >= pending_len) {
                        self.events.recv_ready_event_idx[conn.slot] = invalid_idx;
                    } else {
                        const pending = &self.events.pending_events[cached_idx];
                        if (pending.typ == .recv_ready and pending.conn != null and pending.conn.?.slot == conn.slot and pending.conn.?.generation == conn.generation) {
                            pending.* = ev;
                            self.events.recv_ready_event_idx[conn.slot] = invalid_idx;
                            return;
                        }
                    }
                }
            }
        }

        if (self.events.pending_event_count > 0) {
            const head_idx = self.events.pending_event_head;
            const head_ev = self.events.pending_events[head_idx];
            if (head_ev.typ == .recv_ready) {
                clearRecvReadyIndex(self, head_idx, invalid_idx);
                self.events.pending_event_head = (head_idx + 1) & pending_mask;
                self.events.pending_event_count -%= 1;
            }
        }
    }

    event_q.push(&ctx, ev) catch {
        self.stats.event_queue_dropped += 1;
        return types.Error.NoMem;
    };

    const tail = (self.events.pending_event_head + self.events.pending_event_count -% 1) & pending_mask;
    if (ev.conn) |conn| {
        if (conn.slot < self.events.recv_ready_event_idx.len) {
            if (ev.typ == .recv_ready) {
                self.events.recv_ready_event_idx[conn.slot] = @intCast(tail);
            } else if (ev.typ == .send_ready and ev.l4_proto == .tcp) {
                self.events.send_ready_event_idx[conn.slot] = @intCast(tail);
            }
        }
    }
}

/// 终结队列化发送：入队 TX Ring 并发送事件通知
/// 将构建好的帧推入 TX Ring，更新统计计数。
/// TCP 数据帧会自动加入重传队列并调度超时定时器。
fn finalizeQueuedTxWithSession(self: anytype, buf: *buffer_mod.PacketBuf, meta: TxFrameMeta, conn: ?ConnHandle, session_opt: ?*tcp_table.TcpSessionEntry) types.Error!void {
    const t0 = probeNow(self);
    if (!self.tx.tx_ring.push(buf)) {
        // The queueTxFrameWithSession caller still owns this buffer until
        // push succeeds; its errdefer performs the single release.
        self.stats.tx_dropped_queue_full += 1;
        self.stats.stage_tx_ring_push_fail += 1;
        probeRecord(self, &self.stats.send_finalize_tx_ns, probeNow(self) - t0);
        return types.Error.NoMem;
    }

    self.stats.tx_frames += 1;
    self.stats.stage_tx_ring_push_ok += 1;
    probeRecord(self, &self.stats.send_tx_push_ns, probeNow(self) - t0);

    if (conn) |conn_handle| {
        if (meta.l4_proto == .tcp and meta.payload_len > 0) {
            const t1 = probeNow(self);
            const session_res = session_opt orelse self.sessions.getByConnHandle(conn_handle);
            if (session_res) |session| {
                probeRecord(self, &self.stats.send_finalize_lookup_ns, probeNow(self) - t1);
                const tcp_ctrl = self.sessions.getTcpCtrl(session);
                const is_first = tcp_ctrl.rtx_list == null;
                buffer_mod.setTcpPayloadLenFlag(buf, meta.payload_len);
                const t2 = probeNow(self);
                tcp_rtx.enqueueRtx(tcp_ctrl, buf, tcp_ctrl.snd_nxt, self.getPool(), self.last_now_ns);
                tcp_ctrl.snd_nxt +%= meta.payload_len;
                tcp_ctrl.unacked_pkts = 0;
                probeRecord(self, &self.stats.send_finalize_enqueue_ns, probeNow(self) - t2);

                if (is_first) {
                    const t3 = probeNow(self);
                    const rto = if (tcp_ctrl.rto > 0) tcp_ctrl.rto else @as(u64, self.cfg.timers.tcp_init_rto_ms) * 1_000_000;
                    // 单飞重传定时器：重新挂载前先取消旧 id，避免同 pcb 堆积多个定时器。
                    if (tcp_ctrl.rtx_timer_id != 0) self.timer.cancel(tcp_ctrl.rtx_timer_id);
                    tcp_ctrl.rtx_timer_id = self.timer.schedule(self.last_now_ns + rto, .{ .tcp_retransmit = session.pcb_id }) catch 0;
                    // TLP (RFC 8375)：门控关闭时零开销；开启时与 RTO 并存，PTO < RTO 故 TLP 先触发。
                    // 后续每个推进 ACK 在 processTcpAck 里单飞重挂，使其跟踪真实尾包（尾丢检测）。
                    if (self.cfg.tcp.enable_tlp) {
                        const rto_min_ns = @as(u64, self.cfg.timers.tcp_init_rto_ms) * 1_000_000;
                        const pto = tcp_rtx.computePtoNs(tcp_ctrl, rto_min_ns);
                        if (tcp_ctrl.tlp_timer_id != 0) self.timer.cancel(tcp_ctrl.tlp_timer_id);
                        tcp_ctrl.tlp_probes_sent = 0;
                        tcp_ctrl.tlp_timer_id = self.timer.schedule(self.last_now_ns + pto, .{ .tcp_tlp = session.pcb_id }) catch 0;
                    }
                    const t3_end = probeNow(self);
                    probeRecord(self, &self.stats.send_finalize_timer_ns, t3_end - t3);
                    if (self.cfg.debug_mode and t3_end - t3 > 100_000) {
                        std.log.warn("TIMER_SCHEDULE_SLOW: conn_slot={d} gen={d} rto_ms={d} schedule={d}us active={d} heap={d}", .{
                            conn_handle.slot,         conn_handle.generation, rto / 1_000_000, (t3_end - t3) / 1000,
                            self.timer.activeCount(), self.timer.heapLen(),
                        });
                    }
                }
            } else {
                probeRecord(self, &self.stats.send_finalize_lookup_ns, probeNow(self) - t1);
            }
        }
    }

    self.tx.pending_tx = meta;

    if (conn) |conn_handle| {
        const t2 = probeNow(self);
        pushEvent(self, .{
            .typ = .send_ready,
            .conn = conn_handle,
            .l3_proto = meta.l3_proto,
            .l4_proto = meta.l4_proto,
            .writable_bytes = meta.payload_len,
        }) catch {
            // TX ring and RTX already own the frame. A notification overflow
            // cannot turn the committed send into an error: the caller would
            // otherwise free and retry the same buffer and TCP sequence.
            swallowed.note(.event_push);
        };
        probeRecord(self, &self.stats.send_push_event_ns, probeNow(self) - t2);
    }
}

fn finalizeQueuedTx(self: anytype, buf: *buffer_mod.PacketBuf, meta: TxFrameMeta, conn: ?ConnHandle) types.Error!void {
    return finalizeQueuedTxWithSession(self, buf, meta, conn, null);
}

/// 尝试使用 TCP 模板构建帧（快速路径）
/// 利用预构建的 ACK 模板，只更新变长字段（IP Total Len、TCP seq/ack），
/// 避免完整的头部序列化开销。
fn tryBuildTemplatedTcpFrame(self: anytype, session: anytype, meta: TxFrameMeta, payload: []const u8, buf: *buffer_mod.PacketBuf) bool {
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
fn tryBuildTemplatedUdpFrame(self: anytype, session: anytype, meta: TxFrameMeta, payload: []const u8, buf: *buffer_mod.PacketBuf) bool {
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

/// 入队 TX 帧到发送 Ring (支持复用外部查找的 session)
pub fn queueTxFrameWithSession(self: anytype, meta: TxFrameMeta, conn: ?ConnHandle, session_opt: ?*tcp_table.TcpSessionEntry, payload: []const u8) types.Error!void {
    self.perf_probe.queue_tx_frame_calls += 1;
    const t0 = probeNow(self);
    const buf = self.allocPacket(meta.frame_len) catch {
        self.stats.pool_alloc_failures += 1;
        return types.Error.NoMem;
    };
    probeRecord(self, &self.stats.send_alloc_packet_ns, probeNow(self) - t0);
    errdefer self.getPool().free(buf);
    buf.data_off = 0;
    buf.data_len = 0;
    buf.next = null;
    buf.seq = 0;
    buf.tx_time_ns = 0;

    if (meta.l4_proto == .tcp and conn != null) {
        const session_res = session_opt orelse self.sessions.getByConnHandle(conn.?);
        if (session_res) |session| {
            const t1 = probeNow(self);
            if (tryBuildTemplatedTcpFrame(self, session, meta, payload, buf)) {
                probeRecord(self, &self.stats.send_build_frame_ns, probeNow(self) - t1);
                const t2 = probeNow(self);
                try finalizeQueuedTxWithSession(self, buf, meta, conn, session);
                probeRecord(self, &self.stats.send_finalize_tx_ns, probeNow(self) - t2);
                return;
            }
            probeRecord(self, &self.stats.send_build_frame_ns, probeNow(self) - t1);
        }
    }

    if (meta.l4_proto == .udp and conn != null) {
        if (self.sessions.getByUdpConnHandle(conn.?)) |session| {
            if (tryBuildTemplatedUdpFrame(self, session, meta, payload, buf)) {
                const t2 = probeNow(self);
                try finalizeQueuedTxWithSession(self, buf, meta, conn, null);
                probeRecord(self, &self.stats.send_finalize_tx_ns, probeNow(self) - t2);
                return;
            }
        }
    }

    const t1 = probeNow(self);
    const frame_len = try tx_impl.serializeTx(buf.buf_addr[0..buf.buf_len], meta, payload, self.cfg, &self.arp_cache);
    buf.data_off = 0;
    buf.data_len = @intCast(frame_len);
    probeRecord(self, &self.stats.send_build_frame_ns, probeNow(self) - t1);
    const t2 = probeNow(self);
    try finalizeQueuedTxWithSession(self, buf, meta, conn, session_opt);
    probeRecord(self, &self.stats.send_finalize_tx_ns, probeNow(self) - t2);
}

/// 入队 TX 帧到发送 Ring
pub fn queueTxFrame(self: anytype, meta: TxFrameMeta, conn: ?ConnHandle, payload: []const u8) types.Error!void {
    return queueTxFrameWithSession(self, meta, conn, null, payload);
}

/// 构建 UDP TX 模板（42 字节固定头部）
/// 预构建以太网 + IPv4 + UDP 头部模板，加速后续同目标 UDP 数据包的发送。
fn buildUdpTxTemplate(udp_ctrl: anytype, session: anytype, dst_ip: u32, dst_port: u16, dst_mac: [6]u8, cfg: anytype) void {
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

/// 设置待发送帧（使用 pending_tx_data 作为负载）
/// 使用 Engine 预分配的 pending_tx_data 区域作为负载存储，避免额外分配。
pub fn setPendingTx(self: anytype, meta: TxFrameMeta, conn: ?ConnHandle) void {
    queueTxFrame(self, meta, conn, self.tx.pending_tx_data[0..meta.payload_len]) catch {
        swallowed.note(.tx_queue);
    };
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

/// 关闭超时 TCP 连接（清理所有资源并关闭会话）
pub fn closeTimedOutTcpSession(self: anytype, session: anytype) void {
    const conn = session.connHandle();
    // 单飞语义：超时关闭前取消该 pcb 仍挂起的 RTO 定时器。
    const to_ctrl = self.sessions.getTcpCtrl(session);
    if (to_ctrl.rtx_timer_id != 0) {
        self.timer.cancel(to_ctrl.rtx_timer_id);
        to_ctrl.rtx_timer_id = 0;
    }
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
fn releasePacketList(self: anytype, head: *?*buffer_mod.PacketBuf) void {
    while (head.*) |pkt| {
        head.* = pkt.next;
        pkt.next = null;
        self.getPool().free(pkt);
    }
}

test "engine_session_api: pushEvent preserves closed when queue is full of recv_ready" {
    const testing = std.testing;
    const engine_mod = @import("engine.zig");
    const config_mod = @import("config.zig");

    var cfg = config_mod.defaultConfig();
    cfg.tables.max_events = 1;

    var engine = try engine_mod.Engine.init(testing.allocator, cfg);
    defer engine.deinit();

    const conn = ConnHandle{ .slot = 1, .generation = 1 };
    try pushEvent(&engine, .{
        .typ = .recv_ready,
        .conn = conn,
        .l3_proto = .ipv4,
        .l4_proto = .tcp,
        .readable_bytes = 64,
    });
    try pushEvent(&engine, .{
        .typ = .closed,
        .conn = conn,
        .l3_proto = .ipv4,
        .l4_proto = .tcp,
    });

    const ev = engine.pollEvent() orelse return error.TestUnexpectedResult;
    try testing.expectEqual(event_mod.EventType.closed, ev.typ);
    try testing.expect(ev.conn != null);
    try testing.expectEqual(conn.slot, ev.conn.?.slot);
}

test "engine_session_api: pushEvent ignores invalid cached recv_ready index" {
    const testing = std.testing;
    const engine_mod = @import("engine.zig");
    const config_mod = @import("config.zig");

    var cfg = config_mod.defaultConfig();
    cfg.tables.max_events = 8;

    var engine = try engine_mod.Engine.init(testing.allocator, cfg);
    defer engine.deinit();

    const conn = ConnHandle{ .slot = 1, .generation = 1 };
    engine.events.recv_ready_event_idx[conn.slot] = 0xFFFFFF00;

    try pushEvent(&engine, .{
        .typ = .recv_ready,
        .conn = conn,
        .l3_proto = .ipv4,
        .l4_proto = .tcp,
        .readable_bytes = 32,
    });

    const ev = engine.pollEvent() orelse return error.TestUnexpectedResult;
    try testing.expectEqual(event_mod.EventType.recv_ready, ev.typ);
    try testing.expectEqual(@as(u16, conn.slot), ev.conn.?.slot);
    const invalid_idx = std.math.maxInt(u32);
    try testing.expectEqual(invalid_idx, engine.events.recv_ready_event_idx[conn.slot]);
}

test "engine_session_api: pushEvent coalesces recv_ready readable_bytes for same conn" {
    const testing = std.testing;
    const engine_mod = @import("engine.zig");
    const config_mod = @import("config.zig");

    var cfg = config_mod.defaultConfig();
    cfg.tables.max_events = 8;

    var engine = try engine_mod.Engine.init(testing.allocator, cfg);
    defer engine.deinit();

    const conn = ConnHandle{ .slot = 1, .generation = 1 };
    try pushEvent(&engine, .{
        .typ = .recv_ready,
        .conn = conn,
        .l3_proto = .ipv4,
        .l4_proto = .tcp,
        .readable_bytes = 4,
    });
    try pushEvent(&engine, .{
        .typ = .recv_ready,
        .conn = conn,
        .l3_proto = .ipv4,
        .l4_proto = .tcp,
        .readable_bytes = 1000,
    });

    const ev = engine.pollEvent() orelse return error.TestUnexpectedResult;
    try testing.expectEqual(event_mod.EventType.recv_ready, ev.typ);
    try testing.expect(ev.conn != null);
    try testing.expectEqual(conn.slot, ev.conn.?.slot);
    try testing.expectEqual(@as(u32, 1004), ev.readable_bytes);
}

/// 排空 Ring 中的所有数据包（释放到 pool）
/// 用于关闭连接或销毁 Engine 时清理 TX/RX Ring。
pub fn drainRing(self: anytype, ring: anytype) void {
    while (ring.pop()) |pkt| {
        self.getPool().free(pkt);
    }
}
