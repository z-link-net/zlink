//! 引擎会话 TX 帧排队与收尾。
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

const probeNow = @import("engine_session_shared.zig").probeNow;
const probeRecord = @import("engine_session_shared.zig").probeRecord;
const tryBuildTemplatedTcpFrame = @import("engine_session_shared.zig").tryBuildTemplatedTcpFrame;
const tryBuildTemplatedUdpFrame = @import("engine_session_shared.zig").tryBuildTemplatedUdpFrame;
const pushEvent = @import("engine_session_event.zig").pushEvent;

/// 终结队列化发送：入队 TX Ring 并发送事件通知
/// 将构建好的帧推入 TX Ring，更新统计计数。
/// TCP 数据帧会自动加入重传队列并调度超时定时器。
fn finalizeQueuedTxWithSession(self: anytype, buf: *buffer_mod.PacketBuf, meta: TxFrameMeta, conn: ?ConnHandle, session_opt: ?*tcp_table.TcpSessionEntry) types.Error!void {
    const t0 = probeNow(self);
    if (!self.tx.tx_ring.push(buf)) {
        // 在 push 成功之前，queueTxFrameWithSession 的调用方仍拥有该缓冲区；
        // 其 errdefer 负责唯一一次释放。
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
                if (@hasField(@TypeOf(self.*), "session_diag_enabled") and self.session_diag_enabled) {
                    tcp_ctrl.dbg_last_send_payload_ns = self.last_now_ns;
                    tcp_ctrl.dbg_sends +%= 1;
                }
                // 热镜像同步：tcp_fastpath 的 ACK 判定与热路径准入都读 session.* 镜像。
                // 此前这里只更新了冷字段 tcp_ctrl.snd_nxt / tcp_ctrl.unacked_pkts：
                //  - session.snd_nxt 滞后 -> 下一个数据段的 ack_num（确认了刚发出的响应）
                //    超出 session.snd_nxt 窗口，seqLe(ack_num, session.snd_nxt) 为假，
                //    isDataOnlyEstablishedHotPath 拒绝 -> 整条连接掉进慢路径；
                //  - session.unacked_pkts 不清零 -> 持续累加，RFC1122 "每 2 段必 ACK" 恒真。
                // sendBuf/sendExternal 早已同时同步两者，此处补齐对齐。
                session.snd_nxt = tcp_ctrl.snd_nxt;
                session.unacked_pkts = 0;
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
            // TX 环和 RTX 已经拥有该帧。通知溢出不能把
            // 已提交的发送变成错误：否则调用方会
            // 释放并重试同一缓冲区和 TCP 序列号。
            swallowed.note(.event_push);
        };
        probeRecord(self, &self.stats.send_push_event_ns, probeNow(self) - t2);
    }
}

fn finalizeQueuedTx(self: anytype, buf: *buffer_mod.PacketBuf, meta: TxFrameMeta, conn: ?ConnHandle) types.Error!void {
    return finalizeQueuedTxWithSession(self, buf, meta, conn, null);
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

/// 设置待发送帧（使用 pending_tx_data 作为负载）
/// 使用 Engine 预分配的 pending_tx_data 区域作为负载存储，避免额外分配。
pub fn setPendingTx(self: anytype, meta: TxFrameMeta, conn: ?ConnHandle) void {
    queueTxFrame(self, meta, conn, self.tx.pending_tx_data[0..meta.payload_len]) catch {
        swallowed.note(.tx_queue);
    };
}
