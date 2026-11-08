/// TCP 重传管理模块
/// TCP retransmission management module
///
/// 功能说明：
/// - 管理 TCP 发送报文的重传队列
/// - 实现快速重传 (Fast Retransmit) 和超时重传 (RTO)
/// - 使用 Jacobson/Karn 算法计算 RTO
/// - 支持 SACK 辅助的重传决策
const std = @import("std");
const buffer_mod = @import("../../mem/buffer.zig");
const table_mod = @import("../../session/table.zig");
const pool_mod = @import("../../mem/pool.zig");
const tcp_mod = @import("tcp.zig");
const scoreboard_mod = @import("tcp_scoreboard.zig");
const dsack_mod = @import("tcp_dsack.zig");

/// 获取报文的实际载荷长度（处理 TSO 场景下编码在 ol_flags 中的载荷长度）
inline fn payloadLen(pkt: *const buffer_mod.PacketBuf) u32 {
    const flagged_len = buffer_mod.getTcpPayloadLenFlag(pkt);
    return if (flagged_len != 0) flagged_len else pkt.data_len;
}

/// 将新发送的报文加入重传队列
pub fn enqueueRtx(session: *table_mod.TcpSession, pkt: *buffer_mod.PacketBuf, seq: u32, pool: *pool_mod.Pool, now_ns: u64) void {
    pkt.seq = seq;
    pkt.tx_time_ns = now_ns;
    pool.ref(pkt); // 增加引用计数，保留在 rtx_list

    pkt.next = null;

    if (session.rtx_tail) |tail| {
        tail.next = pkt;
    } else {
        session.rtx_list = pkt;
    }
    session.rtx_tail = pkt;

    const pl_len = payloadLen(pkt);
    session.scoreboard.insertTx(seq, pl_len, now_ns);
}

/// 收到 ACK 时清理已确认的报文
pub fn ackRtx(session: *table_mod.TcpSession, ack: u32, pool: *pool_mod.Pool, now_ns: u64) u64 {
    var rtt_ns: u64 = 0;
    if (tcp_mod.seqLt(session.snd_una, ack)) {
        session.snd_una = ack;
        session.dup_ack_cnt = 0;
        session.last_ack = ack;
        session.retrans_count = 0;
        session.fast_retx_sent = false;
        // TLP (RFC 8375)：累计 ACK 推进说明尾包已达，重置当前探测周期的探测计数。
        session.tlp_probes_sent = 0;

        // 记分板同步推进累计确认
        session.scoreboard.onCumulativeAck(ack);

        // 遍历并释放已被确认的报文
        var curr_opt = session.rtx_list;

        while (curr_opt) |curr| {
            const next = curr.next;
            const pl_len = payloadLen(curr);
            const seg_end = curr.seq +% pl_len;
            if (tcp_mod.seqLe(seg_end, ack)) {
                // 如果这是被确认的最后一个包之一，采集一次 RTT
                if (curr.tx_time_ns > 0 and now_ns >= curr.tx_time_ns) {
                    rtt_ns = now_ns - curr.tx_time_ns;
                }

                // 摘除节点 (始终从头部开始摘除)
                session.rtx_list = next;

                // 如果摘除的是尾节点，更新 rtx_tail
                if (next == null) {
                    session.rtx_tail = null;
                }

                curr.next = null;
                pool.free(curr); // 释放缓冲
                curr_opt = next;
            } else {
                // 找到第一个未确认的包，停止
                break;
            }
        }
    } else if (ack == session.last_ack) {
        session.dup_ack_cnt +|= 1;
    }

    return rtt_ns;
}

/// 更新 RTO 计算 (Jacobson/Karn 算法)
pub fn updateRto(session: *table_mod.TcpSession, rtt_ns: u64) void {
    if (rtt_ns == 0) return;

    // RTT 采样以毫秒为单位进行平滑处理，内部存储纳秒
    const rtt_val = @min(rtt_ns, std.math.maxInt(u32));

    if (session.srtt == 0) {
        // 第一次采样
        session.srtt = @as(u32, @intCast(rtt_val));
        session.rttvar = @as(u32, @intCast(rtt_val / 2));
    } else {
        const delta = if (rtt_val > session.srtt) rtt_val - session.srtt else session.srtt - rtt_val;

        // RTTVAR = (1 - 1/4) * RTTVAR + 1/4 * |SRTT - RTT|
        session.rttvar = @as(u32, @intCast((@as(u64, session.rttvar) * 3 + delta) / 4));

        // SRTT = (1 - 1/8) * SRTT + 1/8 * RTT
        session.srtt = @as(u32, @intCast((@as(u64, session.srtt) * 7 + rtt_val) / 8));
    }

    // RTO = SRTT + 4 * RTTVAR
    session.rto = @as(u64, session.srtt) + (@as(u64, session.rttvar) * 4);

    // 边界限制: 最小 20ms (数据中心/局域网快速重传消除 P99 长尾), 最大 60s
    const min_rto = 20 * std.time.ns_per_ms;
    const max_rto = 60 * std.time.ns_per_s;
    session.rto = @max(min_rto, @min(session.rto, max_rto));
}

/// 处理 RTO 超时
pub fn handleRtoTimeout(session: *table_mod.TcpSession, pool: *pool_mod.Pool) ?*buffer_mod.PacketBuf {
    if (session.rtx_list) |head| {
        // 指数退避 (Exponential Backoff)
        if (session.rto == 0) {
            session.rto = 50 * std.time.ns_per_ms;
        } else {
            session.rto = @min(session.rto * 2, 60 * std.time.ns_per_s);
        }

        // 超时视为严重拥塞，重置 DupACK 计数
        session.dup_ack_cnt = 0;
        session.fast_retx_sent = false;
        session.retrans_count +|= 1;
        // Karn 算法：重传段不再用于 RTT 样本
        head.tx_time_ns = 0;

        pool.ref(head);
        return head;
    }
    return null;
}

/// 计算 TLP (RFC 8375) 尾丢弃探测超时 PTO（纳秒）。
/// PTO = SRTT + max(4·RTTVAR, k·RTO_min) + 5ms，k≈2；无 RTT 样本时用 rto 兜底。
/// 结果钳制在 [rto_min, 60s]。
pub fn computePtoNs(session: *const table_mod.TcpSession, rto_min_ns: u64) u64 {
    const srtt: u64 = session.srtt;
    const rttvar: u64 = session.rttvar;
    const var_term = @max(4 * rttvar, 2 * rto_min_ns);
    const base: u64 = if (srtt > 0) srtt else session.rto;
    var pto = base + var_term + 5 * std.time.ns_per_ms;
    const max_pto = 60 * std.time.ns_per_s;
    if (pto > max_pto) pto = max_pto;
    if (pto < rto_min_ns) pto = rto_min_ns;
    return pto;
}

/// 处理 TLP (RFC 8375) 尾丢弃超时。
/// 返回尾部最后一个含数据的已发段用于探测：不折半 RTO、不通知 CC、不改 cwnd、
/// 不递增 retrans_count（与超时重传区分）。当无数据可探或本周期探测次数已达
/// max_probes 时返回 null，由调用方升级为 RTO 处理。
pub fn handleTlpTimeout(session: *table_mod.TcpSession, pool: *pool_mod.Pool, max_probes: u8) ?*buffer_mod.PacketBuf {
    if (session.tlp_probes_sent >= max_probes) return null;
    const tail = session.rtx_tail orelse return null;
    if (payloadLen(tail) == 0) return null;
    session.tlp_probes_sent +|= 1;
    // Karn 算法：探测段不再用于 RTT 采样。
    tail.tx_time_ns = 0;
    pool.ref(tail);
    return tail;
}

fn isSacked(session: *table_mod.TcpSession, seq: u32, len: u32) bool {
    if (session.recv_sack_blocks_len == 0) return false;
    var i: usize = 0;
    while (i < session.recv_sack_blocks_len) : (i += 1) {
        const block = session.recv_sack_blocks[i];
        // U1-1: 处理 32 位序列号绕回，使用 tcp_mod.seqLe 判断
        if (tcp_mod.seqLe(block.left, seq) and tcp_mod.seqLe(seq +% len, block.right)) {
            return true;
        }
    }
    return false;
}

/// 根据 DupACK 或 SACK 信息，决定是否需要快速重传
pub fn maybeFastRetransmit(session: *table_mod.TcpSession, ack: u32, pool: *pool_mod.Pool, now_ns: u64) ?*buffer_mod.PacketBuf {
    _ = ack;
    _ = now_ns;

    // SACK 恢复机制：如果允许 SACK 并且收到了 SACK 块
    if (session.sack_permitted and session.recv_sack_blocks_len > 0) {
        const blocks = session.recv_sack_blocks[0..session.recv_sack_blocks_len];

        // RFC 2883 DSACK 识别：如果第一个块是重复确认，说明之前发生了伪重传
        const dsack_verdict = dsack_mod.DsackDetector.checkDsack(blocks, session.snd_una);
        if (dsack_verdict.is_dsack) {
            // 检测到 DSACK，说明网络发生了轻微乱序但被误触发重传，避免再次触发虚假重传
            return null;
        }

        // 更新 RFC 6675 Scoreboard
        session.scoreboard.updateSackBlocks(blocks, session.snd_una, 1460);

        // 如果记分板依据 RFC 6675 IsLost 规则识别出了丢失空洞
        // 记分板内部会标记该条目为 .retransmitted，因此允许连续重传多个空洞
        if (session.scoreboard.getNextRetransmit()) |hole| {
            // 在 rtx_list 快速查找对应 seq 的数据包并重传
            var curr_opt = session.rtx_list;
            while (curr_opt) |curr| {
                if (curr.seq == hole.seq or (tcp_mod.seqLe(curr.seq, hole.seq) and tcp_mod.seqLt(hole.seq, curr.seq +% payloadLen(curr)))) {
                    curr.tx_time_ns = 0;
                    session.fast_retx_sent = true;
                    pool.ref(curr);
                    return curr;
                }
                curr_opt = curr.next;
            }
        }

        // 小窗口/微数据包场景兼容：若已有后方 SACK，重传第一个未 SACK 的报文
        if (!session.fast_retx_sent) {
            var curr_opt = session.rtx_list;
            while (curr_opt) |curr| {
                const payload_len = payloadLen(curr);
                if (!isSacked(session, curr.seq, payload_len)) {
                    curr.tx_time_ns = 0;
                    session.fast_retx_sent = true;
                    pool.ref(curr);
                    return curr;
                }
                curr_opt = curr.next;
            }
        }
    }

    // 传统的 3 DupACK 快速重传（非 SACK 路径或无 SACK block 时的标准 Fast Retransmit）
    if (!session.fast_retx_sent and session.dup_ack_cnt >= 3) {
        if (session.rtx_list) |head| {
            head.tx_time_ns = 0;
            session.fast_retx_sent = true;
            pool.ref(head);
            return head;
        }
    }

    return null;
}

test "tcp_rtx: rtx dup ack triggers fast retransmit on 3rd duplicate" {
    const testing = std.testing;
    var pool = try pool_mod.Pool.init(testing.allocator, 0);
    defer pool.deinit();

    var session = table_mod.TcpSession{
        .snd_una = 1000,
        .snd_nxt = 1004,
        .last_ack = 1000,
    };

    const pkt = try pool.alloc(0, 0);
    pkt.seq = 1000;
    pkt.data_len = 60;
    buffer_mod.setTcpPayloadLenFlag(pkt, 4);
    enqueueRtx(&session, pkt, 1000, &pool, 0);

    _ = ackRtx(&session, 1000, &pool, 0);
    try testing.expect(maybeFastRetransmit(&session, 1000, &pool, 0) == null);

    _ = ackRtx(&session, 1000, &pool, 0);
    try testing.expect(maybeFastRetransmit(&session, 1000, &pool, 0) == null);

    _ = ackRtx(&session, 1000, &pool, 0);
    const rtx_pkt = maybeFastRetransmit(&session, 1000, &pool, 0);
    try testing.expect(rtx_pkt != null);
    try testing.expectEqual(@as(u32, 1000), rtx_pkt.?.seq);
    pool.free(rtx_pkt.?);
    try testing.expect(maybeFastRetransmit(&session, 1000, &pool, 0) == null);

    session.rtx_list = null;
    pool.free(pkt);
}

test "tcp_rtx: rtx dup ack counter saturates without overflow panic" {
    const testing = std.testing;
    var pool = try pool_mod.Pool.init(testing.allocator, 0);
    defer pool.deinit();

    var session = table_mod.TcpSession{
        .snd_una = 1000,
        .last_ack = 1000,
        .dup_ack_cnt = std.math.maxInt(u8),
    };

    _ = ackRtx(&session, 1000, &pool, 0);
    try testing.expect(maybeFastRetransmit(&session, 1000, &pool, 0) == null);
    try testing.expectEqual(std.math.maxInt(u8), session.dup_ack_cnt);
}

test "tcp_rtx: rtx sack fast retransmit" {
    const testing = std.testing;
    var pool = try pool_mod.Pool.init(testing.allocator, 0);
    defer pool.deinit();

    var session = table_mod.TcpSession{
        .snd_una = 1000,
        .snd_nxt = 1040,
        .last_ack = 1000,
        .sack_permitted = true,
        .recv_sack_blocks_len = 1,
        .recv_sack_blocks = [_]@import("tcp.zig").SackBlock{.{ .left = 1010, .right = 1020 }} ** 4,
    };

    // 包 1: 1000~1010 (丢失)
    const pkt1 = try pool.alloc(0, 0);
    pkt1.data_len = 10;
    buffer_mod.setTcpPayloadLenFlag(pkt1, 10);
    enqueueRtx(&session, pkt1, 1000, &pool, 0);

    // 包 2: 1010~1020 (已SACK)
    const pkt2 = try pool.alloc(0, 0);
    pkt2.data_len = 10;
    buffer_mod.setTcpPayloadLenFlag(pkt2, 10);
    enqueueRtx(&session, pkt2, 1010, &pool, 0);

    // 包 3: 1020~1030 (丢失)
    const pkt3 = try pool.alloc(0, 0);
    pkt3.data_len = 10;
    buffer_mod.setTcpPayloadLenFlag(pkt3, 10);
    enqueueRtx(&session, pkt3, 1020, &pool, 0);

    // 此时收到带有 SACK 的包，判断重传，应返回 pkt1，因为它没有被 SACK 覆盖
    const rtx_pkt = maybeFastRetransmit(&session, 1000, &pool, 0);
    try testing.expect(rtx_pkt != null);
    try testing.expectEqual(@as(u32, 1000), rtx_pkt.?.seq);
    pool.free(rtx_pkt.?);

    // 清理
    session.rtx_list = null;
    pool.free(pkt1);
    pool.free(pkt2);
    pool.free(pkt3);
}

test "tcp_rtx: rtx ack uses encoded tcp payload len without clobbering offload flags" {
    const testing = std.testing;
    var pool = try pool_mod.Pool.init(testing.allocator, 0);
    defer pool.deinit();

    var session = table_mod.TcpSession{
        .snd_una = 1000,
        .snd_nxt = 1000,
        .last_ack = 1000,
    };

    const pkt = try pool.alloc(0, 0);
    pkt.data_len = 128;
    pkt.ol_flags = buffer_mod.OL_TX_CSUM;
    buffer_mod.setTcpPayloadLenFlag(pkt, 20);
    enqueueRtx(&session, pkt, 1000, &pool, 0);

    _ = ackRtx(&session, 1020, &pool, 0);

    try testing.expect(session.rtx_list == null);
    try testing.expect((pkt.ol_flags & buffer_mod.OL_TX_CSUM) != 0);
    pool.free(pkt);
}

test "tcp_rtx: rtx timeout marks retransmitted packet and increments counter" {
    const testing = std.testing;
    var pool = try pool_mod.Pool.init(testing.allocator, 0);
    defer pool.deinit();

    var session = table_mod.TcpSession{
        .snd_una = 1000,
        .snd_nxt = 1020,
        .last_ack = 1000,
        .rto = 200 * std.time.ns_per_ms,
    };

    const pkt = try pool.alloc(0, 0);
    pkt.data_len = 20;
    buffer_mod.setTcpPayloadLenFlag(pkt, 20);
    enqueueRtx(&session, pkt, 1000, &pool, 1234);

    const rtx_pkt = handleRtoTimeout(&session, &pool);
    try testing.expect(rtx_pkt != null);
    try testing.expectEqual(@as(u8, 1), session.retrans_count);
    try testing.expectEqual(@as(u64, 400 * std.time.ns_per_ms), session.rto);
    try testing.expectEqual(@as(u64, 0), rtx_pkt.?.tx_time_ns);
    pool.free(rtx_pkt.?);

    session.rtx_list = null;
    pool.free(pkt);
}

test "tcp_rtx: rtx tlp probe resends tail without halving rto or touching retrans_count" {
    const testing = std.testing;
    var pool = try pool_mod.Pool.init(testing.allocator, 0);
    defer pool.deinit();

    var session = table_mod.TcpSession{
        .snd_una = 1000,
        .snd_nxt = 1040,
        .last_ack = 1000,
        .rto = 200 * std.time.ns_per_ms,
    };

    const p1 = try pool.alloc(0, 0);
    p1.data_len = 20;
    buffer_mod.setTcpPayloadLenFlag(p1, 20);
    enqueueRtx(&session, p1, 1000, &pool, 1234);

    const p2 = try pool.alloc(0, 0);
    p2.data_len = 20;
    buffer_mod.setTcpPayloadLenFlag(p2, 20);
    enqueueRtx(&session, p2, 1020, &pool, 5678);

    const before_rto = session.rto;

    // 第 1 次探测：应重发尾段 (seq=1020)，不折半 RTO、不递增 retrans_count。
    const probe = handleTlpTimeout(&session, &pool, 2);
    try testing.expect(probe != null);
    try testing.expectEqual(@as(u32, 1020), probe.?.seq);
    try testing.expectEqual(@as(u8, 1), session.tlp_probes_sent);
    try testing.expectEqual(before_rto, session.rto);
    try testing.expectEqual(@as(u8, 0), session.retrans_count);
    pool.free(probe.?);

    // 第 2 次探测仍成功；第 3 次超出 max_probes=2 → 返回 null 交回升级 RTO。
    const probe2 = handleTlpTimeout(&session, &pool, 2);
    try testing.expect(probe2 != null);
    pool.free(probe2.?);

    const probe3 = handleTlpTimeout(&session, &pool, 2);
    try testing.expect(probe3 == null);

    session.rtx_list = null;
    session.rtx_tail = null;
    pool.free(p1);
    pool.free(p2);
}

test "tcp_rtx: rtx computePtoNs follows RFC8375 formula" {
    const testing = std.testing;
    var session = table_mod.TcpSession{
        .srtt = 30 * std.time.ns_per_ms,
        .rttvar = 5 * std.time.ns_per_ms,
        .rto = 200 * std.time.ns_per_ms,
    };
    const rto_min = 20 * std.time.ns_per_ms;
    // 30ms + max(4*5ms=20ms, 2*20ms=40ms) + 5ms = 75ms
    const pto = computePtoNs(&session, rto_min);
    try testing.expectEqual(@as(u64, 75 * std.time.ns_per_ms), pto);

    // 无 RTT 样本时用 rto 兜底：rto(200ms) + 40ms + 5ms = 245ms
    var fresh = table_mod.TcpSession{ .rto = 200 * std.time.ns_per_ms };
    try testing.expectEqual(@as(u64, 245 * std.time.ns_per_ms), computePtoNs(&fresh, rto_min));
}
