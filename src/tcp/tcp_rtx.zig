const std = @import("std");
const buffer_mod = @import("../mem/buffer.zig");
const table_mod = @import("../session/table.zig");
const spsc_ring_mod = @import("../mem/spsc_ring.zig");
const pool_mod = @import("../mem/pool.zig");

/// 将新发送的报文加入重传队列
pub fn enqueueRtx(session: *table_mod.TcpSession, pkt: *buffer_mod.PacketBuf, seq: u32, pool: *pool_mod.Pool, now_ns: u64) void {
    pkt.seq = seq;
    pkt.tx_time_ns = now_ns;
    pool.ref(pkt); // 增加引用计数，保留在 rtx_list

    pkt.next = null;

    if (session.rtx_list == null) {
        session.rtx_list = pkt;
    } else {
        var curr = session.rtx_list.?;
        while (curr.next) |next| {
            curr = next;
        }
        curr.next = pkt;
    }
}

/// 收到 ACK 时清理已确认的报文
pub fn ackRtx(session: *table_mod.TcpSession, ack: u32, pool: *pool_mod.Pool, now_ns: u64) u64 {
    var rtt_ns: u64 = 0;
    if (ack > session.snd_una) {
        session.snd_una = ack;
        session.dup_ack_cnt = 0;
        session.last_ack = ack;

        // 遍历并释放已被确认的报文
        var curr_opt = session.rtx_list;
        var prev_opt: ?*buffer_mod.PacketBuf = null;

        while (curr_opt) |curr| {
            const next = curr.next;
            const flagged_len = buffer_mod.getTcpPayloadLenFlag(curr);
            const payload_len: u32 = if (flagged_len != 0) flagged_len else curr.data_len;
            if (curr.seq + payload_len <= ack) {
                // 如果这是被确认的最后一个包之一，采集一次 RTT
                if (curr.tx_time_ns > 0 and now_ns >= curr.tx_time_ns) {
                    rtt_ns = now_ns - curr.tx_time_ns;
                }

                // 摘除节点
                if (prev_opt) |prev| {
                    prev.next = next;
                } else {
                    session.rtx_list = next;
                }

                curr.next = null;
                pool.free(curr); // 释放缓冲
            } else {
                prev_opt = curr;
            }
            curr_opt = next;
        }
    } else if (ack == session.last_ack) {
        session.dup_ack_cnt +|= 1;
    }

    return rtt_ns;
}

fn isSacked(session: *table_mod.TcpSession, seq: u32, len: u32) bool {
    if (session.recv_sack_blocks_len == 0) return false;
    var i: usize = 0;
    while (i < session.recv_sack_blocks_len) : (i += 1) {
        const block = session.recv_sack_blocks[i];
        // 简化版判断：如果该报文完全被某个 SACK 块包含，则认为已 SACK。
        // 注意：实际生产级需考虑 seq 溢出环绕，这里采用 32 位无符号减法判定
        if (seq -% block.left <= block.right -% block.left and (seq +% len) -% block.left <= block.right -% block.left) {
            return true;
        }
    }
    return false;
}

/// 根据 DupACK 或 SACK 信息，决定是否需要快速重传
pub fn maybeFastRetransmit(session: *table_mod.TcpSession, ack: u32, pool: *pool_mod.Pool, now_ns: u64) ?*buffer_mod.PacketBuf {
    _ = ack;
    _ = now_ns;

    // SACK 恢复机制：如果允许 SACK 并且收到了 SACK 块，遍历 rtx_list，
    // 找到第一个未被 SACK 的报文进行重传。
    if (session.sack_permitted and session.recv_sack_blocks_len > 0) {
        var curr_opt = session.rtx_list;
        while (curr_opt) |curr| {
            const flagged_len = buffer_mod.getTcpPayloadLenFlag(curr);
            const payload_len: u32 = if (flagged_len != 0) flagged_len else curr.data_len;
            if (!isSacked(session, curr.seq, payload_len)) {
                // 这个包未被 SACK 确认，且前面的包已经被 ACK，大概率是丢了
                pool.ref(curr);
                return curr;
            }
            curr_opt = curr.next;
        }
    }

    // 传统的 3 DupACK 快速重传
    if (session.dup_ack_cnt == 3) {
        if (session.rtx_list) |head| {
            pool.ref(head);
            return head;
        }
    }

    return null;
}

test "rtx dup ack triggers fast retransmit on 3rd duplicate" {
    const testing = std.testing;
    var pool = try pool_mod.Pool.init(testing.allocator, 0);
    defer pool.deinit();

    var session = table_mod.TcpSession{
        .snd_una = 1000,
        .snd_nxt = 1004,
        .last_ack = 1000,
    };

    const pkt = try pool.alloc(0);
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

    session.rtx_list = null;
    pool.free(pkt);
}

test "rtx dup ack counter saturates without overflow panic" {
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

test "rtx sack fast retransmit" {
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
    const pkt1 = try pool.alloc(0);
    pkt1.data_len = 10;
    buffer_mod.setTcpPayloadLenFlag(pkt1, 10);
    enqueueRtx(&session, pkt1, 1000, &pool, 0);

    // 包 2: 1010~1020 (已SACK)
    const pkt2 = try pool.alloc(0);
    pkt2.data_len = 10;
    buffer_mod.setTcpPayloadLenFlag(pkt2, 10);
    enqueueRtx(&session, pkt2, 1010, &pool, 0);

    // 包 3: 1020~1030 (丢失)
    const pkt3 = try pool.alloc(0);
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

test "rtx ack uses encoded tcp payload len without clobbering offload flags" {
    const testing = std.testing;
    var pool = try pool_mod.Pool.init(testing.allocator, 0);
    defer pool.deinit();

    var session = table_mod.TcpSession{
        .snd_una = 1000,
        .snd_nxt = 1000,
        .last_ack = 1000,
    };

    const pkt = try pool.alloc(0);
    pkt.data_len = 128;
    pkt.ol_flags = buffer_mod.OL_TX_CSUM;
    buffer_mod.setTcpPayloadLenFlag(pkt, 20);
    enqueueRtx(&session, pkt, 1000, &pool, 0);

    _ = ackRtx(&session, 1020, &pool, 0);

    try testing.expect(session.rtx_list == null);
    try testing.expect((pkt.ol_flags & buffer_mod.OL_TX_CSUM) != 0);
    pool.free(pkt);
}
