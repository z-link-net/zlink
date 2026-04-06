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
        // 如果收到连续 3 个相同的 ACK，触发快速重传
        if (session.dup_ack_cnt == 3) _ = fastRetransmit(session, pool);
    }

    return rtt_ns;
}

/// 快速重传 rtx_list 头部的第一个报文
fn fastRetransmit(session: *table_mod.TcpSession, pool: *pool_mod.Pool) ?*buffer_mod.PacketBuf {
    _ = pool;
    if (session.rtx_list) |head| {
        return head;
    }
    return null;
}

pub fn maybeFastRetransmit(session: *table_mod.TcpSession, ack: u32, pool: *pool_mod.Pool, now_ns: u64) ?*buffer_mod.PacketBuf {
    if (ack > session.snd_una) {
        _ = ackRtx(session, ack, pool, now_ns);
        return null;
    }

    if (ack == session.last_ack) {
        session.dup_ack_cnt +|= 1;
        if (session.dup_ack_cnt == 3) return fastRetransmit(session, pool);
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
    enqueueRtx(&session, pkt, 1000, &pool);

    try testing.expect(maybeFastRetransmit(&session, 1000, &pool) == null);
    try testing.expect(maybeFastRetransmit(&session, 1000, &pool) == null);
    const rtx_pkt = maybeFastRetransmit(&session, 1000, &pool);
    try testing.expect(rtx_pkt != null);
    try testing.expectEqual(@as(u32, 1000), rtx_pkt.?.seq);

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

    try testing.expect(maybeFastRetransmit(&session, 1000, &pool) == null);
    try testing.expectEqual(std.math.maxInt(u8), session.dup_ack_cnt);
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
    enqueueRtx(&session, pkt, 1000, &pool);

    ackRtx(&session, 1020, &pool);

    try testing.expect(session.rtx_list == null);
    try testing.expect((pkt.ol_flags & buffer_mod.OL_TX_CSUM) != 0);
    pool.free(pkt);
}
