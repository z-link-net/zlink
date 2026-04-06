const std = @import("std");
const buffer_mod = @import("../mem/buffer.zig");
const table_mod = @import("../session/table.zig");
const spsc_ring_mod = @import("../mem/spsc_ring.zig");
const pool_mod = @import("../mem/pool.zig");

/// 将新发送的报文加入重传队列
pub fn enqueueRtx(session: *table_mod.TcpSession, pkt: *buffer_mod.PacketBuf, seq: u32, pool: *pool_mod.Pool) void {
    pkt.seq = seq;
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
pub fn ackRtx(session: *table_mod.TcpSession, ack: u32, pool: *pool_mod.Pool) void {
    if (ack > session.snd_una) {
        session.snd_una = ack;
        session.dup_ack_cnt = 0;
        session.last_ack = ack;

        // 遍历并释放已被确认的报文
        var curr_opt = session.rtx_list;
        var prev_opt: ?*buffer_mod.PacketBuf = null;

        while (curr_opt) |curr| {
            const next = curr.next;
            // seq + data_len <= ack 认为已被完全确认
            if (curr.seq + curr.data_len <= ack) {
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
        session.dup_ack_cnt += 1;
        // 如果收到连续 3 个相同的 ACK，触发快速重传
        if (session.dup_ack_cnt == 3) {
            fastRetransmit(session, pool);
        }
    }
}

/// 快速重传 rtx_list 头部的第一个报文
fn fastRetransmit(session: *table_mod.TcpSession, pool: *pool_mod.Pool) void {
    _ = pool;
    if (session.rtx_list) |head| {
        // FIXME: 这里需要把报文重新塞进 tx_ring。
        // 但目前 engine tx_ring 需要 engine 的上下文，可以留给 engine 调度。
        // 我们通过外层标记，或者在这里直接让应用层处理。
        // 由于这只是一个逻辑编码，当前通过在 Engine 里加标志或其他方式重传。
        // 目前暂且打印或设置状态。
        _ = head;
    }
}
