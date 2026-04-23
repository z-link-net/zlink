const std = @import("std");
const buffer_mod = @import("../../mem/buffer.zig");
const table_mod = @import("../../session/table.zig");
const spsc_ring_mod = @import("../../mem/spsc_ring.zig");

const pool_mod = @import("../../mem/pool.zig");

pub fn insertOoo(session: *table_mod.TcpSession, pkt: *buffer_mod.PacketBuf, seq: u32, pool: *pool_mod.Pool, max_ooo_bytes: u32) void {
    if (session.ooo_bytes + pkt.data_len > max_ooo_bytes) {
        pool.free(pkt); // 丢弃，防止 OOO 攻击
        return;
    }

    pkt.seq = seq;
    // 1. 裁剪掉已经被确认的部分
    if (seq < session.rcv_nxt) {
        const overlap = session.rcv_nxt - seq;
        if (overlap >= pkt.data_len) {
            pool.free(pkt); // 完全过期，丢弃
            return;
        }
        pkt.data_off += @as(u16, @intCast(overlap));
        pkt.data_len -= @as(u16, @intCast(overlap));
        pkt.seq += @as(u32, @intCast(overlap));
    }

    // 2. 寻找插入点并处理 OOO 链表
    var curr_opt = session.ooo_list;
    var prev_opt: ?*buffer_mod.PacketBuf = null;

    while (curr_opt) |curr| {
        if (pkt.seq < curr.seq) break;
        prev_opt = curr;
        curr_opt = curr.next;
    }

    // 3. 链表插入
    pkt.next = curr_opt;
    if (prev_opt) |prev| {
        prev.next = pkt;
    } else {
        session.ooo_list = pkt;
    }

    session.ooo_bytes += pkt.data_len;
}

pub fn deliverOoo(session: *table_mod.TcpSession, ring: *spsc_ring_mod.SpscRing) u32 {
    var delivered: u32 = 0;
    while (session.ooo_list) |head| {
        if (head.seq > session.rcv_nxt) break; // 仍然有空洞

        // 从 OOO 链表摘除
        session.ooo_list = head.next;
        head.next = null;
        session.ooo_bytes -= head.data_len;

        // 推进接收窗口
        session.rcv_nxt += head.data_len;

        // 推送给应用层 SPSC Ring
        if (!ring.push(head)) {
            // 如果 ring 满了，就把他塞回去 ooo_list 的头上
            head.next = session.ooo_list;
            session.ooo_list = head;
            session.ooo_bytes += head.data_len;
            session.rcv_nxt -= head.data_len;
            break;
        }
        delivered += head.data_len;
    }
    return delivered;
}

/// 处理接收到的 TCP 数据包 (整合 In-order 极速路径与 OOO 逻辑)
pub fn processRxData(
    session: *table_mod.TcpSession,
    pkt: *buffer_mod.PacketBuf,
    seq: u32,
    ring: *spsc_ring_mod.SpscRing,
    pool: *pool_mod.Pool,
    max_ooo_bytes: u32,
) u32 {
    // 1. In-order 极速路径: 无空洞且 Ring 有空间
    // 此时完全绕过 OOO 链表操作
    if (session.ooo_list == null and seq == session.rcv_nxt) {
        if (ring.push(pkt)) {
            session.rcv_nxt += pkt.data_len;
            return pkt.data_len;
        }
    }

    // 2. 慢速路径: 乱序报文或 Ring 暂时满
    insertOoo(session, pkt, seq, pool, max_ooo_bytes);
    return deliverOoo(session, ring);
}

test "ooo insert drops packet when max_ooo_bytes is reached" {
    const testing = std.testing;
    var pool = try pool_mod.Pool.init(testing.allocator, 0);
    defer pool.deinit();

    var session = table_mod.TcpSession{};
    session.ooo_bytes = 1000;

    const pkt = try pool.alloc(0, 0);
    pkt.data_len = 100;
    insertOoo(&session, pkt, 10, &pool, 1024);

    try testing.expectEqual(@as(u32, 1000), session.ooo_bytes);
    try testing.expect(session.ooo_list == null);
}
