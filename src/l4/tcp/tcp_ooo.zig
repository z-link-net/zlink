const buffer_mod = @import("../../mem/buffer.zig");
const table_mod = @import("../../session/table.zig");
const deliver_mod = @import("../../session/deliver.zig");
const pool_mod = @import("../../mem/pool.zig");
const config_mod = @import("../../core/config.zig");

pub fn insertOoo(session: *table_mod.TcpSession, pkt: *buffer_mod.PacketBuf, seq: u32, pool: *pool_mod.Pool, max_ooo_bytes: u32) void {
    if (session.ooo_bytes + pkt.data_len > max_ooo_bytes) {
        pool.free(pkt);
        return;
    }

    // 仅在接收窗口为正时执行窗口外丢弃。
    // 当前引擎会在部分路径把 rcv_wnd 复用为队列占用状态，0 不能解释为“无可接收窗口”。
    if (session.rcv_wnd != 0 and seq -% session.rcv_nxt >= session.rcv_wnd) {
        pool.free(pkt);
        return;
    }

    pkt.seq = seq;
    if (seq < session.rcv_nxt) {
        const overlap = session.rcv_nxt - seq;
        if (overlap >= pkt.data_len) {
            pool.free(pkt);
            return;
        }
        pkt.data_off += @as(u16, @intCast(overlap));
        pkt.data_len -= @as(u16, @intCast(overlap));
        pkt.seq += @as(u32, @intCast(overlap));
    }

    var curr_opt = session.ooo_list;
    var prev_opt: ?*buffer_mod.PacketBuf = null;
    while (curr_opt) |curr| {
        if (pkt.seq < curr.seq) break;
        prev_opt = curr;
        curr_opt = curr.next;
    }

    pkt.next = curr_opt;
    if (prev_opt) |prev| {
        prev.next = pkt;
    } else {
        session.ooo_list = pkt;
    }
    session.ooo_bytes += pkt.data_len;
}

pub fn deliverOoo(session: *table_mod.TcpSession, queue: *deliver_mod.RxQueue, pool: *pool_mod.Pool) u32 {
    var delivered: u32 = 0;
    while (session.ooo_list) |head| {
        if (head.seq > session.rcv_nxt) break;

        if (head.seq < session.rcv_nxt) {
            const overlap: u16 = @intCast(session.rcv_nxt - head.seq);
            if (overlap >= head.data_len) {
                session.ooo_list = head.next;
                head.next = null;
                session.ooo_bytes -= head.data_len;
                pool.free(head);
                continue;
            }
            head.data_off += overlap;
            head.data_len -= overlap;
            head.seq = session.rcv_nxt;
        }

        session.ooo_list = head.next;
        head.next = null;
        session.ooo_bytes -= head.data_len;
        session.rcv_nxt += head.data_len;
        queue.pushOwned(.{ .pkt = head, .src_ip = 0, .src_port = 0 }) catch {
            head.next = session.ooo_list;
            session.ooo_list = head;
            session.ooo_bytes += head.data_len;
            session.rcv_nxt -= head.data_len;
            break;
        };
        delivered += head.data_len;
    }
    return delivered;
}

fn deliverFastSlots(session: *table_mod.TcpSession, queue: *deliver_mod.RxQueue) u32 {
    var delivered: u32 = 0;
    while (true) {
        var matched_idx: ?usize = null;
        var matched_pkt: *buffer_mod.PacketBuf = undefined;
        var i: usize = 1;
        while (i < session.ooo_slots.len) : (i += 1) {
            if (session.ooo_slots[i]) |pkt| {
                if (pkt.seq == session.rcv_nxt) {
                    matched_idx = i;
                    matched_pkt = pkt;
                    break;
                }
            }
        }
        const idx = matched_idx orelse break;
        queue.pushOwned(.{ .pkt = matched_pkt, .src_ip = 0, .src_port = 0 }) catch break;
        session.ooo_slots[idx] = null;
        session.ooo_bytes -= matched_pkt.data_len;
        session.rcv_nxt +%= matched_pkt.data_len;
        delivered +%= matched_pkt.data_len;
    }
    return delivered;
}

fn deliverBitmap(session: *table_mod.TcpSession, queue: *deliver_mod.RxQueue) u32 {
    var delivered: u32 = 0;
    while (session.ooo_bitmap & 1 != 0) {
        const phys_idx = @as(usize, session.ooo_bitmap_base);
        const next_pkt = session.ooo_bitmap_slots[phys_idx] orelse {
            session.ooo_bitmap &= ~@as(u64, 1);
            continue;
        };
        queue.pushOwned(.{ .pkt = next_pkt, .src_ip = 0, .src_port = 0 }) catch break;
        session.rcv_nxt +%= next_pkt.data_len;
        delivered +%= next_pkt.data_len;
        session.ooo_bytes -= next_pkt.data_len;
        session.ooo_bitmap_slots[phys_idx] = null;
        session.ooo_bitmap >>= 1;
        session.ooo_bitmap_base = (session.ooo_bitmap_base + 1) & 63;
    }
    return delivered;
}

pub fn drainBuffered(session: *table_mod.TcpSession, queue: *deliver_mod.RxQueue, pool: *pool_mod.Pool, mode: config_mod.OooMode) u32 {
    return switch (mode) {
        .list => deliverOoo(session, queue, pool),
        .fast_slots => deliverFastSlots(session, queue) +% deliverOoo(session, queue, pool),
        .bitmap_segmented => deliverBitmap(session, queue) +% deliverOoo(session, queue, pool),
    };
}

fn processFastSlots(session: *table_mod.TcpSession, pkt: *buffer_mod.PacketBuf, seq: u32, queue: *deliver_mod.RxQueue, pool: *pool_mod.Pool, max_ooo_bytes: u32) u32 {
    const diff = seq -% session.rcv_nxt;
    if (diff == 0) {
        queue.pushOwned(.{ .pkt = pkt, .src_ip = 0, .src_port = 0 }) catch {
            return 0;
        };
        session.rcv_nxt +%= pkt.data_len;
        return pkt.data_len +% drainBuffered(session, queue, pool, .fast_slots);
    }

    const seg = @as(u32, pkt.data_len);
    if (seg > 0 and diff > 0 and diff < 8 * seg and (diff % seg == 0)) {
        const idx = diff / seg;
        if (idx < 8 and session.ooo_slots[idx] == null) {
            if (session.ooo_bytes + pkt.data_len > max_ooo_bytes) {
                pool.free(pkt);
                return 0;
            }
            pkt.seq = seq;
            session.ooo_slots[idx] = pkt;
            session.ooo_bytes += pkt.data_len;
            return 0;
        }
    }

    insertOoo(session, pkt, seq, pool, max_ooo_bytes);
    return deliverOoo(session, queue, pool);
}

fn processBitmap(session: *table_mod.TcpSession, pkt: *buffer_mod.PacketBuf, seq: u32, queue: *deliver_mod.RxQueue, pool: *pool_mod.Pool, max_ooo_bytes: u32) u32 {
    const diff = seq -% session.rcv_nxt;

    if (diff == 0) {
        queue.pushOwned(.{ .pkt = pkt, .src_ip = 0, .src_port = 0 }) catch {
            return 0;
        };
        session.rcv_nxt +%= pkt.data_len;
        return pkt.data_len +% drainBuffered(session, queue, pool, .bitmap_segmented);
    }

    const seg = @as(u32, pkt.data_len);
    if (seg > 0 and diff > 0 and diff < 64 * seg and (diff % seg == 0)) {
        const idx = diff / seg;
        const idx_shift: u6 = @intCast(idx);
        if (idx < 64 and (session.ooo_bitmap & (@as(u64, 1) << idx_shift)) == 0) {
            if (session.ooo_bytes + pkt.data_len > max_ooo_bytes) {
                pool.free(pkt);
                return 0;
            }
            pkt.seq = seq;
            const phys_idx = (@as(usize, session.ooo_bitmap_base) + @as(usize, @intCast(idx))) & 63;
            session.ooo_bitmap_slots[phys_idx] = pkt;
            session.ooo_bitmap |= (@as(u64, 1) << idx_shift);
            session.ooo_bytes += pkt.data_len;
            return 0;
        }
    }

    insertOoo(session, pkt, seq, pool, max_ooo_bytes);
    return deliverOoo(session, queue, pool);
}

pub fn processRxData(
    session: *table_mod.TcpSession,
    pkt: *buffer_mod.PacketBuf,
    seq: u32,
    queue: *deliver_mod.RxQueue,
    pool: *pool_mod.Pool,
    max_ooo_bytes: u32,
    mode: config_mod.OooMode,
) u32 {
    return switch (mode) {
        .list => {
            if (session.ooo_list == null and seq == session.rcv_nxt) {
                queue.pushOwned(.{ .pkt = pkt, .src_ip = 0, .src_port = 0 }) catch {
                    return 0;
                };
                session.rcv_nxt +%= pkt.data_len;
                return pkt.data_len;
            }
            insertOoo(session, pkt, seq, pool, max_ooo_bytes);
            return deliverOoo(session, queue, pool);
        },
        .fast_slots => processFastSlots(session, pkt, seq, queue, pool, max_ooo_bytes),
        .bitmap_segmented => processBitmap(session, pkt, seq, queue, pool, max_ooo_bytes),
    };
}
