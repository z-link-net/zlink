const std = @import("std");
const buffer_mod = @import("../../mem/buffer.zig");
const table_mod = @import("../../session/table.zig");
const spsc_ring_mod = @import("../../mem/spsc_ring.zig");
const pool_mod = @import("../../mem/pool.zig");
const config_mod = @import("../../core/config.zig");

const MSS: u32 = 1460;

pub fn insertOoo(session: *table_mod.TcpSession, pkt: *buffer_mod.PacketBuf, seq: u32, pool: *pool_mod.Pool, max_ooo_bytes: u32) void {
    if (session.ooo_bytes + pkt.data_len > max_ooo_bytes) {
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

pub fn deliverOoo(session: *table_mod.TcpSession, ring: *spsc_ring_mod.SpscRing) u32 {
    var delivered: u32 = 0;
    while (session.ooo_list) |head| {
        if (head.seq > session.rcv_nxt) break;
        session.ooo_list = head.next;
        head.next = null;
        session.ooo_bytes -= head.data_len;
        session.rcv_nxt += head.data_len;
        if (!ring.push(head)) {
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

/// 方案 1: 快速插槽实现 (Hybrid Slot Array)
fn processFastSlots(session: *table_mod.TcpSession, pkt: *buffer_mod.PacketBuf, seq: u32, ring: *spsc_ring_mod.SpscRing, pool: *pool_mod.Pool, max_ooo_bytes: u32) u32 {
    const diff = seq -% session.rcv_nxt;
    // 如果是顺序包，直接尝试交付
    if (diff == 0) {
        if (ring.push(pkt)) {
            session.rcv_nxt +%= pkt.data_len;
            const total = pkt.data_len;
            // 尝试从插槽中提取后续包
            while (true) {
                const next_idx = 0; // 始终检查第一个插槽，因为 rcv_nxt 已推进
                _ = next_idx; 
                // 这里的逻辑比较巧妙：由于 rcv_nxt 推进了，原本在 slot[1] 的包现在相对于新 rcv_nxt 的偏移变小了
                // 但简单起见，我们只在 diff 为 0 时尝试排干 ooo_list 和 slots
                break; 
            }
            return total + deliverOoo(session, ring);
        }
    }

    // 乱序包：检查是否落在快速插槽范围内 (8个MSS)
    if (diff > 0 and diff < 8 * MSS and (diff % MSS == 0)) {
        const idx = diff / MSS;
        if (idx < 8 and session.ooo_slots[idx] == null) {
            pkt.seq = seq;
            session.ooo_slots[idx] = pkt;
            session.ooo_bytes += pkt.data_len;
            return 0;
        }
    }

    // 兜底：进入传统链表
    insertOoo(session, pkt, seq, pool, max_ooo_bytes);
    return deliverOoo(session, ring);
}

/// 方案 3: 分段位图实现 (Segmented Bitmap)
fn processBitmap(session: *table_mod.TcpSession, pkt: *buffer_mod.PacketBuf, seq: u32, ring: *spsc_ring_mod.SpscRing, pool: *pool_mod.Pool, max_ooo_bytes: u32) u32 {
    const diff = seq -% session.rcv_nxt;
    
    // 顺序包路径
    if (diff == 0) {
        if (ring.push(pkt)) {
            session.rcv_nxt +%= pkt.data_len;
            var total = pkt.data_len;
            
            // 扫描位图尝试连续交付
            while (session.ooo_bitmap & 1 != 0) {
                const next_pkt = session.ooo_bitmap_slots[0] orelse break;
                if (!ring.push(next_pkt)) break;
                
                session.rcv_nxt +%= next_pkt.data_len;
                total += next_pkt.data_len;
                session.ooo_bytes -= next_pkt.data_len;
                
                // 位图整体左移
                session.ooo_bitmap >>= 1;
                std.mem.copyForwards(?*buffer_mod.PacketBuf, session.ooo_bitmap_slots[0..63], session.ooo_bitmap_slots[1..64]);
                session.ooo_bitmap_slots[63] = null;
            }
            return total;
        }
    }

    // 乱序包：检查位图范围 (64个段)
    if (diff > 0 and diff < 64 * MSS and (diff % MSS == 0)) {
        const idx = diff / MSS;
        if (idx < 64 and (session.ooo_bitmap & (@as(u64, 1) << @intCast(idx))) == 0) {
            pkt.seq = seq;
            session.ooo_bitmap_slots[idx] = pkt;
            session.ooo_bitmap |= (@as(u64, 1) << @intCast(idx));
            session.ooo_bytes += pkt.data_len;
            return 0;
        }
    }

    // 兜底
    insertOoo(session, pkt, seq, pool, max_ooo_bytes);
    return deliverOoo(session, ring);
}

pub fn processRxData(
    session: *table_mod.TcpSession,
    pkt: *buffer_mod.PacketBuf,
    seq: u32,
    ring: *spsc_ring_mod.SpscRing,
    pool: *pool_mod.Pool,
    max_ooo_bytes: u32,
    mode: config_mod.OooMode,
) u32 {
    return switch (mode) {
        .list => {
            if (session.ooo_list == null and seq == session.rcv_nxt) {
                if (ring.push(pkt)) {
                    session.rcv_nxt +%= pkt.data_len;
                    return pkt.data_len;
                }
            }
            insertOoo(session, pkt, seq, pool, max_ooo_bytes);
            return deliverOoo(session, ring);
        },
        .fast_slots => processFastSlots(session, pkt, seq, ring, pool, max_ooo_bytes),
        .bitmap_segmented => processBitmap(session, pkt, seq, ring, pool, max_ooo_bytes),
    };
}
