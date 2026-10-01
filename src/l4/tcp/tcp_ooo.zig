/// TCP 乱序数据队列模块
/// TCP out-of-order data queue module
///
/// 功能说明：
/// - 管理接收到的 TCP 乱序报文
/// - 当期望序列号的报文到达时，将乱序队列中的连续数据交付给上层
/// - 支持三种乱序管理模式：链表(list)、快速槽位(fast_slots)、位图(bitmap_segmented)
///
/// 三种模式的性能特点：
/// - list: 通用链表实现，适合任意乱序模式
/// - fast_slots: 固定 8 槽位数组，适合少量连续乱序
/// - bitmap_segmented: 64 槽位位图，适合大量连续乱序的高性能场景
const buffer_mod = @import("../../mem/buffer.zig");
const table_mod = @import("../../session/table.zig");
const deliver_mod = @import("../../session/deliver.zig");
const pool_mod = @import("../../mem/pool.zig");
const config_mod = @import("../../core/config.zig");
const tcp_mod = @import("tcp.zig");

/// 将一个乱序报文插入乱序队列
/// 按序列号排序插入，支持重叠处理（丢弃已收到的部分）
/// 如果超过最大乱序字节数限制或超出接收窗口，则直接释放报文
///
/// 窗口边界检查（P0 修复）：
/// 1. 包完全在已接收范围内（seq + data_len <= rcv_nxt）→ 丢弃
/// 2. 包起始在窗口外（seq - rcv_nxt >= rcv_wnd）→ 丢弃
/// 3. 包结束超出窗口上界（seq + data_len > rcv_nxt + rcv_wnd）→ 截断 data_len
/// 4. 包起始在已接收范围内（seq < rcv_nxt）→ 调整 data_off 和 data_len
pub fn insertOoo(session: *table_mod.TcpSession, pkt: *buffer_mod.PacketBuf, seq: u32, pool: *pool_mod.Pool, max_ooo_bytes: u32) void {
    if (session.ooo_bytes + pkt.data_len > max_ooo_bytes) {
        pool.free(pkt);
        return;
    }

    // 仅在接收窗口为正时执行窗口外丢弃。
    // 当前引擎会在部分路径把 rcv_wnd 复用为队列占用状态，0 不能解释为"无可接收窗口"。
    const wnd = session.rcv_wnd;
    if (wnd != 0) {
        // 检查包起始是否在窗口外（seq - rcv_nxt >= wnd，使用 wrapping 减法）
        const start_offset = seq -% session.rcv_nxt;
        if (start_offset >= wnd) {
            pool.free(pkt);
            return;
        }

        // 检查包结束是否超出窗口上界（seq + data_len > rcv_nxt + wnd）
        // 使用 wrapping 加法处理序列号回绕
        const wnd_end = session.rcv_nxt +% wnd;
        const pkt_end = seq +% @as(u32, pkt.data_len);
        // 如果 pkt_end 超出 wnd_end，截断包的 data_len
        if (pkt_end -% session.rcv_nxt > wnd) {
            const excess = pkt_end -% wnd_end;
            if (excess >= pkt.data_len) {
                // 整个包都在窗口外
                pool.free(pkt);
                return;
            }
            pkt.data_len -= @as(u16, @intCast(excess));
        }
    }

    pkt.seq = seq;
    // 处理与已接收数据的重叠部分
    if (tcp_mod.seqLt(seq, session.rcv_nxt)) {
        const overlap = session.rcv_nxt -% seq;
        if (overlap >= pkt.data_len) {
            // 整个包都是已接收的重复数据
            pool.free(pkt);
            return;
        }
        pkt.data_off += @as(u16, @intCast(overlap));
        pkt.data_len -= @as(u16, @intCast(overlap));
        pkt.seq +%= overlap;
    }

    var curr_opt = session.ooo_list;
    var prev_opt: ?*buffer_mod.PacketBuf = null;
    while (curr_opt) |curr| {
        if (tcp_mod.seqLt(pkt.seq, curr.seq)) break;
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

/// 从乱序链表中交付连续数据
/// 遍历乱序链表头部，将序列号匹配 rcv_nxt 的报文依次交付
pub fn deliverOoo(session: *table_mod.TcpSession, queue: *deliver_mod.RxQueue, pool: *pool_mod.Pool) u32 {
    var delivered: u32 = 0;
    while (session.ooo_list) |head| {
        if (tcp_mod.seqGt(head.seq, session.rcv_nxt)) break;

        if (tcp_mod.seqLt(head.seq, session.rcv_nxt)) {
            const overlap_u32 = session.rcv_nxt -% head.seq;
            if (overlap_u32 >= head.data_len) {
                session.ooo_list = head.next;
                head.next = null;
                session.ooo_bytes -= head.data_len;
                pool.free(head);
                continue;
            }
            const overlap: u16 = @intCast(overlap_u32);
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

/// 从快速槽位中交付连续数据
/// 检查 8 个快速槽位中是否有序列号匹配 rcv_nxt 的报文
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

/// 从位图槽位中交付连续数据
/// 通过位图判断最低位是否有数据，如有则交付并右移位图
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

/// 排干所有模式下的乱序缓冲区，将连续数据交付
/// 根据配置的乱序模式选择对应的交付策略
pub fn drainBuffered(session: *table_mod.TcpSession, queue: *deliver_mod.RxQueue, pool: *pool_mod.Pool, mode: config_mod.OooMode) u32 {
    return switch (mode) {
        .list => deliverOoo(session, queue, pool),
        .fast_slots => deliverFastSlots(session, queue) +% deliverOoo(session, queue, pool),
        .bitmap_segmented => deliverBitmap(session, queue) +% deliverOoo(session, queue, pool),
    };
}

/// 使用快速槽位模式处理接收到的数据
/// 如果报文序列号与期望一致则直接交付，否则尝试放入快速槽位或回退到链表模式
fn processFastSlots(session: *table_mod.TcpSession, pkt: *buffer_mod.PacketBuf, seq: u32, queue: *deliver_mod.RxQueue, pool: *pool_mod.Pool, max_ooo_bytes: u32) u32 {
    const diff = seq -% session.rcv_nxt;
    if (diff == 0) {
        queue.pushOwned(.{ .pkt = pkt, .src_ip = 0, .src_port = 0 }) catch {
            // pushOwned does not take ownership when the queue is full.
            // The stable clone is no longer visible to the caller after this
            // function returns, so release it on the failed direct-delivery
            // path rather than leaking one slab entry per full queue.
            pool.free(pkt);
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

/// 使用位图模式处理接收到的数据
/// 如果报文序列号与期望一致则直接交付，否则尝试放入 64 位位图槽位或回退到链表模式
fn processBitmap(session: *table_mod.TcpSession, pkt: *buffer_mod.PacketBuf, seq: u32, queue: *deliver_mod.RxQueue, pool: *pool_mod.Pool, max_ooo_bytes: u32) u32 {
    const diff = seq -% session.rcv_nxt;

    if (diff == 0) {
        queue.pushOwned(.{ .pkt = pkt, .src_ip = 0, .src_port = 0 }) catch {
            // pushOwned does not take ownership when the queue is full.
            // The stable clone is no longer visible to the caller after this
            // function returns, so release it on the failed direct-delivery
            // path rather than leaking one slab entry per full queue.
            pool.free(pkt);
            return 0;
        };
        session.rcv_nxt +%= pkt.data_len;
        if (session.ooo_bitmap != 0 and pkt.data_len > 0) {
            const first_bit = @ctz(session.ooo_bitmap);
            const first_phys = (session.ooo_bitmap_base + first_bit) & 63;
            if (session.ooo_bitmap_slots[first_phys]) |first_pkt| {
                const seg_size = @as(u32, first_pkt.data_len);
                if (seg_size > 0 and pkt.data_len >= seg_size and pkt.data_len % seg_size == 0) {
                    const shift_count = @min(64, pkt.data_len / seg_size);
                    if (shift_count >= 64) {
                        session.ooo_bitmap = 0;
                    } else {
                        session.ooo_bitmap >>= @intCast(shift_count);
                    }
                    session.ooo_bitmap_base = (session.ooo_bitmap_base + @as(u8, @intCast(shift_count & 63))) & 63;
                }
            }
        }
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

/// 处理 TCP 接收数据的入口函数
/// 根据配置的 OooMode 选择乱序处理策略
/// 返回本次交付的总字节数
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

/// 遍历会话的乱序队列，提取至多 4 个不相交的 SACK 块
/// Extract up to 4 non-overlapping SACK blocks from session's out-of-order queue
pub fn collectSackBlocks(session: *const table_mod.TcpSession, out: []tcp_mod.SackBlock) usize {
    if (out.len == 0) return 0;
    var count: usize = 0;

    // 1. 从 ooo_list 中提取（若存在）
    if (session.ooo_list) |first| {
        var curr: ?*buffer_mod.PacketBuf = first;
        var cur_left: ?u32 = null;
        var cur_right: u32 = 0;

        while (curr) |pkt| : (curr = pkt.next) {
            const seg_start = pkt.seq;
            const seg_end = pkt.seq +% @as(u32, pkt.data_len);
            if (cur_left) |left| {
                if (seg_start == cur_right) {
                    cur_right = seg_end;
                } else {
                    out[count] = .{ .left = left, .right = cur_right };
                    count += 1;
                    if (count >= out.len) return count;
                    cur_left = seg_start;
                    cur_right = seg_end;
                }
            } else {
                cur_left = seg_start;
                cur_right = seg_end;
            }
        }
        if (cur_left) |left| {
            out[count] = .{ .left = left, .right = cur_right };
            count += 1;
            if (count >= out.len) return count;
        }
    }

    // 2. 检查 fast_slots（若 fast_slots 模式下有非空槽位且 ooo_list 为空）
    if (count == 0) {
        for (session.ooo_slots) |slot_opt| {
            if (slot_opt) |pkt| {
                const seg_start = pkt.seq;
                const seg_end = pkt.seq +% @as(u32, pkt.data_len);
                out[count] = .{ .left = seg_start, .right = seg_end };
                count += 1;
                if (count >= out.len) return count;
            }
        }
    }

    return count;
}
