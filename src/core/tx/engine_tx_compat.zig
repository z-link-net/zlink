/// Engine TX 兼容层
/// Engine TX compatibility layer
///
/// 该模块为上层应用提供 TX Ring 数据读取和统计查询的兼容接口。
/// 将 Engine 内部的 TX Ring、队列、会话表等状态汇总为统一的输出格式。
///
/// 依赖边界：
/// - 依赖 buffer_mod 和 types
/// - 通过 anytype 参数操作 Engine 实例，避免循环依赖
///
/// 职责范围：
/// - 查询待发送帧数据（peekTx）
/// - 从 TX Ring 读取下一帧数据到外部缓冲区（writeNextTx）
/// - 汇总 Engine 统计信息（getStats）
const std = @import("std");
const types = @import("../types.zig");
const buffer_mod = @import("../../mem/buffer.zig");

/// 读取 Engine 待发送帧元数据的引用（pending_tx）
/// 返回当前等待发送的 TxFrameMeta（或 null），用于上层应用构建发送缓冲区。
pub fn peekTx(engine: anytype) @TypeOf(engine.tx.pending_tx) {
    return engine.tx.pending_tx;
}

/// 计算 packet chain 的总数据长度
/// 遍历 packet chain 链表，累加每个节点的 data_len。
fn packetChainLen(pkt: *const buffer_mod.PacketBuf) usize {
    var total: usize = 0;
    var cur: ?*const buffer_mod.PacketBuf = pkt;
    while (cur) |node| {
        total += node.data_len;
        cur = if (node.next) |next| next else null;
    }
    return total;
}

/// 将 packet chain 的数据复制到输出缓冲区
/// 遍历链表并将每个节点的数据块依次拷贝到 out 中。
/// 如果 out 空间不足，返回 NoMem 错误。
fn copyPacketChain(out: []u8, pkt: *const buffer_mod.PacketBuf) types.Error!usize {
    const total_len = packetChainLen(pkt);
    if (out.len < total_len) return types.Error.NoMem;

    var offset: usize = 0;
    var cur: ?*const buffer_mod.PacketBuf = pkt;
    while (cur) |node| {
        const chunk = buffer_mod.sliceConst(node);
        std.mem.copyForwards(u8, out[offset .. offset + chunk.len], chunk);
        offset += chunk.len;
        cur = if (node.next) |next| next else null;
    }
    return total_len;
}

/// 释放 packet chain 中所有节点
/// 遍历链表并将每个节点归还给 pool，防止内存泄漏。
fn releasePacketChain(engine: anytype, pkt: *buffer_mod.PacketBuf) void {
    var cur: ?*buffer_mod.PacketBuf = pkt;
    while (cur) |node| {
        const next = node.next;
        node.next = null;
        engine.pool.free(node);
        cur = next;
    }
}

/// 将 Engine TX Ring 中的下一帧写入输出缓冲区
/// 从 TX Ring 弹出一帧数据，复制到 out 中并释放原始缓冲区。
/// 这是上层应用获取待发送帧数据的标准接口。
///
/// 参数：
/// - engine: Engine 实例
/// - out: 输出缓冲区
///
/// 返回：写入的字节数，若无待发送帧则返回 NotFound
pub fn writeNextTx(engine: anytype, out: []u8) types.Error!usize {
    const pkt = engine.tx.tx_ring.pop() orelse return types.Error.NotFound;
    defer releasePacketChain(engine, pkt);

    const written = try copyPacketChain(out, pkt);
    engine.tx.pending_tx = null;
    return written;
}

/// 获取 Engine 综合统计信息
/// 汇总发送/接收统计、会话表查找命中率、TX Ring 深度、事件队列深度、
/// RX 队列丢弃统计、内存池可用空间等指标。
///
/// 参数：
/// - engine: Engine 实例
///
/// 返回：汇总后的 Stats 结构体
fn getStatsImpl(engine: anytype, comptime include_bucket_stats: bool) @TypeOf(engine.stats) {
    var stats = engine.stats;
    var rx_queue_dropped: u64 = 0;
    var rx_queue_cleared_packets: u64 = 0;
    for (engine.rx.conn_rx_queues) |queue| {
        rx_queue_dropped += queue.dropped_no_mem;
        rx_queue_cleared_packets += queue.cleared_packets;
    }
    stats.session_lookup_hits = engine.sessions.getLookupHits();
    stats.session_lookup_misses = engine.sessions.getLookupMisses();
    stats.listener_lookup_hits = engine.sessions.getListenerLookupHits();
    stats.listener_lookup_misses = engine.sessions.getListenerLookupMisses();
    stats.session_inserts = engine.sessions.getInserts();
    stats.session_evictions = engine.sessions.getEvictions();
    if (include_bucket_stats) {
        stats.max_exact_collision_chain = engine.sessions.getMaxCollisionChainLength(false);
        stats.max_listener_collision_chain = engine.sessions.getMaxCollisionChainLength(true);
        stats.avg_exact_bucket_depth_x100 = engine.sessions.getAverageBucketDepthX100(false);
        stats.avg_listener_bucket_depth_x100 = engine.sessions.getAverageBucketDepthX100(true);
    }
    stats.tx_ring_depth = engine.tx.tx_ring.depth();
    stats.event_queue_depth = @intCast(engine.events.pending_event_count);
    stats.rx_queue_dropped = rx_queue_dropped;
    stats.rx_queue_cleared_packets = rx_queue_cleared_packets;
    stats.reassembly_dropped = engine.rx.reassembly.droppedCount();
    stats.pool_available_2048 = engine.getPoolConst().available2048();
    stats.pool_available_512 = engine.getPoolConst().available512();
    stats.pool_available_256 = engine.getPoolConst().available256();
    return stats;
}

/// Fast periodic-diagnostics variant. Collision-chain and bucket-depth
/// metrics are omitted because they scan every session hash bucket plus both
/// levels of the group-associative sets. Explicit management/statistics
/// queries continue to use getStats().
pub fn getStatsFast(engine: anytype) @TypeOf(engine.stats) {
    return getStatsImpl(engine, false);
}

pub fn getStats(engine: anytype) @TypeOf(engine.stats) {
    return getStatsImpl(engine, true);
}
