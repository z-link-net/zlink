const std = @import("std");
const types = @import("types.zig");
const buffer_mod = @import("../mem/buffer.zig");

pub fn peekTx(engine: anytype) @TypeOf(engine.tx.pending_tx) {
    return engine.tx.pending_tx;
}

fn packetChainLen(pkt: *const buffer_mod.PacketBuf) usize {
    var total: usize = 0;
    var cur: ?*const buffer_mod.PacketBuf = pkt;
    while (cur) |node| {
        total += node.data_len;
        cur = if (node.next) |next| next else null;
    }
    return total;
}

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

fn releasePacketChain(engine: anytype, pkt: *buffer_mod.PacketBuf) void {
    var cur: ?*buffer_mod.PacketBuf = pkt;
    while (cur) |node| {
        const next = node.next;
        node.next = null;
        engine.pool.free(node);
        cur = next;
    }
}

pub fn writeNextTx(engine: anytype, out: []u8) types.Error!usize {
    const pkt = engine.tx.tx_ring.pop() orelse return types.Error.NotFound;
    defer releasePacketChain(engine, pkt);

    const written = try copyPacketChain(out, pkt);
    engine.tx.pending_tx = null;
    return written;
}

pub fn getStats(engine: anytype) @TypeOf(engine.stats) {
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
    stats.max_exact_collision_chain = engine.sessions.getMaxCollisionChainLength(false);
    stats.max_listener_collision_chain = engine.sessions.getMaxCollisionChainLength(true);
    stats.avg_exact_bucket_depth_x100 = engine.sessions.getAverageBucketDepthX100(false);
    stats.avg_listener_bucket_depth_x100 = engine.sessions.getAverageBucketDepthX100(true);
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
