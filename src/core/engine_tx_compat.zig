const types = @import("types.zig");
const tx_impl = @import("engine_tx.zig");

pub fn peekTx(engine: anytype) @TypeOf(engine.pending_tx) {
    return engine.pending_tx;
}

pub fn writeNextTx(engine: anytype, out: []u8) types.Error!usize {
    const meta = engine.pending_tx orelse return types.Error.NotFound;
    const written = try tx_impl.serializeTx(
        out,
        meta,
        engine.pending_tx_data[0..meta.payload_len],
        engine.cfg,
        &engine.arp_cache,
    );
    engine.pending_tx = null;
    engine.stats.tx_frames += 1;
    return written;
}

pub fn getStats(engine: anytype) @TypeOf(engine.stats) {
    return engine.stats;
}
