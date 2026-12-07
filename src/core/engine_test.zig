//! engine test aggregator.
//! Split by domain to keep each file within the size ratchet; shared imports and
//! helpers live in engine_test_support.zig.
test "engine: test suite" {
    _ = @import("engine_test_support.zig");
    _ = @import("engine_test_l2l3.zig");
    _ = @import("engine_test_session.zig");
    _ = @import("engine_test_tx_stats.zig");
    _ = @import("engine_test_gro_frag.zig");
}
