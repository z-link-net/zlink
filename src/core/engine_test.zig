//! engine 单元测试聚合器。
//! 按领域拆分以让各文件保持在行数棘轮内；共享导入与
//! 辅助函数位于 engine_test_support.zig。
test "engine: test suite" {
    _ = @import("engine_test_support.zig");
    _ = @import("engine_test_l2l3.zig");
    _ = @import("engine_test_session.zig");
    _ = @import("engine_test_tx_stats.zig");
    _ = @import("engine_test_gro_frag.zig");
    _ = @import("engine_test_delayed_ack.zig");
    _ = @import("engine_test_flow_probe.zig");
}
