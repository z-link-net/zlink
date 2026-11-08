/// ZLink UDP 吞吐量基准测试入口
///
/// 运行 UDP 接收（RX）和发送（TX）的吞吐量基准测试，
/// 包括 IPv4 和 IPv6 场景。
/// 基准测试核心逻辑实现在 benchmark_common.zig 中。
const std = @import("std");
const common = @import("benchmark_common.zig");

pub fn main() !void {
    try common.runUdpBenchmarkDirect(std.heap.page_allocator);
}

// UDP 压力测试（供 zig test 使用）
test "benchmark_udp: udp_stress_test" {
    try common.runUdpBenchmarkForTests(std.testing.allocator);
}
