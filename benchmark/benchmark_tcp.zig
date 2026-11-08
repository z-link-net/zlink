/// ZLink TCP 吞吐量基准测试入口
///
/// 运行 TCP 发送（TX）和接收（RX）的吞吐量基准测试，
/// 包括 IPv4 和 IPv6 场景。
/// 核心逻辑实现在 benchmark_common.zig 中。
const std = @import("std");
const common = @import("benchmark_common.zig");

pub fn main() !void {
    try common.runTcpTxBenchmarkDirect(std.heap.page_allocator);
}

// TCP 吞吐量测试（供 zig test 使用）
test "benchmark_tcp: tcp_throughput_test" {
    try common.runTcpTxBenchmarkForTests(std.testing.allocator);
}
