const std = @import("std");
const common = @import("benchmark_common.zig");

pub fn main() !void {
    try common.runTcpTxBenchmarkDirect(std.heap.page_allocator);
}

test "tcp_throughput_test" {
    try common.runTcpTxBenchmarkForTests(std.testing.allocator);
}
