const std = @import("std");
const common = @import("benchmark_common.zig");

pub fn main() !void {
    try common.runUdpBenchmarkDirect(std.heap.page_allocator);
}

test "udp_stress_test" {
    try common.runUdpBenchmarkForTests(std.testing.allocator);
}
