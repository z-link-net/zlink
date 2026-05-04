const std = @import("std");
const common = @import("benchmark_common.zig");

pub fn main() !void {
    try common.runUdpTxV6BenchmarkDirect(std.heap.page_allocator);
}
