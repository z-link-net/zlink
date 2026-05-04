const std = @import("std");
const common = @import("benchmark_common.zig");

pub fn main() !void {
    try common.runUdpRxV4BenchmarkDirect(std.heap.page_allocator);
}
