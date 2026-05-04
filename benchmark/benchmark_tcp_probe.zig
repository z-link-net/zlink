const std = @import("std");
const common = @import("benchmark_common.zig");

pub fn main() !void {
    try common.runTcpTxBenchmarkProbe(std.heap.page_allocator);
}
