/// ZLink IPv4 UDP 发送吞吐量基准测试入口
///
/// 仅运行 IPv4 UDP 发送方向的吞吐量基准测试。
/// 核心逻辑实现在 benchmark_common.zig 的 runUdpTxV4BenchmarkDirect 中。
const std = @import("std");
const common = @import("benchmark_common.zig");

pub fn main() !void {
    try common.runUdpTxV4BenchmarkDirect(std.heap.page_allocator);
}
