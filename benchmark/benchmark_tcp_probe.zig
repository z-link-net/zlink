/// ZLink TCP 性能探针基准测试入口
///
/// 运行 TCP 发送和接收的性能探针基准测试（debug_mode 开启），
/// 输出各子模块的耗时分布。
/// 探针核心逻辑实现在 benchmark_common.zig 中。
const std = @import("std");
const common = @import("benchmark_common.zig");

pub fn main() !void {
    try common.runTcpTxBenchmarkProbe(std.heap.page_allocator);
}
