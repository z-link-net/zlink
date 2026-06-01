/// clock_gettime 系统调用开销测量工具
///
/// 通过反复调用 clock_gettime 测量单次系统调用的平均耗时，
/// 用于评估性能测试中时间戳采样的开销。
const std = @import("std");

pub fn main() !void {
    var ts_start: std.os.linux.timespec = undefined;
    _ = std.os.linux.clock_gettime(.MONOTONIC, &ts_start);
    
    var ts: std.os.linux.timespec = undefined;
    var i: usize = 0;
    const iterations: usize = 10_000_000;
    while (i < iterations) : (i += 1) {
        _ = std.os.linux.clock_gettime(.MONOTONIC, &ts);
    }
    
    var ts_end: std.os.linux.timespec = undefined;
    _ = std.os.linux.clock_gettime(.MONOTONIC, &ts_end);
    
    const start = @as(u64, @intCast(ts_start.sec)) * 1_000_000_000 + @as(u64, @intCast(ts_start.nsec));
    const end = @as(u64, @intCast(ts_end.sec)) * 1_000_000_000 + @as(u64, @intCast(ts_end.nsec));
    const total = end - start;
    std.debug.print("clock_gettime overhead: {d} ns/call\n", .{total / iterations});
}
