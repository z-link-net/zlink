// swallowed.zig — zlink 内部无返回通道路径的吞错计数点。
//
// 规范：禁止裸 `catch {}`。定时器调度、事件入队、发送等失败没有返回通道时，
// 至少累加原子计数，避免 OOM/队列满在生产环境中完全不可见。

const std = @import("std");

pub const Site = enum(u8) {
    /// 定时器调度失败（队列满/OOM）。
    timer_schedule,
    /// 事件入队失败（队列满/OOM）。
    event_push,
    /// TX 帧入队失败。
    tx_queue,
    /// 底层发送失败（benchmark/tool 路径）。
    tx_send,
    /// ABI 关闭失败（tool 路径）。
    abi_close,
    /// 线程让出失败（仅避免裸 catch）。
    thread_yield,
};

const SLOT_COUNT = 8;

var counters = [_]std.atomic.Value(u64){std.atomic.Value(u64).init(0)} ** SLOT_COUNT;

comptime {
    if (@typeInfo(Site).@"enum".fields.len > SLOT_COUNT) @compileError("Site 分类超过 SLOT_COUNT");
}

pub inline fn note(site: Site) void {
    _ = counters[@intFromEnum(site)].fetchAdd(1, .monotonic);
}

pub inline fn count(site: Site) u64 {
    return counters[@intFromEnum(site)].load(.monotonic);
}

test "swallowed: timer schedule counter accumulates" {
    const before = count(.timer_schedule);
    note(.timer_schedule);
    try std.testing.expectEqual(before + 1, count(.timer_schedule));
}
