pub const LossReason = enum(u8) {
    dup_ack,
    timeout,
};

pub const CongestionControl = struct {
    // 注入的具体状态对象指针
    ctx: *anyopaque,

    // 初始化/连接建立时调用，注入 cwnd 等初始状态
    init: *const fn (ctx: *anyopaque) void,

    // ZLink 通知外部：收到确认 (bytes_acked 为新确认的字节数)
    on_ack: *const fn (ctx: *anyopaque, rtt_ns: u64, bytes_acked: u32) void,

    // ZLink 通知外部：发生丢包 (超时或 DupACK)
    on_loss: *const fn (ctx: *anyopaque) void,
    // 可选扩展：带原因的丢包通知（未实现时回退到 on_loss）
    on_loss_ex: ?*const fn (ctx: *anyopaque, reason: LossReason) void = null,

    // ZLink 查询外部：当前允许的发送窗口大小
    cwnd: *const fn (ctx: *anyopaque) u32,
};

var noop_ctx: u8 = 0;

fn noopInit(ctx: *anyopaque) void {
    _ = ctx;
}

fn noopOnAck(ctx: *anyopaque, rtt_ns: u64, bytes_acked: u32) void {
    _ = ctx;
    _ = rtt_ns;
    _ = bytes_acked;
}

fn noopOnLoss(ctx: *anyopaque) void {
    _ = ctx;
}

fn noopOnLossEx(ctx: *anyopaque, reason: LossReason) void {
    _ = ctx;
    _ = reason;
}

fn noopCwnd(ctx: *anyopaque) u32 {
    _ = ctx;
    return 65535;
}

pub fn noop() CongestionControl {
    return .{
        .ctx = &noop_ctx,
        .init = noopInit,
        .on_ack = noopOnAck,
        .on_loss = noopOnLoss,
        .on_loss_ex = noopOnLossEx,
        .cwnd = noopCwnd,
    };
}

/// 平台抽象层 (Platform Abstraction Layer)
/// 用于解耦协议引擎与特定操作系统或运行环境
pub const Platform = struct {
    ctx: *anyopaque,
    /// 获取随机字节 (用于哈希种子等)
    random: *const fn (ctx: *anyopaque, buf: []u8) void,
    /// 获取当前单调时间 (纳秒)
    get_time_ns: *const fn (ctx: *anyopaque) u64,
    /// 日志输出
    log: *const fn (ctx: *anyopaque, level: std.log.Level, msg: []const u8) void,
};

fn defaultRandom(ctx: *anyopaque, buf: []u8) void {
    _ = ctx;
    _ = std.os.linux.getrandom(buf.ptr, buf.len, 0);
}

fn defaultGetTimeNs(ctx: *anyopaque) u64 {
    _ = ctx;
    var ts: std.os.linux.timespec = undefined;
    _ = std.os.linux.clock_gettime(.MONOTONIC, &ts);
    return @as(u64, @intCast(ts.sec)) * 1_000_000_000 + @as(u64, @intCast(ts.nsec));
}

fn defaultLog(ctx: *anyopaque, level: std.log.Level, msg: []const u8) void {
    _ = ctx;
    switch (level) {
        .err => std.log.err("{s}", .{msg}),
        .warn => std.log.warn("{s}", .{msg}),
        .info => std.log.info("{s}", .{msg}),
        .debug => std.log.debug("{s}", .{msg}),
    }
}

var default_platform_ctx: u8 = 0;
pub fn defaultPlatform() Platform {
    return .{
        .ctx = &default_platform_ctx,
        .random = defaultRandom,
        .get_time_ns = defaultGetTimeNs,
        .log = defaultLog,
    };
}

const std = @import("std");
