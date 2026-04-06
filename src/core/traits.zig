const std = @import("std");

pub const CongestionControl = struct {
    // 注入的具体状态对象指针
    ctx: *anyopaque,

    // ZLink 通知外部：收到确认
    on_ack: *const fn (ctx: *anyopaque, rtt_ns: u64, bytes_acked: u32) void,

    // ZLink 通知外部：发生丢包 (超时或 DupACK)
    on_loss: *const fn (ctx: *anyopaque) void,

    // ZLink 查询外部：当前允许的发送窗口大小
    cwnd: *const fn (ctx: *anyopaque) u32,
};
