/// 流控状态模块
///
/// 提供基于队列长度和全局缩放因子的流量控制能力。
/// 用于在连接层面限制发送速率，防止接收端缓冲区溢出。
///
/// 依赖边界：
/// - 仅依赖 Zig 标准库
/// - 不依赖协议栈其他模块
const std = @import("std");

/// 流控状态
///
/// 管理单个连接的流控参数，包含全局缩放因子 `global_scale`，
/// 用于在系统级负载过高时统一降低所有连接的发送速率。
pub const FlowCtrlState = struct {
    /// 全局缩放因子 [0.0, 1.0]
    /// 1.0 表示无限制，0.0 表示完全抑制发送
    /// 当系统资源紧张时可动态调低此值以实现全局背压
    global_scale: f32 = 1.0,

    /// 按流控比例计算可用发送容量
    ///
    /// 计算公式：min(capacity - queue_length, 0) * global_scale
    /// 结果会被 clamp 到 [0, cap] 范围内
    ///
    /// 参数：
    ///   cap - 原始容量上限（如发送窗口大小）
    ///   queue_len - 当前待发送队列长度
    ///
    /// 返回：经流控缩放后的有效发送容量
    pub fn scaleCtrl(ctrl: *const FlowCtrlState, cap: u32, queue_len: u16) u32 {
        const avail = cap -| @as(u32, queue_len);
        const scaled = @as(f32, @floatFromInt(avail)) * ctrl.global_scale;
        const result = @as(u32, @intFromFloat(scaled));
        return if (result > cap) cap else result;
    }

    /// 按连接队列深度与全局流控缩放因子计算 TCP 接收窗口字节数
    ///
    /// 将物理接收队列容量（帧数 cap_frames）与 TCP 逻辑接收窗口（字节数 max_window_bytes）解耦：
    /// 当 queue_len 为 0 时，窗口为 max_window_bytes * global_scale；
    /// 当 queue_len 达到 cap_frames 时，窗口收缩为 0（发送零窗口以防止队列溢出）；
    /// 处于中间状态时，按可用槽位比例线性缩放。
    pub fn scaleWindowBytes(
        ctrl: *const FlowCtrlState,
        max_window_bytes: u32,
        cap_frames: u32,
        queue_len: u16,
    ) u32 {
        if (cap_frames == 0) return 0;
        const avail = cap_frames -| @as(u32, queue_len);
        if (avail == 0) return 0;
        const unscaled: u64 = (@as(u64, max_window_bytes) * avail) / @as(u64, cap_frames);
        const scaled = @as(f32, @floatFromInt(unscaled)) * ctrl.global_scale;
        const result = @as(u32, @intFromFloat(scaled));
        return @min(result, max_window_bytes);
    }
};

/// 默认流控状态（全局缩放因子为 1.0，即无额外限制）
pub const default_state: FlowCtrlState = .{ .global_scale = 1.0 };

test "flow_ctrl: scaleCtrl returns remaining capacity when scale is 1.0" {
    const ctrl = FlowCtrlState{ .global_scale = 1.0 };
    const result = ctrl.scaleCtrl(128, 30);
    try std.testing.expectEqual(@as(u32, 98), result);
}

test "flow_ctrl: scaleCtrl returns zero when queue is full" {
    const ctrl = FlowCtrlState{ .global_scale = 1.0 };
    const result = ctrl.scaleCtrl(128, 128);
    try std.testing.expectEqual(@as(u32, 0), result);
}

test "flow_ctrl: scaleCtrl shrinks window by global_scale factor" {
    const ctrl = FlowCtrlState{ .global_scale = 0.5 };
    const result = ctrl.scaleCtrl(128, 28);
    try std.testing.expectEqual(@as(u32, 50), result);
}

test "flow_ctrl: scaleCtrl returns zero under extreme pressure" {
    const ctrl = FlowCtrlState{ .global_scale = 0.0 };
    const result = ctrl.scaleCtrl(128, 0);
    try std.testing.expectEqual(@as(u32, 0), result);
}

test "flow_ctrl: scaleCtrl clamps result to capacity" {
    const ctrl = FlowCtrlState{ .global_scale = 3.0 };
    const result = ctrl.scaleCtrl(100, 1);
    try std.testing.expectEqual(@as(u32, 100), result);
}

test "flow_ctrl: scaleWindowBytes returns max_window_bytes when queue empty and scale 1.0" {
    const ctrl = FlowCtrlState{ .global_scale = 1.0 };
    const result = ctrl.scaleWindowBytes(1048576, 64, 0);
    try std.testing.expectEqual(@as(u32, 1048576), result);
}

test "flow_ctrl: scaleWindowBytes returns zero when queue is full" {
    const ctrl = FlowCtrlState{ .global_scale = 1.0 };
    const result = ctrl.scaleWindowBytes(1048576, 64, 64);
    try std.testing.expectEqual(@as(u32, 0), result);
}

test "flow_ctrl: scaleWindowBytes scales linearly with queue occupancy" {
    const ctrl = FlowCtrlState{ .global_scale = 1.0 };
    const half = ctrl.scaleWindowBytes(1048576, 64, 32);
    try std.testing.expectEqual(@as(u32, 524288), half);
    const quarter = ctrl.scaleWindowBytes(1048576, 64, 48);
    try std.testing.expectEqual(@as(u32, 262144), quarter);
}

test "flow_ctrl: scaleWindowBytes scales with global_scale" {
    const ctrl = FlowCtrlState{ .global_scale = 0.5 };
    const result = ctrl.scaleWindowBytes(1048576, 64, 0);
    try std.testing.expectEqual(@as(u32, 524288), result);
}