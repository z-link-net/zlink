const std = @import("std");

pub const FlowCtrlState = struct {
    global_scale: f32 = 1.0,

    pub fn scaleCtrl(ctrl: *const FlowCtrlState, cap: u32, queue_len: u16) u32 {
        const avail = cap -| @as(u32, queue_len);
        const scaled = @as(f32, @floatFromInt(avail)) * ctrl.global_scale;
        const result = @as(u32, @intFromFloat(scaled));
        return if (result > cap) cap else result;
    }
};

pub const default_state: FlowCtrlState = .{ .global_scale = 1.0 };

test "scaleCtrl returns remaining capacity when scale is 1.0" {
    const ctrl = FlowCtrlState{ .global_scale = 1.0 };
    const result = ctrl.scaleCtrl(128, 30);
    try std.testing.expectEqual(@as(u32, 98), result);
}

test "scaleCtrl returns zero when queue is full" {
    const ctrl = FlowCtrlState{ .global_scale = 1.0 };
    const result = ctrl.scaleCtrl(128, 128);
    try std.testing.expectEqual(@as(u32, 0), result);
}

test "scaleCtrl shrinks window by global_scale factor" {
    const ctrl = FlowCtrlState{ .global_scale = 0.5 };
    const result = ctrl.scaleCtrl(128, 28);
    try std.testing.expectEqual(@as(u32, 50), result);
}

test "scaleCtrl returns zero under extreme pressure" {
    const ctrl = FlowCtrlState{ .global_scale = 0.0 };
    const result = ctrl.scaleCtrl(128, 0);
    try std.testing.expectEqual(@as(u32, 0), result);
}

test "scaleCtrl clamps result to capacity" {
    const ctrl = FlowCtrlState{ .global_scale = 3.0 };
    const result = ctrl.scaleCtrl(100, 1);
    try std.testing.expectEqual(@as(u32, 100), result);
}