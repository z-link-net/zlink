/// TCP 状态机模块
/// TCP state machine module
///
/// 功能说明：
/// - 管理 TCP 连接状态转换
/// - 实现三次握手
/// - 实现关闭流程
/// - Timer 协同
const std = @import("std");
const core = @import("../../core/types.zig");
const tcp_mod = @import("tcp.zig");
const session_types = @import("../../session/types.zig");

/// TCP 状态转换结果
/// TCP state transition result
pub const StateTransition = struct {
    new_state: session_types.TcpState,
    send_syn: bool = false,
    send_syn_ack: bool = false,
    send_ack: bool = false,
    send_fin: bool = false,
    send_rst: bool = false,
    notify_established: bool = false,
    notify_closed: bool = false,
    notify_error: bool = false,
};

pub const Input = struct {
    flags: u8 = 0,
    active_open: bool = false,
    passive_open: bool = false,
    close_requested: bool = false,
    timeout: bool = false,
};

    /// TCP 状态迁移：根据当前状态和接收事件执行合法状态转换，返回新状态
pub fn transition(state: session_types.TcpState, input: Input) StateTransition {
    if (input.timeout) {
        return switch (state) {
            .time_wait => .{ .new_state = .closed, .notify_closed = true },
            else => .{ .new_state = state },
        };
    }

    return switch (state) {
        .closed => blk: {
            if (input.passive_open) break :blk .{ .new_state = .listen };
            if (input.active_open) break :blk .{ .new_state = .syn_sent, .send_syn = true };
            break :blk .{ .new_state = state };
        },
        .listen => blk: {
            if (input.active_open) break :blk .{ .new_state = .syn_sent, .send_syn = true };
            if (input.close_requested) break :blk .{ .new_state = .closed, .notify_closed = true };
            break :blk handleListen(state, input.flags);
        },
        .syn_sent => handleSynSent(state, input.flags),
        .syn_received => handleSynReceived(state, input.flags),
        .established => handleEstablished(state, input.flags, input.close_requested),
        .fin_wait_1 => handleFinWait1(state, input.flags),
        .fin_wait_2 => handleFinWait2(state, input.flags),
        .close_wait => handleCloseWait(state, input.close_requested),
        .closing => handleClosing(state, input.flags),
        .last_ack => handleLastAck(state, input.flags),
        .time_wait => if ((input.flags & tcp_mod.TCP_FLAG_FIN) != 0)
            .{ .new_state = .time_wait, .send_ack = true }
        else
            .{ .new_state = .time_wait },
    };
}

/// 处理 TCP SYN 包（服务端监听状态）
/// Handle TCP SYN packet (server listening state)
///
/// 参数：
/// - state: 当前 TCP 状态
/// - flags: TCP 标志位
///
/// 返回：状态转换结果
pub fn handleListen(state: session_types.TcpState, flags: u8) StateTransition {
    if (state != .listen) {
        return .{
            .new_state = state,
            .notify_error = true,
        };
    }

    if ((flags & tcp_mod.TCP_FLAG_SYN) != 0) {
        return .{
            .new_state = .syn_received,
            .send_syn_ack = true,
        };
    }

    return .{
        .new_state = state,
    };
}

/// 处理 TCP SYN_SENT 状态（客户端）
/// Handle TCP SYN_SENT state (client)
///
/// 参数：
/// - state: 当前 TCP 状态
/// - flags: TCP 标志位
///
/// 返回：状态转换结果
pub fn handleSynSent(state: session_types.TcpState, flags: u8) StateTransition {
    if (state != .syn_sent) {
        return .{
            .new_state = state,
            .notify_error = true,
        };
    }

    if ((flags & (tcp_mod.TCP_FLAG_SYN | tcp_mod.TCP_FLAG_ACK)) == (tcp_mod.TCP_FLAG_SYN | tcp_mod.TCP_FLAG_ACK)) {
        return .{
            .new_state = .established,
            .send_ack = true,
            .notify_established = true,
        };
    }

    if ((flags & tcp_mod.TCP_FLAG_SYN) != 0) {
        return .{
            .new_state = .syn_received,
            .send_syn_ack = true,
        };
    }

    if ((flags & tcp_mod.TCP_FLAG_RST) != 0) {
        return .{
            .new_state = .closed,
            .notify_closed = true,
        };
    }

    return .{
        .new_state = state,
    };
}

/// 处理 TCP SYN_RECEIVED 状态
/// Handle TCP SYN_RECEIVED state
///
/// 参数：
/// - state: 当前 TCP 状态
/// - flags: TCP 标志位
///
/// 返回：状态转换结果
pub fn handleSynReceived(state: session_types.TcpState, flags: u8) StateTransition {
    if (state != .syn_received) {
        return .{
            .new_state = state,
            .notify_error = true,
        };
    }

    if ((flags & tcp_mod.TCP_FLAG_ACK) != 0) {
        return .{
            .new_state = .established,
            .notify_established = true,
        };
    }

    if ((flags & tcp_mod.TCP_FLAG_RST) != 0) {
        return .{
            .new_state = .closed,
            .notify_closed = true,
        };
    }

    return .{
        .new_state = state,
    };
}

/// 处理 TCP ESTABLISHED 状态
/// Handle TCP ESTABLISHED state
///
/// 参数：
/// - state: 当前 TCP 状态
/// - flags: TCP 标志位
/// - close_requested: 应用层是否请求关闭
///
/// 返回：状态转换结果
pub fn handleEstablished(state: session_types.TcpState, flags: u8, close_requested: bool) StateTransition {
    if (state != .established) {
        return .{
            .new_state = state,
            .notify_error = true,
        };
    }

    if (close_requested) {
        return .{
            .new_state = .fin_wait_1,
            .send_fin = true,
        };
    }

    if ((flags & tcp_mod.TCP_FLAG_FIN) != 0) {
        return .{
            .new_state = .close_wait,
            .send_ack = true,
        };
    }

    if ((flags & tcp_mod.TCP_FLAG_RST) != 0) {
        return .{
            .new_state = .closed,
            .notify_closed = true,
        };
    }

    return .{
        .new_state = state,
    };
}

/// 处理 TCP FIN_WAIT_1 状态
/// Handle TCP FIN_WAIT_1 state
///
/// 参数：
/// - state: 当前 TCP 状态
/// - flags: TCP 标志位
///
/// 返回：状态转换结果
pub fn handleFinWait1(state: session_types.TcpState, flags: u8) StateTransition {
    if (state != .fin_wait_1) {
        return .{
            .new_state = state,
            .notify_error = true,
        };
    }

    if ((flags & (tcp_mod.TCP_FLAG_FIN | tcp_mod.TCP_FLAG_ACK)) == (tcp_mod.TCP_FLAG_FIN | tcp_mod.TCP_FLAG_ACK)) {
        return .{
            .new_state = .time_wait,
            .send_ack = true,
        };
    }

    if ((flags & tcp_mod.TCP_FLAG_FIN) != 0) {
        return .{
            .new_state = .closing,
            .send_ack = true,
        };
    }

    if ((flags & tcp_mod.TCP_FLAG_ACK) != 0) {
        return .{
            .new_state = .fin_wait_2,
        };
    }

    return .{
        .new_state = state,
    };
}

/// 处理 TCP FIN_WAIT_2 状态
/// Handle TCP FIN_WAIT_2 state
///
/// 参数：
/// - state: 当前 TCP 状态
/// - flags: TCP 标志位
///
/// 返回：状态转换结果
pub fn handleFinWait2(state: session_types.TcpState, flags: u8) StateTransition {
    if (state != .fin_wait_2) {
        return .{
            .new_state = state,
            .notify_error = true,
        };
    }

    if ((flags & tcp_mod.TCP_FLAG_FIN) != 0) {
        return .{
            .new_state = .time_wait,
            .send_ack = true,
        };
    }

    return .{
        .new_state = state,
    };
}

/// 处理 TCP CLOSE_WAIT 状态
/// Handle TCP CLOSE_WAIT state
///
/// 参数：
/// - state: 当前 TCP 状态
/// - close_requested: 应用层是否请求关闭
///
/// 返回：状态转换结果
pub fn handleCloseWait(state: session_types.TcpState, close_requested: bool) StateTransition {
    if (state != .close_wait) {
        return .{
            .new_state = state,
            .notify_error = true,
        };
    }

    if (close_requested) {
        return .{
            .new_state = .last_ack,
            .send_fin = true,
        };
    }

    return .{
        .new_state = state,
    };
}

/// 处理 TCP CLOSING 状态
/// Handle TCP CLOSING state
///
/// 参数：
/// - state: 当前 TCP 状态
/// - flags: TCP 标志位
///
/// 返回：状态转换结果
pub fn handleClosing(state: session_types.TcpState, flags: u8) StateTransition {
    if (state != .closing) {
        return .{
            .new_state = state,
            .notify_error = true,
        };
    }

    if ((flags & tcp_mod.TCP_FLAG_ACK) != 0) {
        return .{
            .new_state = .time_wait,
        };
    }

    return .{
        .new_state = state,
    };
}

/// 处理 TCP LAST_ACK 状态
/// Handle TCP LAST_ACK state
///
/// 参数：
/// - state: 当前 TCP 状态
/// - flags: TCP 标志位
///
/// 返回：状态转换结果
pub fn handleLastAck(state: session_types.TcpState, flags: u8) StateTransition {
    if (state != .last_ack) {
        return .{
            .new_state = state,
            .notify_error = true,
        };
    }

    if ((flags & tcp_mod.TCP_FLAG_ACK) != 0) {
        return .{
            .new_state = .closed,
            .notify_closed = true,
        };
    }

    return .{
        .new_state = state,
    };
}

test "tcp_state: transition passive open enters listen" {
    const testing = std.testing;

    const result = transition(.closed, .{ .passive_open = true });
    try testing.expectEqual(session_types.TcpState.listen, result.new_state);
}

test "tcp_state: transition active open sends SYN" {
    const testing = std.testing;

    const result = transition(.closed, .{ .active_open = true });
    try testing.expectEqual(session_types.TcpState.syn_sent, result.new_state);
    try testing.expect(result.send_syn);
}

test "tcp_state: transition listen active open sends SYN" {
    const testing = std.testing;

    const result = transition(.listen, .{ .active_open = true });
    try testing.expectEqual(session_types.TcpState.syn_sent, result.new_state);
    try testing.expect(result.send_syn);
}

test "tcp_state: transition time_wait timeout closes connection" {
    const testing = std.testing;

    const result = transition(.time_wait, .{ .timeout = true });
    try testing.expectEqual(session_types.TcpState.closed, result.new_state);
    try testing.expect(result.notify_closed);
}

test "tcp_state: transition time_wait FIN sends ACK and stays time_wait" {
    const testing = std.testing;

    const result = transition(.time_wait, .{ .flags = tcp_mod.TCP_FLAG_FIN });
    try testing.expectEqual(session_types.TcpState.time_wait, result.new_state);
    try testing.expect(result.send_ack);
}

test "tcp_state: transition non-timeout leaves time_wait unchanged" {
    const testing = std.testing;

    const result = transition(.time_wait, .{});
    try testing.expectEqual(session_types.TcpState.time_wait, result.new_state);
    try testing.expect(!result.notify_closed);
}

test "tcp_state: transition delegates listen SYN handling" {
    const testing = std.testing;

    const result = transition(.listen, .{ .flags = tcp_mod.TCP_FLAG_SYN });
    try testing.expectEqual(session_types.TcpState.syn_received, result.new_state);
    try testing.expect(result.send_syn_ack);
}

test "tcp_state: syn_received receives ACK" {
    const testing = std.testing;

    const result = handleSynReceived(.syn_received, tcp_mod.TCP_FLAG_ACK);
    try testing.expectEqual(session_types.TcpState.established, result.new_state);
    try testing.expect(result.notify_established);
}

test "tcp_state: syn_sent receives RST" {
    const testing = std.testing;

    const result = handleSynSent(.syn_sent, tcp_mod.TCP_FLAG_RST);
    try testing.expectEqual(session_types.TcpState.closed, result.new_state);
    try testing.expect(result.notify_closed);
}

test "tcp_state: listen receives SYN" {
    const testing = std.testing;

    const result = handleListen(.listen, tcp_mod.TCP_FLAG_SYN);
    try testing.expectEqual(session_types.TcpState.syn_received, result.new_state);
    try testing.expect(result.send_syn_ack);
}

test "tcp_state: syn_sent receives SYN+ACK" {
    const testing = std.testing;

    const result = handleSynSent(.syn_sent, tcp_mod.TCP_FLAG_SYN | tcp_mod.TCP_FLAG_ACK);
    try testing.expectEqual(session_types.TcpState.established, result.new_state);
    try testing.expect(result.send_ack);
    try testing.expect(result.notify_established);
}

test "tcp_state: established receives FIN" {
    const testing = std.testing;

    const result = handleEstablished(.established, tcp_mod.TCP_FLAG_FIN, false);
    try testing.expectEqual(session_types.TcpState.close_wait, result.new_state);
    try testing.expect(result.send_ack);
}

test "tcp_state: established close requested" {
    const testing = std.testing;

    const result = handleEstablished(.established, 0, true);
    try testing.expectEqual(session_types.TcpState.fin_wait_1, result.new_state);
    try testing.expect(result.send_fin);
}

test "tcp_state: fin_wait_1 receives ACK" {
    const testing = std.testing;

    const result = handleFinWait1(.fin_wait_1, tcp_mod.TCP_FLAG_ACK);
    try testing.expectEqual(session_types.TcpState.fin_wait_2, result.new_state);
}

test "tcp_state: fin_wait_1 receives FIN+ACK" {
    const testing = std.testing;

    const result = handleFinWait1(.fin_wait_1, tcp_mod.TCP_FLAG_FIN | tcp_mod.TCP_FLAG_ACK);
    try testing.expectEqual(session_types.TcpState.time_wait, result.new_state);
    try testing.expect(result.send_ack);
}

test "tcp_state: fin_wait_2 receives FIN" {
    const testing = std.testing;

    const result = handleFinWait2(.fin_wait_2, tcp_mod.TCP_FLAG_FIN);
    try testing.expectEqual(session_types.TcpState.time_wait, result.new_state);
    try testing.expect(result.send_ack);
}

test "tcp_state: close_wait close requested" {
    const testing = std.testing;

    const result = handleCloseWait(.close_wait, true);
    try testing.expectEqual(session_types.TcpState.last_ack, result.new_state);
    try testing.expect(result.send_fin);
}

test "tcp_state: closing receives ACK" {
    const testing = std.testing;

    const result = handleClosing(.closing, tcp_mod.TCP_FLAG_ACK);
    try testing.expectEqual(session_types.TcpState.time_wait, result.new_state);
}

test "tcp_state: last_ack receives ACK" {
    const testing = std.testing;

    const result = handleLastAck(.last_ack, tcp_mod.TCP_FLAG_ACK);
    try testing.expectEqual(session_types.TcpState.closed, result.new_state);
    try testing.expect(result.notify_closed);
}

test "tcp_state: invalid state reports error" {
    const testing = std.testing;

    const result = handleEstablished(.listen, 0, false);
    try testing.expectEqual(session_types.TcpState.listen, result.new_state);
    try testing.expect(result.notify_error);
}

test "tcp_state: closed with empty input stays closed" {
    const testing = std.testing;

    const result = transition(.closed, .{});
    try testing.expectEqual(session_types.TcpState.closed, result.new_state);
    try testing.expect(!result.send_syn);
    try testing.expect(!result.notify_closed);
}
