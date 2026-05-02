/// TCP状态机模块
/// TCP state machine module
///
/// 功能说明：
/// - 定义TCP连接状态
/// - 实现状态转换逻辑
/// - 处理状态相关事件
const std = @import("std");
const core = @import("../../core/types.zig");
const session = @import("../../session/types.zig");
const tcp_mod = @import("tcp.zig");
const tcp_state_mod = @import("tcp_state.zig");

/// TCP连接状态
/// TCP connection states
pub const State = session.TcpState;

/// TCP事件类型
/// TCP event types
pub const Event = enum(u8) {
    /// 打开连接请求
    open = 0,
    /// 关闭连接请求
    close = 1,
    /// 发送数据请求
    send = 2,
    /// 接收到SYN
    syn = 3,
    /// 接收到SYN+ACK
    syn_ack = 4,
    /// 接收到ACK
    ack = 5,
    /// 接收到FIN
    fin = 6,
    /// 接收到FIN+ACK
    fin_ack = 7,
    /// 接收到RST
    rst = 8,
    /// 超时
    timeout = 9,
};

/// 状态转换结果
/// State transition result
pub const TransitionResult = struct {
    /// 新状态
    new_state: State,
    /// 是否需要发送响应
    send_response: bool,
    /// 响应标志
    response_flags: u8,
    /// 是否需要通知应用
    notify_app: bool,
    /// 错误
    err: ?core.Error,
};

/// TCP控制块
/// TCP control block
pub const Tcb = struct {
    /// 会话ID
    sock_id: session.SocketId,
    /// 当前状态
    state: State,
    /// 本地端口
    local_port: core.Port,
    /// 远程IP
    remote_ip: core.Ipv4Addr,
    /// 远程端口
    remote_port: core.Port,
    /// 发送序列号
    snd_una: u32,
    /// 发送序列号下一个
    snd_nxt: u32,
    /// 发送窗口
    snd_wnd: u16,
    /// 接收序列号下一个
    rcv_nxt: u32,
    /// 接收窗口
    rcv_wnd: u16,
    /// 初始序列号
    iss: u32,
    /// 重传次数
    retrans_count: u8,
    /// 最大重传次数
    max_retrans: u8,
    /// 超时时间(毫秒)
    rto_ms: u32,
    /// 时间等待开始时间
    time_wait_start: u64,
};

/// 处理状态转换
/// Handle state transition
pub fn transition(tcb: *Tcb, event: Event) TransitionResult {
    const input = switch (event) {
        .open => tcp_state_mod.Input{ .passive_open = true },
        .close => tcp_state_mod.Input{ .close_requested = true },
        .syn => tcp_state_mod.Input{ .flags = tcp_mod.TCP_FLAG_SYN },
        .syn_ack => tcp_state_mod.Input{ .flags = tcp_mod.TCP_FLAG_SYN | tcp_mod.TCP_FLAG_ACK },
        .ack => tcp_state_mod.Input{ .flags = tcp_mod.TCP_FLAG_ACK },
        .fin => tcp_state_mod.Input{ .flags = tcp_mod.TCP_FLAG_FIN },
        .fin_ack => tcp_state_mod.Input{ .flags = tcp_mod.TCP_FLAG_FIN | tcp_mod.TCP_FLAG_ACK },
        .rst => tcp_state_mod.Input{ .flags = tcp_mod.TCP_FLAG_RST },
        .timeout => tcp_state_mod.Input{ .timeout = true },
        .send => tcp_state_mod.Input{},
    };

    const new_semantics = tcp_state_mod.transition(tcb.state, input);

    var result = TransitionResult{
        .new_state = new_semantics.new_state,
        .send_response = new_semantics.send_syn or new_semantics.send_syn_ack or new_semantics.send_ack or new_semantics.send_fin or new_semantics.send_rst,
        .response_flags = 0,
        .notify_app = new_semantics.notify_established or new_semantics.notify_closed,
        .err = if (new_semantics.notify_error) core.Error.Invalid else null,
    };

    if (new_semantics.send_syn) result.response_flags |= tcp_mod.TCP_FLAG_SYN;
    if (new_semantics.send_syn_ack) result.response_flags |= tcp_mod.TCP_FLAG_SYN | tcp_mod.TCP_FLAG_ACK;
    if (new_semantics.send_ack) result.response_flags |= tcp_mod.TCP_FLAG_ACK;
    if (new_semantics.send_fin) result.response_flags |= tcp_mod.TCP_FLAG_FIN | tcp_mod.TCP_FLAG_ACK;
    if (new_semantics.send_rst) result.response_flags |= tcp_mod.TCP_FLAG_RST;

    if (result.new_state != tcb.state) {
        tcb.state = result.new_state;
    }

    return result;
}

/// 初始化TCP控制块
/// Initialize TCP control block
pub fn initTcb(sock_id: session.SocketId, local_port: core.Port, iss: u32) Tcb {
    return Tcb{
        .sock_id = sock_id,
        .state = .closed,
        .local_port = local_port,
        .remote_ip = 0,
        .remote_port = 0,
        .snd_una = iss,
        .snd_nxt = iss,
        .snd_wnd = 65535,
        .rcv_nxt = 0,
        .rcv_wnd = 65535,
        .iss = iss,
        .retrans_count = 0,
        .max_retrans = 5,
        .rto_ms = 200,
        .time_wait_start = 0,
    };
}

/// 检查是否可以发送数据
/// Check if data can be sent
pub fn canSend(tcb: *const Tcb) bool {
    return tcb.state == .established or tcb.state == .close_wait;
}

/// 检查是否可以接收数据
/// Check if data can be received
pub fn canRecv(tcb: *const Tcb) bool {
    return tcb.state == .established or
        tcb.state == .fin_wait_1 or
        tcb.state == .fin_wait_2;
}

/// 检查连接是否已关闭
/// Check if connection is closed
pub fn isClosed(tcb: *const Tcb) bool {
    return tcb.state == .closed;
}

/// 获取状态名称
/// Get state name
pub fn stateName(state: State) []const u8 {
    return switch (state) {
        .closed => "CLOSED",
        .listen => "LISTEN",
        .syn_sent => "SYN_SENT",
        .syn_received => "SYN_RECEIVED",
        .established => "ESTABLISHED",
        .fin_wait_1 => "FIN_WAIT_1",
        .fin_wait_2 => "FIN_WAIT_2",
        .close_wait => "CLOSE_WAIT",
        .closing => "CLOSING",
        .last_ack => "LAST_ACK",
        .time_wait => "TIME_WAIT",
    };
}

test "tcp state transition" {
    const testing = std.testing;

    var tcb = initTcb(1, 80, 1000);
    try testing.expectEqual(State.closed, tcb.state);

    var result = transition(&tcb, .open);
    try testing.expectEqual(State.listen, result.new_state);
    try testing.expectEqual(State.listen, tcb.state);

    result = transition(&tcb, .syn);
    try testing.expectEqual(State.syn_received, result.new_state);
    try testing.expect(result.send_response);
    try testing.expectEqual(tcp_mod.TCP_FLAG_SYN | tcp_mod.TCP_FLAG_ACK, result.response_flags);

    result = transition(&tcb, .ack);
    try testing.expectEqual(State.established, result.new_state);
    try testing.expect(result.notify_app);
}

test "tcp state compatibility layer keeps listen close and time_wait timeout semantics" {
    const testing = std.testing;

    var tcb = initTcb(1, 80, 1000);
    _ = transition(&tcb, .open);
    try testing.expectEqual(State.listen, tcb.state);

    var result = transition(&tcb, .close);
    try testing.expectEqual(State.closed, result.new_state);
    try testing.expectEqual(State.closed, tcb.state);

    tcb.state = .time_wait;
    result = transition(&tcb, .timeout);
    try testing.expectEqual(State.closed, result.new_state);
    try testing.expectEqual(State.closed, tcb.state);
}

test "tcp state helpers" {
    const testing = std.testing;

    var tcb = initTcb(1, 80, 1000);
    tcb.state = .established;

    try testing.expect(canSend(&tcb));
    try testing.expect(canRecv(&tcb));
    try testing.expect(!isClosed(&tcb));

    tcb.state = .closed;
    try testing.expect(!canSend(&tcb));
    try testing.expect(isClosed(&tcb));
}
