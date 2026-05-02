/// TCP 状态辅助模块
/// TCP state helpers module
///
/// 说明：
/// - 仅保留 `TcpState` 相关 helper 与轻量 TCB 测试支架
/// - 权威状态迁移语义位于 `tcp_state.zig`
const std = @import("std");
const core = @import("../../core/types.zig");
const session = @import("../../session/types.zig");

/// TCP连接状态
/// TCP connection states
pub const State = session.TcpState;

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
