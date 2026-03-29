/// TCP输入处理模块
/// TCP input processing module
///
/// 功能说明：
/// - 处理接收到的TCP段
/// - 验证序列号和窗口
/// - 触发状态机转换

const std = @import("std");
const core = @import("../core/types.zig");
const mem = @import("../mem/buffer.zig");
const tcp_mod = @import("tcp.zig");
const state = @import("state.zig");
const session = @import("../session/types.zig");
const deliver = @import("../session/deliver.zig");

/// 输入处理结果
/// Input processing result
pub const InputResult = struct {
    handled: bool,
    need_ack: bool,
    need_rst: bool,
    ack_seq: u32,
    err: ?core.Error,
};

/// 处理TCP段
/// Handle TCP segment
pub fn handleSegment(tcb: *state.Tcb, buf: *mem.Buffer, tcp_view: tcp_mod.TcpView) InputResult {
    var result = InputResult{
        .handled = false,
        .need_ack = false,
        .need_rst = false,
        .ack_seq = 0,
        .err = null,
    };

    if (tcp_view.flags & tcp_mod.TCP_FLAG_RST != 0) {
        return handleRst(tcb);
    }

    if (tcp_view.flags & tcp_mod.TCP_FLAG_SYN != 0) {
        return handleSyn(tcb, tcp_view);
    }

    if (tcp_view.flags & tcp_mod.TCP_FLAG_FIN != 0) {
        return handleFin(tcb, tcp_view);
    }

    if (tcp_view.payload_len > 0) {
        return handleData(tcb, buf, tcp_view);
    }

    if (tcp_view.flags & tcp_mod.TCP_FLAG_ACK != 0) {
        return handleAck(tcb, tcp_view);
    }

    result.handled = true;
    return result;
}

fn handleSyn(tcb: *state.Tcb, tcp_view: tcp_mod.TcpView) InputResult {
    var result = InputResult{
        .handled = false,
        .need_ack = false,
        .need_rst = false,
        .ack_seq = 0,
        .err = null,
    };

    const trans = state.transition(tcb, .syn);
    if (trans.err != null) {
        result.err = trans.err;
        return result;
    }

    tcb.rcv_nxt = tcp_view.seq_num + 1;
    tcb.snd_nxt = tcb.iss;
    tcb.snd_una = tcb.iss;

    result.handled = true;
    result.need_ack = trans.send_response;
    result.ack_seq = tcb.rcv_nxt;

    return result;
}

fn handleAck(tcb: *state.Tcb, tcp_view: tcp_mod.TcpView) InputResult {
    var result = InputResult{
        .handled = false,
        .need_ack = false,
        .need_rst = false,
        .ack_seq = 0,
        .err = null,
    };

    if (!isAckAcceptable(tcb, tcp_view.ack_num)) {
        result.need_ack = true;
        result.ack_seq = tcb.snd_nxt;
        return result;
    }

    if (tcp_view.ack_num > tcb.snd_una) {
        tcb.snd_una = tcp_view.ack_num;
        tcb.retrans_count = 0;
    }

    tcb.snd_wnd = tcp_view.window;

    if (tcb.state == .syn_received) {
        const trans = state.transition(tcb, .ack);
        result.handled = true;
        if (trans.err != null) {
            result.err = trans.err;
        }
    } else if (tcb.state == .fin_wait_1) {
        if (tcp_view.ack_num == tcb.snd_nxt) {
            const trans = state.transition(tcb, .ack);
            result.handled = true;
            if (trans.err != null) {
                result.err = trans.err;
            }
        }
    } else if (tcb.state == .last_ack) {
        if (tcp_view.ack_num == tcb.snd_nxt) {
            const trans = state.transition(tcb, .ack);
            result.handled = true;
            if (trans.err != null) {
                result.err = trans.err;
            }
        }
    } else {
        result.handled = true;
    }

    return result;
}

fn handleData(tcb: *state.Tcb, buf: *mem.Buffer, tcp_view: tcp_mod.TcpView) InputResult {
    var result = InputResult{
        .handled = false,
        .need_ack = false,
        .need_rst = false,
        .ack_seq = 0,
        .err = null,
    };

    if (!state.canRecv(tcb)) {
        result.need_rst = true;
        return result;
    }

    if (!isSeqAcceptable(tcb, tcp_view.seq_num, tcp_view.payload_len)) {
        result.need_ack = true;
        result.ack_seq = tcb.rcv_nxt;
        return result;
    }

    if (tcp_view.seq_num != tcb.rcv_nxt) {
        result.need_ack = true;
        result.ack_seq = tcb.rcv_nxt;
        return result;
    }

    tcb.rcv_nxt += tcp_view.payload_len;

    deliver.tcp(tcb.sock_id, buf, tcp_view.payload_offset, tcp_view.payload_len);

    result.handled = true;
    result.need_ack = true;
    result.ack_seq = tcb.rcv_nxt;

    return result;
}

fn handleFin(tcb: *state.Tcb, tcp_view: tcp_mod.TcpView) InputResult {
    var result = InputResult{
        .handled = false,
        .need_ack = false,
        .need_rst = false,
        .ack_seq = 0,
        .err = null,
    };

    if (!isSeqAcceptable(tcb, tcp_view.seq_num, 1)) {
        result.need_ack = true;
        result.ack_seq = tcb.rcv_nxt;
        return result;
    }

    tcb.rcv_nxt = tcp_view.seq_num + 1;

    const event: state.Event = if (tcp_view.flags & tcp_mod.TCP_FLAG_ACK != 0) .fin_ack else .fin;
    const trans = state.transition(tcb, event);

    result.handled = true;
    result.need_ack = trans.send_response;
    result.ack_seq = tcb.rcv_nxt;

    if (trans.err != null) {
        result.err = trans.err;
    }

    return result;
}

fn handleRst(tcb: *state.Tcb) InputResult {
    var result = InputResult{
        .handled = false,
        .need_ack = false,
        .need_rst = false,
        .ack_seq = 0,
        .err = null,
    };

    const trans = state.transition(tcb, .rst);
    result.handled = true;

    if (trans.err != null) {
        result.err = trans.err;
    }

    return result;
}

fn isSeqAcceptable(tcb: *const state.Tcb, seq: u32, len: u16) bool {
    const rcv_wnd: u32 = tcb.rcv_wnd;
    const rcv_nxt = tcb.rcv_nxt;

    if (len == 0) {
        return seq >= rcv_nxt and seq < rcv_nxt + rcv_wnd;
    } else {
        const end_seq = seq + @as(u32, len);
        return (seq >= rcv_nxt and seq < rcv_nxt + rcv_wnd) or
            (end_seq > rcv_nxt and end_seq <= rcv_nxt + rcv_wnd);
    }
}

fn isAckAcceptable(tcb: *const state.Tcb, ack: u32) bool {
    return ack >= tcb.snd_una and ack <= tcb.snd_nxt;
}

pub fn calcRcvWnd(tcb: *state.Tcb, available_buf: u32) void {
    tcb.rcv_wnd = if (available_buf > 65535) 65535 else @truncate(available_buf);
}

pub fn updateSndWnd(tcb: *state.Tcb, window: u16) void {
    tcb.snd_wnd = window;
}

test "tcp input syn handling" {
    const testing = std.testing;

    var tcb = state.initTcb(1, 80, 1000);
    tcb.state = .listen;

    var data: [128]u8 = undefined;
    var buf = mem.Buffer{
        .data = &data,
        .head = 128,
        .len = 0,
        .capacity = 128,
        .owner_core = 0,
        .refcnt = 1,
        .flags = .{},
    };

    const tcp_view = tcp_mod.TcpView{
        .hdr = undefined,
        .seq_num = 500,
        .ack_num = 0,
        .data_offset = 20,
        .flags = tcp_mod.TCP_FLAG_SYN,
        .window = 65535,
        .payload_offset = 20,
        .payload_len = 0,
    };

    const result = handleSegment(&tcb, &buf, tcp_view);
    try testing.expect(result.handled);
    try testing.expect(result.need_ack);
    try testing.expectEqual(@as(u32, 501), tcb.rcv_nxt);
}
