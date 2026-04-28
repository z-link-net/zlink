/// Engine 会话统计函数
/// Engine session statistics functions
const session_table_mod = @import("../session/table.zig");

pub fn countActiveUdpSessions(sessions: *const session_table_mod.SessionTable) u32 {
    return sessions.udp.count;
}

pub fn countActiveTcpConnections(sessions: *const session_table_mod.SessionTable) u32 {
    return sessions.tcp.count;
}

pub fn countActiveListeners(sessions: *const session_table_mod.SessionTable) u32 {
    var count: u32 = 0;
    for (sessions.tcp.hot) |session| {
        if (session.in_use and session.state == .listening) count += 1;
    }
    return count;
}

pub fn countActiveNonListenerSessions(sessions: *const session_table_mod.SessionTable) u32 {
    var count: u32 = 0;
    for (sessions.tcp.hot) |session| {
        if (session.in_use and session.state != .listening) count += 1;
    }
    for (sessions.udp.hot) |session| {
        if (session.in_use) count += 1;
    }
    return count;
}
