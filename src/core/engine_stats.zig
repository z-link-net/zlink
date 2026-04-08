/// Engine 会话统计函数
/// Engine session statistics functions
///
/// 该模块封装会话表统计逻辑。
/// 所有函数均为纯函数，无副作用。
///
/// 职责范围：
/// - 统计活跃 UDP 会话数
/// - 统计活跃 TCP 连接数
/// - 统计活跃监听器数
/// - 统计非监听器会话数
const session_table_mod = @import("../session/table.zig");

/// 统计活跃 UDP 会话数
/// Count active UDP sessions
pub fn countActiveUdpSessions(sessions: *const session_table_mod.SessionTable) u32 {
    var count: u32 = 0;
    for (sessions.sessions) |session| {
        if (session.in_use and session.key.proto == .udp) count += 1;
    }
    return count;
}

/// 统计活跃 TCP 连接数（不包括监听器）
/// Count active TCP connections (excluding listeners)
pub fn countActiveTcpConnections(sessions: *const session_table_mod.SessionTable) u32 {
    var count: u32 = 0;
    for (sessions.sessions) |session| {
        if (session.in_use and session.key.proto == .tcp and session.state != .listening) count += 1;
    }
    return count;
}

/// 统计活跃监听器数
/// Count active listeners
pub fn countActiveListeners(sessions: *const session_table_mod.SessionTable) u32 {
    var count: u32 = 0;
    for (sessions.sessions) |session| {
        if (session.in_use and session.state == .listening) count += 1;
    }
    return count;
}

/// 统计非监听器会话数
/// Count non-listener sessions
pub fn countActiveNonListenerSessions(sessions: *const session_table_mod.SessionTable) u32 {
    var count: u32 = 0;
    for (sessions.sessions) |session| {
        if (session.in_use and session.state != .listening) count += 1;
    }
    return count;
}
