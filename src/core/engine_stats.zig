/// Engine 会话统计函数
/// Engine session statistics functions
///
/// 该模块封装从 SessionTable 查询各种活跃会话数量的函数。
/// 所有函数为纯查询函数，不修改任何状态。
///
/// 依赖边界：
/// - 仅依赖 session_table_mod
///
/// 职责范围：
/// - 统计活跃 UDP 会话数
/// - 统计活跃 TCP 连接数
/// - 统计活跃监听器数
/// - 统计活跃非监听器会话数
const session_table_mod = @import("../session/table.zig");

/// 统计活跃 UDP 会话数
/// 返回当前 SessionTable 中已注册的 UDP 会话总数。
pub fn countActiveUdpSessions(sessions: *const session_table_mod.SessionTable) u32 {
    return sessions.udp.count;
}

/// 统计活跃 TCP 连接数
/// 返回当前 SessionTable 中已注册的 TCP 连接总数。
pub fn countActiveTcpConnections(sessions: *const session_table_mod.SessionTable) u32 {
    return sessions.tcp.count;
}

/// 统计活跃监听器数
/// 遍历 TCP 会话表，统计处于 listening 状态的会话数量。
pub fn countActiveListeners(sessions: *const session_table_mod.SessionTable) u32 {
    var count: u32 = 0;
    for (sessions.tcp.hot) |session| {
        if (session.in_use and session.state == .listening) count += 1;
    }
    return count;
}

/// 统计活跃非监听器会话数（TCP 连接 + UDP 会话）
/// 遍历 TCP 会话表和 UDP 会话表，排除监听器状态。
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
