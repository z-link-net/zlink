//! TCP 共享类型定义（从 engine_tcp.zig 提取）
//! 供 engine_tcp.zig 及其子模块共同使用，避免循环依赖。
const std = @import("std");
const buffer_mod = @import("../../mem/buffer.zig");
const pool_mod = @import("../../mem/pool.zig");
const session_table_mod = @import("../../session/table.zig");
const session_types = @import("../../session/types.zig");
const event_mod = @import("../event.zig");
const traits = @import("../traits.zig");

pub const EventType = event_mod.EventType;

/// TCP 处理上下文（engine.zig 传入的最小字段集合）
pub const TcpCtx = struct {
    allocator: std.mem.Allocator,
    pool: *pool_mod.Pool,
    tx_ring: *@import("../../mem/spsc_ring.zig").SpscRing,
    timer: *@import("../../timer/timer.zig").Timer,
    sessions: *session_table_mod.SessionTable,
    cfg: @import("../config.zig").Config,
    stats: *event_mod.Stats,
    cc: @import("../traits.zig").CongestionControl,
    platform: @import("../traits.zig").Platform,
    syn_cookie_key: [16]u8,
    last_now_ns: u64,
    pending_tx: *?event_mod.TxFrameMeta,
};

/// TCP 快速路径结果
pub const TcpFastPathResult = struct {
    handled: bool,
    event_type: ?EventType,
    matched_conn: ?session_types.ConnHandle,
    delivered: u32,
};
