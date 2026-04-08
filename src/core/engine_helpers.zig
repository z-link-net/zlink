/// Engine 配置辅助函数
/// Engine configuration helper functions
///
/// 该模块封装从 Config 结构体派生的计算逻辑。
/// 所有函数均为纯函数，无副作用。
///
/// 职责范围：
/// - 事件队列容量计算
/// - TX Ring 容量计算
/// - 包头预留空间
/// - TX 内联负载上限
/// - TCP Persist 间隔计算
const std = @import("std");
const config_mod = @import("config.zig");

pub const Config = config_mod.Config;

/// 计算事件队列容量
/// Calculate event queue capacity
pub fn eventCapacity(cfg: Config) usize {
    const MAX_PENDING_EVENTS: usize = 64;
    const configured: usize = @intCast(cfg.tables.max_events);
    return if (configured < MAX_PENDING_EVENTS) configured else MAX_PENDING_EVENTS;
}

/// 计算 TX Ring 容量（必须是 2 的幂）
/// Calculate TX ring capacity (must be power of 2)
pub fn ringCapacity(cfg: Config) u32 {
    const v: u32 = cfg.tables.default_ring_capacity;
    if (std.math.isPowerOfTwo(v)) return v;
    var p: u32 = 1;
    while (p < v) : (p <<= 1) {}
    return p;
}

/// 获取包头预留空间
/// Get packet headroom
pub fn packetHeadroom(cfg: Config) u16 {
    return cfg.memory.packet_headroom;
}

/// 获取 TX 内联负载上限
/// Get TX inline payload capacity
pub fn txInlinePayloadCap(cfg: Config) u16 {
    return @min(cfg.tcp.tx_inline_payload_cap, @as(u16, 1500));
}

/// 计算 TCP Persist 间隔（纳秒）
/// Calculate TCP persist interval in nanoseconds
pub fn persistIntervalNs(cfg: Config) u64 {
    return @as(u64, cfg.timers.tcp_persist_interval_ms) * 1_000_000;
}

/// 计算 TCP 初始 RTO（纳秒）
/// Calculate TCP initial RTO in nanoseconds
pub fn tcpInitRtoNs(cfg: Config) u64 {
    return @as(u64, cfg.timers.tcp_init_rto_ms) * 1_000_000;
}

/// 获取默认 TCP 控制窗口大小
/// Get default TCP control window size
pub fn defaultCtrlWindow(cfg: Config) u16 {
    return cfg.tcp.default_ctrl_window;
}
