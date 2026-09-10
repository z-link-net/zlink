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
const config_mod = @import("config.zig");

pub const Config = config_mod.Config;
/// 最大挂起事件数（1M），防止配置值过大导致内存耗尽
pub const MAX_PENDING_EVENTS: usize = 1048576;
/// 计算事件队列容量
/// Calculate event queue capacity
pub fn eventCapacity(cfg: Config) usize {
    const configured: usize = @intCast(cfg.tables.max_events);
    return if (configured < MAX_PENDING_EVENTS) configured else MAX_PENDING_EVENTS;
}

/// 计算 TX Ring 容量（必须是 2 的幂）
/// Calculate TX ring capacity (must be power of 2)
pub fn ringCapacity(cfg: Config) u32 {
    return cfg.tables.max_pending_tx;
}

/// 获取包头预留空间
/// Get packet headroom
pub fn packetHeadroom(cfg: Config) u16 {
    return cfg.memory.packet_headroom;
}

/// 获取 TX 内联负载上限
/// Get TX inline payload capacity
pub fn txInlinePayloadCap(cfg: Config) u16 {
    return @min(cfg.tcp.tx_inline_payload_cap, cfg.iface.mtu);
}

/// 获取软件 GSO 的最大分段负载（MSS）
/// 当 offload_tx_tso 开启时，大于 MSS 的逻辑发送被切分为 MSS 帧批量入队
/// （用户态 TSO：AF_XDP xdp_desc 无 gso_size 元数据通道，硬件 TSO 无法直通）。
/// MSS = MTU - IP(20) - TCP(20)；上限取内联 cap 与 MSS 的较小值，保证单帧合法。
pub fn tsoSegmentPayload(cfg: Config) u16 {
    const mss: u16 = if (cfg.iface.mtu > 40) cfg.iface.mtu - 40 else 0;
    const cap = txInlinePayloadCap(cfg);
    return if (mss == 0) cap else @min(cap, mss);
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
