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

/// 本端通告的 MSS（对端单段最多可发给我们的 TCP 负载字节数）
/// IPv4: MTU - 20(IP) - 20(TCP)；IPv6: MTU - 40(IP) - 20(TCP)。
/// 再受 tx_inline_payload_cap 约束，保证接收侧内联缓冲可容纳单段。
pub fn localMss(cfg: Config, v6: bool) u16 {
    const overhead: u16 = if (v6) 60 else 40;
    const mtu_mss: u16 = if (cfg.iface.mtu > overhead) cfg.iface.mtu - overhead else 0;
    const cap = txInlinePayloadCap(cfg);
    return if (mtu_mss == 0) cap else @min(cap, mtu_mss);
}

/// SYN / SYN-ACK 的选项区布局
/// MSS 任何情况下都必须发送（RFC 879，缺省值仅 536）；
/// Window Scale 仅在配置了 rcv_wscale 时发送（RFC 7323 §2.2）；
/// SACK-Permitted 仅 enable_sack 时发送。
pub const SynOptionLayout = struct {
    /// 选项区总长度（4 字节对齐，含 NOP 填充）
    len: u16,
    /// 通告的 MSS
    mss: u16,
    /// 通告的窗口缩放因子（null = 不发 WS 选项）
    wscale: ?u8,
    /// 是否发送 SACK-Permitted
    sack: bool,
};

/// 计算 SYN / SYN-ACK 选项布局（发送端与接收端协商状态取自同一份判定）
pub fn synOptionLayout(cfg: Config, v6: bool) SynOptionLayout {
    const wscale: ?u8 = if (cfg.tcp.rcv_wscale > 0) cfg.tcp.rcv_wscale else null;
    const sack = cfg.tcp.enable_sack;
    var len: u16 = 4; // MSS
    if (wscale != null) len += 4; // NOP + WS(3)
    if (sack) len += 2; // SACK-Permitted
    len = (len + 3) & ~@as(u16, 0x0003);
    return .{ .len = len, .mss = localMss(cfg, v6), .wscale = wscale, .sack = sack };
}

/// 按布局写出 SYN / SYN-ACK 选项区（dst.len 必须 >= layout.len）
pub fn writeSynOptions(dst: []u8, layout: SynOptionLayout) void {
    var i: usize = 0;
    // MSS: Kind=2, Len=4
    dst[i] = 0x02;
    dst[i + 1] = 0x04;
    std.mem.writeInt(u16, dst[i + 2 ..][0..2], layout.mss, .big);
    i += 4;
    if (layout.wscale) |ws| {
        // NOP 对齐 + Window Scale: Kind=3, Len=3
        dst[i] = 0x01;
        dst[i + 1] = 0x03;
        dst[i + 2] = 0x03;
        dst[i + 3] = ws;
        i += 4;
    }
    if (layout.sack) {
        // SACK-Permitted: Kind=4, Len=2
        dst[i] = 0x04;
        dst[i + 1] = 0x02;
        i += 2;
    }
    while (i < layout.len) : (i += 1) dst[i] = 0x01; // NOP 填充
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

test "engine_helpers: localMss subtracts ip and tcp header overhead" {
    const testing = std.testing;
    var cfg = config_mod.defaultConfig();

    cfg.iface.mtu = 1500;
    cfg.tcp.tx_inline_payload_cap = 1500;
    try testing.expectEqual(@as(u16, 1460), localMss(cfg, false));
    try testing.expectEqual(@as(u16, 1440), localMss(cfg, true));

    // Jumbo：MSS 由 MTU 推导，而不是硬编码 1460
    cfg.iface.mtu = 9000;
    cfg.tcp.tx_inline_payload_cap = 9000;
    try testing.expectEqual(@as(u16, 8960), localMss(cfg, false));
    try testing.expectEqual(@as(u16, 8940), localMss(cfg, true));
}

test "engine_helpers: localMss is bounded by inline payload cap" {
    const testing = std.testing;
    var cfg = config_mod.defaultConfig();
    cfg.iface.mtu = 9000;
    cfg.tcp.tx_inline_payload_cap = 1500;
    // 单帧不能超过内联缓冲上限
    try testing.expectEqual(@as(u16, 1500), localMss(cfg, false));
}

test "engine_helpers: synOptionLayout tracks wscale and sack configuration" {
    const testing = std.testing;
    var cfg = config_mod.defaultConfig();
    cfg.iface.mtu = 1500;
    cfg.tcp.tx_inline_payload_cap = 1500;

    // 全开：MSS(4) + NOP+WS(4) + SACK(2) → 12
    cfg.tcp.rcv_wscale = 7;
    cfg.tcp.enable_sack = true;
    const all = synOptionLayout(cfg, false);
    try testing.expectEqual(@as(u16, 12), all.len);
    try testing.expectEqual(@as(u16, 1460), all.mss);
    try testing.expectEqual(@as(?u8, 7), all.wscale);
    try testing.expect(all.sack);

    // 关闭 SACK、保留 WS：4 + 4 → 8
    cfg.tcp.enable_sack = false;
    const ws_only = synOptionLayout(cfg, false);
    try testing.expectEqual(@as(u16, 8), ws_only.len);
    try testing.expectEqual(@as(?u8, 7), ws_only.wscale);
    try testing.expect(!ws_only.sack);

    // 关闭 WS 与 SACK：只剩 MSS → 4（MSS 永远不省略）
    cfg.tcp.rcv_wscale = 0;
    const mss_only = synOptionLayout(cfg, false);
    try testing.expectEqual(@as(u16, 4), mss_only.len);
    try testing.expectEqual(@as(?u8, null), mss_only.wscale);
}

test "engine_helpers: writeSynOptions emits mss then nop-wscale then sack" {
    const testing = std.testing;
    var cfg = config_mod.defaultConfig();
    cfg.iface.mtu = 1500;
    cfg.tcp.tx_inline_payload_cap = 1500;
    cfg.tcp.rcv_wscale = 5;
    cfg.tcp.enable_sack = true;

    const opt = synOptionLayout(cfg, false);
    var buf: [12]u8 = [_]u8{0xEE} ** 12;
    writeSynOptions(buf[0..opt.len], opt);

    try testing.expectEqualSlices(u8, &.{ 0x02, 0x04, 0x05, 0xB4 }, buf[0..4]); // MSS 1460
    try testing.expectEqualSlices(u8, &.{ 0x01, 0x03, 0x03, 0x05 }, buf[4..8]); // NOP + WS=5
    try testing.expectEqualSlices(u8, &.{ 0x04, 0x02 }, buf[8..10]); // SACK-Permitted
    try testing.expectEqualSlices(u8, &.{ 0x01, 0x01 }, buf[10..12]); // NOP 填充
}
