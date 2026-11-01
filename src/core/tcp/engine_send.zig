/// Engine TX enqueue 策略
/// Engine TX enqueue strategy
///
/// 该模块封装发送路径的核心策略逻辑。
/// 包括帧元数据构建、TCP 重传队列管理等。
///
/// 职责范围：
/// - TX 帧元数据构建
/// - TCP 控制包构建
/// - 发送窗口检查
/// - 拥塞控制集成
const std = @import("std");
const types = @import("../types.zig");
const event_mod = @import("../event.zig");
const config_mod = @import("../config.zig");
const buffer_mod = @import("../../mem/buffer.zig");
const pool_mod = @import("../../mem/pool.zig");
const ethernet = @import("../../l2/ethernet.zig");
const ipv4_mod = @import("../../l3/ipv4.zig");
const ipv6_mod = @import("../../l3/ipv6.zig");
const tcp_mod = @import("../../l4/tcp/tcp.zig");
const udp_mod = @import("../../l4/udp/udp.zig");
const session_table_mod = @import("../../session/table.zig");
const helpers = @import("../engine_helpers.zig");
const traits_mod = @import("../traits.zig");

pub const TxFrameMeta = event_mod.TxFrameMeta;
pub const EventL3Proto = event_mod.EventL3Proto;
pub const EventL4Proto = event_mod.EventL4Proto;
pub const Config = config_mod.Config;

/// TX 发送上下文
pub const TxSendCtx = struct {
    /// 内存池，用于分配发送缓冲区
    pool: *pool_mod.Pool,
    /// Engine 配置
    cfg: Config,
    /// Engine 统计计数器
    stats: *event_mod.Stats,
    /// 当前时间戳（纳秒），用于 RTT 计算等
    last_now_ns: u64,
};

/// 构建 TCP SYN 帧元数据
/// Build TCP SYN frame metadata
///
/// SYN 必须携带 MSS 选项（RFC 879），否则对端只能按 536 字节缺省值分段；
/// Window Scale / SACK-Permitted 按配置给出，与 SYN-ACK 使用同一份布局判定。
pub fn buildTcpSynMeta(
    cfg: Config,
    l3_proto: EventL3Proto,
    src_port: types.Port,
    dst_port: types.Port,
    dst_ip: ?types.Ipv4Addr,
    dst_ip6: ?types.Ipv6Addr,
) TxFrameMeta {
    const ip_header_len: u16 = switch (l3_proto) {
        .ipv4 => ipv4_mod.IPV4_HDR_MIN_SIZE,
        .ipv6 => ipv6_mod.IPV6_HDR_SIZE,
        .arp => 0,
    };
    const opt = helpers.synOptionLayout(cfg, l3_proto == .ipv6);
    return .{
        .frame_len = ethernet.ETH_HDR_SIZE + ip_header_len + tcp_mod.TCP_HDR_MIN_SIZE + opt.len,
        .payload_len = 0,
        .l3_proto = l3_proto,
        .l4_proto = .tcp,
        .src_port = src_port,
        .dst_port = dst_port,
        .dst_ip = dst_ip,
        .dst_ip6 = dst_ip6,
        // RFC 3168 §6.1.1: ECN-Setup SYN 报文置 ECE 与 CWR 标志位以协商 ECN 支持
        .tcp_flags = tcp_mod.TCP_FLAG_SYN | tcp_mod.TCP_FLAG_ECE | tcp_mod.TCP_FLAG_CWR,
        .tcp_opt_len = @intCast(opt.len),
    };
}

/// 构建 TCP FIN 帧元数据
/// Build TCP FIN frame metadata
pub fn buildTcpFinMeta(
    l3_proto: EventL3Proto,
    src_port: types.Port,
    dst_port: types.Port,
    dst_ip: ?types.Ipv4Addr,
    dst_ip6: ?types.Ipv6Addr,
) TxFrameMeta {
    const ip_header_len: u16 = switch (l3_proto) {
        .ipv4 => ipv4_mod.IPV4_HDR_MIN_SIZE,
        .ipv6 => ipv6_mod.IPV6_HDR_SIZE,
        .arp => 0,
    };
    return .{
        .frame_len = ethernet.ETH_HDR_SIZE + ip_header_len + tcp_mod.TCP_HDR_MIN_SIZE,
        .payload_len = 0,
        .l3_proto = l3_proto,
        .l4_proto = .tcp,
        .src_port = src_port,
        .dst_port = dst_port,
        .dst_ip = dst_ip,
        .dst_ip6 = dst_ip6,
        .tcp_flags = tcp_mod.TCP_FLAG_FIN | tcp_mod.TCP_FLAG_ACK,
    };
}

/// 构建 TCP RST 帧元数据
/// Build TCP RST frame metadata
pub fn buildTcpRstMeta(
    l3_proto: EventL3Proto,
    src_port: types.Port,
    dst_port: types.Port,
    dst_ip: ?types.Ipv4Addr,
    dst_ip6: ?types.Ipv6Addr,
) TxFrameMeta {
    const ip_header_len: u16 = switch (l3_proto) {
        .ipv4 => ipv4_mod.IPV4_HDR_MIN_SIZE,
        .ipv6 => ipv6_mod.IPV6_HDR_SIZE,
        .arp => 0,
    };
    return .{
        .frame_len = ethernet.ETH_HDR_SIZE + ip_header_len + tcp_mod.TCP_HDR_MIN_SIZE,
        .payload_len = 0,
        .l3_proto = l3_proto,
        .l4_proto = .tcp,
        .src_port = src_port,
        .dst_port = dst_port,
        .dst_ip = dst_ip,
        .dst_ip6 = dst_ip6,
        .tcp_flags = tcp_mod.TCP_FLAG_RST,
    };
}

/// 构建 UDP 帧元数据
/// Build UDP frame metadata
pub fn buildUdpMeta(
    l3_proto: EventL3Proto,
    src_port: types.Port,
    dst_port: types.Port,
    dst_ip: ?types.Ipv4Addr,
    dst_ip6: ?types.Ipv6Addr,
    payload_len: u16,
) TxFrameMeta {
    const ip_header_len: u16 = switch (l3_proto) {
        .ipv4 => ipv4_mod.IPV4_HDR_MIN_SIZE,
        .ipv6 => ipv6_mod.IPV6_HDR_SIZE,
        .arp => 0,
    };
    return .{
        .frame_len = ethernet.ETH_HDR_SIZE + ip_header_len + udp_mod.UDP_HDR_SIZE + payload_len,
        .payload_len = payload_len,
        .l3_proto = l3_proto,
        .l4_proto = .udp,
        .src_port = src_port,
        .dst_port = dst_port,
        .dst_ip = dst_ip,
        .dst_ip6 = dst_ip6,
        .tcp_flags = 0,
    };
}

/// 检查 TCP 发送窗口是否允许发送
/// Check if TCP send window allows sending
pub fn canSendTcp(
    session: *const session_table_mod.Session,
    data_len: usize,
    cc_cwnd: u32,
) bool {
    if (data_len == 0) return false;
    const chunk_size = @min(data_len, session.tcp_ctrl.snd_wnd);
    if (chunk_size == 0) return false;
    if (chunk_size > cc_cwnd) return false;
    return true;
}

/// 检查 TCP 发送窗口及 Pacer 是否允许发送
pub fn canSendTcpPaced(
    session: *const session_table_mod.Session,
    data_len: usize,
    cc: traits_mod.CongestionControl,
    now_ns: u64,
) bool {
    if (data_len == 0) return false;
    const chunk_size = @min(data_len, session.tcp_ctrl.snd_wnd);
    if (chunk_size == 0) return false;
    if (chunk_size > cc.cwnd(cc.ctx)) return false;
    if (!cc.canSend(now_ns)) return false;
    return true;
}

/// 计算 IP 头长度
/// Calculate IP header length
pub fn ipHeaderLen(l3_proto: EventL3Proto) u16 {
    return switch (l3_proto) {
        .ipv4 => ipv4_mod.IPV4_HDR_MIN_SIZE,
        .ipv6 => ipv6_mod.IPV6_HDR_SIZE,
        .arp => 0,
    };
}

/// 计算 L4 头长度
/// Calculate L4 header length
pub fn l4HeaderLen(l4_proto: EventL4Proto) u16 {
    return switch (l4_proto) {
        .tcp => 20,
        .udp => 8,
        .icmpv6 => 8,
    };
}

/// 计算帧总长度
/// Calculate total frame length
pub fn frameLen(l3_proto: EventL3Proto, l4_proto: EventL4Proto, payload_len: u16) u16 {
    return ethernet.ETH_HDR_SIZE + ipHeaderLen(l3_proto) + l4HeaderLen(l4_proto) + payload_len;
}

/// 检查是否超过内联负载上限
/// Check if payload exceeds inline capacity
pub fn exceedsInlineCap(cfg: Config, payload_len: u16) bool {
    return payload_len > helpers.txInlinePayloadCap(cfg);
}
