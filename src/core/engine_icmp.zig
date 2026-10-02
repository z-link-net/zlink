/// Engine ICMP 处理实现
/// Engine ICMP handling implementation
///
/// 该模块封装 ICMP 协议处理的核心逻辑，与 Engine 主文件分离。
/// 所有函数均为包内可见（非 pub），由 engine.zig 调用。
///
/// 依赖边界：
/// - 只依赖协议模块与 buffer 模块
/// - 不直接引用 Engine 类型（通过拆散的字段参数传入）
/// - 不持有任何状态，所有状态由 engine.zig 管理
///
/// 职责范围：
/// - ICMPv4 Echo Request/Reply 处理
/// - ICMPv6 基础处理
const std = @import("std");
const types = @import("types.zig");
const buffer_mod = @import("../mem/buffer.zig");
const pool_mod = @import("../mem/pool.zig");
const ipv4_mod = @import("../l3/ipv4.zig");
const ethernet = @import("../l2/ethernet.zig");
const event_mod = @import("event.zig");
const ipv6_mod = @import("../l3/ipv6.zig");

/// ICMP 处理上下文（engine.zig 传入的最小字段集合）
pub const IcmpCtx = struct {
    /// 内存池，用于分配 ICMP 回复包缓冲区
    pool: *pool_mod.Pool,
    /// 发送 Ring，ICMP 回复包将入队至此
    tx_ring: *@import("../mem/spsc_ring.zig").SpscRing,
    /// Engine 配置
    cfg: @import("config.zig").Config,
    /// Engine 统计计数器
    stats: *event_mod.Stats,
    /// 数据包头部预留空间（字节），用于 L2/L3/L4 头部写入
    packet_headroom: u16,
};

/// 处理 ICMPv4 Echo Request
/// 如果是 Echo Request，构造并返回 Echo Reply；否则返回 null
pub fn handleIcmpv4Echo(
    ctx: IcmpCtx,
    buf: *buffer_mod.PacketBuf,
    src_ip: types.Ipv4Addr,
    dst_ip: types.Ipv4Addr,
    peer_mac: types.MacAddr,
) ?*buffer_mod.PacketBuf {
    const icmp_mod = @import("../l3/icmpv4.zig");
    const msg = icmp_mod.parseEcho(buf) catch return null;

    if (msg.hdr.msg_type != icmp_mod.ICMPV4_ECHO_REQUEST) {
        return null;
    }

    const payload_offset = 8;
    const payload_len = buf.data_len - payload_offset;
    const payload = buf.buf_addr[buf.data_off + payload_offset .. buf.data_off + payload_offset + payload_len];

    var reply = ctx.pool.alloc(0, 0) catch return null;
    reply.data_off = ctx.packet_headroom;
    reply.data_len = 0;

    var reply_msg = msg;
    reply_msg.hdr.msg_type = icmp_mod.ICMPV4_ECHO_REPLY;
    reply_msg.hdr.code = 0;
    reply_msg.hdr.checksum = 0;

    icmp_mod.writeEcho(reply, reply_msg, payload) catch {
        ctx.pool.free(reply);
        return null;
    };

    ipv4_mod.write(reply, ipv4_mod.buildHeader(dst_ip, src_ip, 1, @intCast(reply.data_len))) catch {
        ctx.pool.free(reply);
        return null;
    };

    ethernet.buildFrame(reply, peer_mac, ctx.cfg.iface.mac, ethernet.ETHER_TYPE_IPV4) catch {
        ctx.pool.free(reply);
        return null;
    };

    return reply;
}

/// 处理 ICMPv6 Echo Request
/// 如果是 Echo Request，构造并返回 Echo Reply；否则返回 null
pub fn handleIcmpv6Echo(
    ctx: IcmpCtx,
    buf: *buffer_mod.PacketBuf,
    src_ip: types.Ipv6Addr,
    dst_ip: types.Ipv6Addr,
    peer_mac: types.MacAddr,
) ?*buffer_mod.PacketBuf {
    const icmp_mod = @import("../l3/icmpv6.zig");
    const msg = icmp_mod.parseEcho(buf) catch return null;

    if (msg.hdr.msg_type != icmp_mod.ICMPV6_ECHO_REQUEST) {
        return null;
    }

    const payload_offset = 8;
    const payload_len = buf.data_len - payload_offset;
    const payload = buf.buf_addr[buf.data_off + payload_offset .. buf.data_off + payload_offset + payload_len];

    var reply = ctx.pool.alloc(0, 0) catch return null;
    reply.data_off = ctx.packet_headroom;
    reply.data_len = 0;

    icmp_mod.buildEchoReply(dst_ip, src_ip, msg.identifier, msg.sequence, payload, reply) catch {
        ctx.pool.free(reply);
        return null;
    };

    ipv6_mod.write(reply, ipv6_mod.buildHeader(dst_ip, src_ip, ipv6_mod.IPV6_NEXT_ICMPV6, @intCast(reply.data_len))) catch {
        ctx.pool.free(reply);
        return null;
    };

    ethernet.buildFrame(reply, peer_mac, ctx.cfg.iface.mac, ethernet.ETHER_TYPE_IPV6) catch {
        ctx.pool.free(reply);
        return null;
    };

    return reply;
}

/// 处理 ICMPv6 邻居请求 (Neighbor Solicitation, RFC 4861 §7.2.4)
/// 当收到的 NS 目标地址为本机 IPv6 地址时，构造并返回 Neighbor Advertisement (NA)；否则返回 null
pub fn handleIcmpv6NeighborSolicit(
    ctx: IcmpCtx,
    buf: *buffer_mod.PacketBuf,
    src_ip: types.Ipv6Addr,
    peer_mac: types.MacAddr,
    my_ip: types.Ipv6Addr,
) ?*buffer_mod.PacketBuf {
    const icmp_mod = @import("../l3/icmpv6.zig");
    const data = buffer_mod.sliceConst(buf);
    if (data.len < 24) return null;

    var target_ip: types.Ipv6Addr = undefined;
    @memcpy(&target_ip, data[8..24]);

    // 只对请求本机 IPv6 地址的 NS 做出响应
    if (!std.mem.eql(u8, &target_ip, &my_ip)) {
        return null;
    }

    var reply = ctx.pool.alloc(0, 0) catch return null;
    reply.data_off = ctx.packet_headroom;
    reply.data_len = 0;

    const is_unspec = ipv6_mod.isUnspecified(src_ip);
    // RFC 4861 §7.2.4:
    // 如果源地址是未指定地址(::)（如 DAD 重复地址检测探测），
    // 则 NA 必须发送到所有节点组播地址 ff02::1，且 Solicited 标志必须为 0。
    // 否则，单播发送给源地址，Solicited 标志置 1。
    const dst_ip = if (is_unspec) icmp_mod.ALL_NODES_MULTICAST_IP else src_ip;
    const dst_mac = if (is_unspec) icmp_mod.ALL_NODES_MULTICAST_MAC else peer_mac;
    const solicited = !is_unspec;

    icmp_mod.buildNeighborAdvertWithIpv6(my_ip, dst_ip, my_ip, ctx.cfg.iface.mac, false, solicited, reply) catch {
        ctx.pool.free(reply);
        return null;
    };

    ipv6_mod.write(reply, ipv6_mod.buildHeader(my_ip, dst_ip, ipv6_mod.IPV6_NEXT_ICMPV6, @intCast(reply.data_len))) catch {
        ctx.pool.free(reply);
        return null;
    };

    ethernet.buildFrame(reply, dst_mac, ctx.cfg.iface.mac, ethernet.ETHER_TYPE_IPV6) catch {
        ctx.pool.free(reply);
        return null;
    };

    return reply;
}

/// 检查 ICMP 速率限制
pub fn shouldRateLimitIcmp(
    rx_frames: u64,
    rate_budget: u32,
    rate_window: u32,
) bool {
    if (rate_budget == 0) return false;
    return (rx_frames % rate_window) > rate_budget;
}
