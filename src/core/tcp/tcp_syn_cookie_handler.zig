//! TCP SYN Cookie 处理（从 engine_tcp.zig 拆分）
//! 包含 SYN-ACK 生成（IPv4/IPv6）、SYN Cookie 验证、Payload 克隆。
//! 这些函数在 TCP 连接建立阶段使用，与数据传输路径分离。
const std = @import("std");
const types = @import("../types.zig");
const buffer_mod = @import("../../mem/buffer.zig");
const pool_mod = @import("../../mem/pool.zig");
const tcp_mod = @import("../../l4/tcp/tcp.zig");
const ipv4_mod = @import("../../l3/ipv4.zig");
const ipv6_mod = @import("../../l3/ipv6.zig");
const ethernet = @import("../../l2/ethernet.zig");
const tcp_types = @import("tcp_types.zig");

pub const TcpCtx = tcp_types.TcpCtx;

/// 克隆 payload 到稳定缓冲区（SYN Cookie 验证后的安全拷贝）
pub fn clonePayloadToStableBuffer(pool: *pool_mod.Pool, pkt: *buffer_mod.PacketBuf) !*buffer_mod.PacketBuf {
    const payload = pkt.buf_addr[pkt.data_off .. pkt.data_off + pkt.data_len];
    // 使用 pool.owner_core 而非 0，确保克隆缓冲区的 owner_core 与所属 shard 一致。
    // 若使用 0，releaseZcBuffer 会错误路由到 shard 0 的 pool 释放，导致 free out of bounds。
    const stable = try pool.alloc(pool.owner_core, pkt.data_len);
    errdefer pool.free(stable);
    try buffer_mod.copyFrom(stable, payload);
    stable.l2_len = pkt.l2_len;
    stable.l3_len = pkt.l3_len;
    stable.l4_len = pkt.l4_len;
    stable.seq = pkt.seq;
    return stable;
}

/// 生成 SYN-ACK 响应
pub fn generateSynAck(
    ctx: TcpCtx,
    src_ip: u32,
    dst_ip: u32,
    src_port: types.Port,
    dst_port: types.Port,
    peer_mac: types.MacAddr,
    tcp_ack: u32,
    packet_headroom: u16,
) ?*buffer_mod.PacketBuf {
    const tcp_syn_cookie = @import("../../l4/tcp/tcp_syn_cookie.zig");
    const cookie = tcp_syn_cookie.SynCookie.init(ctx.syn_cookie_key, ctx.cfg.tcp.syn_cookie_slot_seconds, ctx.cfg.tcp.syn_cookie_accepted_slots);
    const slot = cookie.getTimestampSlot(ctx.last_now_ns);
    const isn = cookie.generate(src_ip, dst_ip, src_port, dst_port, slot);

    var syn_ack = ctx.pool.alloc(ctx.pool.owner_core, 0) catch return null;
    syn_ack.data_off = packet_headroom;
    syn_ack.data_len = 0;

    tcp_mod.write(syn_ack, .{
        .src_port = dst_port,
        .dst_port = src_port,
        .seq_num = isn,
        .ack_num = tcp_ack,
        .data_offset_flags = tcp_mod.buildOffsetFlags(5, tcp_mod.TCP_FLAG_SYN | tcp_mod.TCP_FLAG_ACK),
        .window = ctx.cfg.tcp.default_ctrl_window,
        .checksum = 0,
        .urgent_ptr = 0,
    }) catch {
        ctx.pool.free(syn_ack);
        return null;
    };

    ipv4_mod.write(syn_ack, ipv4_mod.buildHeader(dst_ip, src_ip, @intFromEnum(types.Proto.tcp), tcp_mod.TCP_HDR_MIN_SIZE)) catch {
        ctx.pool.free(syn_ack);
        return null;
    };

    ethernet.buildFrame(syn_ack, peer_mac, ctx.cfg.iface.mac, ethernet.ETHER_TYPE_IPV4) catch {
        ctx.pool.free(syn_ack);
        return null;
    };

    return syn_ack;
}

/// 快速生成 SYN-ACK 响应（支持 SACK-Permitted / MSS / Window Scale 选项）
pub fn generateSynAckFast(
    ctx: TcpCtx,
    src_ip: u32,
    dst_ip: u32,
    src_port: types.Port,
    dst_port: types.Port,
    peer_mac: types.MacAddr,
    tcp_ack: u32,
    packet_headroom: u16,
    ecn_requested: bool,
) ?*buffer_mod.PacketBuf {
    const enable_sack = ctx.cfg.tcp.enable_sack;
    // P1-3: 添加 Window Scaling 选项 (3B: Kind=3, Len=3, Val=rcv_wscale)
    // 总选项: MSS(4B) + SACK-Permitted(2B) + WScale(3B) + NOP(1B) = 10B → 对齐到 12B (3 words)
    const tcp_opt_len: u16 = if (enable_sack) 12 else 0;
    const tcp_hdr_len: u16 = 20 + tcp_opt_len;
    const ip_total_len: u16 = 20 + tcp_hdr_len;
    const frame_wire_len: u16 = ethernet.ETH_HDR_SIZE + ip_total_len;
    const alloc_len: u16 = @max(frame_wire_len, 60);

    if (packet_headroom < alloc_len) {
        std.log.warn("generateSynAckFast HEADROOM FAIL: packet_headroom={} < alloc_len={}", .{ packet_headroom, alloc_len });
        return null;
    }

    const tcp_syn_cookie = @import("../../l4/tcp/tcp_syn_cookie.zig");
    const cookie = tcp_syn_cookie.SynCookie.init(ctx.syn_cookie_key, ctx.cfg.tcp.syn_cookie_slot_seconds, ctx.cfg.tcp.syn_cookie_accepted_slots);
    const slot = cookie.getTimestampSlot(ctx.last_now_ns);
    const isn = cookie.generate(src_ip, dst_ip, src_port, dst_port, slot);

    const syn_ack = ctx.pool.allocFast(alloc_len) catch |err| {
        std.log.warn("SYNACK_ALLOC_FAIL: err={any} headroom={} slab256={} slab512={} slab2048={}", .{
            err,
            packet_headroom,
            ctx.pool.slab_256.available(),
            ctx.pool.slab_512.available(),
            ctx.pool.slab_2048.available(),
        });
        return null;
    };
    syn_ack.data_off = packet_headroom - alloc_len;
    syn_ack.data_len = alloc_len;
    syn_ack.next = null;
    syn_ack.seq = 0;
    syn_ack.tx_time_ns = 0;

    var hdr: [66]u8 = undefined;
    @memcpy(hdr[0..6], peer_mac[0..6]);
    @memcpy(hdr[6..12], ctx.cfg.iface.mac[0..6]);
    std.mem.writeInt(u16, hdr[12..14], ethernet.ETHER_TYPE_IPV4, .big);

    hdr[14] = 0x45;
    hdr[15] = 0;
    std.mem.writeInt(u16, hdr[16..18], ip_total_len, .big);
    std.mem.writeInt(u16, hdr[18..20], 0, .big);
    std.mem.writeInt(u16, hdr[20..22], 0, .big);
    hdr[22] = 64;
    hdr[23] = @intFromEnum(types.Proto.tcp);
    std.mem.writeInt(u16, hdr[24..26], 0, .big);
    std.mem.writeInt(u32, hdr[26..30], dst_ip, .big);
    std.mem.writeInt(u32, hdr[30..34], src_ip, .big);
    const ip_checksum = ipv4_mod.computeChecksumBytes(hdr[14..34]);
    std.mem.writeInt(u16, hdr[24..26], ip_checksum, .big);

    const tcp_off = 34;
    std.mem.writeInt(u16, hdr[tcp_off + 0 .. tcp_off + 2], dst_port, .big);
    std.mem.writeInt(u16, hdr[tcp_off + 2 .. tcp_off + 4], src_port, .big);
    std.mem.writeInt(u32, hdr[tcp_off + 4 .. tcp_off + 8], isn, .big);
    std.mem.writeInt(u32, hdr[tcp_off + 8 .. tcp_off + 12], tcp_ack, .big);
    const offset_words: u4 = @intCast(tcp_hdr_len / 4);
    const syn_ack_flags: u8 = if (ecn_requested)
        (tcp_mod.TCP_FLAG_SYN | tcp_mod.TCP_FLAG_ACK | tcp_mod.TCP_FLAG_ECE)
    else
        (tcp_mod.TCP_FLAG_SYN | tcp_mod.TCP_FLAG_ACK);
    std.mem.writeInt(u16, hdr[tcp_off + 12 .. tcp_off + 14], tcp_mod.buildOffsetFlags(offset_words, syn_ack_flags), .big);
    std.mem.writeInt(u16, hdr[tcp_off + 14 .. tcp_off + 16], ctx.cfg.tcp.default_ctrl_window, .big);
    std.mem.writeInt(u16, hdr[tcp_off + 16 .. tcp_off + 18], 0, .big);
    std.mem.writeInt(u16, hdr[tcp_off + 18 .. tcp_off + 20], 0, .big);

    if (enable_sack) {
        // TCP Options (12 bytes, 3 words):
        // MSS (4B): Kind=2, Len=4, Val=1460 (0x05B4)
        hdr[tcp_off + 20] = 0x02;
        hdr[tcp_off + 21] = 0x04;
        hdr[tcp_off + 22] = 0x05;
        hdr[tcp_off + 23] = 0xb4;
        // SACK-Permitted (2B): Kind=4, Len=2
        hdr[tcp_off + 24] = 0x04;
        hdr[tcp_off + 25] = 0x02;
        // P1-3: Window Scaling (3B): Kind=3, Len=3, Val=rcv_wscale (default 7 = 128x)
        hdr[tcp_off + 26] = 0x03;
        hdr[tcp_off + 27] = 0x03;
        hdr[tcp_off + 28] = ctx.cfg.tcp.rcv_wscale;
        // NOP padding (1B): 对齐到 4 字节边界
        hdr[tcp_off + 29] = 0x01;
    }

    if (!ctx.cfg.offload.tx_tcp_checksum) {
        const raw_csum = ~tcp_mod.checksumIpv4(dst_ip, src_ip, tcp_hdr_len, hdr[tcp_off .. tcp_off + tcp_hdr_len]);
        const tcp_checksum = if (raw_csum == 0) 0xFFFF else raw_csum;
        std.mem.writeInt(u16, hdr[tcp_off + 16 .. tcp_off + 18], tcp_checksum, .big);
    }

    const frame = syn_ack.buf_addr[syn_ack.data_off .. syn_ack.data_off + alloc_len];
    @memcpy(frame[0..frame_wire_len], hdr[0..frame_wire_len]);
    if (alloc_len > frame_wire_len) {
        @memset(frame[frame_wire_len..alloc_len], 0);
    }

    return syn_ack;
}

pub fn generateSynAckV6Fast(
    ctx: TcpCtx,
    src_ip: types.Ipv6Addr,
    dst_ip: types.Ipv6Addr,
    src_port: types.Port,
    dst_port: types.Port,
    peer_mac: types.MacAddr,
    tcp_ack: u32,
    packet_headroom: u16,
    ecn_requested: bool,
) ?*buffer_mod.PacketBuf {
    const enable_sack = ctx.cfg.tcp.enable_sack;
    // P1-3: 添加 Window Scaling 选项
    const tcp_opt_len: u16 = if (enable_sack) 12 else 0;
    const tcp_hdr_len: u16 = 20 + tcp_opt_len;
    const frame_len = ethernet.ETH_HDR_SIZE + ipv6_mod.IPV6_HDR_SIZE + tcp_hdr_len;
    if (packet_headroom < frame_len) return null;

    const cookie = @import("../../l4/tcp/tcp_syn_cookie.zig").SynCookie.init(ctx.syn_cookie_key, ctx.cfg.tcp.syn_cookie_slot_seconds, ctx.cfg.tcp.syn_cookie_accepted_slots);
    const isn = cookie.generateV6(src_ip, dst_ip, src_port, dst_port, cookie.getTimestampSlot(ctx.last_now_ns));
    const syn_ack = ctx.pool.allocFast(frame_len) catch return null;
    syn_ack.data_off = packet_headroom - frame_len;
    syn_ack.data_len = frame_len;
    syn_ack.next = null;

    var frame: [86]u8 = undefined;
    @memcpy(frame[0..6], peer_mac[0..6]);
    @memcpy(frame[6..12], ctx.cfg.iface.mac[0..6]);
    std.mem.writeInt(u16, frame[12..14], ethernet.ETHER_TYPE_IPV6, .big);
    frame[14] = 0x60;
    frame[15] = 0;
    frame[16] = 0;
    frame[17] = 0;
    std.mem.writeInt(u16, frame[18..20], tcp_hdr_len, .big);
    frame[20] = ipv6_mod.IPV6_NEXT_TCP;
    frame[21] = 64;
    @memcpy(frame[22..38], dst_ip[0..]);
    @memcpy(frame[38..54], src_ip[0..]);
    const tcp_off = 54;
    std.mem.writeInt(u16, frame[tcp_off .. tcp_off + 2], dst_port, .big);
    std.mem.writeInt(u16, frame[tcp_off + 2 .. tcp_off + 4], src_port, .big);
    std.mem.writeInt(u32, frame[tcp_off + 4 .. tcp_off + 8], isn, .big);
    std.mem.writeInt(u32, frame[tcp_off + 8 .. tcp_off + 12], tcp_ack, .big);
    const offset_words: u4 = @intCast(tcp_hdr_len / 4);
    const syn_ack_flags: u8 = if (ecn_requested)
        (tcp_mod.TCP_FLAG_SYN | tcp_mod.TCP_FLAG_ACK | tcp_mod.TCP_FLAG_ECE)
    else
        (tcp_mod.TCP_FLAG_SYN | tcp_mod.TCP_FLAG_ACK);
    std.mem.writeInt(u16, frame[tcp_off + 12 .. tcp_off + 14], tcp_mod.buildOffsetFlags(offset_words, syn_ack_flags), .big);
    std.mem.writeInt(u16, frame[tcp_off + 14 .. tcp_off + 16], ctx.cfg.tcp.default_ctrl_window, .big);
    std.mem.writeInt(u16, frame[tcp_off + 16 .. tcp_off + 18], 0, .big);
    std.mem.writeInt(u16, frame[tcp_off + 18 .. tcp_off + 20], 0, .big);

    if (enable_sack) {
        frame[tcp_off + 20] = 0x02;
        frame[tcp_off + 21] = 0x04;
        frame[tcp_off + 22] = 0x05;
        frame[tcp_off + 23] = 0xb4;
        frame[tcp_off + 24] = 0x04;
        frame[tcp_off + 25] = 0x02;
        // P1-3: Window Scaling (3B): Kind=3, Len=3, Val=rcv_wscale
        frame[tcp_off + 26] = 0x03;
        frame[tcp_off + 27] = 0x03;
        frame[tcp_off + 28] = ctx.cfg.tcp.rcv_wscale;
        // NOP padding (1B)
        frame[tcp_off + 29] = 0x01;
    }

    if (!ctx.cfg.offload.tx_tcp_checksum) {
        std.mem.writeInt(u16, frame[tcp_off + 16 .. tcp_off + 18], tcp_mod.checksumIpv6(dst_ip, src_ip, tcp_hdr_len, frame[tcp_off .. tcp_off + tcp_hdr_len]), .big);
    }
    @memcpy(syn_ack.buf_addr[syn_ack.data_off .. syn_ack.data_off + frame_len], frame[0..frame_len]);
    return syn_ack;
}

/// 验证 SYN Cookie ACK
/// 使用 SYN Cookie 验证传入的 ACK 是否是对之前发出的 SYN-ACK 的合法响应。
/// 通过 Cookie 携带的加密信息确认对端确实收到了 SYN-ACK 并正确回应。
pub fn verifySynCookieAck(
    tcp: tcp_mod.TcpView,
    src_ip: u32,
    dst_ip: u32,
    syn_cookie_key: [16]u8,
    slot_seconds: u64,
    accepted_slots: u32,
    now_ns: u64,
) bool {
    const tcp_syn_cookie = @import("../../l4/tcp/tcp_syn_cookie.zig");
    const cookie = tcp_syn_cookie.SynCookie.init(syn_cookie_key, slot_seconds, accepted_slots);
    return cookie.verify(tcp.ack_num, src_ip, dst_ip, tcp.hdr.src_port, tcp.hdr.dst_port, now_ns);
}
