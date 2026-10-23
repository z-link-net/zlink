/// Engine TX 路径实现
/// Engine TX path implementation
///
/// 该模块封装 writeNextTx 的内部帧序列化逻辑。
///
/// 依赖边界：
/// - 只依赖协议模块与 buffer 模块
/// - 不直接引用 Engine 类型
///
/// 职责范围：
/// - 根据 TxFrameMeta 序列化 L4/L3/L2 头
/// - 将帧拷贝到调用方提供的缓冲区前部
///
const std = @import("std");
const types = @import("../types.zig");
const core = types;
const buffer_mod = @import("../../mem/buffer.zig");
const event_mod = @import("../event.zig");
const ethernet = @import("../../l2/ethernet.zig");
const ipv4_mod = @import("../../l3/ipv4.zig");
const ipv6_mod = @import("../../l3/ipv6.zig");
const udp_mod = @import("../../l4/udp/udp.zig");
const tcp_mod = @import("../../l4/tcp/tcp.zig");
const config_mod = @import("../config.zig");
const arp_mod = @import("../../l2/arp.zig");

pub const TxFrameMeta = event_mod.TxFrameMeta;
pub const EventL3Proto = event_mod.EventL3Proto;
pub const EventL4Proto = event_mod.EventL4Proto;

/// 将 TxFrameMeta 描述的帧序列化写入 `out[0..frame_len]`。
///
/// 参数：
/// - `out`: 调用方提供的输出缓冲区，长度 >= meta.frame_len
/// - `meta`: 帧描述元数据
/// - `cfg`: 接口配置（本端 IP/MAC）
/// - `arp_cache`: ARP 缓存指针，用于 L2 目标 MAC 地址解析
///
/// 返回：写入的字节数（= meta.frame_len）
///
/// 内部细节：
/// - 使用 prepend 风格缓冲区（head 从末尾开始）构建帧
/// - 构建完毕后 copyForwards 到 out[0..]，保证调用方可用 out[0..written]
/// - UDP 校验和已实现（IPv4/IPv6）
pub fn serializeTx(out: []u8, meta: TxFrameMeta, payload_data: ?[]const u8, cfg: config_mod.Config, arp_cache: *arp_mod.ArpCache) types.Error!usize {
    if (out.len < meta.frame_len) return types.Error.NoMem;

    // ── L2 MAC 解析（优先使用 meta.dst_mac，跳过 ARP 查找）────────────────
    var dst_mac: [6]u8 = [_]u8{0} ** 6;
    if (meta.dst_mac) |m| {
        dst_mac = m;
    } else if (meta.l3_proto == .ipv4) {
        if (meta.dst_ip) |ip| {
            if (ip != 0) {
                if (arp_cache.getNoLru(ip)) |entry| {
                    if (entry.state == .reachable) {
                        dst_mac = entry.mac;
                    } else {
                        return types.Error.ArpIncomplete;
                    }
                } else {
                    return types.Error.ArpIncomplete;
                }
            }
        }
    }

    // ── 确定 L4 头长度 ─────────────────────────────────────────────────────
    const l4_proto = meta.l4_proto orelse return types.Error.NotSupported;
    const l4_hdr_len: u16 = switch (l4_proto) {
        .udp => udp_mod.UDP_HDR_SIZE,
        .tcp => tcp_mod.TCP_HDR_MIN_SIZE,
        .icmpv6 => return types.Error.NotSupported,
    };

    // ── 确定以太网类型 ─────────────────────────────────────────────────────
    const ether_type: u16 = switch (meta.l3_proto) {
        .ipv4 => ethernet.ETHER_TYPE_IPV4,
        .ipv6 => ethernet.ETHER_TYPE_IPV6,
        .arp  => return types.Error.NotSupported,
    };

    // ── 前向写入：L2(14) + L3(20/40) + L4(8/20) + payload ─────────────────
    var off: usize = 0;

    // L2: 以太网头 (14B)
    @memcpy(out[off..off + 6], &dst_mac);
    @memcpy(out[off + 6 .. off + 12], &cfg.iface.mac);
    std.mem.writeInt(u16, out[off + 12 .. off + 14][0..2], ether_type, .big);
    off += ethernet.ETH_HDR_SIZE;

    // L3
    switch (meta.l3_proto) {
        .ipv4 => {
            const proto: u8 = switch (l4_proto) {
                .udp   => @intFromEnum(types.Proto.udp),
                .tcp   => @intFromEnum(types.Proto.tcp),
                .icmpv6 => return types.Error.NotSupported,
            };
            var ip_hdr = ipv4_mod.buildHeader(
                cfg.iface.ip,
                meta.dst_ip orelse 0,
                proto,
                l4_hdr_len + meta.payload_len,
            );
            if (meta.ip_ecn != .not_ect) {
                ip_hdr.dscp_ecn = (ip_hdr.dscp_ecn & 0xFC) | @intFromEnum(meta.ip_ecn);
            }
            const use_ip_offload = (meta.tx_ol_flags & buffer_mod.OL_TX_IP_CSUM) != 0 or
                                   cfg.offload.tx_ip_checksum;
            var ip_bytes: [ipv4_mod.IPV4_HDR_MIN_SIZE]u8 = undefined;
            ipv4_mod.writeRaw(&ip_bytes, ip_hdr, use_ip_offload);
            @memcpy(out[off .. off + ipv4_mod.IPV4_HDR_MIN_SIZE], &ip_bytes);
            off += ipv4_mod.IPV4_HDR_MIN_SIZE;
        },
        .ipv6 => {
            const next_header: u8 = switch (l4_proto) {
                .udp    => ipv6_mod.IPV6_NEXT_UDP,
                .tcp    => ipv6_mod.IPV6_NEXT_TCP,
                .icmpv6 => ipv6_mod.IPV6_NEXT_ICMPV6,
            };
            const src6 = cfg.ipv6_addr orelse [_]u8{0} ** 16;
            const dst6 = meta.dst_ip6 orelse return types.Error.Invalid;
            var ip6_hdr = ipv6_mod.buildHeader(src6, dst6, next_header, l4_hdr_len + meta.payload_len);
            if (meta.ip_ecn != .not_ect) {
                ip6_hdr.ver_tc_flow0 = (ip6_hdr.ver_tc_flow0 & ~@as(u16, 0x0030)) | (@as(u16, @intFromEnum(meta.ip_ecn)) << 4);
            }
            var ip6_bytes: [ipv6_mod.IPV6_HDR_SIZE]u8 = undefined;
            ipv6_mod.writeRaw(&ip6_bytes, ip6_hdr);
            @memcpy(out[off .. off + ipv6_mod.IPV6_HDR_SIZE], &ip6_bytes);
            off += ipv6_mod.IPV6_HDR_SIZE;
        },
        .arp => return types.Error.NotSupported,
    }

    // L4
    switch (l4_proto) {
        .udp => {
            const udp_len: u16 = udp_mod.UDP_HDR_SIZE + meta.payload_len;
            const use_offload = (meta.tx_ol_flags & buffer_mod.OL_TX_UDP_CSUM) != 0 or
                                (meta.tx_ol_flags & buffer_mod.OL_TX_CSUM) != 0 or
                                cfg.offload.tx_udp_checksum;

            std.mem.writeInt(u16, out[off .. off + 2][0..2], meta.src_port, .big);
            std.mem.writeInt(u16, out[off + 2 .. off + 4][0..2], meta.dst_port, .big);
            std.mem.writeInt(u16, out[off + 4 .. off + 6][0..2], udp_len, .big);
            std.mem.writeInt(u16, out[off + 6 .. off + 8][0..2], 0, .big);

            if (meta.payload_len > 0) {
                if (payload_data) |p| {
                    if (p.ptr != out[off + udp_mod.UDP_HDR_SIZE ..].ptr) {
                        @memcpy(out[off + udp_mod.UDP_HDR_SIZE .. off + udp_mod.UDP_HDR_SIZE + meta.payload_len], p[0..meta.payload_len]);
                    }
                }
            }

            if (!use_offload) {
                const udp_slice = out[off .. off + udp_len];
                const raw_csum: u16 = switch (meta.l3_proto) {
                    .ipv4 => ~udp_mod.checksumIpv4(
                        cfg.iface.ip,
                        meta.dst_ip orelse 0,
                        udp_len,
                        udp_slice,
                    ),
                    .ipv6 => blk: {
                        const src6 = cfg.ipv6_addr orelse [_]u8{0} ** 16;
                        const dst6 = meta.dst_ip6 orelse return types.Error.Invalid;
                        break :blk ~udp_mod.checksumIpv6(src6, dst6, udp_len, udp_slice);
                    },
                    .arp => 0,
                };
                const checksum: u16 = if (raw_csum == 0) 0xFFFF else raw_csum;
                std.mem.writeInt(u16, out[off + 6 .. off + 8][0..2], checksum, .big);
            }
            off += udp_len;
        },
        .tcp => {
            const use_tcp_offload = (meta.tx_ol_flags & buffer_mod.OL_TX_TCP_CSUM) != 0 or
                                (meta.tx_ol_flags & buffer_mod.OL_TX_CSUM) != 0 or
                                cfg.offload.tx_tcp_checksum;
            const tcp_len: u16 = tcp_mod.TCP_HDR_MIN_SIZE + meta.payload_len;

            std.mem.writeInt(u16, out[off .. off + 2][0..2], meta.src_port, .big);
            std.mem.writeInt(u16, out[off + 2 .. off + 4][0..2], meta.dst_port, .big);
            std.mem.writeInt(u32, out[off + 4 .. off + 8][0..4], meta.tcp_seq_num, .big);
            std.mem.writeInt(u32, out[off + 8 .. off + 12][0..4], meta.tcp_ack_num, .big);
            const offset_flags: u16 = (5 << 12) | @as(u16, meta.tcp_flags);
            std.mem.writeInt(u16, out[off + 12 .. off + 14][0..2], offset_flags, .big);
            std.mem.writeInt(u16, out[off + 14 .. off + 16][0..2], 65535, .big);
            std.mem.writeInt(u16, out[off + 16 .. off + 18][0..2], 0, .big);
            std.mem.writeInt(u16, out[off + 18 .. off + 20][0..2], 0, .big);

            if (meta.payload_len > 0) {
                if (payload_data) |p| {
                    if (p.ptr != out[off + tcp_mod.TCP_HDR_MIN_SIZE ..].ptr) {
                        @memcpy(out[off + tcp_mod.TCP_HDR_MIN_SIZE .. off + tcp_mod.TCP_HDR_MIN_SIZE + meta.payload_len], p[0..meta.payload_len]);
                    }
                }
            }

            if (!use_tcp_offload) {
                const tcp_slice = out[off .. off + tcp_len];
                const tcp_checksum: u16 = switch (meta.l3_proto) {
                    .ipv4 => ~tcp_mod.checksumIpv4(cfg.iface.ip, meta.dst_ip orelse 0, tcp_len, tcp_slice),
                    .ipv6 => blk: {
                        const src6 = cfg.ipv6_addr orelse [_]u8{0} ** 16;
                        const dst6 = meta.dst_ip6 orelse return types.Error.Invalid;
                        break :blk ~tcp_mod.checksumIpv6(src6, dst6, tcp_len, tcp_slice);
                    },
                    .arp => 0,
                };
                std.mem.writeInt(u16, out[off + 16 .. off + 18][0..2], tcp_checksum, .big);
            }
            off += tcp_len;
        },
        .icmpv6 => return types.Error.NotSupported,
    }

    return off;
}


test "serializeTx udp computes software checksum without TX_CSUM flag" {
    const testing = std.testing;

    var out: [1500]u8 = undefined;
    var cfg = config_mod.defaultConfig();
    cfg.offload.tx_udp_checksum = false;
    cfg.iface.ip = 0x0a000001;
    cfg.iface.mac = [_]u8{ 0, 1, 2, 3, 4, 5 };
    var arp_cache = try arp_mod.ArpCache.init(testing.allocator, 1024);
    defer arp_cache.deinit();
    arp_cache.insert(0x0a000002, [_]u8{ 6, 7, 8, 9, 10, 11 }, 0);

    const payload = "abc";
    const meta = TxFrameMeta{
        .frame_len = ethernet.ETH_HDR_SIZE + ipv4_mod.IPV4_HDR_MIN_SIZE + udp_mod.UDP_HDR_SIZE + payload.len,
        .payload_len = payload.len,
        .l3_proto = .ipv4,
        .l4_proto = .udp,
        .src_port = 1000,
        .dst_port = 2000,
        .dst_ip = 0x0a000002,
    };

    const written = try serializeTx(out[0..], meta, payload, cfg, &arp_cache);
    var l2 = buffer_mod.Buffer{
        .buf_addr = &out,
        .data_off = 0,
        .data_len = @intCast(written),
        .buf_len = out.len,
        .owner_core = 0,
        .refcnt = 1,
        .ol_flags = 0,
        .next = null,
        .l2_len = 0,
        .l3_len = 0,
        .l4_len = 0,
        .seq = 0,
    };
    const eth = try ethernet.parse(&l2);
    var l3 = buffer_mod.Buffer{
        .buf_addr = l2.buf_addr,
        .data_off = l2.data_off + eth.payload_offset,
        .data_len = eth.payload_len,
        .buf_len = l2.buf_len,
        .owner_core = 0,
        .refcnt = 1,
        .ol_flags = 0,
        .next = null,
        .l2_len = 0,
        .l3_len = 0,
        .l4_len = 0,
        .seq = 0,
    };
    const ip4 = try ipv4_mod.parse(&l3);
    var l4 = buffer_mod.Buffer{
        .buf_addr = l3.buf_addr,
        .data_off = l3.data_off + ip4.payload_offset,
        .data_len = ip4.payload_len,
        .buf_len = l3.buf_len,
        .owner_core = 0,
        .refcnt = 1,
        .ol_flags = 0,
        .next = null,
        .l2_len = 0,
        .l3_len = 0,
        .l4_len = 0,
        .seq = 0,
    };
    const udp = try udp_mod.parse(&l4);
    try testing.expect(udp.hdr.checksum != 0);
}

test "serializeTx udp skips software checksum with TX_CSUM flag" {
    const testing = std.testing;

    var out: [1500]u8 = undefined;
    var cfg = config_mod.defaultConfig();
    cfg.iface.ip = 0x0a000001;
    cfg.iface.mac = [_]u8{ 0, 1, 2, 3, 4, 5 };
    var arp_cache = try arp_mod.ArpCache.init(testing.allocator, 1024);
    defer arp_cache.deinit();
    arp_cache.insert(0x0a000002, [_]u8{ 6, 7, 8, 9, 10, 11 }, 0);

    const payload = "abc";
    const meta = TxFrameMeta{
        .frame_len = ethernet.ETH_HDR_SIZE + ipv4_mod.IPV4_HDR_MIN_SIZE + udp_mod.UDP_HDR_SIZE + payload.len,
        .payload_len = payload.len,
        .tx_ol_flags = buffer_mod.OL_TX_CSUM,
        .l3_proto = .ipv4,
        .l4_proto = .udp,
        .src_port = 1000,
        .dst_port = 2000,
        .dst_ip = 0x0a000002,
    };

    const written = try serializeTx(out[0..], meta, payload, cfg, &arp_cache);
    var l2 = buffer_mod.Buffer{
        .buf_addr = &out,
        .data_off = 0,
        .data_len = @intCast(written),
        .buf_len = out.len,
        .owner_core = 0,
        .refcnt = 1,
        .ol_flags = 0,
        .next = null,
        .l2_len = 0,
        .l3_len = 0,
        .l4_len = 0,
        .seq = 0,
    };
    const eth = try ethernet.parse(&l2);
    var l3 = buffer_mod.Buffer{
        .buf_addr = l2.buf_addr,
        .data_off = l2.data_off + eth.payload_offset,
        .data_len = eth.payload_len,
        .buf_len = l2.buf_len,
        .owner_core = 0,
        .refcnt = 1,
        .ol_flags = 0,
        .next = null,
        .l2_len = 0,
        .l3_len = 0,
        .l4_len = 0,
        .seq = 0,
    };
    const ip4 = try ipv4_mod.parse(&l3);
    var l4 = buffer_mod.Buffer{
        .buf_addr = l3.buf_addr,
        .data_off = l3.data_off + ip4.payload_offset,
        .data_len = ip4.payload_len,
        .buf_len = l3.buf_len,
        .owner_core = 0,
        .refcnt = 1,
        .ol_flags = 0,
        .next = null,
        .l2_len = 0,
        .l3_len = 0,
        .l4_len = 0,
        .seq = 0,
    };
    const udp = try udp_mod.parse(&l4);
    try testing.expectEqual(@as(u16, 0), udp.hdr.checksum);
}

test "serializeTx returns ArpIncomplete when arp entry is missing" {
    const testing = std.testing;

    var out: [1500]u8 = undefined;
    var cfg = config_mod.defaultConfig();
    cfg.iface.ip = 0x0a000001;
    cfg.iface.mac = [_]u8{ 0, 1, 2, 3, 4, 5 };
    var arp_cache = try arp_mod.ArpCache.init(testing.allocator, 1024);
    defer arp_cache.deinit();

    const payload = "abc";
    const meta = TxFrameMeta{
        .frame_len = ethernet.ETH_HDR_SIZE + ipv4_mod.IPV4_HDR_MIN_SIZE + udp_mod.UDP_HDR_SIZE + payload.len,
        .payload_len = payload.len,
        .l3_proto = .ipv4,
        .l4_proto = .udp,
        .src_port = 1000,
        .dst_port = 2000,
        .dst_ip = 0x0a000002,
    };

    // serializeTx 当前只查询 ARP cache（arp_cache.getNoLru），
    // 不会自动通过 getOrCreateIncomplete 排队 ARP 请求。
    // 收到 ArpIncomplete 错误时，由调用方（Engine 驱动路径）负责
    // 调用 ArpCache.getOrCreateIncomplete 触发 ARP 解析。
    // 因此此处只断言返回 ArpIncomplete，不检查 cache 是否被填充。
    try testing.expectError(types.Error.ArpIncomplete, serializeTx(out[0..], meta, payload, cfg, &arp_cache));
}
