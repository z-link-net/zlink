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
const types = @import("types.zig");
const core = types;
const buffer_mod = @import("../mem/buffer.zig");
const event_mod = @import("event.zig");
const ethernet = @import("../l2/ethernet.zig");
const ipv4_mod = @import("../l3/ipv4.zig");
const ipv6_mod = @import("../l3/ipv6.zig");
const udp_mod = @import("../l4/udp/udp.zig");
const tcp_mod = @import("../l4/tcp/tcp.zig");
const config_mod = @import("config.zig");
const arp_mod = @import("../l2/arp.zig");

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
pub fn serializeTx(out: []u8, meta: TxFrameMeta, payload_data: []const u8, cfg: config_mod.Config, arp_cache: *arp_mod.ArpCache) types.Error!usize {
    if (out.len < meta.frame_len) return types.Error.NoMem;

    var buf = buffer_mod.Buffer{
        .buf_addr = out.ptr,
        .data_off = 0,
        .data_len = 0,
        .buf_len = @intCast(out.len),
        .owner_core = 0,
        .refcnt = 1,
        .ol_flags = meta.tx_ol_flags,
        .next = null,
        .l2_len = 0,
        .l3_len = 0,
        .l4_len = 0,
        .seq = 0,
        .tx_time_ns = 0,
    };
    buffer_mod.clear(&buf);

    if (meta.payload_len > 0) {
        const start = out.len - meta.payload_len;
        if (payload_data.len < meta.payload_len) return types.Error.Invalid;
        @memcpy(out[start..out.len], payload_data[0..meta.payload_len]);
        buf.data_off = @intCast(start);
        buf.data_len = meta.payload_len;
    }

    const l4_len: u16 = switch (meta.l4_proto orelse return types.Error.NotSupported) {
        .udp => blk: {
            const udp_len = udp_mod.UDP_HDR_SIZE + meta.payload_len;
            const use_offload = (meta.tx_ol_flags & buffer_mod.OL_TX_UDP_CSUM) != 0 or 
                              (meta.tx_ol_flags & buffer_mod.OL_TX_CSUM) != 0 or
                              cfg.offload.tx_udp_checksum;
            
            const checksum: u16 = if (use_offload) 0 else switch (meta.l3_proto) {
                .ipv4 => blk2: {
                    const pseudo_payload = buffer_mod.sliceConst(&buf);
                    break :blk2 udp_mod.checksumIpv4(
                        cfg.iface.ip,
                        meta.dst_ip orelse 0,
                        udp_len,
                        pseudo_payload,
                    );
                },
                .ipv6 => blk2: {
                    const src6 = cfg.ipv6_addr orelse [_]u8{0} ** 16;
                    const dst6 = meta.dst_ip6 orelse return types.Error.Invalid;
                    const pseudo_payload = buffer_mod.sliceConst(&buf);
                    break :blk2 udp_mod.checksumIpv6(src6, dst6, udp_len, pseudo_payload);
                },
                .arp => 0,
            };
            if (use_offload) buf.ol_flags |= buffer_mod.OL_TX_UDP_CSUM;

            try udp_mod.write(&buf, .{
                .src_port = meta.src_port,
                .dst_port = meta.dst_port,
                .length = udp_len,
                .checksum = checksum,
            });
            break :blk udp_mod.UDP_HDR_SIZE;
        },
        .tcp => blk: {
            const use_offload = (meta.tx_ol_flags & buffer_mod.OL_TX_TCP_CSUM) != 0 or
                              (meta.tx_ol_flags & buffer_mod.OL_TX_CSUM) != 0 or
                              cfg.offload.tx_tcp_checksum;
            
            if (use_offload) buf.ol_flags |= buffer_mod.OL_TX_TCP_CSUM;
            
            try tcp_mod.write(&buf, .{
                .src_port = meta.src_port,
                .dst_port = meta.dst_port,
                .seq_num = meta.tcp_seq_num,
                .ack_num = meta.tcp_ack_num,
                .data_offset_flags = tcp_mod.buildOffsetFlags(5, meta.tcp_flags),
                .window = 65535,
                .checksum = 0,
                .urgent_ptr = 0,
            });
            break :blk tcp_mod.TCP_HDR_MIN_SIZE;
        },
        .icmpv6 => return types.Error.NotSupported,
    };

    // L3 序列化
    const ether_type: u16 = switch (meta.l3_proto) {
        .ipv4 => blk: {
            const proto: u8 = switch (meta.l4_proto.?) {
                .udp => @intFromEnum(types.Proto.udp),
                .tcp => @intFromEnum(types.Proto.tcp),
                .icmpv6 => return types.Error.NotSupported,
            };
            const use_offload = (meta.tx_ol_flags & buffer_mod.OL_TX_IP_CSUM) != 0 or
                              cfg.offload.tx_ip_checksum;
            if (use_offload) buf.ol_flags |= buffer_mod.OL_TX_IP_CSUM;

            try ipv4_mod.write(&buf, ipv4_mod.buildHeader(
                cfg.iface.ip,
                meta.dst_ip orelse 0,
                proto,
                l4_len + meta.payload_len,
            ));
            break :blk ethernet.ETHER_TYPE_IPV4;
        },
        .ipv6 => blk: {
            const next_header: u8 = switch (meta.l4_proto.?) {
                .udp => ipv6_mod.IPV6_NEXT_UDP,
                .tcp => ipv6_mod.IPV6_NEXT_TCP,
                .icmpv6 => ipv6_mod.IPV6_NEXT_ICMPV6,
            };
            const src6 = cfg.ipv6_addr orelse [_]u8{0} ** 16;
            const dst6 = meta.dst_ip6 orelse return types.Error.Invalid;
            try ipv6_mod.write(&buf, ipv6_mod.buildHeader(
                src6,
                dst6,
                next_header,
                l4_len + meta.payload_len,
            ));
            break :blk ethernet.ETHER_TYPE_IPV6;
        },
        .arp => return types.Error.NotSupported,
    };

    // L2 序列化
    var dst_mac: [6]u8 = [_]u8{0} ** 6;
    if (meta.l3_proto == .ipv4) {
        if (meta.dst_ip) |ip| {
            if (ip != 0) {
                if (arp_cache.get(ip)) |entry| {
                    if (entry.state == .reachable) {
                        dst_mac = entry.mac;
                    } else {
                        _ = arp_cache.getOrCreateIncomplete(ip, 0);
                        return types.Error.ArpIncomplete;
                    }
                } else {
                    _ = arp_cache.getOrCreateIncomplete(ip, 0);
                    return types.Error.ArpIncomplete;
                }
            }
        }
    }

    try ethernet.buildFrame(&buf, dst_mac, cfg.iface.mac, ether_type);

    // 将帧从 prepend 区移到 out[0..frame_len]
    const frame_data = buffer_mod.sliceConst(&buf);
    std.mem.copyForwards(u8, out[0..frame_data.len], frame_data);

    return buf.data_len;
}

test "serializeTx udp computes software checksum without TX_CSUM flag" {
    const testing = std.testing;

    var out: [1500]u8 = undefined;
    var cfg = config_mod.defaultConfig();
    cfg.iface.ip = 0x0a000001;
    cfg.iface.mac = [_]u8{ 0, 1, 2, 3, 4, 5 };
    var arp_cache = arp_mod.ArpCache.init();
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
    var arp_cache = arp_mod.ArpCache.init();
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

test "serializeTx returns NotFound when arp entry is missing" {
    const testing = std.testing;

    var out: [1500]u8 = undefined;
    var cfg = config_mod.defaultConfig();
    cfg.iface.ip = 0x0a000001;
    cfg.iface.mac = [_]u8{ 0, 1, 2, 3, 4, 5 };
    var arp_cache = arp_mod.ArpCache.init();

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

    try testing.expectError(types.Error.NotFound, serializeTx(out[0..], meta, payload, cfg, &arp_cache));
    try testing.expect(arp_cache.get(0x0a000002) != null);
}
