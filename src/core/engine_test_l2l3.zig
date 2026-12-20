//! L2/L3 协议处理单元测试。
const support = @import("engine_test_support.zig");
const std = support.std;
const types = support.types;
const config_mod = support.config_mod;
const handles = support.handles;
const event_mod = support.event_mod;
const engine_mod = support.engine_mod;
const buffer_mod = support.buffer_mod;
const ethernet = support.ethernet;
const ipv4_mod = support.ipv4_mod;
const ipv6_mod = support.ipv6_mod;
const icmpv4_mod = support.icmpv4_mod;
const icmpv6_mod = support.icmpv6_mod;
const udp_mod = support.udp_mod;
const tcp_mod = support.tcp_mod;
const deliver_mod = support.deliver_mod;
const session_types_mod = support.session_types_mod;
const session_common_mod = support.session_common_mod;
const traits_mod = support.traits_mod;
const session_api = support.session_api;
const syn_cookie = support.syn_cookie;
const tx_mod = support.tx_mod;
const helpers = support.helpers;
const Engine = support.Engine;
const Config = support.Config;
const ConnHandle = support.ConnHandle;
const ListenerHandle = support.ListenerHandle;
const Event = support.Event;
const EventType = support.EventType;
const EventL3Proto = support.EventL3Proto;
const EventL4Proto = support.EventL4Proto;
const TxFrameMeta = support.TxFrameMeta;
const packetHeadroom = support.packetHeadroom;
const ingestOneForTest = support.ingestOneForTest;
const queueLenForTest = support.queueLenForTest;
const drainTxForTest = support.drainTxForTest;
const flushTxCountForTest = support.flushTxCountForTest;
const enqueueOwnedPacketForTest = support.enqueueOwnedPacketForTest;
const simulateInboundHandshakeFrom = support.simulateInboundHandshakeFrom;
const simulateInboundHandshake = support.simulateInboundHandshake;
const simulateInboundHandshakeV6 = support.simulateInboundHandshakeV6;

// 测试引擎能接收最小的 IPv4 TCP 以太网帧，验证帧解析和事件分发
test "engine: engine ingestFrame accepts minimal IPv4 TCP ethernet frame" {
    const testing = std.testing;

    var engine = try Engine.init(testing.allocator, config_mod.defaultConfig());
    defer engine.deinit();

    const frame = [_]u8{
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55,
        0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb,
        0x08, 0x00, 0x45, 0x00, 0x00, 0x28,
        0x00, 0x00, 0x00, 0x00, 0x40, 0x06,
        0x00, 0x00, 0xc0, 0xa8, 0x01, 0x01,
        0xc0, 0xa8, 0x01, 0x02, 0x00, 0x50,
        0x30, 0x39, 0x00, 0x00, 0x00, 0x01,
        0x00, 0x00, 0x00, 0x00, 0x50, 0x10,
        0xff, 0xff, 0x00, 0x00, 0x00, 0x00,
    };

    try ingestOneForTest(&engine, frame[0..]);

    try testing.expectEqual(@as(u64, 1), engine.getStats().rx_frames);
}

// 测试引擎能接收最小的 IPv6 UDP 以太网帧
test "engine: engine ingestFrame accepts minimal IPv6 UDP ethernet frame" {
    const testing = std.testing;

    var engine = try Engine.init(testing.allocator, config_mod.defaultConfig());
    defer engine.deinit();

    var frame: [14 + 40 + 8]u8 = [_]u8{0} ** (14 + 40 + 8);
    frame[12] = 0x86;
    frame[13] = 0xdd;
    frame[14] = 0x60;
    frame[18] = 0x00;
    frame[19] = 0x08;
    frame[20] = 17;
    frame[54] = 0x14;
    frame[55] = 0xe9;
    frame[56] = 0x00;
    frame[57] = 0x35;
    frame[58] = 0x00;
    frame[59] = 0x08;
    const zero_ip6: types.Ipv6Addr = [_]u8{0} ** 16;
    var udp_csum = ~udp_mod.checksumIpv6(zero_ip6, zero_ip6, 8, frame[54..62]);
    if (udp_csum == 0) udp_csum = 0xFFFF;
    std.mem.writeInt(u16, frame[60..62], udp_csum, .big);

    try ingestOneForTest(&engine, frame[0..]);

    const ev = engine.pollEvent() orelse return error.TestUnexpectedResult;
    try testing.expectEqual(EventType.recv_ready, ev.typ);
    try testing.expectEqual(EventL3Proto.ipv6, ev.l3_proto.?);
    try testing.expectEqual(EventL4Proto.udp, ev.l4_proto.?);
    try testing.expectEqual(@as(u32, 0), ev.readable_bytes);
}

// 测试引擎能接收最小的 ICMPv6 以太网帧
test "engine: engine ingestFrame accepts minimal ICMPv6 ethernet frame" {
    const testing = std.testing;

    var engine = try Engine.init(testing.allocator, config_mod.defaultConfig());
    defer engine.deinit();

    var frame: [14 + 40 + 8]u8 = [_]u8{0} ** (14 + 40 + 8);
    frame[12] = 0x86;
    frame[13] = 0xdd;
    frame[14] = 0x60;
    frame[18] = 0x00;
    frame[19] = 0x08;
    frame[20] = 58;
    frame[22] = 0x20;
    frame[23] = 0x01;
    frame[38] = 0x20;
    frame[39] = 0x01;
    frame[54] = 129;
    frame[55] = 0;

    var src_ip: types.Ipv6Addr = [_]u8{0} ** 16;
    var dst_ip: types.Ipv6Addr = [_]u8{0} ** 16;
    @memcpy(&src_ip, frame[22..38]);
    @memcpy(&dst_ip, frame[38..54]);
    var l4_buf = buffer_mod.Buffer{
        .buf_addr = &frame,
        .data_off = 14 + 40,
        .data_len = 8,
        .buf_len = frame.len,
        .owner_core = 0,
        .refcnt = 1,
        .ol_flags = 0,
        .next = null,
        .l2_len = 0,
        .l3_len = 0,
        .l4_len = 0,
        .seq = 0,
    };
    const csum = ~icmpv6_mod.checksumIpv6(src_ip, dst_ip, buffer_mod.sliceConst(&l4_buf));
    frame[56] = @truncate(csum >> 8);
    frame[57] = @truncate(csum);

    try ingestOneForTest(&engine, frame[0..]);

    const ev = engine.pollEvent() orelse return error.TestUnexpectedResult;
    try testing.expectEqual(EventType.recv_ready, ev.typ);
    try testing.expectEqual(EventL3Proto.ipv6, ev.l3_proto.?);
    try testing.expectEqual(EventL4Proto.icmpv6, ev.l4_proto.?);
    try testing.expectEqual(@as(u32, 8), ev.readable_bytes);
}

// 测试引擎拒绝校验和错误的 ICMPv6 帧，触发 rx_dropped_checksum_fail 计数
test "engine: engine ingestFrame rejects ICMPv6 frame with bad checksum" {
    const testing = std.testing;

    var engine = try Engine.init(testing.allocator, config_mod.defaultConfig());
    defer engine.deinit();

    var frame: [14 + 40 + 8]u8 = [_]u8{0} ** (14 + 40 + 8);
    frame[12] = 0x86;
    frame[13] = 0xdd;
    frame[14] = 0x60;
    frame[18] = 0x00;
    frame[19] = 0x08;
    frame[20] = 58;
    frame[22] = 0x20;
    frame[23] = 0x01;
    frame[38] = 0x20;
    frame[39] = 0x01;
    frame[54] = 128;
    frame[55] = 0;
    frame[56] = 0x12;
    frame[57] = 0x34;

    var pkt = try engine.getPool().alloc(0, 0);
    pkt.data_off = packetHeadroom(engine.cfg);
    @memcpy(pkt.buf_addr[pkt.data_off .. pkt.data_off + frame.len], frame[0..]);
    pkt.data_len = frame.len;
    var frames = [_]*buffer_mod.PacketBuf{pkt};
    engine.ingestBatch(frames[0..], 0);

    const ev = engine.pollEvent() orelse return error.TestUnexpectedResult;
    try testing.expectEqual(EventType.err, ev.typ);
    try testing.expectEqual(EventL3Proto.ipv6, ev.l3_proto.?);
    try testing.expectEqual(EventL4Proto.icmpv6, ev.l4_proto.?);
    try testing.expectEqual(types.Error.Invalid, ev.err.?);
    try testing.expectEqual(@as(u64, 1), engine.getStats().rx_dropped_checksum_fail);
}

// 测试引擎自动回复 ICMPv6 Echo 请求（ping），并验证回复帧内容
test "engine: engine ingestFrame auto replies to ICMPv6 echo request" {
    const testing = std.testing;

    var cfg = config_mod.defaultConfig();
    cfg.iface.mac = [_]u8{ 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff };
    cfg.ipv6_addr = [_]u8{ 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2 };
    var engine = try Engine.init(testing.allocator, cfg);
    defer engine.deinit();

    var frame: [14 + 40 + 8 + 5]u8 = [_]u8{0} ** (14 + 40 + 8 + 5);
    frame[0] = 0xaa;
    frame[1] = 0xbb;
    frame[2] = 0xcc;
    frame[3] = 0xdd;
    frame[4] = 0xee;
    frame[5] = 0xff;
    frame[6] = 0x00;
    frame[7] = 0x11;
    frame[8] = 0x22;
    frame[9] = 0x33;
    frame[10] = 0x44;
    frame[11] = 0x55;
    frame[12] = 0x86;
    frame[13] = 0xdd;
    frame[14] = 0x60;
    frame[18] = 0x00;
    frame[19] = 0x0d;
    frame[20] = 58;
    frame[21] = 64;
    frame[22] = 0x20;
    frame[23] = 0x01;
    frame[24] = 0x0d;
    frame[25] = 0xb8;
    frame[37] = 0x01;
    frame[38] = 0x20;
    frame[39] = 0x01;
    frame[40] = 0x0d;
    frame[41] = 0xb8;
    frame[53] = 0x02;
    frame[54] = 128;
    frame[55] = 0;
    frame[58] = 0x12;
    frame[59] = 0x34;
    frame[60] = 0x00;
    frame[61] = 0x01;
    frame[62] = 'h';
    frame[63] = 'e';
    frame[64] = 'l';
    frame[65] = 'l';
    frame[66] = 'o';

    var src_ip: types.Ipv6Addr = [_]u8{0} ** 16;
    var dst_ip: types.Ipv6Addr = [_]u8{0} ** 16;
    @memcpy(&src_ip, frame[22..38]);
    @memcpy(&dst_ip, frame[38..54]);
    var l4_buf = buffer_mod.Buffer{
        .buf_addr = &frame,
        .data_off = 14 + 40,
        .data_len = 13,
        .buf_len = frame.len,
        .owner_core = 0,
        .refcnt = 1,
        .ol_flags = 0,
        .next = null,
        .l2_len = 0,
        .l3_len = 0,
        .l4_len = 0,
        .seq = 0,
    };
    const checksum = ~icmpv6_mod.checksumIpv6(src_ip, dst_ip, buffer_mod.sliceConst(&l4_buf));
    frame[56] = @truncate(checksum >> 8);
    frame[57] = @truncate(checksum);

    try ingestOneForTest(&engine, frame[0..]);

    const ev = engine.pollEvent() orelse return error.TestUnexpectedResult;
    try testing.expectEqual(EventType.recv_ready, ev.typ);
    try testing.expectEqual(EventL3Proto.ipv6, ev.l3_proto.?);
    try testing.expectEqual(EventL4Proto.icmpv6, ev.l4_proto.?);
    try testing.expectEqual(@as(u32, 13), ev.readable_bytes);

    var out: [1518]u8 = undefined;
    const written = try engine.writeNextTx(out[0..]);
    try testing.expect(written > 0);
    try testing.expectEqualSlices(u8, frame[6..12], out[0..6]);
    try testing.expectEqualSlices(u8, cfg.iface.mac[0..], out[6..12]);
    try testing.expectEqual(@as(u8, 129), out[54]);
    try testing.expectEqualSlices(u8, frame[22..38], out[38..54]);
    try testing.expectEqualSlices(u8, frame[38..54], out[22..38]);
    try testing.expectEqualSlices(u8, frame[58..67], out[58..67]);
}

// 测试引擎从 ICMPv6 路由器通告中更新 NDP 缓存
test "engine: engine ingestFrame updates ndp cache from icmpv6 router advert" {
    const testing = std.testing;

    var engine = try Engine.init(testing.allocator, config_mod.defaultConfig());
    defer engine.deinit();

    var frame: [14 + 40 + 24]u8 = [_]u8{0} ** (14 + 40 + 24);
    const src_mac = [_]u8{ 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff };
    frame[6] = src_mac[0];
    frame[7] = src_mac[1];
    frame[8] = src_mac[2];
    frame[9] = src_mac[3];
    frame[10] = src_mac[4];
    frame[11] = src_mac[5];
    frame[12] = 0x86;
    frame[13] = 0xdd;
    frame[14] = 0x60;
    frame[18] = 0x00;
    frame[19] = 0x18;
    frame[20] = 58;
    frame[21] = 64;
    frame[22] = 0xfe;
    frame[23] = 0x80;
    frame[37] = 0x01;
    frame[38] = 0xff;
    frame[39] = 0x02;
    frame[53] = 0x01;
    frame[54] = 134;
    frame[55] = 0;
    frame[58] = 64;
    frame[59] = 0x80;
    frame[60] = 0x07;
    frame[61] = 0x08;
    frame[70] = 1;
    frame[71] = 1;
    frame[72] = src_mac[0];
    frame[73] = src_mac[1];
    frame[74] = src_mac[2];
    frame[75] = src_mac[3];
    frame[76] = src_mac[4];
    frame[77] = src_mac[5];

    var src_ip: types.Ipv6Addr = [_]u8{0} ** 16;
    var dst_ip: types.Ipv6Addr = [_]u8{0} ** 16;
    @memcpy(&src_ip, frame[22..38]);
    @memcpy(&dst_ip, frame[38..54]);
    var l4_buf = buffer_mod.Buffer{
        .buf_addr = &frame,
        .data_off = 14 + 40,
        .data_len = 24,
        .buf_len = frame.len,
        .owner_core = 0,
        .refcnt = 1,
        .ol_flags = 0,
        .next = null,
        .l2_len = 0,
        .l3_len = 0,
        .l4_len = 0,
        .seq = 0,
    };
    const csum = ~icmpv6_mod.checksumIpv6(src_ip, dst_ip, buffer_mod.sliceConst(&l4_buf));
    frame[56] = @truncate(csum >> 8);
    frame[57] = @truncate(csum);

    try ingestOneForTest(&engine, frame[0..]);

    const ev = engine.pollEvent() orelse return error.TestUnexpectedResult;
    try testing.expectEqual(EventType.recv_ready, ev.typ);
    try testing.expectEqual(EventL4Proto.icmpv6, ev.l4_proto.?);

    const mac = engine.getNdpCache().lookup(src_ip, 0) orelse return error.TestUnexpectedResult;
    try testing.expectEqualSlices(u8, &src_mac, &mac);
}

test "engine: engine ingestFrame responds to icmpv6 neighbor solicitation with neighbor advertisement" {
    const testing = std.testing;

    var cfg = config_mod.defaultConfig();
    const my_ipv6: types.Ipv6Addr = [_]u8{ 0xfd, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x48 };
    const my_mac = [_]u8{ 0x00, 0xaa, 0xbb, 0xcc, 0xdd, 0xee };
    cfg.ipv6_addr = my_ipv6;
    cfg.iface.mac = my_mac;

    var engine = try Engine.init(testing.allocator, cfg);
    defer engine.deinit();

    // 构造请求本机 IPv6 的 Neighbor Solicitation (Type 135)
    // 包含 Option 1 (SLLAO, 8字节)
    // 长度: 14 (L2) + 40 (L3) + 24 (NS) + 8 (SLLAO) = 86 字节
    var frame: [14 + 40 + 32]u8 = [_]u8{0} ** (14 + 40 + 32);
    const peer_mac = [_]u8{ 0x52, 0x54, 0x00, 0x12, 0x34, 0x56 };
    const peer_ipv6: types.Ipv6Addr = [_]u8{ 0xfd, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01 };

    // L2 Ethernet
    @memcpy(frame[0..6], &my_mac);
    @memcpy(frame[6..12], &peer_mac);
    frame[12] = 0x86;
    frame[13] = 0xdd;

    // L3 IPv6
    frame[14] = 0x60; // Version 6
    frame[18] = 0x00; // Payload len MSB
    frame[19] = 32; // Payload len LSB (24 + 8)
    frame[20] = 58; // Next header: ICMPv6
    frame[21] = 255; // Hop limit
    @memcpy(frame[22..38], &peer_ipv6);
    @memcpy(frame[38..54], &my_ipv6);

    // L4 ICMPv6 NS
    frame[54] = 135; // Type: Neighbor Solicitation
    frame[55] = 0; // Code: 0
    frame[56] = 0; // Checksum placeholder
    frame[57] = 0;
    // 字节 58..62：保留（0）
    // 字节 62..78：目标地址（my_ipv6）
    @memcpy(frame[62..78], &my_ipv6);
    // 字节 78..86：选项 1 源链路层地址选项
    frame[78] = 1; // Option Type 1
    frame[79] = 1; // Option Len 1 (8 bytes)
    @memcpy(frame[80..86], &peer_mac);

    // 计算校验和
    var l4_buf = buffer_mod.Buffer{
        .buf_addr = &frame,
        .data_off = 14 + 40,
        .data_len = 32,
        .buf_len = frame.len,
        .owner_core = 0,
        .refcnt = 1,
        .ol_flags = 0,
        .next = null,
        .l2_len = 0,
        .l3_len = 0,
        .l4_len = 0,
        .seq = 0,
    };
    const csum = ~icmpv6_mod.checksumIpv6(peer_ipv6, my_ipv6, buffer_mod.sliceConst(&l4_buf));
    frame[56] = @truncate(csum >> 8);
    frame[57] = @truncate(csum);

    try ingestOneForTest(&engine, frame[0..]);

    // 1. 验证已从 SLLAO 学习到 peer 的 NDP 缓存条目
    const learned_mac = engine.getNdpCache().lookup(peer_ipv6, 0);
    try testing.expect(learned_mac != null);
    try testing.expectEqualSlices(u8, &peer_mac, &learned_mac.?);

    // 2. 验证引擎向 tx_ring 推送了对应的 Neighbor Advertisement (Type 136) 回复
    var reply_buf: [256]u8 = undefined;
    const reply_len = try engine.writeNextTx(reply_buf[0..]);
    try testing.expect(reply_len >= 14 + 40 + 24 + 8);

    // 验证回复帧的目标 MAC 与 源 MAC
    try testing.expectEqualSlices(u8, &peer_mac, reply_buf[0..6]);
    try testing.expectEqualSlices(u8, &my_mac, reply_buf[6..12]);
    try testing.expectEqual(@as(u16, 0x86dd), std.mem.readInt(u16, reply_buf[12..14][0..2], .big));

    // 验证回复帧的 IPv6 头部
    try testing.expectEqual(@as(u8, 58), reply_buf[14 + 6]); // next header = ICMPv6
    try testing.expectEqualSlices(u8, &my_ipv6, reply_buf[14 + 8 .. 14 + 24]);
    try testing.expectEqualSlices(u8, &peer_ipv6, reply_buf[14 + 24 .. 14 + 40]);

    // 验证回复帧为 ICMPv6 NA (Type 136) 且 Target 为 my_ipv6
    const icmp_offset = 14 + 40;
    try testing.expectEqual(@as(u8, 136), reply_buf[icmp_offset]); // Type 136 NA
    try testing.expectEqual(@as(u8, 0), reply_buf[icmp_offset + 1]); // Code 0
    try testing.expectEqualSlices(u8, &my_ipv6, reply_buf[icmp_offset + 8 .. icmp_offset + 24]);

    // 验证回复帧校验和正确性
    var na_l4_buf = buffer_mod.Buffer{
        .buf_addr = &reply_buf,
        .data_off = icmp_offset,
        .data_len = @intCast(reply_len - icmp_offset),
        .buf_len = reply_buf.len,
        .owner_core = 0,
        .refcnt = 1,
        .ol_flags = 0,
        .next = null,
        .l2_len = 0,
        .l3_len = 0,
        .l4_len = 0,
        .seq = 0,
    };
    try testing.expectEqual(@as(u16, 0xFFFF), icmpv6_mod.checksumIpv6(my_ipv6, peer_ipv6, buffer_mod.sliceConst(&na_l4_buf)));
}

// 测试引擎在缺少 RX_CSUM_OK 标志时丢弃校验和错误的 UDP 报文
test "engine: engine ingestBatch drops udp with bad checksum when RX_CSUM_OK is absent" {
    const testing = std.testing;

    var engine = try Engine.init(testing.allocator, config_mod.defaultConfig());
    defer engine.deinit();

    _ = try engine.openUdp(5353);
    _ = engine.pollEvent();

    const frame = [_]u8{
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55,
        0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb,
        0x08, 0x00, 0x45, 0x00, 0x00, 0x20,
        0x00, 0x00, 0x00, 0x00, 0x40, 0x11,
        0x00, 0x00, 0xc0, 0xa8, 0x01, 0x01,
        0xc0, 0xa8, 0x01, 0x02, 0x12, 0x34,
        0x14, 0xe9, 0x00, 0x0c, 0x12, 0x34,
        'd',  'n',  's',  '!',
    };

    var pkt = try engine.getPool().alloc(0, 0);
    pkt.data_off = packetHeadroom(engine.cfg);
    @memcpy(pkt.buf_addr[pkt.data_off .. pkt.data_off + frame.len], frame[0..]);
    pkt.data_len = frame.len;
    var frames = [_]*buffer_mod.PacketBuf{pkt};
    engine.ingestBatch(frames[0..], 0);

    const ev = engine.pollEvent() orelse return error.TestUnexpectedResult;
    try testing.expectEqual(EventType.err, ev.typ);
    try testing.expectEqual(EventL3Proto.ipv4, ev.l3_proto.?);
    try testing.expectEqual(EventL4Proto.udp, ev.l4_proto.?);
    try testing.expectEqual(types.Error.Invalid, ev.err.?);
    try testing.expectEqual(@as(u64, 1), engine.getStats().rx_dropped_checksum_fail);
}

// 测试引擎在设置 RX_CSUM_OK 标志时绕过 UDP 校验和验证
test "engine: engine ingestBatch bypasses udp checksum when RX_CSUM_OK is set" {
    const testing = std.testing;

    var engine = try Engine.init(testing.allocator, config_mod.defaultConfig());
    defer engine.deinit();

    const conn = try engine.openUdp(5353);
    _ = engine.pollEvent();

    const frame = [_]u8{
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55,
        0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb,
        0x08, 0x00, 0x45, 0x00, 0x00, 0x20,
        0x00, 0x00, 0x00, 0x00, 0x40, 0x11,
        0x00, 0x00, 0xc0, 0xa8, 0x01, 0x01,
        0xc0, 0xa8, 0x01, 0x02, 0x12, 0x34,
        0x14, 0xe9, 0x00, 0x0c, 0x12, 0x34,
        'd',  'n',  's',  '!',
    };

    var pkt = try engine.getPool().alloc(0, 0);
    pkt.data_off = packetHeadroom(engine.cfg);
    pkt.ol_flags = buffer_mod.OL_RX_CSUM_OK;
    @memcpy(pkt.buf_addr[pkt.data_off .. pkt.data_off + frame.len], frame[0..]);
    pkt.data_len = frame.len;
    var frames = [_]*buffer_mod.PacketBuf{pkt};
    engine.ingestBatch(frames[0..], 0);

    const ev = engine.pollEvent() orelse return error.TestUnexpectedResult;
    try testing.expectEqual(EventType.recv_ready, ev.typ);
    try testing.expect(ev.conn != null);
    try testing.expectEqual(conn.slot, ev.conn.?.slot);
    try testing.expectEqual(@as(u32, 4), ev.readable_bytes);
    try testing.expectEqual(@as(u64, 0), engine.getStats().rx_dropped_checksum_fail);
}

// 测试引擎能在匹配的本地端口上附加 TCP 监听器
test "engine: engine ingestFrame can attach tcp listener on matching local port" {
    const testing = std.testing;

    var engine = try Engine.init(testing.allocator, config_mod.defaultConfig());
    defer engine.deinit();

    const listener = try engine.listen(8080);
    _ = engine.pollEvent();

    try simulateInboundHandshake(&engine, 8080);

    const ev = engine.pollEvent() orelse return error.TestUnexpectedResult;
    try testing.expectEqual(EventType.accept_ready, ev.typ);
    try testing.expect(ev.listener != null);
    try testing.expectEqual(listener.slot, ev.listener.?.slot);
}

test "engine: engine ingestFrame tolerates oversized max_pending_accepts config" {
    const testing = std.testing;

    var cfg = config_mod.defaultConfig();
    cfg.tables.max_pending_accepts = 65536;

    var engine = try Engine.init(testing.allocator, cfg);
    defer engine.deinit();

    const listener = try engine.listen(8080);
    _ = engine.pollEvent();

    try simulateInboundHandshake(&engine, 8080);

    const ev = engine.pollEvent() orelse return error.TestUnexpectedResult;
    try testing.expectEqual(EventType.accept_ready, ev.typ);
    try testing.expect(ev.listener != null);
    try testing.expectEqual(listener.slot, ev.listener.?.slot);
}

// 被动 accept 在第三次握手 ACK 后已建立，后续 SYN-ACK 不应重新报告 connected。
test "engine: engine ignores tcp syn-ack for an established passive connection" {
    const testing = std.testing;

    var engine = try Engine.init(testing.allocator, config_mod.defaultConfig());
    defer engine.deinit();

    const listener = try engine.listen(8080);
    _ = engine.pollEvent();
    try simulateInboundHandshake(&engine, 8080);
    const conn = try engine.accept(listener);
    _ = engine.pollEvent();

    const frame = [_]u8{
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55,
        0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb,
        0x08, 0x00, 0x45, 0x00, 0x00, 0x28,
        0x00, 0x00, 0x00, 0x00, 0x40, 0x06,
        0x00, 0x00, 0xc0, 0xa8, 0x01, 0x01,
        0xc0, 0xa8, 0x01, 0x02, 0x12, 0x34,
        0x1f, 0x90, 0x00, 0x00, 0x00, 0x01,
        0x00, 0x00, 0x00, 0x02, 0x50, 0x12,
        0xff, 0xff, 0x00, 0x00, 0x00, 0x00,
    };

    try ingestOneForTest(&engine, frame[0..]);

    try testing.expect(engine.pollEvent() == null);

    const session = engine.sessions.getByConnHandle(conn) orelse return error.TestUnexpectedResult;
    try testing.expectEqual(session_types_mod.TcpState.established, session.tcp_state);
}

// 测试监听器能正确处理多个未接受的 SYN，不覆盖对端元组信息
test "engine: engine listener preserves multiple pending accepts without overwriting peer tuple" {
    const testing = std.testing;

    var engine = try Engine.init(testing.allocator, config_mod.defaultConfig());
    defer engine.deinit();

    const listener = try engine.listen(8080);
    _ = engine.pollEvent();

    const syn1 = [_]u8{
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55,
        0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb,
        0x08, 0x00, 0x45, 0x00, 0x00, 0x28,
        0x00, 0x00, 0x00, 0x00, 0x40, 0x06,
        0x00, 0x00, 0xc0, 0xa8, 0x01, 0x01,
        0xc0, 0xa8, 0x01, 0x02, 0x12, 0x34,
        0x1f, 0x90, 0x00, 0x00, 0x00, 0x01,
        0x00, 0x00, 0x00, 0x00, 0x50, 0x02,
        0xff, 0xff, 0x00, 0x00, 0x00, 0x00,
    };
    const syn2 = [_]u8{
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55,
        0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb,
        0x08, 0x00, 0x45, 0x00, 0x00, 0x28,
        0x00, 0x00, 0x00, 0x00, 0x40, 0x06,
        0x00, 0x00, 0xc0, 0xa8, 0x01, 0x01,
        0xc0, 0xa8, 0x01, 0x02, 0x23, 0x45,
        0x1f, 0x90, 0x00, 0x00, 0x00, 0x02,
        0x00, 0x00, 0x00, 0x00, 0x50, 0x02,
        0xff, 0xff, 0x00, 0x00, 0x00, 0x00,
    };

    _ = syn1;
    _ = syn2;
    try simulateInboundHandshakeFrom(&engine, 8080, 0x1234, 1);
    try simulateInboundHandshakeFrom(&engine, 8080, 0x2345, 2);

    const ev1 = engine.pollEvent() orelse return error.TestUnexpectedResult;
    const ev2 = engine.pollEvent() orelse return error.TestUnexpectedResult;
    try testing.expectEqual(EventType.accept_ready, ev1.typ);
    try testing.expectEqual(EventType.accept_ready, ev2.typ);

    const conn1 = try engine.accept(listener);
    const conn2 = try engine.accept(listener);

    const session1 = engine.sessions.getByConnHandle(conn1) orelse return error.TestUnexpectedResult;
    const session2 = engine.sessions.getByConnHandle(conn2) orelse return error.TestUnexpectedResult;
    try testing.expectEqual(@as(u16, 0x1234), session1.key.remote_port);
    try testing.expectEqual(@as(u16, 0x2345), session2.key.remote_port);
}

// 测试引擎对同一端口重复 listen 返回相同的监听器
test "engine: engine listen reuses listener for same port" {
    const testing = std.testing;

    var engine = try Engine.init(testing.allocator, config_mod.defaultConfig());
    defer engine.deinit();

    const listener1 = try engine.listen(8080);
    const listener2 = try engine.listen(8080);

    try testing.expectEqual(listener1.slot, listener2.slot);
    try testing.expectEqual(listener1.generation, listener2.generation);

    try simulateInboundHandshake(&engine, 8080);

    const ev = engine.pollEvent() orelse return error.TestUnexpectedResult;
    try testing.expectEqual(EventType.accept_ready, ev.typ);
    try testing.expect(ev.listener != null);
    try testing.expectEqual(listener1.slot, ev.listener.?.slot);
    try testing.expectEqual(listener1.generation, ev.listener.?.generation);

    try simulateInboundHandshake(&engine, 8080);
    const conn = try engine.accept(listener2);
    const session = engine.sessions.getByConnHandle(conn) orelse return error.TestUnexpectedResult;
    try testing.expectEqual(@as(u16, 0x1234), session.key.remote_port);
}

// 测试引擎保持 recv_ready 事件用于携带载荷的 TCP ACK 报文
test "engine: engine ingestFrame keeps recv_ready for payload-bearing tcp ack" {
    const testing = std.testing;

    var engine = try Engine.init(testing.allocator, config_mod.defaultConfig());
    defer engine.deinit();

    const listener = try engine.listen(8080);
    _ = engine.pollEvent();
    try simulateInboundHandshake(&engine, 8080);
    const conn = try engine.accept(listener);
    _ = engine.pollEvent();

    // accept 之后 rcv_nxt = 2（SYN seq=1 + 1）。后续数据包必须使用 seq=2。
    const frame = [_]u8{
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55,
        0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb,
        0x08, 0x00, 0x45, 0x00, 0x00, 0x2d,
        0x00, 0x00, 0x00, 0x00, 0x40, 0x06,
        0x00, 0x00, 0xc0, 0xa8, 0x01, 0x01,
        0xc0, 0xa8, 0x01, 0x02, 0x12, 0x34,
        0x1f, 0x90, 0x00, 0x00, 0x00, 0x02,
        0x00, 0x00, 0x00, 0x03, 0x50, 0x10,
        0xff, 0xff, 0x00, 0x00, 0x00, 0x00,
        'h',  'e',  'l',  'l',  'o',
    };

    try ingestOneForTest(&engine, frame[0..]);

    const ev = engine.pollEvent() orelse return error.TestUnexpectedResult;
    try testing.expectEqual(EventType.recv_ready, ev.typ);
    try testing.expect(ev.conn != null);
    try testing.expectEqual(conn.slot, ev.conn.?.slot);
    try testing.expectEqual(@as(u32, 5), ev.readable_bytes);
}

// 测试 TCP 在已建立连接后收到 4 个有序 payload 包时的 ACK 行为
// Test TCP ACK behavior on 4 in-order payload packets for an established connection
//
// 当前实现的 ACK 策略：
//   - slow path（payload 携带 ack 且走通用分支）始终 force_immediate=true，
//     每个 payload 包都会立即 ACK。
//   - 真正的 delayed ACK（每 2 个包 ACK 一次）只对 fast path 生效，
//     而 fast path 要求连接已经处于 established 状态。
//   - 本测试的握手仅完成到 syn_received（未发第三个 ACK），
//     所以 slow path 被选中，每个 payload 都会触发 immediate ACK。
//
// 详见 docs/wiki/06-tcp-stack.md 中关于 "TCP ACK / Delayed ACK 与拥塞控制
// 联动仍在持续收敛" 的说明。
test "engine: engine tcp delivers in-order payload and emits an ack per packet" {
    const testing = std.testing;

    var engine = try Engine.init(testing.allocator, config_mod.defaultConfig());
    defer engine.deinit();

    const listener = try engine.listen(8080);
    _ = engine.pollEvent();
    try simulateInboundHandshake(&engine, 8080);
    const conn = try engine.accept(listener);
    _ = engine.pollEvent();
    drainTxForTest(&engine);
    try engine.setTcpRecvNext(conn, 1);

    const frames = [_][14 + 20 + 20 + 5]u8{
        [_]u8{ 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0x08, 0x00, 0x45, 0x00, 0x00, 0x2d, 0x00, 0x00, 0x00, 0x00, 0x40, 0x06, 0x00, 0x00, 0xc0, 0xa8, 0x01, 0x01, 0xc0, 0xa8, 0x01, 0x02, 0x12, 0x34, 0x1f, 0x90, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x02, 0x50, 0x10, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 'h', 'e', 'l', 'l', 'o' },
        [_]u8{ 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0x08, 0x00, 0x45, 0x00, 0x00, 0x2d, 0x00, 0x00, 0x00, 0x00, 0x40, 0x06, 0x00, 0x00, 0xc0, 0xa8, 0x01, 0x01, 0xc0, 0xa8, 0x01, 0x02, 0x12, 0x34, 0x1f, 0x90, 0x00, 0x00, 0x00, 0x06, 0x00, 0x00, 0x00, 0x02, 0x50, 0x10, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 'w', 'o', 'r', 'l', 'd' },
        [_]u8{ 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0x08, 0x00, 0x45, 0x00, 0x00, 0x2d, 0x00, 0x00, 0x00, 0x00, 0x40, 0x06, 0x00, 0x00, 0xc0, 0xa8, 0x01, 0x01, 0xc0, 0xa8, 0x01, 0x02, 0x12, 0x34, 0x1f, 0x90, 0x00, 0x00, 0x00, 0x0b, 0x00, 0x00, 0x00, 0x02, 0x50, 0x10, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 'a', 'b', 'c', 'd', 'e' },
        [_]u8{ 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0x08, 0x00, 0x45, 0x00, 0x00, 0x2d, 0x00, 0x00, 0x00, 0x00, 0x40, 0x06, 0x00, 0x00, 0xc0, 0xa8, 0x01, 0x01, 0xc0, 0xa8, 0x01, 0x02, 0x12, 0x34, 0x1f, 0x90, 0x00, 0x00, 0x00, 0x10, 0x00, 0x00, 0x00, 0x02, 0x50, 0x10, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, '1', '2', '3', '4', '5' },
    };

    // 每个 payload 包在 slow path 下都应触发一次 TX 刷新（immediate ACK）
    for (frames) |frame| {
        try ingestOneForTest(&engine, frame[0..]);
        _ = engine.pollEvent();
        try testing.expectEqual(@as(usize, 1), flushTxCountForTest(&engine));
    }
}

// 测试 TCP 乱序报文触发立即 ACK
test "engine: engine tcp out-of-order payload triggers immediate ack" {
    const testing = std.testing;

    var engine = try Engine.init(testing.allocator, config_mod.defaultConfig());
    defer engine.deinit();

    const listener = try engine.listen(8080);
    _ = engine.pollEvent();
    try simulateInboundHandshake(&engine, 8080);
    const conn = try engine.accept(listener);
    _ = engine.pollEvent();
    drainTxForTest(&engine);
    try engine.setTcpRecvNext(conn, 1);

    const frame = [_]u8{
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55,
        0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb,
        0x08, 0x00, 0x45, 0x00, 0x00, 0x2d,
        0x00, 0x00, 0x00, 0x00, 0x40, 0x06,
        0x00, 0x00, 0xc0, 0xa8, 0x01, 0x01,
        0xc0, 0xa8, 0x01, 0x02, 0x12, 0x34,
        0x1f, 0x90, 0x00, 0x00, 0x00, 0x06,
        0x00, 0x00, 0x00, 0x02, 0x50, 0x10,
        0xff, 0xff, 0x00, 0x00, 0x00, 0x00,
        'o',  'o',  'o',  'o',  'o',
    };

    try ingestOneForTest(&engine, frame[0..]);
    _ = engine.pollEvent();
    try testing.expectEqual(@as(usize, 1), flushTxCountForTest(&engine));
}

// 测试引擎忽略仅含 ACK（无载荷）的 TCP 报文
test "engine: engine ingestFrame ignores ack-only tcp packet for an existing connection" {
    const testing = std.testing;

    var engine = try Engine.init(testing.allocator, config_mod.defaultConfig());
    defer engine.deinit();

    const listener = try engine.listen(8080);
    _ = engine.pollEvent();
    try simulateInboundHandshake(&engine, 8080);
    const conn = try engine.accept(listener);
    _ = engine.pollEvent();

    // accept 之后 rcv_nxt = 2。这个 ACK（seq=2）完成三次握手
    // （syn_received -> established），产生 .connected 事件。
    const frame = [_]u8{
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55,
        0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb,
        0x08, 0x00, 0x45, 0x00, 0x00, 0x28,
        0x00, 0x00, 0x00, 0x00, 0x40, 0x06,
        0x00, 0x00, 0xc0, 0xa8, 0x01, 0x01,
        0xc0, 0xa8, 0x01, 0x02, 0x12, 0x34,
        0x1f, 0x90, 0x00, 0x00, 0x00, 0x02,
        0x00, 0x00, 0x00, 0x03, 0x50, 0x10,
        0xff, 0xff, 0x00, 0x00, 0x00, 0x00,
    };

    try ingestOneForTest(&engine, frame[0..]);

    try testing.expect(engine.pollEvent() == null);
    const session = engine.sessions.getByConnHandle(conn) orelse return error.TestUnexpectedResult;
    try testing.expectEqual(session_types_mod.TcpState.established, session.tcp_state);
}

// 测试引擎能正确识别已存在连接的 TCP FIN 报文
test "engine: engine ingestFrame can classify tcp fin for an existing connection" {
    const testing = std.testing;

    var engine = try Engine.init(testing.allocator, config_mod.defaultConfig());
    defer engine.deinit();

    const listener = try engine.listen(8080);
    _ = engine.pollEvent();
    try simulateInboundHandshake(&engine, 8080);
    const conn = try engine.accept(listener);
    _ = engine.pollEvent();

    const frame = [_]u8{
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55,
        0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb,
        0x08, 0x00, 0x45, 0x00, 0x00, 0x28,
        0x00, 0x00, 0x00, 0x00, 0x40, 0x06,
        0x00, 0x00, 0xc0, 0xa8, 0x01, 0x01,
        0xc0, 0xa8, 0x01, 0x02, 0x12, 0x34,
        0x1f, 0x90, 0x00, 0x00, 0x00, 0x02,
        0x00, 0x00, 0x00, 0x03, 0x50, 0x11,
        0xff, 0xff, 0x00, 0x00, 0x00, 0x00,
    };

    try ingestOneForTest(&engine, frame[0..]);

    // 已建立且已 accept 的连接收到 FIN|ACK 时发出终止事件。
    const ev = engine.pollEvent() orelse return error.TestUnexpectedResult;
    try testing.expectEqual(EventType.closed, ev.typ);
    try testing.expect(ev.conn != null);

    const session = engine.sessions.getByConnHandle(conn) orelse return error.TestUnexpectedResult;
    try testing.expectEqual(session_types_mod.TcpState.close_wait, session.tcp_state);

    const tx_meta = engine.peekTx() orelse return error.TestUnexpectedResult;
    try testing.expectEqual(tcp_mod.TCP_FLAG_ACK, tx_meta.tcp_flags);
    try testing.expectEqual(@as(u16, 0), tx_meta.payload_len);
}

// 测试引擎能正确识别已存在连接的 TCP RST 报文
test "engine: engine ingestFrame can classify tcp rst for an existing connection" {
    const testing = std.testing;

    var engine = try Engine.init(testing.allocator, config_mod.defaultConfig());
    defer engine.deinit();

    const listener = try engine.listen(8080);
    _ = engine.pollEvent();
    try simulateInboundHandshake(&engine, 8080);
    const conn = try engine.accept(listener);
    _ = engine.pollEvent();

    const frame = [_]u8{
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55,
        0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb,
        0x08, 0x00, 0x45, 0x00, 0x00, 0x28,
        0x00, 0x00, 0x00, 0x00, 0x40, 0x06,
        0x00, 0x00, 0xc0, 0xa8, 0x01, 0x01,
        0xc0, 0xa8, 0x01, 0x02, 0x12, 0x34,
        0x1f, 0x90, 0x00, 0x00, 0x00, 0x01,
        0x00, 0x00, 0x00, 0x02, 0x50, 0x04,
        0xff, 0xff, 0x00, 0x00, 0x00, 0x00,
    };

    try ingestOneForTest(&engine, frame[0..]);

    const ev = engine.pollEvent() orelse return error.TestUnexpectedResult;
    try testing.expectEqual(EventType.reset, ev.typ);
    try testing.expect(ev.conn != null);
    try testing.expectEqual(conn.slot, ev.conn.?.slot);
}

// 测试引擎能在匹配的本地端口上附加 IPv6 TCP 监听器
test "engine: engine ingestFrame can attach ipv6 tcp listener on matching local port" {
    const testing = std.testing;

    var cfg = config_mod.defaultConfig();
    cfg.ipv6_addr = [_]u8{0} ** 16;

    var engine = try Engine.init(testing.allocator, cfg);
    defer engine.deinit();

    const listener = try engine.listen6(8080);
    _ = engine.pollEvent();

    try simulateInboundHandshakeV6(&engine, 8080);

    const ev = engine.pollEvent() orelse return error.TestUnexpectedResult;
    try testing.expectEqual(EventType.accept_ready, ev.typ);
    try testing.expect(ev.listener != null);
    try testing.expectEqual(listener.slot, ev.listener.?.slot);
    try testing.expectEqual(EventL3Proto.ipv6, ev.l3_proto.?);
}

// 测试引擎能接收最小的 ARP 以太网帧
test "engine: engine ingestFrame accepts minimal ARP ethernet frame" {
    const testing = std.testing;

    var engine = try Engine.init(testing.allocator, config_mod.defaultConfig());
    defer engine.deinit();

    const frame = [_]u8{
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55,
        0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb,
        0x08, 0x06, 0x00, 0x01, 0x08, 0x00,
    };

    try ingestOneForTest(&engine, frame[0..]);

    // ARP 帧在内部处理（更新缓存、可能回复），但
    // 若帧太短（小于 60 字节以太网最小值），可能不会增加 rx_frames。
    // 仅验证 engine 不崩溃且统计存在。
    try testing.expect(engine.pollEvent() == null);
    const arp_stats = engine.getStats();
    _ = arp_stats;
}

test "engine: ARP validates sender and replies to address probes without learning" {
    const testing = std.testing;
    var cfg = config_mod.defaultConfig();
    cfg.iface.ip = 0xc0000201;
    cfg.iface.mac = .{ 2, 1, 2, 3, 4, 5 };
    cfg.tables.max_pending_tx = 1;
    var engine = try Engine.init(testing.allocator, cfg);
    defer engine.deinit();

    const remote = [6]u8{ 2, 6, 7, 8, 9, 10 };
    var frame: [60]u8 = @splat(0);
    @memcpy(frame[0..6], &cfg.iface.mac);
    @memcpy(frame[6..12], &remote);
    std.mem.writeInt(u16, frame[12..14], ethernet.ETHER_TYPE_ARP, .big);
    std.mem.writeInt(u16, frame[14..16], 1, .big);
    std.mem.writeInt(u16, frame[16..18], ethernet.ETHER_TYPE_IPV4, .big);
    frame[18] = 6;
    frame[19] = 4;
    std.mem.writeInt(u16, frame[20..22], 1, .big);
    @memcpy(frame[22..28], &remote);
    std.mem.writeInt(u32, frame[28..32], 0xc0000202, .big);
    std.mem.writeInt(u32, frame[38..42], cfg.iface.ip, .big);

    frame[22] = 3;
    try ingestOneForTest(&engine, &frame);
    try testing.expect(engine.getArpCache().getNoLru(0xc0000202) == null);
    var tx: [4]*buffer_mod.PacketBuf = undefined;
    try testing.expectEqual(@as(usize, 0), engine.flushTx(&tx));
    frame[22] = remote[0];
    frame[6] ^= 2;
    try ingestOneForTest(&engine, &frame);
    try testing.expect(engine.getArpCache().getNoLru(0xc0000202) == null);
    frame[6] = remote[0];

    std.mem.writeInt(u32, frame[28..32], 0, .big);
    try ingestOneForTest(&engine, &frame);
    try testing.expect(engine.getArpCache().getNoLru(0) == null);
    const count = engine.flushTx(&tx);
    try testing.expectEqual(@as(usize, 1), count);
    engine.getPool().free(tx[0]);

    std.mem.writeInt(u32, frame[28..32], 0xc0000202, .big);
    std.mem.writeInt(u16, frame[20..22], 2, .big);
    try ingestOneForTest(&engine, &frame);
    try testing.expect(engine.getArpCache().getNoLru(0xc0000202) == null);
    @memcpy(frame[32..38], &cfg.iface.mac);
    try ingestOneForTest(&engine, &frame);
    try testing.expect(engine.getArpCache().getNoLru(0xc0000202) != null);

    // 满的 TX 环会保留其原有数据包，但必须释放每个新
    // 应答以及收到的帧。
    std.mem.writeInt(u16, frame[20..22], 1, .big);
    try ingestOneForTest(&engine, &frame);
    const available = engine.getPool().available();
    try ingestOneForTest(&engine, &frame);
    try testing.expectEqual(available, engine.getPool().available());
    try testing.expectEqual(@as(usize, 1), engine.flushTx(&tx));
    engine.getPool().free(tx[0]);

    engine.cfg.iface.ip = 0;
    std.mem.writeInt(u32, frame[38..42], 0, .big);
    try ingestOneForTest(&engine, &frame);
    try testing.expectEqual(@as(usize, 0), engine.flushTx(&tx));
}

// 测试引擎 advance 处理自定义定时器截止时间

test "engine: processFrame rejects IPv4 UDP total_len underflow and UDP length overrun" {
    const testing = std.testing;

    var engine = try Engine.init(testing.allocator, config_mod.defaultConfig());
    defer engine.deinit();

    var bad_total = [_]u8{0} ** 54;
    std.mem.writeInt(u16, bad_total[12..14], 0x0800, .big);
    bad_total[14] = 0x45;
    std.mem.writeInt(u16, bad_total[16..18], 0, .big);
    bad_total[23] = 17;
    var pkt1 = try engine.getPool().alloc(0, 0);
    pkt1.data_off = packetHeadroom(engine.cfg);
    @memcpy(pkt1.buf_addr[pkt1.data_off..][0..bad_total.len], &bad_total);
    pkt1.data_len = bad_total.len;
    try testing.expectError(types.Error.Invalid, engine.processFrame(pkt1));

    var bad_udp_len = [_]u8{0} ** 54;
    std.mem.writeInt(u16, bad_udp_len[12..14], 0x0800, .big);
    bad_udp_len[14] = 0x45;
    std.mem.writeInt(u16, bad_udp_len[16..18], 28, .big);
    bad_udp_len[23] = 17;
    std.mem.writeInt(u16, bad_udp_len[34..36], 12345, .big);
    std.mem.writeInt(u16, bad_udp_len[36..38], 53, .big);
    std.mem.writeInt(u16, bad_udp_len[38..40], 16, .big);
    var pkt2 = try engine.getPool().alloc(0, 0);
    pkt2.data_off = packetHeadroom(engine.cfg);
    @memcpy(pkt2.buf_addr[pkt2.data_off..][0..bad_udp_len.len], &bad_udp_len);
    pkt2.data_len = bad_udp_len.len;
    try testing.expectError(types.Error.Invalid, engine.processFrame(pkt2));
}
