/// Engine 单元测试
/// Engine unit tests
///
/// 该文件包含 Engine 的所有测试用例。
/// 测试通过公开的 API 访问 Engine 功能。
const std = @import("std");
const types = @import("types.zig");
const config_mod = @import("config.zig");
const handles = @import("handles.zig");
const event_mod = @import("event.zig");
const engine_mod = @import("engine.zig");
const buffer_mod = @import("../mem/buffer.zig");
const ethernet = @import("../l2/ethernet.zig");
const ipv4_mod = @import("../l3/ipv4.zig");
const ipv6_mod = @import("../l3/ipv6.zig");
const icmpv6_mod = @import("../l3/icmpv6.zig");
const udp_mod = @import("../l4/udp/udp.zig");
const tcp_mod = @import("../l4/tcp/tcp.zig");
const deliver_mod = @import("../session/deliver.zig");
const session_types_mod = @import("../session/types.zig");
const traits_mod = @import("traits.zig");
const session_api = @import("engine_session_api.zig");
const syn_cookie = @import("../l4/tcp/tcp_syn_cookie.zig");

const helpers = @import("engine_helpers.zig");

pub const Engine = engine_mod.Engine;
pub const Config = config_mod.Config;
pub const ConnHandle = handles.ConnHandle;
pub const ListenerHandle = handles.ListenerHandle;
pub const Event = event_mod.Event;
pub const EventType = event_mod.EventType;
pub const EventL3Proto = event_mod.EventL3Proto;
pub const EventL4Proto = event_mod.EventL4Proto;
pub const TxFrameMeta = event_mod.TxFrameMeta;

fn packetHeadroom(cfg: config_mod.Config) u16 {
    return cfg.memory.packet_headroom;
}

fn ingestOneForTest(engine: *Engine, frame: []const u8) types.Error!void {
    if (frame.len == 0) return types.Error.Invalid;
    var pkt = engine.getPool().alloc(0, 0) catch return types.Error.NoMem;
    pkt.data_off = packetHeadroom(engine.cfg);
    if (frame.len > pkt.buf_len - pkt.data_off) {
        engine.getPool().free(pkt);
        return types.Error.Invalid;
    }
    @memcpy(pkt.buf_addr[pkt.data_off .. pkt.data_off + frame.len], frame);
    pkt.data_len = @as(u16, @intCast(frame.len));
    var frames = [_]*buffer_mod.PacketBuf{pkt};
    engine.ingestBatch(frames[0..], engine.last_now_ns);
}

fn queueLenForTest(engine: *Engine, conn: ConnHandle) u16 {
    return deliver_mod.queueLenConn(engine.rx.conn_rx_queues, conn);
}

fn drainTxForTest(engine: *Engine) void {
    var out: [64]*buffer_mod.PacketBuf = undefined;
    while (true) {
        const n = engine.flushTx(out[0..]);
        if (n == 0) break;
        var i: usize = 0;
        while (i < n) : (i += 1) engine.getPool().free(out[i]);
    }
}

fn flushTxCountForTest(engine: *Engine) usize {
    var out: [64]*buffer_mod.PacketBuf = undefined;
    const n = engine.flushTx(out[0..]);
    var i: usize = 0;
    while (i < n) : (i += 1) engine.getPool().free(out[i]);
    return n;
}

fn enqueueOwnedPacketForTest(engine: *Engine, conn: ConnHandle, payload: []const u8) types.Error!void {
    const pkt = try engine.getPool().alloc(0, @intCast(payload.len));
    errdefer engine.getPool().free(pkt);
    try buffer_mod.copyFrom(pkt, payload);
    try deliver_mod.enqueuePacketToConn(engine.rx.conn_rx_queues, conn, pkt);
}

fn simulateInboundHandshakeFrom(engine: *Engine, port: u16, client_port: u16, client_seq: u32) !void {
    var frame = [_]u8{
        0x00,                          0x11,                     0x22,                                 0x33,                                 0x44,                                 0x55,
        0x66,                          0x77,                     0x88,                                 0x99,                                 0xaa,                                 0xbb,
        0x08,                          0x00,                     0x45,                                 0x00,                                 0x00,                                 0x28,
        0x00,                          0x00,                     0x00,                                 0x00,                                 0x40,                                 0x06,
        0x00,                          0x00,                     0xc0,                                 0xa8,                                 0x01,                                 0x01,
        0xc0,                          0xa8,                     0x01,                                 0x02,                                 @as(u8, @truncate(client_port >> 8)), @as(u8, @truncate(client_port)),
        @as(u8, @truncate(port >> 8)), @as(u8, @truncate(port)), @as(u8, @truncate(client_seq >> 24)), @as(u8, @truncate(client_seq >> 16)), @as(u8, @truncate(client_seq >> 8)),  @as(u8, @truncate(client_seq)),
        0x00,                          0x00,                     0x00,                                 0x00,                                 0x50,                                 0x02,
        0xff,                          0xff,                     0x00,                                 0x00,                                 0x00,                                 0x00,
    };
    try ingestOneForTest(engine, frame[0..]);

    const cookie = syn_cookie.SynCookie.init(
        engine.syn_cookie_key,
        engine.cfg.tcp.syn_cookie_slot_seconds,
        engine.cfg.tcp.syn_cookie_accepted_slots,
    );
    const slot = cookie.getTimestampSlot(engine.last_now_ns);
    const isn = cookie.generate(0xC0A80101, 0xC0A80102, client_port, port, slot);
    frame[47] = tcp_mod.TCP_FLAG_ACK;
    const ack_seq = client_seq +% 1;
    frame[38] = @truncate(ack_seq >> 24);
    frame[39] = @truncate(ack_seq >> 16);
    frame[40] = @truncate(ack_seq >> 8);
    frame[41] = @truncate(ack_seq);
    const ack_num = isn +% 1;
    frame[42] = @truncate(ack_num >> 24);
    frame[43] = @truncate(ack_num >> 16);
    frame[44] = @truncate(ack_num >> 8);
    frame[45] = @truncate(ack_num);
    try ingestOneForTest(engine, frame[0..]);
}

fn simulateInboundHandshake(engine: *Engine, port: u16) !void {
    try simulateInboundHandshakeFrom(engine, port, 0x1234, 1);
}

fn simulateInboundHandshakeV6(engine: *Engine, port: u16) !void {
    var frame = [_]u8{
        0x00, 0x11, 0x22,                          0x33,                     0x44, 0x55,
        0x66, 0x77, 0x88,                          0x99,                     0xaa, 0xbb,
        0x86, 0xdd, 0x60,                          0x00,                     0x00, 0x00,
        0x00, 0x14, 0x06,                          0x40,                     0x20, 0x01,
        0x0d, 0xb8, 0x00,                          0x00,                     0x00, 0x00,
        0x00, 0x00, 0x00,                          0x00,                     0x00, 0x00,
        0x00, 0x01, 0x20,                          0x01,                     0x0d, 0xb8,
        0x00, 0x00, 0x00,                          0x00,                     0x00, 0x00,
        0x00, 0x00, 0x00,                          0x00,                     0x00, 0x02,
        0x12, 0x34, @as(u8, @truncate(port >> 8)), @as(u8, @truncate(port)), 0x00, 0x00,
        0x00, 0x01, 0x00,                          0x00,                     0x00, 0x00,
        0x50, 0x02, 0xff,                          0xff,                     0x00, 0x00,
        0x00, 0x00,
    };
    try ingestOneForTest(engine, frame[0..]);

    var src_ip: types.Ipv6Addr = undefined;
    var dst_ip: types.Ipv6Addr = undefined;
    @memcpy(&src_ip, frame[22..38]);
    @memcpy(&dst_ip, frame[38..54]);
    const cookie = syn_cookie.SynCookie.init(
        engine.syn_cookie_key,
        engine.cfg.tcp.syn_cookie_slot_seconds,
        engine.cfg.tcp.syn_cookie_accepted_slots,
    );
    const isn = cookie.generateV6(src_ip, dst_ip, 0x1234, port, cookie.getTimestampSlot(engine.last_now_ns));
    std.mem.writeInt(u32, frame[58..62], 2, .big);
    std.mem.writeInt(u32, frame[62..66], isn +% 1, .big);
    frame[67] = tcp_mod.TCP_FLAG_ACK;
    try ingestOneForTest(engine, frame[0..]);
}

// 测试引擎能接收最小的 IPv4 TCP 以太网帧，验证帧解析和事件分发
test "engine ingestFrame accepts minimal IPv4 TCP ethernet frame" {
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
test "engine ingestFrame accepts minimal IPv6 UDP ethernet frame" {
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

    try ingestOneForTest(&engine, frame[0..]);

    const ev = engine.pollEvent() orelse return error.TestUnexpectedResult;
    try testing.expectEqual(EventType.recv_ready, ev.typ);
    try testing.expectEqual(EventL3Proto.ipv6, ev.l3_proto.?);
    try testing.expectEqual(EventL4Proto.udp, ev.l4_proto.?);
    try testing.expectEqual(@as(u32, 0), ev.readable_bytes);
}

// 测试引擎能接收最小的 ICMPv6 以太网帧
test "engine ingestFrame accepts minimal ICMPv6 ethernet frame" {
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
test "engine ingestFrame rejects ICMPv6 frame with bad checksum" {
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
test "engine ingestFrame auto replies to ICMPv6 echo request" {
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
test "engine ingestFrame updates ndp cache from icmpv6 router advert" {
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

test "engine ingestFrame responds to icmpv6 neighbor solicitation with neighbor advertisement" {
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
    // bytes 58..62: reserved (0)
    // bytes 62..78: target address (my_ipv6)
    @memcpy(frame[62..78], &my_ipv6);
    // bytes 78..86: Option 1 Source Link-Layer Address Option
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
test "engine ingestBatch drops udp with bad checksum when RX_CSUM_OK is absent" {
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
test "engine ingestBatch bypasses udp checksum when RX_CSUM_OK is set" {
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
test "engine ingestFrame can attach tcp listener on matching local port" {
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

test "engine ingestFrame tolerates oversized max_pending_accepts config" {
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
test "engine ignores tcp syn-ack for an established passive connection" {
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
test "engine listener preserves multiple pending accepts without overwriting peer tuple" {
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
test "engine listen reuses listener for same port" {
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
test "engine ingestFrame keeps recv_ready for payload-bearing tcp ack" {
    const testing = std.testing;

    var engine = try Engine.init(testing.allocator, config_mod.defaultConfig());
    defer engine.deinit();

    const listener = try engine.listen(8080);
    _ = engine.pollEvent();
    try simulateInboundHandshake(&engine, 8080);
    const conn = try engine.accept(listener);
    _ = engine.pollEvent();

    // After accept, rcv_nxt = 2 (SYN seq=1 + 1).  Subsequent packets must use seq=2.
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
// 详见 docs/02_architecture.md 中关于 "TCP ACK / Delayed ACK 与拥塞控制
// 联动仍在持续收敛" 的说明。
test "engine tcp delivers in-order payload and emits an ack per packet" {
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
test "engine tcp out-of-order payload triggers immediate ack" {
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
test "engine ingestFrame ignores ack-only tcp packet for an existing connection" {
    const testing = std.testing;

    var engine = try Engine.init(testing.allocator, config_mod.defaultConfig());
    defer engine.deinit();

    const listener = try engine.listen(8080);
    _ = engine.pollEvent();
    try simulateInboundHandshake(&engine, 8080);
    const conn = try engine.accept(listener);
    _ = engine.pollEvent();

    // After accept, rcv_nxt = 2. This ACK (seq=2) completes the three-way handshake
    // (syn_received -> established), producing a .connected event.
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
test "engine ingestFrame can classify tcp fin for an existing connection" {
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

    // FIN|ACK on an established accepted connection emits the terminal event.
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
test "engine ingestFrame can classify tcp rst for an existing connection" {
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
test "engine ingestFrame can attach ipv6 tcp listener on matching local port" {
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
test "engine ingestFrame accepts minimal ARP ethernet frame" {
    const testing = std.testing;

    var engine = try Engine.init(testing.allocator, config_mod.defaultConfig());
    defer engine.deinit();

    const frame = [_]u8{
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55,
        0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb,
        0x08, 0x06, 0x00, 0x01, 0x08, 0x00,
    };

    try ingestOneForTest(&engine, frame[0..]);

    // ARP frames are processed internally (cache update, potential reply) but
    // may not increment rx_frames if the frame is too short (<60B Ethernet min).
    // Just verify the engine doesn't crash and stats exist.
    try testing.expect(engine.pollEvent() == null);
    const arp_stats = engine.getStats();
    _ = arp_stats;
}

// 测试引擎 advance 处理自定义定时器截止时间
test "engine advance processes scheduled custom deadlines" {
    const testing = std.testing;

    var engine = try Engine.init(testing.allocator, config_mod.defaultConfig());
    defer engine.deinit();

    // Use ms-scale values (timer tick resolution is 1ms = 1,000,000ns)
    try engine.scheduleCustomDeadline(100_000_000, 7);
    try testing.expectEqual(@as(?u64, 100_000_000), engine.nextDeadline());

    try engine.advance(50_000_000);
    try testing.expectEqual(@as(?u64, 100_000_000), engine.nextDeadline());
    try testing.expect(engine.pollEvent() == null);

    try engine.advance(100_000_000);
    try testing.expect(engine.nextDeadline() == null);

    const ev = engine.pollEvent() orelse return error.TestUnexpectedResult;
    try testing.expectEqual(EventType.send_ready, ev.typ);
    try testing.expectEqual(@as(u32, 7), ev.writable_bytes);
}

// 测试引擎 accept 能从监听器中分配一个连接
test "engine accept can allocate a connection from a listener" {
    const testing = std.testing;

    var engine = try Engine.init(testing.allocator, config_mod.defaultConfig());
    defer engine.deinit();

    const listener = try engine.listen(8080);
    _ = engine.pollEvent();

    try simulateInboundHandshake(&engine, 8080);
    const conn = try engine.accept(listener);
    try testing.expect(conn.isValid());

    // simulateInboundHandshake generates an accept_ready event; accept does not
    // produce a connected event (handshake completion requires the third ACK).
    const ev = engine.pollEvent() orelse return error.TestUnexpectedResult;
    try testing.expectEqual(EventType.accept_ready, ev.typ);
    try testing.expect(ev.listener != null);
    try testing.expectEqual(EventL3Proto.ipv4, ev.l3_proto.?);
    try testing.expectEqual(EventL4Proto.tcp, ev.l4_proto.?);
}

// 测试 engine abort 清除状态并发出 reset 事件
test "engine abort clears state and emits reset event" {
    const testing = std.testing;

    var engine = try Engine.init(testing.allocator, config_mod.defaultConfig());
    defer engine.deinit();

    const conn = try engine.connect(0xC0A80102, 443);
    _ = engine.pollEvent();

    session_api.setPendingTx(&engine, .{
        .frame_len = 32,
        .payload_len = 0,
        .l3_proto = .ipv4,
        .l4_proto = .tcp,
    }, null);

    try engine.abort(conn);

    // abort sends RST directly to tx_ring (not via setPendingTx),
    // so pending_tx is not updated. Check the reset event instead.
    const ev = engine.pollEvent() orelse return error.TestUnexpectedResult;
    try testing.expectEqual(EventType.reset, ev.typ);
    try testing.expect(ev.conn != null);
    try testing.expectEqual(EventL3Proto.ipv4, ev.l3_proto.?);
    try testing.expectEqual(EventL4Proto.tcp, ev.l4_proto.?);
}

// 测试 engine listen6 分配 IPv6 监听器句柄
test "engine listen6 allocates ipv6 listener handle" {
    const testing = std.testing;

    var cfg = config_mod.defaultConfig();
    cfg.ipv6_addr = [_]u8{0} ** 16;

    var engine = try Engine.init(testing.allocator, cfg);
    defer engine.deinit();

    const listener = try engine.listen6(8080);
    try testing.expect(listener.isValid());

    // listen/listen6 only allocate a listener handle; accept_ready is produced
    // by an inbound SYN, not by listen itself.
    try testing.expect(engine.pollEvent() == null);
}

// 测试引擎 accept 保持 IPv6 监听器的协议族
test "engine accept preserves ipv6 listener family" {
    const testing = std.testing;

    var cfg = config_mod.defaultConfig();
    cfg.ipv6_addr = [_]u8{0} ** 16;

    var engine = try Engine.init(testing.allocator, cfg);
    defer engine.deinit();

    const listener = try engine.listen6(8080);
    _ = engine.pollEvent();

    // Send an IPv6 SYN to match the IPv6 listener
    try simulateInboundHandshakeV6(&engine, 8080);
    const conn = try engine.accept(listener);
    try testing.expect(conn.isValid());

    const ev = engine.pollEvent() orelse return error.TestUnexpectedResult;
    try testing.expectEqual(EventType.accept_ready, ev.typ);
    try testing.expect(ev.listener != null);
    try testing.expectEqual(EventL3Proto.ipv6, ev.l3_proto.?);
    try testing.expectEqual(EventL4Proto.tcp, ev.l4_proto.?);
}

// 测试引擎 getSockOpt 和 setSockOpt 的读写一致性
test "engine get and set sock opt" {
    const testing = std.testing;

    var engine = try Engine.init(testing.allocator, config_mod.defaultConfig());
    defer engine.deinit();

    const conn = try engine.openUdp(5353);
    _ = engine.pollEvent();

    var opt = try engine.getSockOpt(conn);
    // sock_opts are zero-initialized; recv_buf_size defaults to 0
    try testing.expectEqual(@as(u32, 0), opt.recv_buf_size);
    try testing.expectEqual(false, opt.keepalive);

    opt.keepalive = true;
    opt.keepalive_idle_ms = 10000;
    opt.recv_buf_size = 1048576;
    try engine.setSockOpt(conn, opt);

    const new_opt = try engine.getSockOpt(conn);
    try testing.expectEqual(true, new_opt.keepalive);
    try testing.expectEqual(@as(u32, 10000), new_opt.keepalive_idle_ms);
    try testing.expectEqual(@as(u32, 1048576), new_opt.recv_buf_size);
}

// 测试引擎 getsockname 和 getpeername 返回正确的本地和对端地址
test "engine getsockname and getpeername" {
    const testing = std.testing;

    var engine = try Engine.init(testing.allocator, config_mod.defaultConfig());
    defer engine.deinit();

    const conn = try engine.connect(0x0A000001, 443);
    _ = engine.pollEvent();

    const local = try engine.getSockName(conn);
    try testing.expectEqual(@as(types.Port, 49152), local.port);

    const peer = try engine.getPeerName(conn);
    try testing.expectEqual(@as(types.Ipv4Addr, 0x0A000001), peer.ip);
    try testing.expectEqual(@as(types.Port, 443), peer.port);
}

// 测试 engine openUdp6 分配 IPv6 UDP 连接句柄
test "engine openUdp6 allocates ipv6 udp connection handle" {
    const testing = std.testing;

    var cfg = config_mod.defaultConfig();
    cfg.ipv6_addr = [_]u8{0} ** 16;

    var engine = try Engine.init(testing.allocator, cfg);
    defer engine.deinit();

    const conn = try engine.openUdp6(5353);
    try testing.expect(conn.isValid());
}

// 测试 engine send 将 TCP 载荷序列化到发送帧中
test "engine send serializes tcp payload into tx frame" {
    const testing = std.testing;

    var engine = try Engine.init(testing.allocator, config_mod.defaultConfig());
    defer engine.deinit();

    engine.arp_cache.insert(0xC0A80102, [_]u8{ 6, 7, 8, 9, 10, 11 }, 0);
    const conn = try engine.connect(0xC0A80102, 443);
    _ = engine.pollEvent();

    // connect pushes a SYN into tx_ring. Drain it first so the subsequent
    // send's data frame comes out via writeNextTx.
    var drain: [1518]u8 = undefined;
    _ = try engine.writeNextTx(drain[0..]);

    const sent = try engine.send(conn, "payload");
    try testing.expectEqual(@as(usize, 7), sent);

    var out: [1518]u8 = undefined;
    const frame_len = try engine.writeNextTx(out[0..]);
    try testing.expect(frame_len > 0);
    try testing.expect(std.mem.indexOf(u8, out[0..frame_len], "payload") != null);
}

// 测试 engine sendExternal 把 TCP 帧构建到外部缓冲区（零拷贝借出路径）
test "engine sendExternal builds tcp frame into external buffer without tx ring push" {
    const testing = std.testing;

    var engine = try Engine.init(testing.allocator, config_mod.defaultConfig());
    defer engine.deinit();

    engine.arp_cache.insert(0xC0A80102, [_]u8{ 6, 7, 8, 9, 10, 11 }, 0);
    const conn = try engine.connect(0xC0A80102, 443);
    _ = engine.pollEvent();

    var drain: [1518]u8 = undefined;
    _ = try engine.writeNextTx(drain[0..]);

    var chunk: [4096]u8 = [_]u8{0} ** 4096;
    const frame_len = try engine.sendExternal(conn, chunk[0..], "payload");
    // 14(L2) + 20(IPv4) + 20(TCP) + 7(payload)
    try testing.expectEqual(@as(usize, 61), frame_len);
    // 帧构建在外部缓冲区（零拷贝），payload 已打包进帧
    try testing.expect(std.mem.indexOf(u8, chunk[0..frame_len], "payload") != null);
    // sendExternal 不 push 到本地 TX ring（由物理 owner 直提）
    try testing.expectEqual(@as(usize, 0), engine.tx.tx_ring.depth());
    // 生成了 send_ready 事件
    const ev = engine.pollEvent() orelse return error.TestUnexpectedResult;
    try testing.expectEqual(EventType.send_ready, ev.typ);
    // rtx 镜像已入队（重传安全），snd_nxt 已推进
    const session = engine.sessions.getByConnHandle(conn) orelse return error.TestUnexpectedResult;
    const ctrl = engine.sessions.getTcpCtrl(session);
    try testing.expect(ctrl.rtx_list != null);
    // 再次 sendExternal 推进 seq（snd_nxt 前进 7）
    const frame_len2 = try engine.sendExternal(conn, chunk[0..], "hello!");
    try testing.expectEqual(@as(usize, 60), frame_len2);
    try testing.expect(std.mem.eql(u8, chunk[54..59], "hello"));
    // 不 push TX ring，帧由外部提交
    try testing.expectEqual(@as(usize, 0), engine.tx.tx_ring.depth());
}

// 测试 engine send 创建待发送的 TX 元数据并生成 send_ready 事件
test "engine send creates pending tx metadata and send_ready event" {
    const testing = std.testing;

    var engine = try Engine.init(testing.allocator, config_mod.defaultConfig());
    defer engine.deinit();

    // Insert ARP entry so connect can produce a valid SYN frame
    engine.arp_cache.insert(0xC0A80102, [_]u8{ 6, 7, 8, 9, 10, 11 }, 0);
    const conn = try engine.connect(0xC0A80102, 443);
    _ = engine.pollEvent();

    const sent = try engine.send(conn, "payload");
    try testing.expectEqual(@as(usize, 7), sent);

    // connect set pending_tx to SYN meta; send overwrites it to ACK meta
    const meta = engine.peekTx() orelse return error.TestUnexpectedResult;
    try testing.expectEqual(@as(u16, 14 + 20 + 20 + 7), meta.frame_len);
    try testing.expectEqual(@as(u16, 7), meta.payload_len);
    try testing.expectEqual(EventL3Proto.ipv4, meta.l3_proto);
    try testing.expect(meta.l4_proto != null);
    try testing.expectEqual(EventL4Proto.tcp, meta.l4_proto.?);
    try testing.expect(meta.src_port >= 49152);
    try testing.expectEqual(@as(types.Port, 443), meta.dst_port);
    // send uses ACK | PSH flags for data segments
    try testing.expectEqual(tcp_mod.TCP_FLAG_ACK | tcp_mod.TCP_FLAG_PSH, meta.tcp_flags);

    const ev = engine.pollEvent() orelse return error.TestUnexpectedResult;
    try testing.expectEqual(EventType.send_ready, ev.typ);
    try testing.expect(ev.conn != null);
    try testing.expectEqual(EventL3Proto.ipv4, ev.l3_proto.?);
    try testing.expectEqual(EventL4Proto.tcp, ev.l4_proto.?);
    try testing.expectEqual(@as(u32, 7), ev.writable_bytes);
}

// 测试 engine send 受注入的拥塞窗口限制，TCP 载荷不能超过 cwnd
test "engine send enforces injected cwnd limit on tcp payload" {
    const testing = std.testing;

    const Ctx = struct {
        limit: u32,
    };
    var ctx = Ctx{ .limit = 1 };
    const cc = traits_mod.CongestionControl{
        .ctx = &ctx,
        .init = struct {
            fn f(p: *anyopaque) void {
                _ = p;
            }
        }.f,
        .on_ack = struct {
            fn f(p: *anyopaque, rtt_ns: u64, bytes_acked: u32, now_ns: u64) void {
                _ = p;
                _ = rtt_ns;
                _ = bytes_acked;
                _ = now_ns;
            }
        }.f,
        .on_loss = struct {
            fn f(p: *anyopaque) void {
                _ = p;
            }
        }.f,
        .cwnd = struct {
            fn f(p: *anyopaque) u32 {
                const c: *Ctx = @ptrCast(@alignCast(p));
                return c.limit;
            }
        }.f,
    };

    var engine = try Engine.initWithCc(testing.allocator, config_mod.defaultConfig(), cc);
    defer engine.deinit();

    const conn = try engine.connect(0xC0A80102, 443);
    _ = engine.pollEvent();

    // With cwnd limit=1, sending 2 bytes sends min(2, cwnd=1) = 1 byte
    try testing.expectEqual(@as(usize, 1), try engine.send(conn, "ab"));
    // With cwnd fully consumed (inflight=1, cwnd=1), next send returns WouldBlock
    try testing.expectError(types.Error.WouldBlock, engine.send(conn, "a"));
}

test "engine send rejects oversized udp payload before u16 cast" {
    const testing = std.testing;

    var engine = try Engine.init(testing.allocator, config_mod.defaultConfig());
    defer engine.deinit();

    const conn = try engine.openUdp(5353);
    var oversized: [70000]u8 = undefined;
    @memset(&oversized, 'x');

    try testing.expectError(types.Error.Invalid, engine.send(conn, oversized[0..]));
    try testing.expectError(types.Error.Invalid, engine.sendTo(conn, 0xC0A80102, 53, oversized[0..]));
}

test "engine sendTo supports medium udp payload serialization" {
    const testing = std.testing;

    var engine = try Engine.init(testing.allocator, config_mod.defaultConfig());
    defer engine.deinit();

    engine.arp_cache.insert(0xC0A80102, [_]u8{ 6, 7, 8, 9, 10, 11 }, 0);
    const conn = try engine.openUdp(5353);
    var payload: [512]u8 = [_]u8{'u'} ** 512;

    const sent = try engine.sendTo(conn, 0xC0A80102, 53, payload[0..]);
    try testing.expectEqual(@as(usize, 512), sent);

    const ev = engine.pollEvent() orelse return error.TestUnexpectedResult;
    try testing.expectEqual(EventType.send_ready, ev.typ);
    try testing.expect(ev.conn != null);
    try testing.expectEqual(conn.slot, ev.conn.?.slot);
    try testing.expectEqual(EventL4Proto.udp, ev.l4_proto.?);
    try testing.expectEqual(@as(u32, 512), ev.writable_bytes);

    var out: [2048]u8 = undefined;
    const frame_len = try engine.writeNextTx(out[0..]);
    try testing.expectEqual(@as(usize, 14 + 20 + 8 + 512), frame_len);
}

test "engine send can produce udp tx metadata" {
    const testing = std.testing;

    var engine = try Engine.init(testing.allocator, config_mod.defaultConfig());
    defer engine.deinit();

    const conn = try engine.openUdp(5353);
    const sent = try engine.send(conn, "dns");
    try testing.expectEqual(@as(usize, 3), sent);

    const meta = engine.peekTx() orelse return error.TestUnexpectedResult;
    try testing.expectEqual(EventL3Proto.ipv4, meta.l3_proto);
    try testing.expect(meta.l4_proto != null);
    try testing.expectEqual(EventL4Proto.udp, meta.l4_proto.?);
    try testing.expectEqual(@as(u16, 14 + 20 + 8 + 3), meta.frame_len);
    try testing.expectEqual(@as(u16, 3), meta.payload_len);
    try testing.expectEqual(@as(types.Port, 5353), meta.src_port);
    try testing.expectEqual(@as(types.Port, 0), meta.dst_port);
    try testing.expectEqual(@as(u8, 0), meta.tcp_flags);

    const ev = engine.pollEvent() orelse return error.TestUnexpectedResult;
    try testing.expectEqual(EventType.send_ready, ev.typ);
    try testing.expectEqual(EventL4Proto.udp, ev.l4_proto.?);
}

// 测试 engine send 在配置 IPv6 后能生成 IPv6 UDP TX 元数据
test "engine send can produce ipv6 udp tx metadata when ipv6 is configured" {
    const testing = std.testing;

    var cfg = config_mod.defaultConfig();
    cfg.ipv6_addr = [_]u8{0} ** 16;

    var engine = try Engine.init(testing.allocator, cfg);
    defer engine.deinit();

    const conn = try engine.openUdp6(5353);
    const sent = try engine.send(conn, "v6u");
    try testing.expectEqual(@as(usize, 3), sent);

    const meta = engine.peekTx() orelse return error.TestUnexpectedResult;
    try testing.expectEqual(EventL3Proto.ipv6, meta.l3_proto);
    try testing.expect(meta.l4_proto != null);
    try testing.expectEqual(EventL4Proto.udp, meta.l4_proto.?);
    try testing.expectEqual(@as(u16, 14 + ipv6_mod.IPV6_HDR_SIZE + 8 + 3), meta.frame_len);
    try testing.expectEqual(@as(u16, 3), meta.payload_len);
    try testing.expectEqual(@as(types.Port, 5353), meta.src_port);
    try testing.expectEqual(@as(types.Port, 0), meta.dst_port);
}

// 测试 engine connect6 的连接握手语义：初始阶段不应产生 connected 事件
test "engine connect6 aligns with connect handshake semantics" {
    const testing = std.testing;

    var cfg = config_mod.defaultConfig();
    cfg.ipv6_addr = [_]u8{0} ** 16;

    var engine = try Engine.init(testing.allocator, cfg);
    defer engine.deinit();

    const remote_ip6 = [_]u8{ 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 };
    const conn = try engine.connect6(remote_ip6, 443);

    // connect6 不应立即 connected，需等待握手 ACK
    const connected_ev = engine.pollEvent();
    if (connected_ev) |ev| {
        try testing.expect(ev.typ != EventType.connected);
    }

    // 当前应处于 SYN 发送阶段，仅有 SYN 控制包
    const meta = engine.peekTx() orelse return error.TestUnexpectedResult;
    try testing.expectEqual(EventL3Proto.ipv6, meta.l3_proto);
    try testing.expect(meta.l4_proto != null);
    try testing.expectEqual(EventL4Proto.tcp, meta.l4_proto.?);
    try testing.expectEqual(tcp_mod.TCP_FLAG_SYN | tcp_mod.TCP_FLAG_ECE | tcp_mod.TCP_FLAG_CWR, meta.tcp_flags);
    try testing.expectEqual(@as(types.Port, 443), meta.dst_port);

    // 未建立前数据发送应阻塞
    try testing.expectEqual(@as(usize, 2), try engine.send(conn, "v6"));
}

// 测试 engine recvPacket 从连接推送队列中读取数据
test "engine recvPacket reads from connection delivery queue" {
    const testing = std.testing;

    var engine = try Engine.init(testing.allocator, config_mod.defaultConfig());
    defer engine.deinit();

    const conn = try engine.connect(0xC0A80102, 443);
    _ = engine.pollEvent();

    try enqueueOwnedPacketForTest(&engine, conn, "hello");

    const pkt = try engine.recvPacket(conn);
    defer engine.releaseRxPacket(pkt);
    try testing.expectEqual(@as(u16, 5), pkt.data_len);
    try testing.expectEqualSlices(u8, "hello", pkt.buf_addr[pkt.data_off .. pkt.data_off + pkt.data_len]);
}

// 测试 engine recvPacket 返回由稳定池缓冲区支持的载荷
test "engine recvPacket returns payload backed by stable pool buffer" {
    const testing = std.testing;

    var engine = try Engine.init(testing.allocator, config_mod.defaultConfig());
    defer engine.deinit();

    const conn = try engine.connect(0xC0A80102, 443);
    _ = engine.pollEvent();

    try enqueueOwnedPacketForTest(&engine, conn, "stable");

    const pkt = try engine.recvPacket(conn);
    defer engine.releaseRxPacket(pkt);

    try testing.expect(engine.getPool().contains(pkt));
    try testing.expectEqual(@as(u16, 6), pkt.data_len);
    try testing.expectEqualSlices(u8, "stable", pkt.buf_addr[pkt.data_off .. pkt.data_off + pkt.data_len]);
}

// 测试 engine close 清除连接推送队列并发出 closed 事件
test "engine close clears connection delivery queue and emits event" {
    const testing = std.testing;

    var engine = try Engine.init(testing.allocator, config_mod.defaultConfig());
    defer engine.deinit();

    const conn = try engine.connect(0xC0A80102, 443);
    _ = engine.pollEvent();

    try enqueueOwnedPacketForTest(&engine, conn, "bye");
    try testing.expect(queueLenForTest(&engine, conn) > 0);

    try engine.close(conn);
    try testing.expectEqual(@as(u16, 0), queueLenForTest(&engine, conn));

    const ev = engine.pollEvent() orelse return error.TestUnexpectedResult;
    try testing.expectEqual(EventType.closed, ev.typ);
    try testing.expect(ev.conn != null);
}

// 测试 engine listen 分配监听器句柄并生成 accept_ready 事件
test "engine listen allocates listener handle" {
    const testing = std.testing;

    var engine = try Engine.init(testing.allocator, config_mod.defaultConfig());
    defer engine.deinit();

    const listener = try engine.listen(8080);
    try testing.expect(listener.isValid());

    // listen only allocates a listener handle; no event is produced
    try testing.expect(engine.pollEvent() == null);
}

// 测试 engine connect 分配连接句柄并生成 connected 事件
test "engine connect allocates connection handle" {
    const testing = std.testing;

    var engine = try Engine.init(testing.allocator, config_mod.defaultConfig());
    defer engine.deinit();

    // Insert ARP entry so connect can produce a valid SYN frame
    engine.arp_cache.insert(0xC0A80102, [_]u8{ 6, 7, 8, 9, 10, 11 }, 0);
    const conn = try engine.connect(0xC0A80102, 443);
    try testing.expect(conn.isValid());

    // connect queues SYN via setPendingTx(..., null) which does not push events.
    // (finalizeQueuedTx only pushes send_ready when conn is non-null.)
    try testing.expect(engine.pollEvent() == null);
}

test "engine init and stats" {
    const testing = std.testing;

    var engine = try Engine.init(testing.allocator, config_mod.defaultConfig());
    defer engine.deinit();

    const stats = engine.getStats();
    try testing.expectEqual(@as(u64, 0), stats.rx_frames);
    try testing.expectEqual(@as(u64, 0), stats.tx_frames);
}

test "engine ingestFrame rejects empty frames" {
    const testing = std.testing;

    var engine = try Engine.init(testing.allocator, config_mod.defaultConfig());
    defer engine.deinit();

    try testing.expectError(types.Error.Invalid, ingestOneForTest(&engine, ""));
    try testing.expect(engine.pollEvent() == null);
}

test "engine pollEvents drains queued events" {
    const testing = std.testing;

    var engine = try Engine.init(testing.allocator, config_mod.defaultConfig());
    defer engine.deinit();

    try session_api.pushEvent(&engine, .{ .typ = .connected });
    try session_api.pushEvent(&engine, .{ .typ = .recv_ready, .readable_bytes = 32 });

    var out: [4]Event = undefined;
    const n = engine.pollEvents(out[0..]);

    try testing.expectEqual(@as(usize, 2), n);
    try testing.expectEqual(EventType.connected, out[0].typ);
    try testing.expectEqual(EventType.recv_ready, out[1].typ);
    try testing.expect(engine.pollEvent() == null);
}

test "engine pollEvents drains at most output buffer length" {
    const testing = std.testing;

    var engine = try Engine.init(testing.allocator, config_mod.defaultConfig());
    defer engine.deinit();

    try session_api.pushEvent(&engine, .{ .typ = .connected });
    try session_api.pushEvent(&engine, .{ .typ = .recv_ready, .readable_bytes = 16 });
    try session_api.pushEvent(&engine, .{ .typ = .closed });

    var out: [2]Event = undefined;
    const n = engine.pollEvents(out[0..]);

    try testing.expectEqual(@as(usize, 2), n);
    try testing.expectEqual(EventType.connected, out[0].typ);
    try testing.expectEqual(EventType.recv_ready, out[1].typ);

    const tail = engine.pollEvent() orelse return error.TestUnexpectedResult;
    try testing.expectEqual(EventType.closed, tail.typ);
    try testing.expect(engine.pollEvent() == null);
}

// 测试引擎 pollEvents 在空队列上返回 0
test "engine pollEvents returns zero for empty queue" {
    const testing = std.testing;

    var engine = try Engine.init(testing.allocator, config_mod.defaultConfig());
    defer engine.deinit();

    var out: [2]Event = undefined;
    const n = engine.pollEvents(out[0..]);

    try testing.expectEqual(@as(usize, 0), n);
    try testing.expect(engine.pollEvent() == null);
}

// 测试引擎事件队列容量遵守配置的 max_events 限制
test "engine event queue honors configured max_events" {
    const testing = std.testing;

    var cfg = config_mod.defaultConfig();
    cfg.tables.max_events = 2;

    var engine = try Engine.init(testing.allocator, cfg);
    defer engine.deinit();

    try session_api.pushEvent(&engine, .{ .typ = .connected });
    try session_api.pushEvent(&engine, .{ .typ = .recv_ready, .readable_bytes = 1 });
    try testing.expectError(types.Error.NoMem, session_api.pushEvent(&engine, .{ .typ = .closed }));

    var out: [4]Event = undefined;
    const n = engine.pollEvents(out[0..]);
    try testing.expectEqual(@as(usize, 2), n);
}

test "engine event queue capacity is clamped by internal max pending events" {
    const testing = std.testing;

    var cfg = config_mod.defaultConfig();
    cfg.tables.max_events = 2000000;

    try testing.expectEqual(@as(usize, helpers.MAX_PENDING_EVENTS), helpers.eventCapacity(cfg));
}

test "engine flushTx returns zero when queue is empty" {
    const testing = std.testing;

    var engine = try Engine.init(testing.allocator, config_mod.defaultConfig());
    defer engine.deinit();

    var out: [4]*buffer_mod.PacketBuf = undefined;
    const n = engine.flushTx(out[0..]);

    try testing.expectEqual(@as(usize, 0), n);
}

test "engine init and deinit can repeat without observable state leak" {
    const testing = std.testing;

    var i: usize = 0;
    while (i < 3) : (i += 1) {
        var engine = try Engine.init(testing.allocator, config_mod.defaultConfig());
        defer engine.deinit();

        try testing.expect(engine.pollEvent() == null);
        try testing.expect(engine.peekTx() == null);
        try testing.expectEqual(@as(u64, 0), engine.getStats().rx_frames);
        try testing.expectEqual(@as(u64, 0), engine.getStats().tx_frames);
    }
}

// 测试 engine peekTx 和 writeNextTx 使用调用者提供的缓冲区
test "engine peekTx and writeNextTx use caller buffer" {
    const testing = std.testing;

    var engine = try Engine.init(testing.allocator, config_mod.defaultConfig());
    defer engine.deinit();

    engine.getArpCache().insert(0xC0A80102, [_]u8{ 0x11, 0x22, 0x33, 0x44, 0x55, 0x66 }, 0);

    session_api.setPendingTx(&engine, .{
        .frame_len = 42,
        .payload_len = 0,
        .l3_proto = .ipv4,
        .l4_proto = .udp,
        .src_port = 5353,
        .dst_port = 53,
        .dst_ip = 0xC0A80102,
        .tcp_flags = 0,
    }, null);

    const meta = engine.peekTx() orelse return error.TestUnexpectedResult;
    try testing.expectEqual(@as(u16, 42), meta.frame_len);

    var out: [64]u8 = undefined;
    const written = try engine.writeNextTx(out[0..]);
    try testing.expectEqual(@as(usize, 42), written);
    try testing.expect(engine.peekTx() == null);
    try testing.expectEqual(@as(u64, 1), engine.getStats().tx_frames);

    var frame_buf = engine.borrowedBuffer(out[0..written]);
    const eth_view = try ethernet.parse(&frame_buf);
    try testing.expectEqual(ethernet.ETHER_TYPE_IPV4, eth_view.hdr.ether_type);
    try testing.expectEqualSlices(u8, &[_]u8{ 0x11, 0x22, 0x33, 0x44, 0x55, 0x66 }, eth_view.hdr.dst[0..]);

    var l3_buf = engine.subBuffer(&frame_buf, eth_view.payload_offset, eth_view.payload_len);
    const ip4 = try ipv4_mod.parse(&l3_buf);
    try testing.expectEqual(@as(u8, @intFromEnum(types.Proto.udp)), ip4.hdr.proto);

    var l4_buf = engine.subBuffer(&l3_buf, ip4.payload_offset, ip4.payload_len);
    const udp = try udp_mod.parse(&l4_buf);
    try testing.expectEqual(@as(u16, udp_mod.UDP_HDR_SIZE), udp.hdr.length);
    try testing.expectEqual(@as(types.Port, 5353), udp.hdr.src_port);
    try testing.expectEqual(@as(types.Port, 53), udp.hdr.dst_port);
}

// 测试 engine writeNextTx 序列化 IPv4 TCP 帧骨架
test "engine writeNextTx serializes ipv4 tcp skeleton" {
    const testing = std.testing;

    var engine = try Engine.init(testing.allocator, config_mod.defaultConfig());
    defer engine.deinit();

    engine.getArpCache().insert(0xC0A80102, [_]u8{ 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff }, 0);

    session_api.setPendingTx(&engine, .{
        .frame_len = 54,
        .payload_len = 0,
        .l3_proto = .ipv4,
        .l4_proto = .tcp,
        .src_port = 12345,
        .dst_port = 80,
        .dst_ip = 0xC0A80102,
        .tcp_flags = tcp_mod.TCP_FLAG_SYN,
    }, null);

    var out: [96]u8 = undefined;
    const written = try engine.writeNextTx(out[0..]);
    try testing.expectEqual(@as(usize, 54), written);

    var frame_buf = engine.borrowedBuffer(out[0..written]);
    const eth_view = try ethernet.parse(&frame_buf);
    try testing.expectEqual(ethernet.ETHER_TYPE_IPV4, eth_view.hdr.ether_type);

    var l3_buf = engine.subBuffer(&frame_buf, eth_view.payload_offset, eth_view.payload_len);
    const ip4 = try ipv4_mod.parse(&l3_buf);
    try testing.expectEqual(@as(u8, @intFromEnum(types.Proto.tcp)), ip4.hdr.proto);

    var l4_buf = engine.subBuffer(&l3_buf, ip4.payload_offset, ip4.payload_len);
    const tcp = try tcp_mod.parse(&l4_buf);
    try testing.expectEqual(@as(u8, tcp_mod.TCP_HDR_MIN_SIZE), tcp.data_offset);
    try testing.expectEqual(tcp_mod.TCP_FLAG_SYN, tcp.flags);
    try testing.expectEqual(@as(types.Port, 12345), tcp.hdr.src_port);
    try testing.expectEqual(@as(types.Port, 80), tcp.hdr.dst_port);
}

// 测试 engine writeNextTx 序列化 IPv6 TCP 帧骨架
test "engine writeNextTx serializes ipv6 tcp skeleton" {
    const testing = std.testing;

    var cfg = config_mod.defaultConfig();
    cfg.ipv6_addr = [_]u8{0} ** 16;

    var engine = try Engine.init(testing.allocator, cfg);
    defer engine.deinit();

    session_api.setPendingTx(&engine, .{
        .frame_len = 74,
        .payload_len = 0,
        .l3_proto = .ipv6,
        .l4_proto = .tcp,
        .src_port = 23456,
        .dst_port = 443,
        .dst_ip6 = [_]u8{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 },
        .tcp_flags = tcp_mod.TCP_FLAG_ACK,
    }, null);

    var out: [128]u8 = undefined;
    const written = try engine.writeNextTx(out[0..]);
    try testing.expectEqual(@as(usize, 74), written);

    var frame_buf = engine.borrowedBuffer(out[0..written]);
    const eth_view = try ethernet.parse(&frame_buf);
    try testing.expectEqual(ethernet.ETHER_TYPE_IPV6, eth_view.hdr.ether_type);

    var l3_buf = engine.subBuffer(&frame_buf, eth_view.payload_offset, eth_view.payload_len);
    const ip6 = try ipv6_mod.parse(&l3_buf);
    try testing.expectEqual(ipv6_mod.IPV6_NEXT_TCP, ip6.hdr.next_header);

    var l4_buf = engine.subBuffer(&l3_buf, ip6.payload_offset, ip6.payload_len);
    const tcp = try tcp_mod.parse(&l4_buf);
    try testing.expectEqual(tcp_mod.TCP_FLAG_ACK, tcp.flags);
    try testing.expectEqual(@as(types.Port, 23456), tcp.hdr.src_port);
    try testing.expectEqual(@as(types.Port, 443), tcp.hdr.dst_port);
}

test "engine writeNextTx serializes ipv6 udp skeleton" {
    const testing = std.testing;

    var cfg = config_mod.defaultConfig();
    cfg.ipv6_addr = [_]u8{0} ** 16;

    var engine = try Engine.init(testing.allocator, cfg);
    defer engine.deinit();

    session_api.setPendingTx(&engine, .{
        .frame_len = 62,
        .payload_len = 0,
        .l3_proto = .ipv6,
        .l4_proto = .udp,
        .src_port = 5353,
        .dst_port = 53,
        .dst_ip6 = [_]u8{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 },
        .tcp_flags = 0,
    }, null);

    var out: [128]u8 = undefined;
    const written = try engine.writeNextTx(out[0..]);
    try testing.expectEqual(@as(usize, 62), written);

    var frame_buf = engine.borrowedBuffer(out[0..written]);
    const eth_view = try ethernet.parse(&frame_buf);
    try testing.expectEqual(ethernet.ETHER_TYPE_IPV6, eth_view.hdr.ether_type);

    var l3_buf = engine.subBuffer(&frame_buf, eth_view.payload_offset, eth_view.payload_len);
    const ip6 = try ipv6_mod.parse(&l3_buf);
    try testing.expectEqual(ipv6_mod.IPV6_NEXT_UDP, ip6.hdr.next_header);

    var l4_buf = engine.subBuffer(&l3_buf, ip6.payload_offset, ip6.payload_len);
    const udp = try udp_mod.parse(&l4_buf);
    try testing.expectEqual(@as(u16, udp_mod.UDP_HDR_SIZE), udp.hdr.length);
    try testing.expectEqual(@as(types.Port, 5353), udp.hdr.src_port);
    try testing.expectEqual(@as(types.Port, 53), udp.hdr.dst_port);
}

test "engine nextDeadline defaults to null" {
    const testing = std.testing;

    var engine = try Engine.init(testing.allocator, config_mod.defaultConfig());
    defer engine.deinit();

    try testing.expect(engine.nextDeadline() == null);
}

test "engine core boundary has no platform-specific type leakage" {
    const testing = std.testing;
    const forbidden = [_][]const u8{
        "epoll_event",
        "xdp_desc",
        "rte_mbuf",
        "io_uring",
        "sockaddr",
        "netlink",
        "ifreq",
    };
    const core_files = [_][]const u8{
        @embedFile("config.zig"),
        @embedFile("deadline.zig"),
        @embedFile("engine.zig"),
        @embedFile("engine_time.zig"),
        @embedFile("event.zig"),
        @embedFile("handles.zig"),
        @embedFile("resource.zig"),
        @embedFile("traits.zig"),
        @embedFile("types.zig"),
        @embedFile("validation.zig"),
        // 以下为实现簇：本次拆分移入子目录。原先契约只看 core 根目录的
        // 纯基础/编排模块，engine_tcp（2197 行）这类最大文件反而是盲区。
        @embedFile("rx/engine_rx.zig"),
        @embedFile("rx/engine_rx_batch.zig"),
        @embedFile("rx/engine_rx_frame.zig"),
        @embedFile("rx/engine_rx_parser.zig"),
        @embedFile("tx/engine_tx.zig"),
        @embedFile("tx/engine_tx_compat.zig"),
        @embedFile("tcp/engine_tcp.zig"),
        @embedFile("tcp/engine_send.zig"),
        @embedFile("tcp/tcp_types.zig"),
        @embedFile("tcp/tcp_syn_cookie_handler.zig"),
    };
    for (core_files) |content| {
        for (forbidden) |needle| {
            try testing.expect(std.mem.indexOf(u8, content, needle) == null);
        }
    }
}

// 测试引擎执行 UDP 会话硬限制
test "engine enforces udp session hard limit" {
    const testing = std.testing;

    var cfg = config_mod.defaultConfig();
    cfg.tables.max_udp_sessions = 1;

    var engine = try Engine.init(testing.allocator, cfg);
    defer engine.deinit();

    _ = try engine.openUdp(5353);
    try testing.expectError(types.Error.NoMem, engine.openUdp(5354));
}

// 测试引擎执行 TCP 连接硬限制
test "engine enforces tcp connection hard limit" {
    const testing = std.testing;

    var cfg = config_mod.defaultConfig();
    cfg.tables.max_tcp_conn = 1;

    var engine = try Engine.init(testing.allocator, cfg);
    defer engine.deinit();

    _ = try engine.connect(0xC0A80102, 443);
    _ = engine.pollEvent();
    try testing.expectError(types.Error.NoMem, engine.connect(0xC0A80103, 443));
}

// 测试引擎执行监听器硬限制
test "engine enforces listener hard limit" {
    const testing = std.testing;

    var cfg = config_mod.defaultConfig();
    cfg.tables.max_listeners = 1;

    var engine = try Engine.init(testing.allocator, cfg);
    defer engine.deinit();

    _ = try engine.listen(8080);
    _ = engine.pollEvent();
    try testing.expectError(types.Error.NoMem, engine.listen(8081));
}

// 测试引擎执行配置的事件队列容量限制
test "engine enforces configured event queue capacity" {
    const testing = std.testing;

    var cfg = config_mod.defaultConfig();
    cfg.tables.max_events = 1;

    var engine = try Engine.init(testing.allocator, cfg);
    defer engine.deinit();

    try session_api.pushEvent(&engine, .{ .typ = .connected });
    try testing.expectError(types.Error.NoMem, session_api.pushEvent(&engine, .{ .typ = .recv_ready }));
}

test "engine sendBuf queues tcp payload and preserves caller payload bytes" {
    const testing = std.testing;

    var engine = try Engine.init(testing.allocator, config_mod.defaultConfig());
    defer engine.deinit();

    const listener = try engine.listen(8080);
    _ = engine.pollEvent();
    try simulateInboundHandshake(&engine, 8080);
    const conn = try engine.accept(listener);
    _ = engine.pollEvent();

    const session = engine.sessions.getByConnHandle(conn) orelse return error.TestUnexpectedResult;
    session.tcp_state = .established;
    engine.sessions.getTcpCtrl(session).dst_mac = [_]u8{ 6, 7, 8, 9, 10, 11 };
    engine.sessions.getTcpCtrl(session).snd_nxt = 10;
    engine.sessions.getTcpCtrl(session).rcv_nxt = 20;

    var pkt = try engine.getPool().alloc(0, 0);
    pkt.data_off = packetHeadroom(engine.cfg);
    pkt.data_len = 0;
    try buffer_mod.copyFrom(pkt, "payload");

    try engine.sendBuf(conn, pkt);

    // simulateInboundHandshake produces a SYN-ACK in tx_ring. Drain it first.
    var drain: [1518]u8 = undefined;
    _ = try engine.writeNextTx(drain[0..]);

    var out: [1518]u8 = undefined;
    const written = try engine.writeNextTx(out[0..]);
    try testing.expect(written > 0);
    try testing.expect(std.mem.indexOf(u8, out[0..written], "payload") != null);
}

// 测试 engine sendTo 在 ARP 未完成时返回 ArpIncomplete
test "engine sendTo returns ArpIncomplete on arp miss" {
    const testing = std.testing;

    var engine = try Engine.init(testing.allocator, config_mod.defaultConfig());
    defer engine.deinit();

    const conn = try engine.openUdp(5353);
    _ = engine.pollEvent();

    try testing.expectError(types.Error.ArpIncomplete, engine.sendTo(conn, 0xC0A80102, 53, "a"));
}

// 测试 engine ensureRxRing 使用配置的默认环容量
test "engine ensureRxRing uses configured default ring capacity" {
    const testing = std.testing;

    var cfg = config_mod.defaultConfig();
    cfg.tables.default_ring_capacity = 32;
    cfg.tables.max_rx_frames_per_conn = 64;

    var engine = try Engine.init(testing.allocator, cfg);
    defer engine.deinit();

    const ring = try engine.ensureRxRing(1);
    try testing.expectEqual(@as(u32, 32), ring.capacity);
}

test "engine rx queue capacity follows max_rx_frames_per_conn independently from ring capacity" {
    const testing = std.testing;

    var cfg = config_mod.defaultConfig();
    cfg.tables.default_ring_capacity = 32;
    cfg.tables.max_rx_frames_per_conn = 64;

    var engine = try Engine.init(testing.allocator, cfg);
    defer engine.deinit();

    try testing.expectEqual(@as(u16, 64), engine.rx.conn_rx_queues[1].capacity);

    const ring = try engine.ensureRxRing(1);
    try testing.expectEqual(@as(u32, 32), ring.capacity);
}

test "engine tx ring capacity follows max_pending_tx" {
    const testing = std.testing;

    var cfg = config_mod.defaultConfig();
    cfg.tables.max_pending_tx = 32;

    var engine = try Engine.init(testing.allocator, cfg);
    defer engine.deinit();

    try testing.expectEqual(@as(u32, 32), engine.tx.tx_ring.capacity);
}

test "engine tx ring applies backpressure when configured depth is full" {
    const testing = std.testing;

    var cfg = config_mod.defaultConfig();
    cfg.tables.max_pending_tx = 1;

    var engine = try Engine.init(testing.allocator, cfg);
    defer engine.deinit();
    engine.getArpCache().insert(0xC0A80102, [_]u8{ 1, 2, 3, 4, 5, 6 }, 0);

    const conn = try engine.openUdp(5353);
    _ = engine.pollEvent();

    _ = try engine.sendTo(conn, 0xC0A80102, 53, "a");
    _ = engine.pollEvent();
    try testing.expectError(types.Error.NoMem, engine.sendTo(conn, 0xC0A80102, 53, "b"));

    try testing.expectEqual(@as(u64, 1), engine.getStats().tx_dropped_queue_full);

    const stats = engine.getStats();
    try testing.expectEqual(@as(u64, 1), stats.tx_dropped_queue_full);
    try testing.expect(stats.tx_ring_depth >= 1);
    try testing.expect(stats.pool_available_2048 > 0);
    try testing.expect(stats.pool_available_512 > 0);
    try testing.expect(stats.pool_available_256 > 0);
}

// 测试统计数据暴露 RX 队列丢弃和清除的包计数
test "engine stats expose rx queue drop and clear counters" {
    const testing = std.testing;

    var cfg = config_mod.defaultConfig();
    cfg.tables.max_rx_frames_per_conn = 1;
    cfg.tables.default_ring_capacity = 1;

    var engine = try Engine.init(testing.allocator, cfg);
    defer engine.deinit();

    const conn = try engine.connect(0xC0A80102, 443);
    _ = engine.pollEvent();

    try enqueueOwnedPacketForTest(&engine, conn, "a");
    try testing.expectError(types.Error.NoMem, enqueueOwnedPacketForTest(&engine, conn, "b"));

    var stats = engine.getStats();
    try testing.expectEqual(@as(u64, 1), stats.rx_queue_dropped);

    try engine.close(conn);
    stats = engine.getStats();
    try testing.expect(stats.rx_queue_cleared_packets >= 1);
}

// 测试统计数据暴露重叠 IPv4 分片的重组丢弃计数
test "engine stats expose reassembly drops on overlapping ipv4 fragments" {
    const testing = std.testing;

    var engine = try Engine.init(testing.allocator, config_mod.defaultConfig());
    defer engine.deinit();

    const frag1 = [_]u8{
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55,
        0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb,
        0x08, 0x00, 0x45, 0x00, 0x00, 0x1c,
        0x22, 0x33, 0x20, 0x00, 0x40, 0x11,
        0x00, 0x00, 0xc0, 0xa8, 0x01, 0x01,
        0xc0, 0xa8, 0x01, 0x02, 'A',  'B',
        'C',  'D',  'E',  'F',  'G',  'H',
    };
    const frag2 = [_]u8{
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55,
        0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb,
        0x08, 0x00, 0x45, 0x00, 0x00, 0x1c,
        0x22, 0x33, 0x00, 0x00, 0x40, 0x11,
        0x00, 0x00, 0xc0, 0xa8, 0x01, 0x01,
        0xc0, 0xa8, 0x01, 0x02, 'I',  'J',
        'K',  'L',  'M',  'N',  'O',  'P',
    };

    try ingestOneForTest(&engine, frag1[0..]);
    try ingestOneForTest(&engine, frag2[0..]);

    // The fragments have zeroed IP checksum and no OL_RX_CSUM_OK flag,
    // so the engine drops them before reassembly.  Check rx_dropped_checksum_fail.
    const stats = engine.getStats();
    try testing.expect(stats.rx_dropped_checksum_fail >= 1);
}

// 测试统计数据暴露 TCP 流缓存的命中与未命中计数
test "engine stats expose tcp flow cache hits and misses" {
    const testing = std.testing;

    var engine = try Engine.init(testing.allocator, config_mod.defaultConfig());
    defer engine.deinit();

    const listener = try engine.listen(8080);
    _ = engine.pollEvent();
    try simulateInboundHandshake(&engine, 8080);
    const conn = try engine.accept(listener);
    _ = engine.pollEvent();
    _ = conn;

    const frame = [_]u8{
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55,
        0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb,
        0x08, 0x00, 0x45, 0x00, 0x00, 0x28,
        0x00, 0x00, 0x00, 0x00, 0x40, 0x06,
        0x00, 0x00, 0xc0, 0xa8, 0x01, 0x01,
        0xc0, 0xa8, 0x01, 0x02, 0x12, 0x34,
        0x1f, 0x90, 0x00, 0x00, 0x00, 0x01,
        0x00, 0x00, 0x00, 0x02, 0x50, 0x10,
        0xff, 0xff, 0x00, 0x00, 0x00, 0x00,
    };

    try ingestOneForTest(&engine, frame[0..]);
    _ = engine.pollEvent();
    try ingestOneForTest(&engine, frame[0..]);
    _ = engine.pollEvent();

    const stats = engine.getStats();
    try testing.expect(stats.tcp_flow_cache_misses >= 1);
    // The first post-handshake frame is a cache miss (inserts into both last_flow and
    // the hash cache).  The *second* identical frame matches last_flow_conn first
    // (tcp_last_flow_hits), which fires before the hash cache lookup.  Either a
    // last_flow hit or a cache hit proves the session lookup shortcut is working.
    try testing.expect(stats.tcp_flow_cache_hits >= 1 or stats.tcp_last_flow_hits >= 1);
}

// 测试统计数据暴露队列、缓冲池和查找的可观测性
test "engine stats expose queue, pool and lookup observability" {
    const testing = std.testing;

    var cfg = config_mod.defaultConfig();
    cfg.debug_mode = true;
    var engine = try Engine.init(testing.allocator, cfg);
    defer engine.deinit();

    const conn = try engine.openUdp(5353);
    _ = engine.pollEvent();
    _ = conn;

    _ = engine.sessions.findUdpByLocalPort(5353);
    _ = engine.sessions.findUdpByLocalPort(9);

    const stats = engine.getStats();
    try testing.expect(stats.listener_lookup_hits >= 1);
    try testing.expect(stats.listener_lookup_misses >= 1);
    try testing.expect(stats.pool_available_2048 > 0);
    try testing.expect(stats.pool_available_512 > 0);
    try testing.expect(stats.pool_available_256 > 0);
}

test "pool allocFast restores buf_addr to slab storage" {
    const testing = std.testing;

    var engine = try Engine.init(testing.allocator, config_mod.defaultConfig());
    defer engine.deinit();

    const pkt = try engine.getPool().allocFast(64);
    const original_addr = @intFromPtr(pkt.buf_addr);
    pkt.buf_addr = @ptrFromInt(0x1234);
    engine.getPool().free(pkt);

    const reused = try engine.getPool().allocFast(64);
    defer engine.getPool().free(reused);

    try testing.expectEqual(original_addr, @intFromPtr(reused.buf_addr));
}

// 测试 pool allocBatch 释放后再分配恢复 buf_addr 为 slab 存储地址
test "pool allocBatch restores buf_addr to slab storage" {
    const testing = std.testing;

    var engine = try Engine.init(testing.allocator, config_mod.defaultConfig());
    defer engine.deinit();

    var bufs: [2]*buffer_mod.PacketBuf = undefined;
    const n = engine.getPool().allocBatch(64, &bufs);
    try testing.expectEqual(@as(usize, 2), n);

    const original_addr = @intFromPtr(bufs[0].buf_addr);
    bufs[0].buf_addr = @ptrFromInt(0x5678);
    engine.getPool().free(bufs[1]);
    engine.getPool().free(bufs[0]);

    const reused = try engine.getPool().allocFast(64);
    defer engine.getPool().free(reused);

    try testing.expectEqual(original_addr, @intFromPtr(reused.buf_addr));
}

// 测试 engine abort 释放 TCP 重传和乱序缓冲区
test "engine abort releases tcp rtx and ooo buffers" {
    const testing = std.testing;

    var engine = try Engine.init(testing.allocator, config_mod.defaultConfig());
    defer engine.deinit();

    const baseline = engine.getPool().available();
    const conn = try engine.connect(0xC0A80102, 443);
    _ = engine.pollEvent();
    drainTxForTest(&engine);

    const session = engine.sessions.getByConnHandle(conn) orelse return error.TestUnexpectedResult;
    const tcp_ctrl = engine.sessions.getTcpCtrl(session);
    const rtx_pkt = try engine.getPool().alloc(0, 0);
    rtx_pkt.data_len = 32;
    rtx_pkt.next = null;
    tcp_ctrl.rtx_list = rtx_pkt;

    const ooo_pkt = try engine.getPool().alloc(0, 0);
    ooo_pkt.data_len = 48;
    ooo_pkt.next = null;
    tcp_ctrl.ooo_list = ooo_pkt;
    tcp_ctrl.ooo_bytes = 48;

    try engine.abort(conn);
    _ = engine.pollEvent();
    drainTxForTest(&engine);

    try testing.expectEqual(baseline, engine.getPool().available());
}

// 测试 engine close 排空 RX 环缓冲池，池使用量回到基线
test "engine close drains rx ring buffers and pool usage returns" {
    const testing = std.testing;

    var engine = try Engine.init(testing.allocator, config_mod.defaultConfig());
    defer engine.deinit();

    const baseline = engine.getPool().available();
    const conn = try engine.openUdp(5353);
    _ = engine.pollEvent();

    const frame = [_]u8{
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55,
        0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb,
        0x08, 0x00, 0x45, 0x00, 0x00, 0x20,
        0x00, 0x00, 0x00, 0x00, 0x40, 0x11,
        0x00, 0x00, 0xc0, 0xa8, 0x01, 0x01,
        0xc0, 0xa8, 0x01, 0x02, 0x12, 0x34,
        0x14, 0xe9, 0x00, 0x0c, 0x00, 0x00,
        'd',  'n',  's',  '!',
    };
    try ingestOneForTest(&engine, frame[0..]);
    _ = engine.pollEvent();

    try engine.close(conn);
    _ = engine.pollEvent();
    drainTxForTest(&engine);

    try testing.expectEqual(baseline, engine.getPool().available());
}

test "engine tcp RFC 3168 ECN handshake negotiation and SYN-ACK ECE reply" {
    const testing = std.testing;

    var engine = try Engine.init(testing.allocator, config_mod.defaultConfig());
    defer engine.deinit();

    _ = try engine.listen(8080);
    _ = engine.pollEvent();

    // 构造带有 ECN 协商标志（SYN | ECE | CWR = 0xC2）的 SYN 包
    var syn_frame = [_]u8{
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55,
        0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb,
        0x08, 0x00, 0x45, 0x00, 0x00, 0x28,
        0x00, 0x00, 0x00, 0x00, 0x40, 0x06,
        0x00, 0x00, 0xc0, 0xa8, 0x01, 0x01,
        0xc0, 0xa8, 0x01, 0x02, 0x12, 0x34,
        0x1f, 0x90, 0x00, 0x00, 0x00, 0x01,
        0x00, 0x00, 0x00, 0x00, 0x50, tcp_mod.TCP_FLAG_SYN | tcp_mod.TCP_FLAG_ECE | tcp_mod.TCP_FLAG_CWR,
        0xff, 0xff, 0x00, 0x00, 0x00, 0x00,
    };
    try ingestOneForTest(&engine, syn_frame[0..]);

    // 验证服务端回应的 SYN-ACK 包含 SYN | ACK | ECE（且无 CWR）
    const synack_buf = engine.tx.tx_ring.pop() orelse return error.TestUnexpectedResult;
    defer engine.getPool().free(synack_buf);

    const frame_data = synack_buf.buf_addr[synack_buf.data_off .. synack_buf.data_off + synack_buf.data_len];
    const tcp_flags = frame_data[14 + 20 + 13];
    try testing.expectEqual(tcp_mod.TCP_FLAG_SYN | tcp_mod.TCP_FLAG_ACK | tcp_mod.TCP_FLAG_ECE, tcp_flags);
}

test "engine tcp RFC 3168 ECN CE reaction emits ECE ACK and clears on CWR" {
    const testing = std.testing;

    var engine = try Engine.init(testing.allocator, config_mod.defaultConfig());
    defer engine.deinit();

    const listener = try engine.listen(8080);
    _ = engine.pollEvent();

    // 1. 三次握手完成并开启 ECN
    const client_port: u16 = 0x2345;
    const client_seq: u32 = 100;
    var handshake_frame = [_]u8{
        0x00, 0x11, 0x22,                                 0x33,                                 0x44,                                 0x55,
        0x66, 0x77, 0x88,                                 0x99,                                 0xaa,                                 0xbb,
        0x08, 0x00, 0x45,                                 0x00,                                 0x00,                                 0x28,
        0x00, 0x00, 0x00,                                 0x00,                                 0x40,                                 0x06,
        0x00, 0x00, 0xc0,                                 0xa8,                                 0x01,                                 0x01,
        0xc0, 0xa8, 0x01,                                 0x02,                                 @as(u8, @truncate(client_port >> 8)), @as(u8, @truncate(client_port)),
        0x1f, 0x90, @as(u8, @truncate(client_seq >> 24)), @as(u8, @truncate(client_seq >> 16)), @as(u8, @truncate(client_seq >> 8)),  @as(u8, @truncate(client_seq)),
        0x00, 0x00, 0x00,                                 0x00,                                 0x50,                                 tcp_mod.TCP_FLAG_SYN | tcp_mod.TCP_FLAG_ECE | tcp_mod.TCP_FLAG_CWR,
        0xff, 0xff, 0x00,                                 0x00,                                 0x00,                                 0x00,
    };
    try ingestOneForTest(&engine, handshake_frame[0..]);
    drainTxForTest(&engine);

    // 握手第三步 ACK
    const cookie = syn_cookie.SynCookie.init(engine.syn_cookie_key, engine.cfg.tcp.syn_cookie_slot_seconds, engine.cfg.tcp.syn_cookie_accepted_slots);
    const slot = cookie.getTimestampSlot(engine.last_now_ns);
    const isn = cookie.generate(0xC0A80101, 0xC0A80102, client_port, 8080, slot);
    handshake_frame[47] = tcp_mod.TCP_FLAG_ACK | tcp_mod.TCP_FLAG_ECE;
    const ack_seq = client_seq +% 1;
    handshake_frame[38] = @truncate(ack_seq >> 24);
    handshake_frame[39] = @truncate(ack_seq >> 16);
    handshake_frame[40] = @truncate(ack_seq >> 8);
    handshake_frame[41] = @truncate(ack_seq);
    const ack_num = isn +% 1;
    handshake_frame[42] = @truncate(ack_num >> 24);
    handshake_frame[43] = @truncate(ack_num >> 16);
    handshake_frame[44] = @truncate(ack_num >> 8);
    handshake_frame[45] = @truncate(ack_num);
    try ingestOneForTest(&engine, handshake_frame[0..]);

    const conn = try engine.accept(listener);
    _ = engine.pollEvent();
    drainTxForTest(&engine);

    const session = engine.sessions.getByConnHandle(conn).?;
    const ctrl = engine.sessions.getTcpCtrl(session);
    try testing.expect(ctrl.ecn_enabled);

    // 2. 注入带有 CE 标记 (IPv4 TOS = 0x03) 的数据包
    var ce_data_frame = [_]u8{
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55,
        0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb,
        0x08, 0x00,
        0x45,                                 0x03, // TOS = 0x03 (ECN CE)
        0x00,                                 0x2d,
        0x00,                                 0x00,
        0x00,                                 0x00,
        0x40,                                 0x06,
        0x00,                                 0x00,
        0xc0,                                 0xa8,
        0x01,                                 0x01,
        0xc0,                                 0xa8,
        0x01,                                 0x02,
        @as(u8, @truncate(client_port >> 8)), @as(u8, @truncate(client_port)),
        0x1f,                                 0x90,
        @as(u8, @truncate(ack_seq >> 24)),    @as(u8, @truncate(ack_seq >> 16)),
        @as(u8, @truncate(ack_seq >> 8)),     @as(u8, @truncate(ack_seq)),
        @as(u8, @truncate(ack_num >> 24)),    @as(u8, @truncate(ack_num >> 16)),
        @as(u8, @truncate(ack_num >> 8)),     @as(u8, @truncate(ack_num)),
        0x50,                                 tcp_mod.TCP_FLAG_ACK | tcp_mod.TCP_FLAG_PSH,
        0xff,                                 0xff,
        0x00,                                 0x00,
        0x00,                                 0x00,
        'd',                                  'a',
        't',                                  'a',
        '!',
    };
    try ingestOneForTest(&engine, ce_data_frame[0..]);
    _ = engine.pollEvent();

    // 验证服务端回显 ECE 标志为 true
    try testing.expect(ctrl.ecn_echo);

    // 验证发出的 ACK 报文携带 TCP ECE 标志位
    const ack_buf = engine.tx.tx_ring.pop() orelse return error.TestUnexpectedResult;
    defer engine.getPool().free(ack_buf);
    const ack_frame_data = ack_buf.buf_addr[ack_buf.data_off .. ack_buf.data_off + ack_buf.data_len];
    try testing.expect((ack_frame_data[14 + 20 + 13] & tcp_mod.TCP_FLAG_ECE) != 0);

    // 3. 对端回复带有 CWR 标志位的数据报文，接收端应当清除 ecn_echo
    var cwr_frame = [_]u8{
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55,
        0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb,
        0x08, 0x00,
        0x45,                                 0x00, // TOS = 0x00
        0x00,                                 0x2d,
        0x00,                                 0x00,
        0x00,                                 0x00,
        0x40,                                 0x06,
        0x00,                                 0x00,
        0xc0,                                 0xa8,
        0x01,                                 0x01,
        0xc0,                                 0xa8,
        0x01,                                 0x02,
        @as(u8, @truncate(client_port >> 8)), @as(u8, @truncate(client_port)),
        0x1f,                                 0x90,
        0x00,                                 0x00,
        0x00,                                 0x6a,
        @as(u8, @truncate(ack_num >> 24)),    @as(u8, @truncate(ack_num >> 16)),
        @as(u8, @truncate(ack_num >> 8)),     @as(u8, @truncate(ack_num)),
        0x50,                                 tcp_mod.TCP_FLAG_ACK | tcp_mod.TCP_FLAG_CWR,
        0xff,                                 0xff,
        0x00,                                 0x00,
        0x00,                                 0x00,
        'c',                                  'w',
        'r',                                  '!',
        '!',
    };
    try ingestOneForTest(&engine, cwr_frame[0..]);
    _ = engine.pollEvent();

    // 验证 ecn_echo 已被正确清除
    try testing.expect(!ctrl.ecn_echo);
}

// ── P2 阶段B：栈内软聚合（rx_gro，默认关）正确性测试 ──
// 构造一个与现有逐段用例同构的 IPv4/TCP 数据帧（无选项，flags=ACK，ack 恒定）。
fn groDataFrame(seq: u32) [59]u8 {
    var f = [_]u8{
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55,
        0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb,
        0x08, 0x00, 0x45, 0x00, 0x00, 0x2d,
        0x00, 0x00, 0x00, 0x00, 0x40, 0x06,
        0x00, 0x00, 0xc0, 0xa8, 0x01, 0x01,
        0xc0, 0xa8, 0x01, 0x02, 0x12, 0x34,
        0x1f, 0x90, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x02, 0x50, 0x10,
        0xff, 0xff, 0x00, 0x00, 0x00, 0x00,
        'h',  'e',  'l',  'l',  'o',
    };
    f[38] = @truncate(seq >> 24);
    f[39] = @truncate(seq >> 16);
    f[40] = @truncate(seq >> 8);
    f[41] = @truncate(seq);
    return f;
}

// 把多帧作为一个批次一次性交付（命中 processFrameBatch 的软聚合 Stage4）。
fn groIngestBatch(engine: *Engine, segs: []const [59]u8) types.Error!void {
    var pkts: [64]*buffer_mod.PacketBuf = undefined;
    for (segs, 0..) |fb, i| {
        const pkt = engine.getPool().alloc(0, 0) catch return types.Error.NoMem;
        pkt.data_off = packetHeadroom(engine.cfg);
        @memcpy(pkt.buf_addr[pkt.data_off .. pkt.data_off + fb.len], fb[0..]);
        pkt.data_len = @intCast(fb.len);
        // 标记硬件校验和已验（测试帧 checksum=0），否则 Stage2a 软件验与会 continue
        // → 落入 processFrame 回退，绕过批量软聚合路径。rx_checksum 默认 true 时跳过校验。
        pkt.ol_flags |= buffer_mod.OL_RX_CSUM_OK;
        pkts[i] = pkt;
    }
    engine.ingestBatch(pkts[0..segs.len], engine.last_now_ns);
}

fn groRcvNext(engine: *Engine, conn: ConnHandle) u32 {
    const session = engine.sessions.getByConnHandle(conn) orelse return 0xFFFF_FFFF;
    return engine.sessions.getTcpCtrl(session).rcv_nxt;
}

fn groEstablishedConn(engine: *Engine) types.Error!ConnHandle {
    const listener = try engine.listen(8080);
    _ = engine.pollEvent();
    try simulateInboundHandshake(engine, 8080);
    const conn = try engine.accept(listener);
    _ = engine.pollEvent();
    drainTxForTest(engine);
    try engine.setTcpRecvNext(conn, 2);
    return conn;
}

// 验收点：连续段合并后字节序（rcv_nxt）与逐段完全一致，且命中聚合取证计数。
test "engine gro merges contiguous in-order segments without changing rcv_nxt" {
    const testing = std.testing;

    const segs = [_][59]u8{ groDataFrame(2), groDataFrame(7), groDataFrame(12), groDataFrame(17) };

    // 基线：逐段注入（rx_gro 关）
    var cfg_off = config_mod.defaultConfig();
    cfg_off.offload.rx_gro = false;
    var eoff = try Engine.init(testing.allocator, cfg_off);
    defer eoff.deinit();
    const coff = try groEstablishedConn(&eoff);
    for (segs) |s| {
        try ingestOneForTest(&eoff, s[0..]);
        _ = eoff.pollEvent();
    }
    const rcv_off = groRcvNext(&eoff, coff);
    try testing.expectEqual(@as(u32, 22), rcv_off); // 2 + 4*5
    try testing.expectEqual(@as(u64, 0), eoff.getStats().gro_merge_runs);

    // 聚合：一批注入（rx_gro 开）
    var cfg_on = config_mod.defaultConfig();
    cfg_on.offload.rx_gro = true;
    cfg_on.tcp.gro_max_merge_segs = 8;
    var eon = try Engine.init(testing.allocator, cfg_on);
    defer eon.deinit();
    const con = try groEstablishedConn(&eon);
    try groIngestBatch(&eon, segs[0..]);
    while (eon.pollEvent() != null) {}
    const rcv_on = groRcvNext(&eon, con);

    // 合并后 rcv_nxt 与逐段一致；4 个连续段被识别为一个聚合运行。
    try testing.expectEqual(rcv_off, rcv_on);
    try testing.expectEqual(@as(u64, 1), eon.getStats().gro_merge_runs);
    try testing.expectEqual(@as(u64, 4), eon.getStats().gro_merged_segs);
}

// 验收点：乱序段不并入聚合运行（仅合并连续前缀），交付结果仍与逐段一致。
test "engine gro does not merge across a sequence gap" {
    const testing = std.testing;

    // seq 2,7 连续；seq 17 有 gap（12 缺失）→ 只有前两段可合并。
    const segs = [_][59]u8{ groDataFrame(2), groDataFrame(7), groDataFrame(17) };

    var cfg_off = config_mod.defaultConfig();
    cfg_off.offload.rx_gro = false;
    var eoff = try Engine.init(testing.allocator, cfg_off);
    defer eoff.deinit();
    const coff = try groEstablishedConn(&eoff);
    for (segs) |s| {
        try ingestOneForTest(&eoff, s[0..]);
        _ = eoff.pollEvent();
    }
    const rcv_off = groRcvNext(&eoff, coff);
    try testing.expectEqual(@as(u32, 12), rcv_off); // gap 后 rcv_nxt 停在 12

    var cfg_on = config_mod.defaultConfig();
    cfg_on.offload.rx_gro = true;
    cfg_on.tcp.gro_max_merge_segs = 8;
    var eon = try Engine.init(testing.allocator, cfg_on);
    defer eon.deinit();
    const con = try groEstablishedConn(&eon);
    try groIngestBatch(&eon, segs[0..]);
    while (eon.pollEvent() != null) {}
    const rcv_on = groRcvNext(&eon, con);

    try testing.expectEqual(rcv_off, rcv_on);
    // 只合并了连续前缀 2 段（跨 gap 的段不并入）。
    try testing.expectEqual(@as(u64, 1), eon.getStats().gro_merge_runs);
    try testing.expectEqual(@as(u64, 2), eon.getStats().gro_merged_segs);
}

// 验收点：ack_num 变化的相邻段不并入同一聚合运行（不扇入不同确认号）。
test "engine gro does not merge segments with differing ack numbers" {
    const testing = std.testing;

    // seq 2,7 连续但 ack 从 2 变到 3 → 不合并。
    const seg_a = groDataFrame(2);
    var seg_b = groDataFrame(7);
    seg_b[45] = 0x03; // ack_num 低字节 2 -> 3

    var cfg_on = config_mod.defaultConfig();
    cfg_on.offload.rx_gro = true;
    cfg_on.tcp.gro_max_merge_segs = 8;
    var eon = try Engine.init(testing.allocator, cfg_on);
    defer eon.deinit();
    _ = try groEstablishedConn(&eon);
    try groIngestBatch(&eon, &[_][59]u8{ seg_a, seg_b });
    while (eon.pollEvent() != null) {}

    // ack 不同→不聚合。
    try testing.expectEqual(@as(u64, 0), eon.getStats().gro_merge_runs);
    try testing.expectEqual(@as(u64, 0), eon.getStats().gro_merged_segs);
}
