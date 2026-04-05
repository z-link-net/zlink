/// ZLink 集成测试
/// ZLink integration tests
///
/// 目标：
/// - 围绕当前 Engine 主边界验证最小闭环行为
/// - 避免依赖已漂移的旧 build/helper API
/// - 让 integration 成为真实主边界的冒烟信号

const std = @import("std");
const zlink = @import("zlink");

fn makeIpv4UdpFrame(
    src_mac: zlink.MacAddr,
    dst_mac: zlink.MacAddr,
    src_ip: zlink.Ipv4Addr,
    dst_ip: zlink.Ipv4Addr,
    src_port: zlink.Port,
    dst_port: zlink.Port,
    payload: []const u8,
) ![128]u8 {
    var storage: [128]u8 = [_]u8{0} ** 128;
    var buf = zlink.buffer.Buffer{
        .data = storage[0..].ptr,
        .head = @intCast(storage.len),
        .len = 0,
        .capacity = @intCast(storage.len),
        .owner_core = 0,
        .refcnt = 1,
        .flags = .{},
    };

    try zlink.buffer.copyFrom(&buf, payload);
    try zlink.udp.write(&buf, .{
        .src_port = src_port,
        .dst_port = dst_port,
        .length = zlink.udp.UDP_HDR_SIZE + @as(u16, @intCast(payload.len)),
        .checksum = 0,
    });
    try zlink.ipv4.write(&buf, zlink.ipv4.buildHeader(
        src_ip,
        dst_ip,
        @intFromEnum(zlink.Proto.udp),
        zlink.udp.UDP_HDR_SIZE + @as(u16, @intCast(payload.len)),
    ));
    try zlink.ethernet.buildFrame(&buf, dst_mac, src_mac, zlink.ethernet.ETHER_TYPE_IPV4);

    var out: [128]u8 = [_]u8{0} ** 128;
    const frame = zlink.buffer.sliceConst(&buf);
    @memcpy(out[0..frame.len], frame);
    return out;
}

fn makeIpv4TcpFrame(
    src_mac: zlink.MacAddr,
    dst_mac: zlink.MacAddr,
    src_ip: zlink.Ipv4Addr,
    dst_ip: zlink.Ipv4Addr,
    src_port: zlink.Port,
    dst_port: zlink.Port,
    flags: u8,
    payload: []const u8,
) ![160]u8 {
    var storage: [160]u8 = [_]u8{0} ** 160;
    var buf = zlink.buffer.Buffer{
        .data = storage[0..].ptr,
        .head = @intCast(storage.len),
        .len = 0,
        .capacity = @intCast(storage.len),
        .owner_core = 0,
        .refcnt = 1,
        .flags = .{},
    };

    try zlink.buffer.copyFrom(&buf, payload);
    try zlink.tcp.write(&buf, .{
        .src_port = src_port,
        .dst_port = dst_port,
        .seq_num = 1,
        .ack_num = 2,
        .data_offset_flags = zlink.tcp.buildOffsetFlags(5, flags),
        .window = 65535,
        .checksum = 0,
        .urgent_ptr = 0,
    });
    try zlink.ipv4.write(&buf, zlink.ipv4.buildHeader(
        src_ip,
        dst_ip,
        @intFromEnum(zlink.Proto.tcp),
        zlink.tcp.TCP_HDR_MIN_SIZE + @as(u16, @intCast(payload.len)),
    ));
    try zlink.ethernet.buildFrame(&buf, dst_mac, src_mac, zlink.ethernet.ETHER_TYPE_IPV4);

    var out: [160]u8 = [_]u8{0} ** 160;
    const frame = zlink.buffer.sliceConst(&buf);
    @memcpy(out[0..frame.len], frame);
    return out;
}

test "integration: engine ingests ipv4 udp and attaches opened udp handle" {
    const testing = std.testing;

    var engine = try zlink.Engine.init(testing.allocator, zlink.defaultConfig());
    defer engine.deinit();

    const conn = try engine.openUdp(5353);

    const frame = try makeIpv4UdpFrame(
        .{ 0x00, 0x11, 0x22, 0x33, 0x44, 0x55 },
        .{ 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb },
        0xC0A80101,
        0xC0A80102,
        12345,
        5353,
        "dns!",
    );

    try engine.ingestFrame(.{ .data = frame[0 .. 14 + 20 + 8 + 4] });

    const ev = engine.pollEvent() orelse return error.TestUnexpectedResult;
    try testing.expectEqual(zlink.EventType.recv_ready, ev.typ);
    try testing.expect(ev.conn != null);
    try testing.expectEqual(conn.slot, ev.conn.?.slot);
    try testing.expectEqual(zlink.EventL3Proto.ipv4, ev.l3_proto.?);
    try testing.expectEqual(zlink.EventL4Proto.udp, ev.l4_proto.?);
    try testing.expectEqual(@as(u32, 4), ev.readable_bytes);
}

test "integration: engine ingests tcp syn and attaches listener handle" {
    const testing = std.testing;

    var engine = try zlink.Engine.init(testing.allocator, zlink.defaultConfig());
    defer engine.deinit();

    const listener = try engine.listen(8080);
    _ = engine.pollEvent();

    const frame = try makeIpv4TcpFrame(
        .{ 0x00, 0x11, 0x22, 0x33, 0x44, 0x55 },
        .{ 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb },
        0xC0A80101,
        0xC0A80102,
        12345,
        8080,
        zlink.tcp.TCP_FLAG_SYN,
        "",
    );

    try engine.ingestFrame(.{ .data = frame[0 .. 14 + 20 + 20] });

    const ev = engine.pollEvent() orelse return error.TestUnexpectedResult;
    try testing.expectEqual(zlink.EventType.accept_ready, ev.typ);
    try testing.expect(ev.listener != null);
    try testing.expectEqual(listener.slot, ev.listener.?.slot);
    try testing.expectEqual(zlink.EventL3Proto.ipv4, ev.l3_proto.?);
    try testing.expectEqual(zlink.EventL4Proto.tcp, ev.l4_proto.?);
}

test "integration: engine writeNextTx serializes ipv4 udp frame skeleton" {
    const testing = std.testing;

    var engine = try zlink.Engine.init(testing.allocator, zlink.defaultConfig());
    defer engine.deinit();

    const conn = try engine.openUdp(5353);
    const sent = try engine.send(conn, "dns");
    try testing.expectEqual(@as(usize, 3), sent);

    const send_ev = engine.pollEvent() orelse return error.TestUnexpectedResult;
    try testing.expectEqual(zlink.EventType.send_ready, send_ev.typ);

    var out: [128]u8 = undefined;
    const written = try engine.writeNextTx(out[0..]);

    var frame_buf = zlink.buffer.Buffer{
        .data = out[0..written].ptr,
        .head = 0,
        .len = @intCast(written),
        .capacity = @intCast(written),
        .owner_core = 0,
        .refcnt = 1,
        .flags = .{},
    };

    const eth = try zlink.ethernet.parse(&frame_buf);
    try testing.expectEqual(zlink.ethernet.ETHER_TYPE_IPV4, eth.hdr.ether_type);

    var ip_buf = zlink.buffer.Buffer{
        .data = out[eth.payload_offset..written].ptr,
        .head = 0,
        .len = eth.payload_len,
        .capacity = eth.payload_len,
        .owner_core = 0,
        .refcnt = 1,
        .flags = .{},
    };
    const ip4 = try zlink.ipv4.parse(&ip_buf);
    try testing.expectEqual(@as(u8, @intFromEnum(zlink.Proto.udp)), ip4.hdr.proto);

    var udp_buf = zlink.buffer.Buffer{
        .data = out[eth.payload_offset + ip4.payload_offset .. written].ptr,
        .head = 0,
        .len = ip4.payload_len,
        .capacity = ip4.payload_len,
        .owner_core = 0,
        .refcnt = 1,
        .flags = .{},
    };
    const udp = try zlink.udp.parse(&udp_buf);
    try testing.expectEqual(@as(zlink.Port, 5353), udp.hdr.src_port);
    try testing.expectEqual(@as(zlink.Port, 0), udp.hdr.dst_port);
    try testing.expectEqual(@as(u16, zlink.udp.UDP_HDR_SIZE + 3), udp.hdr.length);
}

test "integration: engine deadline advances and emits scheduled event" {
    const testing = std.testing;

    var engine = try zlink.Engine.init(testing.allocator, zlink.defaultConfig());
    defer engine.deinit();

    try engine.scheduleCustomDeadline(100, 7);
    try testing.expectEqual(@as(?u64, 100), engine.nextDeadline());

    try engine.advance(50);
    try testing.expectEqual(@as(?u64, 100), engine.nextDeadline());
    try testing.expect(engine.pollEvent() == null);

    try engine.advance(100);
    try testing.expect(engine.nextDeadline() == null);

    const ev = engine.pollEvent() orelse return error.TestUnexpectedResult;
    try testing.expectEqual(zlink.EventType.send_ready, ev.typ);
    try testing.expectEqual(@as(u32, 7), ev.writable_bytes);
}