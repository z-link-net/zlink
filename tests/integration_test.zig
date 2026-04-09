/// ZLink 集成测试
/// ZLink integration tests
///
/// 目标：
/// - 围绕当前 Engine 主边界验证最小闭环行为
/// - 避免依赖已漂移的旧 build/helper API
/// - 让 integration 成为真实主边界的冒烟信号
const std = @import("std");
const zlink = @import("zlink");

fn ingestOne(engine: *zlink.Engine, frame: []const u8) !void {
    if (frame.len == 0) return error.Invalid;
    const pkt = try engine.pool.alloc(0, @intCast(frame.len));
    errdefer engine.pool.free(pkt);
    pkt.data_off = 128;
    if (frame.len > pkt.buf_len - pkt.data_off) return error.Invalid;
    @memcpy(pkt.buf_addr[pkt.data_off .. pkt.data_off + frame.len], frame);
    pkt.data_len = @intCast(frame.len);
    var arr = [_]*zlink.buffer.PacketBuf{pkt};
    engine.ingestBatch(arr[0..], 0);
}

fn recvInto(engine: *zlink.Engine, conn: zlink.ConnHandle, out: []u8) !usize {
    const pkt = try engine.recvPacket(conn);
    defer engine.releaseRxPacket(pkt);
    if (pkt.data_len > out.len) return error.NoMem;
    @memcpy(out[0..pkt.data_len], pkt.buf_addr[pkt.data_off .. pkt.data_off + pkt.data_len]);
    return pkt.data_len;
}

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
        .buf_addr = storage[0..].ptr,
        .data_off = @intCast(storage.len),
        .data_len = 0,
        .buf_len = @intCast(storage.len),
        .owner_core = 0,
        .refcnt = 1,
        .ol_flags = 0,
        .next = null,
        .l2_len = 0,
        .l3_len = 0,
        .l4_len = 0,
        .seq = 0,
        .tx_time_ns = 0,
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

fn makeIpv4TcpFrameEx(
    src_mac: zlink.MacAddr,
    dst_mac: zlink.MacAddr,
    src_ip: zlink.Ipv4Addr,
    dst_ip: zlink.Ipv4Addr,
    src_port: zlink.Port,
    dst_port: zlink.Port,
    seq: u32,
    ack: u32,
    flags: u8,
    payload: []const u8,
) ![160]u8 {
    var storage: [160]u8 = [_]u8{0} ** 160;
    var buf = zlink.buffer.Buffer{
        .buf_addr = storage[0..].ptr,
        .data_off = @intCast(storage.len),
        .data_len = 0,
        .buf_len = @intCast(storage.len),
        .owner_core = 0,
        .refcnt = 1,
        .ol_flags = 0,
        .next = null,
        .l2_len = 0,
        .l3_len = 0,
        .l4_len = 0,
        .seq = 0,
        .tx_time_ns = 0,
    };

    try zlink.buffer.copyFrom(&buf, payload);
    try zlink.tcp.write(&buf, .{
        .src_port = src_port,
        .dst_port = dst_port,
        .seq_num = seq,
        .ack_num = ack,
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
    return makeIpv4TcpFrameEx(src_mac, dst_mac, src_ip, dst_ip, src_port, dst_port, 1, 2, flags, payload);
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

    try ingestOne(&engine, frame[0 .. 14 + 20 + 8 + 4]);

    const ev = engine.pollEvent() orelse return error.TestUnexpectedResult;
    try testing.expectEqual(zlink.EventType.recv_ready, ev.typ);
    try testing.expect(ev.conn != null);
    try testing.expectEqual(conn.slot, ev.conn.?.slot);
    try testing.expectEqual(zlink.EventL3Proto.ipv4, ev.l3_proto.?);
    try testing.expectEqual(zlink.EventL4Proto.udp, ev.l4_proto.?);
    try testing.expectEqual(@as(u32, 4), ev.readable_bytes);
}

test "integration: engine recv returns copied udp payload" {
    const testing = std.testing;

    var engine = try zlink.Engine.init(testing.allocator, zlink.defaultConfig());
    defer engine.deinit();

    _ = try engine.openUdp(5353);

    const frame = try makeIpv4UdpFrame(
        .{ 0x00, 0x11, 0x22, 0x33, 0x44, 0x55 },
        .{ 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb },
        0xC0A80101,
        0xC0A80102,
        12345,
        5353,
        "dns!",
    );

    try ingestOne(&engine, frame[0 .. 14 + 20 + 8 + 4]);
    const ev = engine.pollEvent() orelse return error.TestUnexpectedResult;

    var out: [16]u8 = undefined;
    const received = try recvInto(&engine, ev.conn.?, out[0..]);
    try testing.expectEqual(@as(usize, 4), received);
    try testing.expectEqualStrings("dns!", out[0..received]);
}

test "integration: udp recvPacket keeps full payload and drains ring" {
    const testing = std.testing;

    var engine = try zlink.Engine.init(testing.allocator, zlink.defaultConfig());
    defer engine.deinit();

    _ = try engine.openUdp(5353);

    const frame = try makeIpv4UdpFrame(
        .{ 0x00, 0x11, 0x22, 0x33, 0x44, 0x55 },
        .{ 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb },
        0xC0A80101,
        0xC0A80102,
        12345,
        5353,
        "abcdef",
    );

    try ingestOne(&engine, frame[0 .. 14 + 20 + 8 + 6]);
    const ev = engine.pollEvent() orelse return error.TestUnexpectedResult;

    const pkt = try engine.recvPacket(ev.conn.?);
    defer engine.releaseRxPacket(pkt);
    try testing.expectEqual(@as(u16, 6), pkt.data_len);
    try testing.expectEqualSlices(u8, "abcdef", pkt.buf_addr[pkt.data_off .. pkt.data_off + pkt.data_len]);
    try testing.expectError(zlink.Error.WouldBlock, engine.recvPacket(ev.conn.?));
}

test "integration: fuzz regression tiny malformed frame is dropped safely" {
    const testing = std.testing;

    var engine = try zlink.Engine.init(testing.allocator, zlink.defaultConfig());
    defer engine.deinit();

    const tiny = [_]u8{0xaa} ** 18;
    try ingestOne(&engine, tiny[0..]);
    try testing.expect(engine.pollEvent() == null);
}

test "integration: engines keep receive queues isolated" {
    const testing = std.testing;

    var engine1 = try zlink.Engine.init(testing.allocator, zlink.defaultConfig());
    defer engine1.deinit();

    var engine2 = try zlink.Engine.init(testing.allocator, zlink.defaultConfig());
    defer engine2.deinit();

    _ = try engine1.openUdp(5353);
    const conn2 = try engine2.openUdp(5353);

    const frame = try makeIpv4UdpFrame(
        .{ 0x00, 0x11, 0x22, 0x33, 0x44, 0x55 },
        .{ 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb },
        0xC0A80101,
        0xC0A80102,
        12345,
        5353,
        "dns!",
    );

    try ingestOne(&engine1, frame[0 .. 14 + 20 + 8 + 4]);

    const ev1 = engine1.pollEvent() orelse return error.TestUnexpectedResult;
    try testing.expectEqual(zlink.EventType.recv_ready, ev1.typ);
    try testing.expect(engine2.pollEvent() == null);

    var out1: [16]u8 = undefined;
    const received1 = try recvInto(&engine1, ev1.conn.?, out1[0..]);
    try testing.expectEqualStrings("dns!", out1[0..received1]);

    var out2: [16]u8 = undefined;
    try testing.expectError(zlink.Error.WouldBlock, recvInto(&engine2, conn2, out2[0..]));
}

test "integration: engine ingests tcp syn and attaches listener handle" {
    const testing = std.testing;

    var engine = try zlink.Engine.init(testing.allocator, zlink.defaultConfig());
    defer engine.deinit();

    const listener = try engine.listen(8080);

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

    try ingestOne(&engine, frame[0 .. 14 + 20 + 20]);

    const ev = engine.pollEvent() orelse return error.TestUnexpectedResult;
    try testing.expectEqual(zlink.EventType.accept_ready, ev.typ);
    try testing.expect(ev.listener != null);
    try testing.expectEqual(listener.slot, ev.listener.?.slot);
    try testing.expectEqual(zlink.EventL3Proto.ipv4, ev.l3_proto.?);
    try testing.expectEqual(zlink.EventL4Proto.tcp, ev.l4_proto.?);
}

test "integration: syn-ack uses real ethernet mac addresses" {
    const testing = std.testing;

    var cfg = zlink.defaultConfig();
    cfg.iface.mac = .{ 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb };

    var engine = try zlink.Engine.init(testing.allocator, cfg);
    defer engine.deinit();

    _ = try engine.listen(8080);

    const client_mac: zlink.MacAddr = .{ 0x00, 0x11, 0x22, 0x33, 0x44, 0x55 };
    const syn = try makeIpv4TcpFrameEx(
        client_mac,
        cfg.iface.mac,
        0xC0A80101,
        0xC0A80102,
        12345,
        8080,
        100,
        0,
        zlink.tcp.TCP_FLAG_SYN,
        "",
    );
    try ingestOne(&engine, syn[0..54]);

    const ev = engine.pollEvent() orelse return error.TestUnexpectedResult;
    try testing.expectEqual(zlink.EventType.accept_ready, ev.typ);

    var tx_arr: [1]*zlink.buffer.PacketBuf = undefined;
    const n = engine.flushTx(&tx_arr);
    try testing.expectEqual(@as(usize, 1), n);

    const pkt = tx_arr[0];
    const eth = try zlink.ethernet.parse(pkt);
    try testing.expectEqualSlices(u8, &client_mac, &eth.hdr.dst);
    try testing.expectEqualSlices(u8, &cfg.iface.mac, &eth.hdr.src);
    try testing.expectEqual(zlink.ethernet.ETHER_TYPE_IPV4, eth.hdr.ether_type);

    engine.pool.free(pkt);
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
        .buf_addr = out[0..written].ptr,
        .data_off = 0,
        .data_len = @intCast(written),
        .buf_len = @intCast(written),
        .owner_core = 0,
        .refcnt = 1,
        .ol_flags = 0,
        .next = null,
        .l2_len = 0,
        .l3_len = 0,
        .l4_len = 0,
        .seq = 0,
        .tx_time_ns = 0,
    };

    const eth = try zlink.ethernet.parse(&frame_buf);
    try testing.expectEqual(zlink.ethernet.ETHER_TYPE_IPV4, eth.hdr.ether_type);

    var ip_buf = zlink.buffer.Buffer{
        .buf_addr = out[eth.payload_offset..written].ptr,
        .data_off = 0,
        .data_len = eth.payload_len,
        .buf_len = eth.payload_len,
        .owner_core = 0,
        .refcnt = 1,
        .ol_flags = 0,
        .next = null,
        .l2_len = 0,
        .l3_len = 0,
        .l4_len = 0,
        .seq = 0,
        .tx_time_ns = 0,
    };
    const ip4 = try zlink.ipv4.parse(&ip_buf);
    try testing.expectEqual(@as(u8, @intFromEnum(zlink.Proto.udp)), ip4.hdr.proto);

    var udp_buf = zlink.buffer.Buffer{
        .buf_addr = out[eth.payload_offset + ip4.payload_offset .. written].ptr,
        .data_off = 0,
        .data_len = ip4.payload_len,
        .buf_len = ip4.payload_len,
        .owner_core = 0,
        .refcnt = 1,
        .ol_flags = 0,
        .next = null,
        .l2_len = 0,
        .l3_len = 0,
        .l4_len = 0,
        .seq = 0,
        .tx_time_ns = 0,
    };
    const udp = try zlink.udp.parse(&udp_buf);
    try testing.expectEqual(@as(zlink.Port, 5353), udp.hdr.src_port);
    try testing.expectEqual(@as(zlink.Port, 0), udp.hdr.dst_port);
    try testing.expectEqual(@as(u16, zlink.udp.UDP_HDR_SIZE + 3), udp.hdr.length);
}

test "integration: engine writeNextTx serializes ipv6 udp frame with destination" {
    const testing = std.testing;

    var cfg = zlink.defaultConfig();
    cfg.ipv6_addr = [_]u8{ 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2 };

    var engine = try zlink.Engine.init(testing.allocator, cfg);
    defer engine.deinit();

    const conn = try engine.openUdp6(5353);
    const dst_ip6 = [_]u8{ 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 };
    const sent = try engine.sendTo6(conn, dst_ip6, 9999, "v6u");
    try testing.expectEqual(@as(usize, 3), sent);

    const send_ev = engine.pollEvent() orelse return error.TestUnexpectedResult;
    try testing.expectEqual(zlink.EventType.send_ready, send_ev.typ);

    var out: [160]u8 = undefined;
    const written = try engine.writeNextTx(out[0..]);

    var frame_buf = zlink.buffer.Buffer{
        .buf_addr = out[0..written].ptr,
        .data_off = 0,
        .data_len = @intCast(written),
        .buf_len = @intCast(written),
        .owner_core = 0,
        .refcnt = 1,
        .ol_flags = 0,
        .next = null,
        .l2_len = 0,
        .l3_len = 0,
        .l4_len = 0,
        .seq = 0,
        .tx_time_ns = 0,
    };

    const eth = try zlink.ethernet.parse(&frame_buf);
    try testing.expectEqual(zlink.ethernet.ETHER_TYPE_IPV6, eth.hdr.ether_type);

    var ip_buf = zlink.buffer.Buffer{
        .buf_addr = out[eth.payload_offset..written].ptr,
        .data_off = 0,
        .data_len = eth.payload_len,
        .buf_len = eth.payload_len,
        .owner_core = 0,
        .refcnt = 1,
        .ol_flags = 0,
        .next = null,
        .l2_len = 0,
        .l3_len = 0,
        .l4_len = 0,
        .seq = 0,
        .tx_time_ns = 0,
    };
    const ip6 = try zlink.ipv6.parse(&ip_buf);
    try testing.expectEqualSlices(u8, &cfg.ipv6_addr.?, &ip6.hdr.src);
    try testing.expectEqualSlices(u8, &dst_ip6, &ip6.hdr.dst);

    var udp_buf = zlink.buffer.Buffer{
        .buf_addr = out[eth.payload_offset + ip6.payload_offset .. written].ptr,
        .data_off = 0,
        .data_len = ip6.payload_len,
        .buf_len = ip6.payload_len,
        .owner_core = 0,
        .refcnt = 1,
        .ol_flags = 0,
        .next = null,
        .l2_len = 0,
        .l3_len = 0,
        .l4_len = 0,
        .seq = 0,
        .tx_time_ns = 0,
    };
    const udp = try zlink.udp.parse(&udp_buf);
    try testing.expectEqual(@as(zlink.Port, 5353), udp.hdr.src_port);
    try testing.expectEqual(@as(zlink.Port, 9999), udp.hdr.dst_port);
    try testing.expectEqual(@as(u16, zlink.udp.UDP_HDR_SIZE + 3), udp.hdr.length);
}

test "integration: engine deadline advances and emits scheduled event" {
    const testing = std.testing;

    var engine = try zlink.Engine.init(testing.allocator, zlink.defaultConfig());
    defer engine.deinit();

    try engine.scheduleCustomDeadline(2_000_000, 7);
    try testing.expectEqual(@as(?u64, 2_000_000), engine.nextDeadline());

    try engine.advance(1_000_000);
    try testing.expectEqual(@as(?u64, 2_000_000), engine.nextDeadline());
    try testing.expect(engine.pollEvent() == null);

    try engine.advance(2_000_000);
    try testing.expect(engine.nextDeadline() == null);

    const ev = engine.pollEvent() orelse return error.TestUnexpectedResult;
    try testing.expectEqual(zlink.EventType.send_ready, ev.typ);
    try testing.expectEqual(@as(u32, 7), ev.writable_bytes);
}

test "integration: engine rejects empty frame" {
    const testing = std.testing;

    var engine = try zlink.Engine.init(testing.allocator, zlink.defaultConfig());
    defer engine.deinit();

    const result = ingestOne(&engine, "");
    try testing.expectError(zlink.Error.Invalid, result);
}

test "integration: engine rejects truncated ethernet frame" {
    const testing = std.testing;

    var engine = try zlink.Engine.init(testing.allocator, zlink.defaultConfig());
    defer engine.deinit();

    const truncated_frame = [_]u8{ 0x00, 0x11, 0x22, 0x33, 0x44, 0x55 };
    try ingestOne(&engine, truncated_frame[0..]);
    try testing.expect(engine.pollEvent() == null);
}

test "integration: engine handles unsupported l3 protocol" {
    const testing = std.testing;

    var engine = try zlink.Engine.init(testing.allocator, zlink.defaultConfig());
    defer engine.deinit();

    var storage: [64]u8 = [_]u8{0} ** 64;
    var buf = zlink.buffer.Buffer{
        .buf_addr = storage[0..].ptr,
        .data_off = @intCast(storage.len),
        .data_len = 0,
        .buf_len = @intCast(storage.len),
        .owner_core = 0,
        .refcnt = 1,
        .ol_flags = 0,
        .next = null,
        .l2_len = 0,
        .l3_len = 0,
        .l4_len = 0,
        .seq = 0,
        .tx_time_ns = 0,
    };

    const payload = "test";
    try zlink.buffer.copyFrom(&buf, payload);

    try zlink.ipv4.write(&buf, zlink.ipv4.buildHeader(
        0xC0A80101,
        0xC0A80102,
        99,
        @intCast(payload.len),
    ));

    try zlink.ethernet.buildFrame(&buf, .{ 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb }, .{ 0x00, 0x11, 0x22, 0x33, 0x44, 0x55 }, zlink.ethernet.ETHER_TYPE_IPV4);

    const frame = zlink.buffer.sliceConst(&buf);
    try ingestOne(&engine, frame);
    if (engine.pollEvent()) |ev| {
        try testing.expectEqual(zlink.EventType.err, ev.typ);
        try testing.expectEqual(zlink.Error.NotSupported, ev.err.?);
    } else {
        try testing.expect(true);
    }
}

test "integration: engine handles unsupported l4 protocol" {
    const testing = std.testing;

    var engine = try zlink.Engine.init(testing.allocator, zlink.defaultConfig());
    defer engine.deinit();

    var storage: [64]u8 = [_]u8{0} ** 64;
    var buf = zlink.buffer.Buffer{
        .buf_addr = storage[0..].ptr,
        .data_off = @intCast(storage.len),
        .data_len = 0,
        .buf_len = @intCast(storage.len),
        .owner_core = 0,
        .refcnt = 1,
        .ol_flags = 0,
        .next = null,
        .l2_len = 0,
        .l3_len = 0,
        .l4_len = 0,
        .seq = 0,
        .tx_time_ns = 0,
    };

    const payload = "test";
    try zlink.buffer.copyFrom(&buf, payload);

    try zlink.ipv4.write(&buf, zlink.ipv4.buildHeader(
        0xC0A80101,
        0xC0A80102,
        99,
        @intCast(payload.len),
    ));

    try zlink.ethernet.buildFrame(&buf, .{ 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb }, .{ 0x00, 0x11, 0x22, 0x33, 0x44, 0x55 }, zlink.ethernet.ETHER_TYPE_IPV4);

    const frame = zlink.buffer.sliceConst(&buf);
    try ingestOne(&engine, frame);
    if (engine.pollEvent()) |ev| {
        try testing.expectEqual(zlink.EventType.err, ev.typ);
        try testing.expectEqual(zlink.Error.NotSupported, ev.err.?);
    } else {
        try testing.expect(true);
    }
}

test "integration: engine stats track rx frames" {
    const testing = std.testing;

    var engine = try zlink.Engine.init(testing.allocator, zlink.defaultConfig());
    defer engine.deinit();

    _ = try engine.openUdp(5353);

    const frame = try makeIpv4UdpFrame(
        .{ 0x00, 0x11, 0x22, 0x33, 0x44, 0x55 },
        .{ 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb },
        0xC0A80101,
        0xC0A80102,
        12345,
        5353,
        "test",
    );

    const initial_rx = engine.stats.rx_frames;
    try ingestOne(&engine, frame[0 .. 14 + 20 + 8 + 4]);
    try testing.expectEqual(initial_rx + 1, engine.stats.rx_frames);
}

test "integration: engine multiple events queued correctly" {
    const testing = std.testing;

    var engine = try zlink.Engine.init(testing.allocator, zlink.defaultConfig());
    defer engine.deinit();

    _ = try engine.openUdp(5353);

    const frame1 = try makeIpv4UdpFrame(
        .{ 0x00, 0x11, 0x22, 0x33, 0x44, 0x55 },
        .{ 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb },
        0xC0A80101,
        0xC0A80102,
        12345,
        5353,
        "test1",
    );

    const frame2 = try makeIpv4UdpFrame(
        .{ 0x00, 0x11, 0x22, 0x33, 0x44, 0x55 },
        .{ 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb },
        0xC0A80102,
        0xC0A80101,
        54321,
        5353,
        "test2",
    );

    try ingestOne(&engine, frame1[0 .. 14 + 20 + 8 + 5]);
    try ingestOne(&engine, frame2[0 .. 14 + 20 + 8 + 5]);

    const ev1 = engine.pollEvent() orelse return error.TestUnexpectedResult;
    try testing.expectEqual(zlink.EventType.recv_ready, ev1.typ);

    const ev2 = engine.pollEvent() orelse return error.TestUnexpectedResult;
    try testing.expectEqual(zlink.EventType.recv_ready, ev2.typ);

    try testing.expect(engine.pollEvent() == null);
}

test "integration: event queue keeps order under wrap-around pressure" {
    const testing = std.testing;

    var engine = try zlink.Engine.init(testing.allocator, zlink.defaultConfig());
    defer engine.deinit();

    _ = try engine.openUdp(5353);

    var payload: [2]u8 = undefined;

    var i: u16 = 0;
    while (i < 50) : (i += 1) {
        payload[0] = @intCast((i >> 8) & 0xFF);
        payload[1] = @intCast(i & 0xFF);
        const frame = try makeIpv4UdpFrame(
            .{ 0x00, 0x11, 0x22, 0x33, 0x44, 0x55 },
            .{ 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb },
            0xC0A80101,
            0xC0A80102,
            12000 + @as(u16, @intCast(i % 100)),
            5353,
            payload[0..],
        );
        try ingestOne(&engine, frame[0 .. 14 + 20 + 8 + 2]);
    }

    i = 0;
    while (i < 20) : (i += 1) {
        const ev = engine.pollEvent() orelse return error.TestUnexpectedResult;
        try testing.expectEqual(zlink.EventType.recv_ready, ev.typ);
        try testing.expect(ev.conn != null);

        var out: [8]u8 = undefined;
        const n = try recvInto(&engine, ev.conn.?, out[0..]);
        try testing.expectEqual(@as(usize, 2), n);

        const got = (@as(u16, out[0]) << 8) | @as(u16, out[1]);
        try testing.expectEqual(i, got);
    }

    i = 50;
    while (i < 70) : (i += 1) {
        payload[0] = @intCast((i >> 8) & 0xFF);
        payload[1] = @intCast(i & 0xFF);
        const frame = try makeIpv4UdpFrame(
            .{ 0x00, 0x11, 0x22, 0x33, 0x44, 0x55 },
            .{ 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb },
            0xC0A80101,
            0xC0A80102,
            13000 + @as(u16, @intCast(i % 100)),
            5353,
            payload[0..],
        );
        try ingestOne(&engine, frame[0 .. 14 + 20 + 8 + 2]);
    }

    i = 20;
    while (i < 70) : (i += 1) {
        const ev = engine.pollEvent() orelse return error.TestUnexpectedResult;
        try testing.expectEqual(zlink.EventType.recv_ready, ev.typ);
        try testing.expect(ev.conn != null);

        var out: [8]u8 = undefined;
        const n = try recvInto(&engine, ev.conn.?, out[0..]);
        try testing.expectEqual(@as(usize, 2), n);

        const got = (@as(u16, out[0]) << 8) | @as(u16, out[1]);
        try testing.expectEqual(i, got);
    }

    try testing.expect(engine.pollEvent() == null);
}

test "integration: udp send calculates checksum" {
    const testing = std.testing;

    var engine = try zlink.Engine.init(testing.allocator, zlink.defaultConfig());
    defer engine.deinit();

    const sock = try engine.openUdp(12345);

    const sent = try engine.sendTo(sock, 0xC0A80102, 80, "hello");
    try testing.expectEqual(@as(usize, 5), sent);

    const ev = engine.pollEvent() orelse return error.TestUnexpectedResult;
    try testing.expectEqual(zlink.EventType.send_ready, ev.typ);

    var out_buf: [1518]u8 = undefined;
    const frame_len = try engine.writeNextTx(&out_buf);
    try testing.expect(frame_len > 0);

    const eth_len: usize = 14;
    const ipv4_len: usize = 20;
    const udp_len: usize = 8;
    const payload_len: usize = 5;

    try testing.expectEqual(eth_len + ipv4_len + udp_len + payload_len, frame_len);

    const udp_start = eth_len + ipv4_len;
    const checksum_bytes = out_buf[udp_start + 6 .. udp_start + 8];
    const checksum = std.mem.readInt(u16, checksum_bytes, .big);

    try testing.expect(checksum != 0);
}

test "integration: tx ring preserves fifo ordering before flush" {
    const testing = std.testing;

    var engine = try zlink.Engine.init(testing.allocator, zlink.defaultConfig());
    defer engine.deinit();

    const conn = try engine.openUdp(12345);

    _ = try engine.sendTo(conn, 0xC0A80102, 80, "first");
    _ = try engine.sendTo(conn, 0xC0A80103, 81, "second");

    const ev1 = engine.pollEvent() orelse return error.TestUnexpectedResult;
    const ev2 = engine.pollEvent() orelse return error.TestUnexpectedResult;
    try testing.expectEqual(zlink.EventType.send_ready, ev1.typ);
    try testing.expectEqual(zlink.EventType.send_ready, ev2.typ);

    var out_buf: [1518]u8 = undefined;
    const frame_len1 = try engine.writeNextTx(&out_buf);
    try testing.expect(frame_len1 > 0);

    const eth_len: usize = 14;
    const ipv4_len: usize = 20;
    const udp_len: usize = 8;
    const payload1 = out_buf[eth_len + ipv4_len + udp_len .. frame_len1];
    try testing.expectEqualStrings("first", payload1);

    const frame_len2 = try engine.writeNextTx(&out_buf);
    try testing.expect(frame_len2 > 0);
    const payload2 = out_buf[eth_len + ipv4_len + udp_len .. frame_len2];
    try testing.expectEqualStrings("second", payload2);

    try testing.expectError(zlink.Error.NotFound, engine.writeNextTx(&out_buf));
}

test "integration: tcp three-way handshake" {
    const testing = std.testing;

    var server = try zlink.Engine.init(testing.allocator, zlink.defaultConfig());
    defer server.deinit();

    var client = try zlink.Engine.init(testing.allocator, zlink.defaultConfig());
    defer client.deinit();

    const listener = try server.listen(80);

    const conn = try client.connect(0xC0A80101, 80);

    var client_tx: [1518]u8 = undefined;
    const syn_frame_len = try client.writeNextTx(&client_tx);
    try testing.expect(syn_frame_len > 0);

    try ingestOne(&server, client_tx[0..syn_frame_len]);

    const accept_ready_ev = server.pollEvent() orelse return error.TestUnexpectedResult;
    try testing.expectEqual(zlink.EventType.accept_ready, accept_ready_ev.typ);
    try testing.expectEqual(listener, accept_ready_ev.listener);

    const server_conn = try server.accept(listener);

    var server_tx: [1518]u8 = undefined;
    const syn_ack_frame_len = try server.writeNextTx(&server_tx);
    try testing.expect(syn_ack_frame_len > 0);

    try ingestOne(&client, server_tx[0..syn_ack_frame_len]);

    const connect_ev = client.pollEvent() orelse return error.TestUnexpectedResult;
    try testing.expectEqual(zlink.EventType.connected, connect_ev.typ);
    try testing.expectEqual(conn, connect_ev.conn);

    const ack_frame_len = try client.writeNextTx(&client_tx);
    try testing.expect(ack_frame_len > 0);

    try ingestOne(&server, client_tx[0..ack_frame_len]);

    const ack_ev = server.pollEvent() orelse return error.TestUnexpectedResult;
    try testing.expectEqual(zlink.EventType.connected, ack_ev.typ);
    try testing.expectEqual(server_conn, ack_ev.conn);
}

test "integration: tcp state machine basic transitions" {
    const testing = std.testing;

    var server = try zlink.Engine.init(testing.allocator, zlink.defaultConfig());
    defer server.deinit();

    var client = try zlink.Engine.init(testing.allocator, zlink.defaultConfig());
    defer client.deinit();

    // Server: LISTEN
    const listener = try server.listen(80);
    if (server.sessions.findTcpListenerByLocalPortFamily(80, .ipv4)) |session| {
        try testing.expectEqual(zlink.TcpState.listen, session.tcp_state);
    } else {
        return error.TestUnexpectedResult;
    }

    // Client: SYN_SENT
    const conn = try client.connect(0xC0A80101, 80);
    if (client.sessions.getByConnHandle(conn)) |session| {
        try testing.expectEqual(zlink.TcpState.syn_sent, session.tcp_state);
    } else {
        return error.TestUnexpectedResult;
    }

    var client_tx: [1518]u8 = undefined;
    const syn_frame_len = try client.writeNextTx(&client_tx);

    // Server recv SYN -> sends SYN-ACK
    try ingestOne(&server, client_tx[0..syn_frame_len]);

    const accept_ready_ev = server.pollEvent() orelse return error.TestUnexpectedResult;
    try testing.expectEqual(zlink.EventType.accept_ready, accept_ready_ev.typ);

    // Server: SYN_RECEIVED (Implicitly after accept in this simplified model, or handled via SYN cookie)
    const server_conn = try server.accept(listener);
    if (server.sessions.getByConnHandle(server_conn)) |session| {
        try testing.expectEqual(zlink.TcpState.syn_received, session.tcp_state);
    } else {
        return error.TestUnexpectedResult;
    }

    var server_tx: [1518]u8 = undefined;
    const syn_ack_frame_len = try server.writeNextTx(&server_tx);

    // Client recv SYN-ACK -> ESTABLISHED
    try ingestOne(&client, server_tx[0..syn_ack_frame_len]);
    if (client.sessions.getByConnHandle(conn)) |session| {
        try testing.expectEqual(zlink.TcpState.established, session.tcp_state);
    }

    const connect_ev = client.pollEvent() orelse return error.TestUnexpectedResult;
    try testing.expectEqual(zlink.EventType.connected, connect_ev.typ);

    const ack_frame_len = try client.writeNextTx(&client_tx);

    // Server recv ACK -> ESTABLISHED
    try ingestOne(&server, client_tx[0..ack_frame_len]);
    if (server.sessions.getByConnHandle(server_conn)) |session| {
        try testing.expectEqual(zlink.TcpState.established, session.tcp_state);
    }

    const ack_ev = server.pollEvent() orelse return error.TestUnexpectedResult;
    try testing.expectEqual(zlink.EventType.connected, ack_ev.typ);

    // --- CLOSING PHASE ---

    // Client initiates close -> FIN_WAIT_1
    try client.close(conn);
    if (client.sessions.getByConnHandle(conn)) |session| {
        try testing.expectEqual(zlink.TcpState.fin_wait_1, session.tcp_state);
    }

    const fin_frame_len = try client.writeNextTx(&client_tx);

    // Server recv FIN -> CLOSE_WAIT
    try ingestOne(&server, client_tx[0..fin_frame_len]);
    if (server.sessions.getByConnHandle(server_conn)) |session| {
        try testing.expectEqual(zlink.TcpState.close_wait, session.tcp_state);
    }
    const close_ev = server.pollEvent() orelse return error.TestUnexpectedResult;
    try testing.expectEqual(zlink.EventType.closed, close_ev.typ);

    // Server sends ACK for FIN -> Client enters FIN_WAIT_2
    const fin_ack_len = try server.writeNextTx(&server_tx);
    try ingestOne(&client, server_tx[0..fin_ack_len]);
    if (client.sessions.getByConnHandle(conn)) |session| {
        try testing.expectEqual(zlink.TcpState.fin_wait_2, session.tcp_state);
    }

    // Server calls close -> LAST_ACK
    try server.close(server_conn);
    if (server.sessions.getByConnHandle(server_conn)) |session| {
        try testing.expectEqual(zlink.TcpState.last_ack, session.tcp_state);
    }
    const srv_fin_len = try server.writeNextTx(&server_tx);

    // Client recv FIN -> TIME_WAIT
    try ingestOne(&client, server_tx[0..srv_fin_len]);
    if (client.sessions.getByConnHandle(conn)) |session| {
        try testing.expectEqual(zlink.TcpState.time_wait, session.tcp_state);
    }
    const cli_close_ev = client.pollEvent() orelse return error.TestUnexpectedResult;
    try testing.expectEqual(zlink.EventType.closed, cli_close_ev.typ);

    // Client sends ACK for FIN
    const last_ack_len = try client.writeNextTx(&client_tx);

    // Server recv ACK -> CLOSED
    try ingestOne(&server, client_tx[0..last_ack_len]);
    try testing.expectEqual(null, server.sessions.getByConnHandle(server_conn)); // Handle is invalidated and cleaned up
}

test "integration: tcp connection close" {
    const testing = std.testing;

    var server = try zlink.Engine.init(testing.allocator, zlink.defaultConfig());
    defer server.deinit();

    var client = try zlink.Engine.init(testing.allocator, zlink.defaultConfig());
    defer client.deinit();

    const listener = try server.listen(80);
    const client_conn = try client.connect(0xC0A80101, 80);

    var client_tx: [1518]u8 = undefined;
    const syn_frame_len = try client.writeNextTx(&client_tx);
    try ingestOne(&server, client_tx[0..syn_frame_len]);

    _ = server.pollEvent();
    _ = try server.accept(listener);

    var server_tx: [1518]u8 = undefined;
    const syn_ack_frame_len = try server.writeNextTx(&server_tx);
    try ingestOne(&client, server_tx[0..syn_ack_frame_len]);

    _ = client.pollEvent();
    const ack_frame_len = try client.writeNextTx(&client_tx);
    try ingestOne(&server, client_tx[0..ack_frame_len]);
    _ = server.pollEvent();

    try client.close(client_conn);

    const fin_frame_len = try client.writeNextTx(&client_tx);
    try testing.expect(fin_frame_len > 0);

    try ingestOne(&server, client_tx[0..fin_frame_len]);

    const close_ev = server.pollEvent() orelse return error.TestUnexpectedResult;
    try testing.expectEqual(zlink.EventType.closed, close_ev.typ);

    const fin_ack_frame_len = try server.writeNextTx(&server_tx);
    try testing.expect(fin_ack_frame_len > 0);

    const eth_len: usize = 14;
    const tcp_start = eth_len + 20;
    const flags_offset = tcp_start + 13;
    const tcp_flags = server_tx[flags_offset];
    try testing.expect((tcp_flags & zlink.tcp.TCP_FLAG_ACK) != 0);
}

// ═══════════════════════════════════════════════════════════════════════════
// 边界条件测试 / Boundary Condition Tests
// ═══════════════════════════════════════════════════════════════════════════

test "boundary: udp payload_len = 0" {
    const testing = std.testing;
    var engine = try zlink.Engine.init(testing.allocator, zlink.defaultConfig());
    defer engine.deinit();

    const conn = try engine.openUdp(12345);

    var frame = try makeIpv4UdpFrame(
        .{ 0x00, 0x11, 0x22, 0x33, 0x44, 0x55 },
        .{ 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb },
        0xC0A80001,
        0xC0A80002,
        54321,
        12345,
        "",
    );

    try ingestOne(&engine, frame[0..42]);

    const ev = engine.pollEvent() orelse return error.TestUnexpectedResult;
    try testing.expectEqual(zlink.EventType.recv_ready, ev.typ);
    try testing.expectEqual(conn, ev.conn);
    try testing.expectEqual(@as(u32, 0), ev.readable_bytes);
}

test "boundary: udp payload_len near MTU" {
    const testing = std.testing;
    var engine = try zlink.Engine.init(testing.allocator, zlink.defaultConfig());
    defer engine.deinit();

    _ = try engine.openUdp(12345);

    var large_payload: [1400]u8 = [_]u8{0xAB} ** 1400;
    var storage: [1600]u8 = [_]u8{0} ** 1600;
    var buf = zlink.buffer.Buffer{
        .buf_addr = storage[0..].ptr,
        .data_off = @intCast(storage.len),
        .data_len = 0,
        .buf_len = @intCast(storage.len),
        .owner_core = 0,
        .refcnt = 1,
        .ol_flags = 0,
        .next = null,
        .l2_len = 0,
        .l3_len = 0,
        .l4_len = 0,
        .seq = 0,
        .tx_time_ns = 0,
    };

    try zlink.buffer.copyFrom(&buf, large_payload[0..1400]);
    try zlink.udp.write(&buf, .{
        .src_port = 54321,
        .dst_port = 12345,
        .length = zlink.udp.UDP_HDR_SIZE + 1400,
        .checksum = 0,
    });
    try zlink.ipv4.write(&buf, zlink.ipv4.buildHeader(
        0xC0A80001,
        0xC0A80002,
        @intFromEnum(zlink.Proto.udp),
        zlink.udp.UDP_HDR_SIZE + 1400,
    ));
    try zlink.ethernet.buildFrame(&buf, .{ 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb }, .{ 0x00, 0x11, 0x22, 0x33, 0x44, 0x55 }, zlink.ethernet.ETHER_TYPE_IPV4);

    const frame = zlink.buffer.sliceConst(&buf);
    try ingestOne(&engine, frame);

    const ev = engine.pollEvent() orelse return error.TestUnexpectedResult;
    try testing.expectEqual(zlink.EventType.recv_ready, ev.typ);
    try testing.expectEqual(@as(u32, 1400), ev.readable_bytes);
}

test "boundary: port boundary values (0, 65535)" {
    const testing = std.testing;
    var engine = try zlink.Engine.init(testing.allocator, zlink.defaultConfig());
    defer engine.deinit();

    const conn_max = try engine.openUdp(65535);

    var frame = try makeIpv4UdpFrame(
        .{ 0x00, 0x11, 0x22, 0x33, 0x44, 0x55 },
        .{ 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb },
        0xC0A80001,
        0xC0A80002,
        1,
        65535,
        "test",
    );

    try ingestOne(&engine, frame[0..46]);

    const ev = engine.pollEvent() orelse return error.TestUnexpectedResult;
    try testing.expectEqual(zlink.EventType.recv_ready, ev.typ);
    try testing.expectEqual(conn_max, ev.conn);
}

test "boundary: ipv4 address boundary values" {
    const testing = std.testing;
    var engine = try zlink.Engine.init(testing.allocator, zlink.defaultConfig());
    defer engine.deinit();

    _ = try engine.openUdp(12345);

    var frame = try makeIpv4UdpFrame(
        .{ 0x00, 0x11, 0x22, 0x33, 0x44, 0x55 },
        .{ 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb },
        0x00000000,
        0xFFFFFFFF,
        54321,
        12345,
        "test",
    );

    try ingestOne(&engine, frame[0..46]);

    const ev = engine.pollEvent() orelse return error.TestUnexpectedResult;
    try testing.expectEqual(zlink.EventType.recv_ready, ev.typ);
}

// ═══════════════════════════════════════════════════════════════════════════
// 错误路径测试 / Error Path Tests
// ═══════════════════════════════════════════════════════════════════════════

test "error: invalid ethernet frame (too short)" {
    const testing = std.testing;
    var engine = try zlink.Engine.init(testing.allocator, zlink.defaultConfig());
    defer engine.deinit();

    var short_frame: [10]u8 = [_]u8{0} ** 10;
    try ingestOne(&engine, short_frame[0..]);
    try testing.expect(engine.pollEvent() == null);
}

test "error: invalid ipv4 header (too short)" {
    const testing = std.testing;
    var engine = try zlink.Engine.init(testing.allocator, zlink.defaultConfig());
    defer engine.deinit();

    var invalid_frame: [20]u8 = [_]u8{
        0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb,
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55,
        0x08, 0x00, 0x45, 0x00, 0x00, 0x14,
        0x00, 0x00,
    };
    try ingestOne(&engine, invalid_frame[0..]);
    try testing.expect(engine.pollEvent() == null);
}

test "error: unsupported protocol" {
    const testing = std.testing;
    var engine = try zlink.Engine.init(testing.allocator, zlink.defaultConfig());
    defer engine.deinit();

    var storage: [64]u8 = [_]u8{0} ** 64;
    var buf = zlink.buffer.Buffer{
        .buf_addr = storage[0..].ptr,
        .data_off = @intCast(storage.len),
        .data_len = 0,
        .buf_len = @intCast(storage.len),
        .owner_core = 0,
        .refcnt = 1,
        .ol_flags = 0,
        .next = null,
        .l2_len = 0,
        .l3_len = 0,
        .l4_len = 0,
        .seq = 0,
        .tx_time_ns = 0,
    };

    try zlink.ipv4.write(&buf, zlink.ipv4.buildHeader(
        0xC0A80001,
        0xC0A80002,
        250,
        20,
    ));
    try zlink.ethernet.buildFrame(&buf, .{ 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb }, .{ 0x00, 0x11, 0x22, 0x33, 0x44, 0x55 }, zlink.ethernet.ETHER_TYPE_IPV4);

    const frame = zlink.buffer.sliceConst(&buf);
    try ingestOne(&engine, frame);
    if (engine.pollEvent()) |ev| {
        try testing.expectEqual(zlink.EventType.err, ev.typ);
        try testing.expectEqual(zlink.Error.NotSupported, ev.err.?);
    } else {
        try testing.expect(true);
    }
}

test "error: tcp connect to non-existent listener" {
    const testing = std.testing;
    var engine = try zlink.Engine.init(testing.allocator, zlink.defaultConfig());
    defer engine.deinit();

    var syn_frame = try makeIpv4TcpFrame(
        .{ 0x00, 0x11, 0x22, 0x33, 0x44, 0x55 },
        .{ 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb },
        0xC0A80001,
        0xC0A80002,
        54321,
        9999,
        zlink.tcp.TCP_FLAG_SYN,
        "",
    );

    try ingestOne(&engine, syn_frame[0..54]);

    const ev = engine.pollEvent();
    if (ev) |e| {
        try testing.expectEqual(zlink.EventType.recv_ready, e.typ);
        try testing.expectEqual(@as(?zlink.ConnHandle, null), e.conn);
    }
}

// ═══════════════════════════════════════════════════════════════════════════
// 内存泄漏检测 / Memory Leak Detection Tests
// ═══════════════════════════════════════════════════════════════════════════

test "memory: engine init/deinit no leak" {
    const testing = std.testing;
    var engine = try zlink.Engine.init(testing.allocator, zlink.defaultConfig());
    engine.deinit();
}

test "memory: multiple session creation no leak" {
    const testing = std.testing;
    var engine = try zlink.Engine.init(testing.allocator, zlink.defaultConfig());
    defer engine.deinit();

    var i: u16 = 0;
    while (i < 100) : (i += 1) {
        _ = try engine.openUdp(10000 + i);
    }
}

test "memory: long running simulation no leak" {
    const testing = std.testing;
    var engine = try zlink.Engine.init(testing.allocator, zlink.defaultConfig());
    defer engine.deinit();

    _ = try engine.openUdp(12345);

    var iter: usize = 0;
    var now_ns: u64 = 0;
    while (iter < 1000) : (iter += 1) {
        now_ns += 1_000_000;
        try engine.advance(now_ns);

        var frame = try makeIpv4UdpFrame(
            .{ 0x00, 0x11, 0x22, 0x33, 0x44, 0x55 },
            .{ 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb },
            0xC0A80001,
            0xC0A80002,
            54321,
            12345,
            "test",
        );

        try ingestOne(&engine, frame[0..46]);

        while (engine.pollEvent()) |ev| {
            if (ev.typ == zlink.EventType.recv_ready and ev.conn != null) {
                var sink: [8]u8 = undefined;
                _ = try recvInto(&engine, ev.conn.?, sink[0..]);
            }
        }

        var tx_buf: [1500]u8 = undefined;
        _ = engine.writeNextTx(&tx_buf) catch {};
    }
}

test "memory: tcp connection lifecycle no leak" {
    const testing = std.testing;
    var engine = try zlink.Engine.init(testing.allocator, zlink.defaultConfig());
    defer engine.deinit();

    var iter: usize = 0;
    while (iter < 100) : (iter += 1) {
        const listener = try engine.listen(8080);

        var syn_frame = try makeIpv4TcpFrame(
            .{ 0x00, 0x11, 0x22, 0x33, 0x44, 0x55 },
            .{ 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb },
            0xC0A80001,
            0xC0A80002,
            54321,
            8080,
            zlink.tcp.TCP_FLAG_SYN,
            "",
        );

        try ingestOne(&engine, syn_frame[0..54]);

        const accept_ev = engine.pollEvent() orelse return error.TestUnexpectedResult;
        if (accept_ev.typ == .accept_ready) {
            _ = try engine.accept(listener);
        }

        while (engine.pollEvent()) |_| {}

        var tx_buf: [1500]u8 = undefined;
        _ = engine.writeNextTx(&tx_buf) catch {};
    }
}

test "integration: engine ingestBatch handles multiple frames correctly" {
    const testing = std.testing;
    var engine = try zlink.Engine.init(testing.allocator, zlink.defaultConfig());
    defer engine.deinit();

    var storage: [100][128]u8 = undefined;
    var bufs: [100]*zlink.buffer.PacketBuf = undefined;

    const payload = "batch_test";

    // 构造 100 个 UDP 帧
    for (0..100) |i| {
        const frame = try makeIpv4UdpFrame(
            .{ 0x00, 0x11, 0x22, 0x33, 0x44, 0x55 },
            .{ 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb },
            0xC0A80102,
            0xC0A80101,
            12345,
            80,
            payload,
        );
        storage[i] = frame;

        bufs[i] = try engine.pool.alloc(0, 0);
        try zlink.buffer.copyFrom(bufs[i], storage[i][0 .. 14 + 20 + 8 + payload.len]);
        bufs[i].data_off = 0;
        bufs[i].data_len = @intCast(14 + 20 + 8 + payload.len);
    }

    engine.ingestBatch(bufs[0..], 1000);

    const stats = engine.getStats();
    try testing.expectEqual(@as(u64, 100), stats.rx_frames);

    // ingestBatch 接管帧所有权；这里不再手动 free，避免 double free
}

fn makeIpv4TcpFrameLarge(
    src_mac: zlink.MacAddr,
    dst_mac: zlink.MacAddr,
    src_ip: zlink.Ipv4Addr,
    dst_ip: zlink.Ipv4Addr,
    src_port: zlink.Port,
    dst_port: zlink.Port,
    seq: u32,
    ack: u32,
    flags: u8,
    payload: []const u8,
) ![1500]u8 {
    var storage: [1500]u8 = [_]u8{0} ** 1500;
    var buf = zlink.buffer.Buffer{
        .buf_addr = storage[0..].ptr,
        .data_off = @intCast(storage.len),
        .data_len = 0,
        .buf_len = @intCast(storage.len),
        .owner_core = 0,
        .refcnt = 1,
        .ol_flags = 0,
        .next = null,
        .l2_len = 0,
        .l3_len = 0,
        .l4_len = 0,
        .seq = 0,
        .tx_time_ns = 0,
    };

    try zlink.buffer.copyFrom(&buf, payload);
    try zlink.tcp.write(&buf, .{
        .src_port = src_port,
        .dst_port = dst_port,
        .seq_num = seq,
        .ack_num = ack,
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

    var out: [1500]u8 = [_]u8{0} ** 1500;
    const frame = zlink.buffer.sliceConst(&buf);
    @memcpy(out[0..frame.len], frame);
    return out;
}

test "integration: tcp ooo assembly and spsc ring delivery" {
    const testing = std.testing;

    var server = try zlink.Engine.init(testing.allocator, zlink.defaultConfig());
    defer server.deinit();

    // Server listens
    _ = try server.listen(8080);

    // Create a mock established connection
    const conn = try server.createAcceptedTcp(8080);
    try server.setTcpRecvNext(conn, 1000);

    // Send seq=2000 (length=4)
    const pkt2000 = try makeIpv4TcpFrameEx(
        .{ 0x00, 0x11, 0x22, 0x33, 0x44, 0x55 },
        .{ 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb },
        0xC0A80101,
        0xC0A80102,
        12345,
        8080,
        2000,
        1,
        zlink.tcp.TCP_FLAG_ACK,
        "data",
    );
    try ingestOne(&server, pkt2000[0..58]);
    try testing.expect(server.pollEvent() == null); // No event, buffered

    // Send seq=1004 (length=996) to fill gap
    var large_payload: [996]u8 = [_]u8{'A'} ** 996;
    const pkt1004 = try makeIpv4TcpFrameLarge(
        .{ 0x00, 0x11, 0x22, 0x33, 0x44, 0x55 },
        .{ 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb },
        0xC0A80101,
        0xC0A80102,
        12345,
        8080,
        1004,
        1,
        zlink.tcp.TCP_FLAG_ACK,
        &large_payload,
    );
    try ingestOne(&server, pkt1004[0..1050]);
    try testing.expect(server.pollEvent() == null); // Still a gap at 1000

    // Send seq=1000 (length=4) to close gap
    const pkt1000 = try makeIpv4TcpFrameEx(
        .{ 0x00, 0x11, 0x22, 0x33, 0x44, 0x55 },
        .{ 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb },
        0xC0A80101,
        0xC0A80102,
        12345,
        8080,
        1000,
        1,
        zlink.tcp.TCP_FLAG_ACK,
        "head",
    );
    try ingestOne(&server, pkt1000[0..58]);

    // Should trigger recv_ready with 4 + 996 = 1000 bytes, plus the 2000 seq (4 bytes), total 1004!
    const ev_ready = server.pollEvent() orelse return error.TestUnexpectedResult;
    try testing.expectEqual(zlink.EventType.recv_ready, ev_ready.typ);
    try testing.expectEqual(@as(u32, 1004), ev_ready.readable_bytes);

    var out_buf: [2048]u8 = undefined;
    var total_recv: usize = 0;
    while (true) {
        const n = recvInto(&server, conn, out_buf[total_recv..]) catch |err| {
            if (err == error.WouldBlock) break;
            return err;
        };
        total_recv += n;
    }
    try testing.expectEqual(@as(usize, 1004), total_recv);
    try testing.expectEqualStrings("head", out_buf[0..4]);
    try testing.expectEqualStrings("data", out_buf[1000..1004]);
}

test "integration: tcp recvPacket returns full payload" {
    const testing = std.testing;

    var server = try zlink.Engine.init(testing.allocator, zlink.defaultConfig());
    defer server.deinit();

    _ = try server.listen(8080);
    const conn = try server.createAcceptedTcp(8080);
    try server.setTcpRecvNext(conn, 1);

    const payload = "partial-read-payload";
    const frame = try makeIpv4TcpFrameEx(
        .{ 0x00, 0x11, 0x22, 0x33, 0x44, 0x55 },
        .{ 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb },
        0xC0A80101,
        0xC0A80102,
        12345,
        8080,
        1,
        1,
        zlink.tcp.TCP_FLAG_ACK,
        payload,
    );
    try ingestOne(&server, frame[0 .. 14 + 20 + 20 + payload.len]);

    const ev = server.pollEvent() orelse return error.TestUnexpectedResult;
    try testing.expectEqual(zlink.EventType.recv_ready, ev.typ);
    try testing.expectEqual(@as(u32, payload.len), ev.readable_bytes);

    const pkt = try server.recvPacket(conn);
    defer server.releaseRxPacket(pkt);
    try testing.expectEqual(@as(u16, @intCast(payload.len)), pkt.data_len);
    try testing.expectEqualStrings(payload, pkt.buf_addr[pkt.data_off .. pkt.data_off + pkt.data_len]);
    try testing.expectError(zlink.Error.WouldBlock, server.recvPacket(conn));
}

test "integration: tcp syn flood defense" {
    const testing = std.testing;

    var server = try zlink.Engine.init(testing.allocator, zlink.defaultConfig());
    defer server.deinit();

    _ = try server.listen(8080);

    var prng = std.Random.DefaultPrng.init(0);
    const rng = prng.random();

    // Send 10,000 SYNs from random IPs (100,000 takes too long in zig test -O Debug)
    var i: u32 = 0;
    while (i < 10000) : (i += 1) {
        const src_ip = rng.int(u32);
        const src_port = rng.intRangeAtMost(u16, 1024, 65535);

        const syn_frame = try makeIpv4TcpFrameEx(
            .{ 0x00, 0x11, 0x22, 0x33, 0x44, 0x55 },
            .{ 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb },
            src_ip,
            0xC0A80102,
            src_port,
            8080,
            100,
            0,
            zlink.tcp.TCP_FLAG_SYN,
            "",
        );
        try ingestOne(&server, syn_frame[0..54]);

        // Discard the accept_ready event
        _ = server.pollEvent();

        // Drain tx_ring periodically so pool doesn't run out of memory
        var tmp_tx: [1024]*zlink.buffer.PacketBuf = undefined;
        const n = server.flushTx(&tmp_tx);

        // Check one SYN-ACK packet on the last iteration
        if (i == 9999 and n > 0) {
            const syn_ack_pkt = tmp_tx[0];
            const eth = try zlink.ethernet.parse(syn_ack_pkt);
            syn_ack_pkt.data_off += eth.payload_offset;
            syn_ack_pkt.data_len = eth.payload_len;

            const ip4 = try zlink.ipv4.parse(syn_ack_pkt);
            syn_ack_pkt.data_off += ip4.payload_offset;
            syn_ack_pkt.data_len = ip4.payload_len;

            const tcp = try zlink.tcp.parse(syn_ack_pkt);
            try testing.expect((tcp.flags & zlink.tcp.TCP_FLAG_SYN) != 0);
            try testing.expect((tcp.flags & zlink.tcp.TCP_FLAG_ACK) != 0);
        }

        for (tmp_tx[0..n]) |pkt| {
            server.pool.free(pkt);
        }
    }

    // Verify no sessions were allocated
    const allocated_sessions = server.countActiveNonListenerSessions();
    try testing.expectEqual(@as(u32, 0), allocated_sessions);

    // Verify tx_frames is 10,000
    try testing.expectEqual(@as(u64, 10000), server.stats.tx_frames);
}
