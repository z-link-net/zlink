/// ZLink 集成测试
/// ZLink integration tests
///
/// 目标：
/// - 围绕当前 Engine 主边界验证最小闭环行为
/// - 避免依赖已漂移的旧 build/helper API
/// - 让 integration 成为真实主边界的冒烟信号
///
/// 包含：
/// - IPv4/IPv6 TCP/UDP 的收发包集成测试
/// - TCP 三次握手、关闭、乱序重组等状态机测试
/// - 边界条件测试（空载荷、近 MTU、端口边界等）
/// - 错误路径测试（非法帧、不支持协议等）
/// - 内存泄漏检测（反复创建/销毁会话）
/// - 批量帧处理测试
/// - SYN 洪水防御测试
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

fn seedArp(engine: *zlink.Engine, ip: zlink.Ipv4Addr, mac: zlink.MacAddr) void {
    engine.getArpCache().insert(ip, mac, 0);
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

fn makeIpv4HandshakeAck(syn: []const u8, syn_ack: []const u8, payload: []const u8) ![160]u8 {
    if (syn.len < 54 or syn_ack.len < 54) return error.Invalid;

    var src_mac: zlink.MacAddr = undefined;
    var dst_mac: zlink.MacAddr = undefined;
    @memcpy(&src_mac, syn[6..12]);
    @memcpy(&dst_mac, syn[0..6]);

    return makeIpv4TcpFrameEx(
        src_mac,
        dst_mac,
        std.mem.readInt(u32, syn[26..30], .big),
        std.mem.readInt(u32, syn[30..34], .big),
        std.mem.readInt(u16, syn[34..36], .big),
        std.mem.readInt(u16, syn[36..38], .big),
        std.mem.readInt(u32, syn[38..42], .big) +% 1,
        std.mem.readInt(u32, syn_ack[38..42], .big) +% 1,
        zlink.tcp.TCP_FLAG_ACK,
        payload,
    );
}

fn makeIpv6HandshakeAck(syn: []const u8, syn_ack: []const u8) ![160]u8 {
    if (syn.len < 74 or syn_ack.len < 74) return error.Invalid;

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

    var src_ip: zlink.Ipv6Addr = undefined;
    var dst_ip: zlink.Ipv6Addr = undefined;
    var src_mac: zlink.MacAddr = undefined;
    var dst_mac: zlink.MacAddr = undefined;
    @memcpy(&src_ip, syn[22..38]);
    @memcpy(&dst_ip, syn[38..54]);
    @memcpy(&src_mac, syn[6..12]);
    @memcpy(&dst_mac, syn[0..6]);

    try zlink.tcp.write(&buf, .{
        .src_port = std.mem.readInt(u16, syn[54..56], .big),
        .dst_port = std.mem.readInt(u16, syn[56..58], .big),
        .seq_num = std.mem.readInt(u32, syn[58..62], .big) +% 1,
        .ack_num = std.mem.readInt(u32, syn_ack[58..62], .big) +% 1,
        .data_offset_flags = zlink.tcp.buildOffsetFlags(5, zlink.tcp.TCP_FLAG_ACK),
        .window = 65535,
        .checksum = 0,
        .urgent_ptr = 0,
    });
    try zlink.ipv6.write(&buf, zlink.ipv6.buildHeader(src_ip, dst_ip, zlink.ipv6.IPV6_NEXT_TCP, zlink.tcp.TCP_HDR_MIN_SIZE));
    try zlink.ethernet.buildFrame(&buf, dst_mac, src_mac, zlink.ethernet.ETHER_TYPE_IPV6);

    var out: [160]u8 = [_]u8{0} ** 160;
    const frame = zlink.buffer.sliceConst(&buf);
    @memcpy(out[0..frame.len], frame);
    return out;
}

// 集成测试：引擎接收 IPv4 UDP 报文并附加到已打开的 UDP 句柄，验证 sendTo 到多个目标
test "integration: engine ingests ipv4 udp and attaches opened udp handle" {
    const testing = std.testing;

    var engine = try zlink.Engine.init(testing.allocator, zlink.defaultConfig());
    defer engine.deinit();
    seedArp(&engine, 0xC0A80102, [_]u8{ 0x10, 0x11, 0x12, 0x13, 0x14, 0x15 });
    seedArp(&engine, 0xC0A80103, [_]u8{ 0x20, 0x21, 0x22, 0x23, 0x24, 0x25 });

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

// 集成测试：双引擎模拟 TCP 三次握手全过程（SYN → SYN-ACK → ACK）
test "integration: tcp three-way handshake" {
    const testing = std.testing;

    var server_cfg = zlink.defaultConfig();
    server_cfg.iface.ip = 0xC0A80101;
    var server = try zlink.Engine.init(testing.allocator, server_cfg);
    defer server.deinit();

    var client_cfg = zlink.defaultConfig();
    client_cfg.iface.ip = 0xC0A80102;
    var client = try zlink.Engine.init(testing.allocator, client_cfg);
    defer client.deinit();

    seedArp(&client, 0xC0A80101, [_]u8{ 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01 });
    seedArp(&client, 0xC0A80102, [_]u8{ 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x02 });
    seedArp(&server, 0xC0A80102, [_]u8{ 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x02 });
    seedArp(&server, 0xC0A80101, [_]u8{ 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01 });

    const listener = try server.listen(80);

    const conn = try client.connect(0xC0A80101, 80);

    var client_tx: [1518]u8 = undefined;
    const syn_frame_len = try client.writeNextTx(&client_tx);
    try testing.expect(syn_frame_len > 0);

    try ingestOne(&server, client_tx[0..syn_frame_len]);
    try testing.expect(server.pollEvent() == null);

    var server_tx: [1518]u8 = undefined;
    const syn_ack_frame_len = try server.writeNextTx(&server_tx);
    try testing.expect(syn_ack_frame_len > 0);

    try ingestOne(&client, server_tx[0..syn_ack_frame_len]);

    var client_ack: [1518]u8 = undefined;
    const client_ack_len = try client.writeNextTx(&client_ack);
    try testing.expectEqual(@as(usize, 54), client_ack_len);
    try testing.expectEqual(zlink.tcp.TCP_FLAG_ACK, client_ack[47]);
    try testing.expectEqual(
        std.mem.readInt(u32, server_tx[38..42], .big) +% 1,
        std.mem.readInt(u32, client_ack[42..46], .big),
    );
    try testing.expectEqual(
        std.mem.readInt(u32, server_tx[42..46], .big),
        std.mem.readInt(u32, client_ack[38..42], .big),
    );

    const connect_ev = client.pollEvent() orelse return error.TestUnexpectedResult;
    try testing.expectEqual(zlink.EventType.connected, connect_ev.typ);
    try testing.expectEqual(conn, connect_ev.conn);

    const ack_frame = try makeIpv4HandshakeAck(client_tx[0..syn_frame_len], server_tx[0..syn_ack_frame_len], "");
    try ingestOne(&server, ack_frame[0..54]);

    const accept_ready_ev = server.pollEvent() orelse return error.TestUnexpectedResult;
    try testing.expectEqual(zlink.EventType.accept_ready, accept_ready_ev.typ);
    try testing.expectEqual(listener, accept_ready_ev.listener);

    const server_conn = try server.accept(listener);
    const server_session = server.sessions.getByConnHandle(server_conn) orelse return error.TestUnexpectedResult;
    try testing.expectEqual(zlink.TcpState.established, server_session.tcp_state);
}

// 集成测试：ACK + 载荷在同一报文中，被接受连接应依次产生 connected 和 recv_ready 事件
test "integration: tcp ack+payload same packet yields connected then recv_ready on accepted conn" {
    const testing = std.testing;

    var server_cfg = zlink.defaultConfig();
    server_cfg.iface.ip = 0xC0A80102;
    var server = try zlink.Engine.init(testing.allocator, server_cfg);
    defer server.deinit();

    var client_cfg = zlink.defaultConfig();
    client_cfg.iface.ip = 0xC0A80101;
    var client = try zlink.Engine.init(testing.allocator, client_cfg);
    defer client.deinit();

    seedArp(&client, 0xC0A80101, [_]u8{ 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01 });
    seedArp(&client, 0xC0A80102, [_]u8{ 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x02 });
    seedArp(&server, 0xC0A80102, [_]u8{ 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x02 });
    seedArp(&server, 0xC0A80101, [_]u8{ 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01 });

    const listener = try server.listen(80);
    _ = try client.connect(0xC0A80102, 80);

    var client_tx: [1518]u8 = undefined;
    const syn_frame_len = try client.writeNextTx(&client_tx);
    try testing.expect(syn_frame_len > 0);
    try ingestOne(&server, client_tx[0..syn_frame_len]);
    try testing.expect(server.pollEvent() == null);

    var server_tx: [1518]u8 = undefined;
    const syn_ack_frame_len = try server.writeNextTx(&server_tx);
    try testing.expect(syn_ack_frame_len > 0);
    try ingestOne(&client, server_tx[0..syn_ack_frame_len]);

    const connect_ev = client.pollEvent() orelse return error.TestUnexpectedResult;
    try testing.expectEqual(zlink.EventType.connected, connect_ev.typ);

    const ack_frame = try makeIpv4HandshakeAck(client_tx[0..syn_frame_len], server_tx[0..syn_ack_frame_len], "");
    try ingestOne(&server, ack_frame[0..54]);

    const accept_ready_ev = server.pollEvent() orelse return error.TestUnexpectedResult;
    try testing.expectEqual(zlink.EventType.accept_ready, accept_ready_ev.typ);
    try testing.expectEqual(listener, accept_ready_ev.listener);

    const server_conn = try server.accept(listener);
    const server_session = server.sessions.getByConnHandle(server_conn) orelse return error.TestUnexpectedResult;
    try testing.expectEqual(zlink.TcpState.established, server_session.tcp_state);

    const payload = "GET / HTTP";
    const ack_payload_frame = try makeIpv4HandshakeAck(client_tx[0..syn_frame_len], server_tx[0..syn_ack_frame_len], payload);
    try ingestOne(&server, ack_payload_frame[0 .. 14 + 20 + 20 + payload.len]);

    const recv_ev = server.pollEvent() orelse return error.TestUnexpectedResult;
    try testing.expectEqual(zlink.EventType.recv_ready, recv_ev.typ);
    try testing.expectEqual(server_conn, recv_ev.conn);
    try testing.expectEqual(@as(u32, payload.len), recv_ev.readable_bytes);

    var out: [64]u8 = undefined;
    const n = try recvInto(&server, server_conn, &out);
    try testing.expectEqual(@as(usize, payload.len), n);
    try testing.expectEqualStrings(payload, out[0..n]);
}

// 集成测试：未 accept 的连接上到达带载荷的 TCP 报文应被静默丢弃
test "integration: tcp bare payload drops on unaccepted listener" {
    const testing = std.testing;

    var server_cfg = zlink.defaultConfig();
    server_cfg.iface.ip = 0xC0A80102;
    var server = try zlink.Engine.init(testing.allocator, server_cfg);
    defer server.deinit();

    var client_cfg = zlink.defaultConfig();
    client_cfg.iface.ip = 0xC0A80101;
    var client = try zlink.Engine.init(testing.allocator, client_cfg);
    defer client.deinit();

    seedArp(&client, 0xC0A80102, [_]u8{ 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x02 });
    seedArp(&server, 0xC0A80101, [_]u8{ 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01 });

    const listener = try server.listen(80);
    _ = try client.connect(0xC0A80102, 80);

    var client_tx: [1518]u8 = undefined;
    const syn_frame_len = try client.writeNextTx(&client_tx);
    try testing.expect(syn_frame_len > 0);
    try ingestOne(&server, client_tx[0..syn_frame_len]);
    try testing.expect(server.pollEvent() == null);

    // DONT accept the connection on the server.
    // Instead, let the client get a SYN-ACK manually (we force server to send it)
    var server_tx: [1518]u8 = undefined;
    const syn_ack_frame_len = try server.writeNextTx(&server_tx);
    try testing.expect(syn_ack_frame_len > 0);
    try ingestOne(&client, server_tx[0..syn_ack_frame_len]);

    const connect_ev = client.pollEvent() orelse return error.TestUnexpectedResult;
    try testing.expectEqual(zlink.EventType.connected, connect_ev.typ);

    const ack_frame = try makeIpv4HandshakeAck(client_tx[0..syn_frame_len], server_tx[0..syn_ack_frame_len], "");
    try ingestOne(&server, ack_frame[0..54]);

    const accept_ready_ev = server.pollEvent() orelse return error.TestUnexpectedResult;
    try testing.expectEqual(zlink.EventType.accept_ready, accept_ready_ev.typ);
    try testing.expectEqual(listener, accept_ready_ev.listener);

    const payload = "GET / HTTP";
    var ack_payload_frame = try makeIpv4HandshakeAck(client_tx[0..syn_frame_len], server_tx[0..syn_ack_frame_len], payload);
    std.mem.writeInt(u32, ack_payload_frame[42..46], 0, .big);
    std.mem.writeInt(u16, ack_payload_frame[50..52], 0, .big);
    const tcp_checksum = zlink.tcp.checksumIpv4(
        std.mem.readInt(u32, ack_payload_frame[26..30], .big),
        std.mem.readInt(u32, ack_payload_frame[30..34], .big),
        zlink.tcp.TCP_HDR_MIN_SIZE + @as(u16, @intCast(payload.len)),
        ack_payload_frame[34 .. 54 + payload.len],
    );
    std.mem.writeInt(u16, ack_payload_frame[50..52], tcp_checksum, .big);

    // Server has a listener, but NO accepted conn.
    // We send an ACK+Payload packet to the server.
    try ingestOne(&server, ack_payload_frame[0 .. 14 + 20 + 20 + payload.len]);

    // Expect NO events to be generated. The packet should be silently dropped
    // or just update pending state, but NOT emit naked recv_ready.
    const unexpected_ev = server.pollEvent();
    if (unexpected_ev != null) {
        std.debug.print("UNEXPECTED EVENT: {any}\n", .{unexpected_ev});
        return error.TestUnexpectedResult;
    }
}

// 集成测试：IPv6 TCP 三次握手全过程
test "integration: ipv6 tcp three-way handshake" {
    const testing = std.testing;

    var server_cfg = zlink.defaultConfig();
    server_cfg.iface.ip = 0xC0A80102;
    server_cfg.ipv6_addr = [_]u8{ 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2 };
    var client_cfg = zlink.defaultConfig();
    client_cfg.iface.ip = 0xC0A80101;
    client_cfg.ipv6_addr = [_]u8{ 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 };

    var server = try zlink.Engine.init(testing.allocator, server_cfg);
    defer server.deinit();
    var client = try zlink.Engine.init(testing.allocator, client_cfg);
    defer client.deinit();

    const listener = try server.listen6(80);
    _ = try client.connect6(server_cfg.ipv6_addr.?, 80);

    var client_tx: [1518]u8 = undefined;
    const syn_frame_len = try client.writeNextTx(&client_tx);
    try testing.expect(syn_frame_len > 0);
    try ingestOne(&server, client_tx[0..syn_frame_len]);
    try testing.expect(server.pollEvent() == null);
    var server_tx: [1518]u8 = undefined;
    const syn_ack_frame_len = try server.writeNextTx(&server_tx);
    try testing.expect(syn_ack_frame_len > 0);
    try ingestOne(&client, server_tx[0..syn_ack_frame_len]);

    var connect_ev: ?zlink.Event = null;
    while (client.pollEvent()) |ev| {
        if (ev.typ == .connected) {
            connect_ev = ev;
            break;
        }
    }
    try testing.expect(connect_ev != null);

    const ack_frame = try makeIpv6HandshakeAck(client_tx[0..syn_frame_len], server_tx[0..syn_ack_frame_len]);
    try ingestOne(&server, ack_frame[0..74]);

    const accept_ready_ev = server.pollEvent() orelse return error.TestUnexpectedResult;
    try testing.expectEqual(zlink.EventType.accept_ready, accept_ready_ev.typ);
    try testing.expectEqual(listener, accept_ready_ev.listener);

    const server_conn = try server.accept(listener);
    const server_session = server.sessions.getByConnHandle(server_conn) orelse return error.TestUnexpectedResult;
    try testing.expectEqual(zlink.TcpState.established, server_session.tcp_state);
    try testing.expect(server.sessions.getByConnHandle(server_conn) != null);
}

// 集成测试：TCP 状态机基本转换（LISTEN→SYN_RECEIVED→ESTABLISHED 和关闭全过程）
test "integration: tcp state machine basic transitions" {
    const testing = std.testing;

    var server_cfg = zlink.defaultConfig();
    server_cfg.iface.ip = 0xC0A80101;
    var server = try zlink.Engine.init(testing.allocator, server_cfg);
    defer server.deinit();

    var client_cfg = zlink.defaultConfig();
    client_cfg.iface.ip = 0xC0A80102;
    var client = try zlink.Engine.init(testing.allocator, client_cfg);
    defer client.deinit();

    seedArp(&client, 0xC0A80101, [_]u8{ 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01 });
    seedArp(&server, 0xC0A80102, [_]u8{ 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x02 });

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
    try testing.expect(server.pollEvent() == null);

    var server_tx: [1518]u8 = undefined;
    const syn_ack_frame_len = try server.writeNextTx(&server_tx);

    // Client recv SYN-ACK -> ESTABLISHED
    try ingestOne(&client, server_tx[0..syn_ack_frame_len]);
    if (client.sessions.getByConnHandle(conn)) |session| {
        try testing.expectEqual(zlink.TcpState.established, session.tcp_state);
    }

    const connect_ev = client.pollEvent() orelse return error.TestUnexpectedResult;
    try testing.expectEqual(zlink.EventType.connected, connect_ev.typ);

    // The client engine also queued its local ACK; the test injects the
    // wire-derived cookie ACK below, so discard the engine-generated one.
    _ = try client.writeNextTx(&client_tx);

    // Server verifies ACK, then exposes an already established passive connection.
    const ack_frame = try makeIpv4HandshakeAck(client_tx[0..syn_frame_len], server_tx[0..syn_ack_frame_len], "");
    try ingestOne(&server, ack_frame[0..54]);
    const accept_ready_ev = server.pollEvent() orelse return error.TestUnexpectedResult;
    try testing.expectEqual(zlink.EventType.accept_ready, accept_ready_ev.typ);
    try testing.expectEqual(listener, accept_ready_ev.listener);

    const server_conn = try server.accept(listener);
    if (server.sessions.getByConnHandle(server_conn)) |session| {
        try testing.expectEqual(zlink.TcpState.established, session.tcp_state);
    } else {
        return error.TestUnexpectedResult;
    }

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

// 集成测试：TCP 连接关闭（客户端发送 FIN，服务端响应 ACK）
test "integration: tcp connection close" {
    const testing = std.testing;

    var server_cfg = zlink.defaultConfig();
    server_cfg.iface.ip = 0xC0A80101;
    var server = try zlink.Engine.init(testing.allocator, server_cfg);
    defer server.deinit();

    var client_cfg = zlink.defaultConfig();
    client_cfg.iface.ip = 0xC0A80102;
    var client = try zlink.Engine.init(testing.allocator, client_cfg);
    defer client.deinit();

    seedArp(&client, 0xC0A80101, [_]u8{ 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01 });
    seedArp(&server, 0xC0A80102, [_]u8{ 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x02 });

    const listener = try server.listen(80);
    const client_conn = try client.connect(0xC0A80101, 80);

    var client_tx: [1518]u8 = undefined;
    const syn_frame_len = try client.writeNextTx(&client_tx);
    try ingestOne(&server, client_tx[0..syn_frame_len]);
    try testing.expect(server.pollEvent() == null);

    var server_tx: [1518]u8 = undefined;
    const syn_ack_frame_len = try server.writeNextTx(&server_tx);
    try ingestOne(&client, server_tx[0..syn_ack_frame_len]);

    _ = client.pollEvent();
    _ = try client.writeNextTx(&client_tx);
    const ack_frame = try makeIpv4HandshakeAck(client_tx[0..syn_frame_len], server_tx[0..syn_ack_frame_len], "");
    try ingestOne(&server, ack_frame[0..54]);
    const accept_ready_ev = server.pollEvent() orelse return error.TestUnexpectedResult;
    try testing.expectEqual(zlink.EventType.accept_ready, accept_ready_ev.typ);
    try testing.expectEqual(listener, accept_ready_ev.listener);
    const server_conn = try server.accept(listener);
    const server_session = server.sessions.getByConnHandle(server_conn) orelse return error.TestUnexpectedResult;
    try testing.expectEqual(zlink.TcpState.established, server_session.tcp_state);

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

// 边界条件测试：UDP 载荷长度为 0 的报文处理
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

// 边界条件测试：UDP 载荷长度接近 MTU 极限的报文处理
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

// 边界条件测试：端口边界值（0 和 65535）的处理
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

// 边界条件测试：IPv4 地址边界值（0.0.0.0 和 255.255.255.255）的处理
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

// 错误路径测试：无效的以太网帧（太短）
test "error: invalid ethernet frame (too short)" {
    const testing = std.testing;
    var engine = try zlink.Engine.init(testing.allocator, zlink.defaultConfig());
    defer engine.deinit();

    var short_frame: [10]u8 = [_]u8{0} ** 10;
    try ingestOne(&engine, short_frame[0..]);
    try testing.expect(engine.pollEvent() == null);
}

// 错误路径测试：无效的 IPv4 头部（太短）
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

// 错误路径测试：不支持的传输层协议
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

// 错误路径测试：连接不存在的 TCP 监听器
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

// 内存泄漏检测：引擎 init/deinit 无泄漏
test "memory: engine init/deinit no leak" {
    const testing = std.testing;
    var engine = try zlink.Engine.init(testing.allocator, zlink.defaultConfig());
    engine.deinit();
}

// 内存泄漏检测：大量会话创建无泄漏
test "memory: multiple session creation no leak" {
    const testing = std.testing;
    var engine = try zlink.Engine.init(testing.allocator, zlink.defaultConfig());
    defer engine.deinit();

    var i: u16 = 0;
    while (i < 100) : (i += 1) {
        _ = try engine.openUdp(10000 + i);
    }
}

// 内存泄漏检测：长时间运行模拟无泄漏（1000 次迭代的 UDP 收发循环）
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

// 内存泄漏检测：TCP 连接生命周期（100 次迭代的 SYN 收发）无泄漏
test "memory: tcp connection lifecycle no leak" {
    const testing = std.testing;
    var engine = try zlink.Engine.init(testing.allocator, zlink.defaultConfig());
    defer engine.deinit();

    var iter: usize = 0;
    while (iter < 100) : (iter += 1) {
        const port: zlink.Port = @intCast(8080 + iter);
        const listener = try engine.listen(port);

        var syn_frame = try makeIpv4TcpFrame(
            .{ 0x00, 0x11, 0x22, 0x33, 0x44, 0x55 },
            .{ 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb },
            0xC0A80001,
            0xC0A80002,
            54321,
            port,
            zlink.tcp.TCP_FLAG_SYN,
            "",
        );

        try ingestOne(&engine, syn_frame[0..54]);

        var tx_buf: [1500]u8 = undefined;
        const syn_ack_len = try engine.writeNextTx(&tx_buf);
        const ack_frame = try makeIpv4HandshakeAck(syn_frame[0..54], tx_buf[0..syn_ack_len], "");
        try ingestOne(&engine, ack_frame[0..54]);

        const accept_ev = engine.pollEvent() orelse return error.TestUnexpectedResult;
        try testing.expectEqual(zlink.EventType.accept_ready, accept_ev.typ);
        try testing.expectEqual(listener, accept_ev.listener);

        const conn = try engine.accept(listener);
        const session = engine.sessions.getByConnHandle(conn) orelse return error.TestUnexpectedResult;
        try testing.expectEqual(zlink.TcpState.established, session.tcp_state);
    }
}

// 集成测试：引擎 ingestBatch 批量处理多个帧的正确性（100 个 UDP 帧）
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

// 集成测试：TCP 乱序重组和 SPSC 环递送（发送乱序报文，最终按序递送）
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

// 集成测试：TCP recvPacket 返回完整的载荷内容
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

// 集成测试：TCP SYN 洪水防御（10,000 个随机 SYN 不分配会话）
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
