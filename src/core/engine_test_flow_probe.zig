//! last-flow probe 零哨兵回归测试。
const support = @import("engine_test_support.zig");
const std = support.std;
const types = support.types;
const config_mod = support.config_mod;
const tcp_mod = support.tcp_mod;
const tcp_impl = @import("tcp/engine_tcp.zig");
const Engine = support.Engine;
const EventType = support.EventType;
const drainTxForTest = support.drainTxForTest;
const queueLenForTest = support.queueLenForTest;
const simulateInboundHandshakeFrom = support.simulateInboundHandshakeFrom;
const packetHeadroom = support.packetHeadroom;

fn buildSmallAckFrame(out: []u8, src_port: u16, dst_port: u16, seq: u32, ack: u32, payload: []const u8) []u8 {
    const ip_total_len = @as(usize, 20) + 20 + payload.len;
    @memset(out[0..54], 0);
    @memcpy(out[0..6], &[_]u8{ 0x00, 0x11, 0x22, 0x33, 0x44, 0x55 });
    @memcpy(out[6..12], &[_]u8{ 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb });
    out[12] = 0x08;
    out[13] = 0x00;
    out[14] = 0x45;
    std.mem.writeInt(u16, out[16..18], @intCast(ip_total_len), .big);
    out[22] = 64;
    out[23] = @intFromEnum(types.Proto.tcp);
    std.mem.writeInt(u32, out[26..30], 0xC0A80101, .big);
    std.mem.writeInt(u32, out[30..34], 0xC0A80102, .big);
    std.mem.writeInt(u16, out[34..36], src_port, .big);
    std.mem.writeInt(u16, out[36..38], dst_port, .big);
    std.mem.writeInt(u32, out[38..42], seq, .big);
    std.mem.writeInt(u32, out[42..46], ack, .big);
    out[46] = 0x50;
    out[47] = tcp_mod.TCP_FLAG_ACK;
    out[48] = 0xff;
    out[49] = 0xff;
    @memcpy(out[54 .. 54 + payload.len], payload);
    return out[0 .. 54 + payload.len];
}

test "engine_tcp: zero flow_hash does not reuse stale last-flow probe session" {
    const testing = std.testing;
    var cfg = config_mod.defaultConfig();
    cfg.offload.rx_checksum = false;

    var engine = try Engine.init(testing.allocator, cfg);
    defer engine.deinit();

    const listener = try engine.listen(8080);
    _ = engine.pollEvent();
    try simulateInboundHandshakeFrom(&engine, 8080, 0x1234, 1);
    const conn_a = try engine.accept(listener);
    _ = engine.pollEvent();
    drainTxForTest(&engine);

    const session_a = engine.sessions.getByConnHandle(conn_a) orelse return error.TestUnexpectedResult;
    const ctrl_a = engine.sessions.getTcpCtrl(session_a);
    const rcv_before = ctrl_a.rcv_nxt;
    const snd_before = ctrl_a.snd_nxt;

    // 模拟 generic parser（<64B 帧）产生的零哈希与 stale probe 状态。
    engine.perf_probe.last_flow_hash = 0;
    engine.perf_probe.last_conn_handle = conn_a;

    const payload = "X";
    var frame_buf: [64]u8 = undefined;
    const frame = buildSmallAckFrame(&frame_buf, 0x9999, 8080, rcv_before, snd_before, payload);
    const pkt = engine.getPool().alloc(0, 0) catch return error.TestUnexpectedResult;
    pkt.data_off = packetHeadroom(engine.cfg);
    @memcpy(pkt.buf_addr[pkt.data_off .. pkt.data_off + frame.len], frame);
    pkt.data_len = @intCast(frame.len);

    const meta = tcp_impl.TcpParsedMeta{
        .src_port = 0x9999,
        .dst_port = 8080,
        .seq_num = rcv_before,
        .ack_num = snd_before,
        .window = 65535,
        .flags = tcp_mod.TCP_FLAG_ACK,
        .hlen = 20,
        .payload_len = 1,
        .flow_hash = 0,
    };
    try tcp_impl.handleTcpRx(
        &engine,
        .ipv4,
        0xC0A80101,
        0xC0A80102,
        .{ 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb },
        pkt,
        meta,
        null,
        null,
        null,
    );

    // 修复前：零 flow_hash 命中 stale probe，会把 payload 投给 conn_a。
    try testing.expectEqual(@as(u16, 0), queueLenForTest(&engine, conn_a));
    const ctrl_after = engine.sessions.getTcpCtrl(session_a);
    try testing.expectEqual(rcv_before, ctrl_after.rcv_nxt);

    var delivered_to_a = false;
    while (engine.pollEvent()) |ev| {
        if (ev.typ != EventType.recv_ready) continue;
        if (ev.conn) |conn| {
            if (conn.slot == conn_a.slot) delivered_to_a = true;
        }
    }
    try testing.expect(!delivered_to_a);
}
