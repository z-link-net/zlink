//! 延迟 ACK 上限定时器（RFC 1122 §4.2.3.2）单元测试。
const support = @import("engine_test_support.zig");
const std = support.std;
const types = support.types;
const config_mod = support.config_mod;
const Engine = support.Engine;
const ConnHandle = support.ConnHandle;
const tcp_mod = support.tcp_mod;
const ingestOneForTest = support.ingestOneForTest;
const drainTxForTest = support.drainTxForTest;
const simulateInboundHandshake = support.simulateInboundHandshake;

fn dataFrame(seq: u32, ack_num: u32) [59]u8 {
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
    f[42] = @truncate(ack_num >> 24);
    f[43] = @truncate(ack_num >> 16);
    f[44] = @truncate(ack_num >> 8);
    f[45] = @truncate(ack_num);
    return f;
}

fn establishedConn(engine: *Engine) types.Error!ConnHandle {
    const listener = try engine.listen(8080);
    _ = engine.pollEvent();
    try simulateInboundHandshake(engine, 8080);
    const conn = try engine.accept(listener);
    _ = engine.pollEvent();
    drainTxForTest(engine);
    try engine.setTcpRecvNext(conn, 2);
    return conn;
}

fn baseConfig() config_mod.Config {
    var cfg = config_mod.defaultConfig();
    cfg.offload.rx_gro = false;
    cfg.tcp.defer_pure_ack = true;
    cfg.tcp.delayed_ack_timeout_ms = 40;
    return cfg;
}

test "engine: deferred ACK arms bounded timer and flushes pure ACK on expiry" {
    const testing = std.testing;
    var engine = try Engine.init(testing.allocator, baseConfig());
    defer engine.deinit();
    const conn = try establishedConn(&engine);
    const session = engine.sessions.getByConnHandle(conn) orelse return error.TestUnexpectedResult;
    const ctrl = engine.sessions.getTcpCtrl(session);

    // defer_pure_ack 下单个按序数据段被推迟确认：不发纯 ACK，而是挂上限定时器。
    // ack_num 取当前 snd_nxt，保证命中数据热路径（否则会因 ack 越窗落入慢路径强制 ACK）。
    const seg = dataFrame(2, ctrl.snd_nxt);
    try ingestOneForTest(&engine, seg[0..]);
    _ = engine.pollEvent();
    try testing.expectEqual(@as(u8, 1), session.unacked_pkts);
    try testing.expect(ctrl.delayed_ack_timer_id != 0);
    try testing.expectEqual(@as(u32, 0), engine.tx.tx_ring.depth());

    // 上限之前不补发。
    const armed_at = engine.last_now_ns;
    try engine.advance(armed_at + 39 * 1_000_000);
    try testing.expectEqual(@as(u32, 0), engine.tx.tx_ring.depth());
    try testing.expectEqual(@as(u8, 1), session.unacked_pkts);

    // 到达上限：定时器触发，补发纯 ACK，并清零待确认计数与 timer id。
    try engine.advance(armed_at + 40 * 1_000_000 + 1);
    try testing.expectEqual(@as(u32, 0), ctrl.delayed_ack_timer_id);
    try testing.expectEqual(@as(u8, 0), session.unacked_pkts);
    const ack_pkt = engine.tx.tx_ring.pop() orelse return error.TestUnexpectedResult;
    defer engine.getPool().free(ack_pkt);
    const frame = ack_pkt.buf_addr[ack_pkt.data_off .. ack_pkt.data_off + ack_pkt.data_len];
    const tcp_off: usize = 14 + 20;
    const flags = frame[tcp_off + 13];
    try testing.expect((flags & tcp_mod.TCP_FLAG_ACK) != 0);
    const doff: usize = @as(usize, frame[tcp_off + 12] >> 4) * 4;
    try testing.expectEqual(@as(usize, 0), frame.len - tcp_off - doff); // 纯 ACK，无载荷
}

test "engine: piggyback clears pending ACK so delay timer does not emit extra ACK" {
    const testing = std.testing;
    var engine = try Engine.init(testing.allocator, baseConfig());
    defer engine.deinit();
    const conn = try establishedConn(&engine);
    const session = engine.sessions.getByConnHandle(conn) orelse return error.TestUnexpectedResult;
    const ctrl = engine.sessions.getTcpCtrl(session);

    const seg = dataFrame(2, ctrl.snd_nxt);
    try ingestOneForTest(&engine, seg[0..]);
    _ = engine.pollEvent();
    try testing.expect(ctrl.delayed_ack_timer_id != 0);

    // 响应数据段搭载 ACK 并清零 unacked_pkts（engine.send → finalizeQueuedTxWithSession）。
    try testing.expectEqual(@as(usize, 4), try engine.send(conn, "resp"));
    try testing.expectEqual(@as(u8, 0), session.unacked_pkts);
    drainTxForTest(&engine);

    // 定时器到期时发现无待确认数据，不应补发多余纯 ACK。
    const armed_at = engine.last_now_ns;
    try engine.advance(armed_at + 40 * 1_000_000 + 1);
    try testing.expectEqual(@as(u32, 0), ctrl.delayed_ack_timer_id);
    try testing.expectEqual(@as(u32, 0), engine.tx.tx_ring.depth());
}

test "engine: close cancels pending delayed ACK timer" {
    const testing = std.testing;
    var engine = try Engine.init(testing.allocator, baseConfig());
    defer engine.deinit();
    const conn = try establishedConn(&engine);
    const session = engine.sessions.getByConnHandle(conn) orelse return error.TestUnexpectedResult;
    const ctrl = engine.sessions.getTcpCtrl(session);

    const seg = dataFrame(2, ctrl.snd_nxt);
    try ingestOneForTest(&engine, seg[0..]);
    _ = engine.pollEvent();
    try testing.expect(ctrl.delayed_ack_timer_id != 0);

    try engine.close(conn);
    try testing.expectEqual(@as(u32, 0), ctrl.delayed_ack_timer_id);
}
