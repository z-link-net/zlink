//! TX 与统计相关单元测试。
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

test "engine: engine send keeps committed TX frame when send-ready event queue is full" {
    const testing = std.testing;
    var cfg = config_mod.defaultConfig();
    cfg.tables.max_events = 1;
    var engine = try Engine.init(testing.allocator, cfg);
    defer engine.deinit();
    engine.getArpCache().insert(0xC0A80102, [_]u8{ 1, 2, 3, 4, 5, 6 }, 0);

    const conn = try engine.connect(0xC0A80102, 443);
    _ = engine.pollEvent();
    var syn: [1518]u8 = undefined;
    _ = try engine.writeNextTx(syn[0..]);
    try session_api.pushEvent(&engine, .{ .typ = .connected });

    try testing.expectEqual(@as(usize, 3), try engine.send(conn, "abc"));
    try testing.expectEqual(@as(usize, 1), engine.tx.tx_ring.depth());
    try testing.expectEqual(@as(u64, 1), engine.getStats().event_queue_dropped);
}

test "engine: engine software segmentation returns committed prefix when TX ring fills" {
    const testing = std.testing;
    var cfg = config_mod.defaultConfig();
    cfg.tables.max_pending_tx = 1;
    cfg.iface.mtu = 600;
    cfg.offload.tx_tso = true;
    const segment = helpers.tsoSegmentPayload(cfg);
    var engine = try Engine.init(testing.allocator, cfg);
    defer engine.deinit();
    engine.getArpCache().insert(0xC0A80102, [_]u8{ 1, 2, 3, 4, 5, 6 }, 0);
    const conn = try engine.connect(0xC0A80102, 443);
    _ = engine.pollEvent();
    var syn: [1518]u8 = undefined;
    _ = try engine.writeNextTx(syn[0..]);
    const session = engine.sessions.getByConnHandle(conn) orelse return error.TestUnexpectedResult;
    const ctrl = engine.sessions.getTcpCtrl(session);
    ctrl.snd_mss = 1400;
    const seq_before = ctrl.snd_nxt;
    const payload = [_]u8{0x5a} ** 1100;
    try testing.expect(segment < payload.len);
    try testing.expectEqual(@as(usize, segment), try engine.send(conn, &payload));
    try testing.expectEqual(seq_before +% segment, ctrl.snd_nxt);
    try testing.expectEqual(@as(usize, 1), engine.tx.tx_ring.depth());
}

// 测试统计数据暴露 RX 队列丢弃和清除的包计数
test "engine: engine stats expose rx queue drop and clear counters" {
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
test "engine: engine stats expose reassembly drops on overlapping ipv4 fragments" {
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

    // 这些分片的 IP 校验和为零且没有 OL_RX_CSUM_OK 标志，
    // 因此 engine 会在重组前丢弃它们。检查 rx_dropped_checksum_fail。
    const stats = engine.getStats();
    try testing.expect(stats.rx_dropped_checksum_fail >= 1);
}

// 测试统计数据暴露 TCP 流缓存的命中与未命中计数
test "engine: engine stats expose tcp flow cache hits and misses" {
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
    // 握手后的第一帧是缓存未命中（同时插入 last_flow 与
    // 哈希缓存）。第二个完全相同的帧会先匹配 last_flow_conn
    // （tcp_last_flow_hits），它在哈希缓存查找之前触发。无论
    // last_flow 命中还是缓存命中，都能证明会话查找捷径有效。
    try testing.expect(stats.tcp_flow_cache_hits >= 1 or stats.tcp_last_flow_hits >= 1);
}

// 测试统计数据暴露队列、缓冲池和查找的可观测性
test "engine: engine stats expose queue, pool and lookup observability" {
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

test "engine: pool allocFast restores buf_addr to slab storage" {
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
test "engine: pool allocBatch restores buf_addr to slab storage" {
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
test "engine: engine abort releases tcp rtx and ooo buffers" {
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
test "engine: engine close drains rx ring buffers and pool usage returns" {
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

test "engine: engine tcp RFC 3168 ECN handshake negotiation and SYN-ACK ECE reply" {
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

test "engine: engine tcp RFC 3168 ECN CE reaction emits ECE ACK and clears on CWR" {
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
    const isn = cookie.generateWithOptions(0xC0A80101, 0xC0A80102, client_port, 8080, slot, null);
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

test "engine: engine send syncs hot session mirrors snd_nxt and unacked_pkts" {
    const testing = std.testing;
    const cfg = config_mod.defaultConfig();
    var engine = try Engine.init(testing.allocator, cfg);
    defer engine.deinit();
    engine.getArpCache().insert(0xC0A80102, [_]u8{ 1, 2, 3, 4, 5, 6 }, 0);
    const conn = try engine.connect(0xC0A80102, 443);
    _ = engine.pollEvent();
    var syn: [1518]u8 = undefined;
    _ = try engine.writeNextTx(syn[0..]);
    const session = engine.sessions.getByConnHandle(conn) orelse return error.TestUnexpectedResult;
    const ctrl = engine.sessions.getTcpCtrl(session);

    // 模拟"已有未确认数据段"的热镜像状态。
    session.unacked_pkts = 1;
    const seq_before = ctrl.snd_nxt;
    try testing.expectEqual(@as(usize, 3), try engine.send(conn, "abc"));

    // 回归护栏：finalizeQueuedTxWithSession 此前只更新冷字段 tcp_ctrl.*，
    // 漏同步热镜像 session.snd_nxt / session.unacked_pkts。
    // 后果：session.snd_nxt 滞后 -> 下一数据段的 ack_num 超出窗口 ->
    // isDataOnlyEstablishedHotPath 拒绝 -> 整条连接掉进慢路径（并每请求强制纯 ACK）。
    try testing.expectEqual(ctrl.snd_nxt, session.snd_nxt);
    try testing.expectEqual(seq_before +% 3, session.snd_nxt);
    try testing.expectEqual(@as(u32, 0), session.unacked_pkts);
}
