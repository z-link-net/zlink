//! GRO 与分片相关单元测试。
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
test "engine: engine gro merges contiguous in-order segments without changing rcv_nxt" {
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
test "engine: engine gro does not merge across a sequence gap" {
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
test "engine: engine gro does not merge segments with differing ack numbers" {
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

/// 构造一个 IPv6 分片帧：ETH(14) + IPv6(40) + FragHdr(8) + payload
/// FragHdr 的 offset/M 字段：raw = (offset_units << 3) | M（偏移以 8 字节为单位）
fn buildIpv6FragFrame(out: []u8, offset_units: u13, more: bool, id: u32, payload: []const u8) []u8 {
    const total = 14 + 40 + 8 + payload.len;
    @memset(out[0..total], 0);
    out[12] = 0x86;
    out[13] = 0xdd;
    out[14] = 0x60;
    std.mem.writeInt(u16, out[18..20], @intCast(8 + payload.len), .big);
    out[20] = 44; // Next Header = Fragment
    out[21] = 64;
    out[22] = 0x20;
    out[23] = 0x01;
    out[38] = 0x20;
    out[39] = 0x02;
    out[54] = 17; // Fragment 之后是 UDP
    const raw: u16 = (@as(u16, offset_units) << 3) | @as(u16, @intFromBool(more));
    std.mem.writeInt(u16, out[56..58], raw, .big);
    std.mem.writeInt(u32, out[58..62], id, .big);
    @memcpy(out[62 .. 62 + payload.len], payload);
    return out[0..total];
}


fn setIpv6UdpChecksum(payload: []u8, src_ip: types.Ipv6Addr, dst_ip: types.Ipv6Addr, length: u16) void {
    var cs = ~udp_mod.checksumIpv6(src_ip, dst_ip, length, payload[0..length]);
    if (cs == 0) cs = 0xFFFF;
    std.mem.writeInt(u16, payload[6..8], cs, .big);
}

/// 构造一个 IPv4 分片帧：ETH(14) + IPv4(20) + payload（全部为 UDP 字节）
fn buildIpv4FragFrame(out: []u8, offset_units: u13, more: bool, id: u16, payload: []const u8) []u8 {
    const total = 14 + 20 + payload.len;
    @memset(out[0..total], 0);
    out[12] = 0x08;
    out[13] = 0x00;
    out[14] = 0x45;
    std.mem.writeInt(u16, out[16..18], @intCast(20 + payload.len), .big);
    std.mem.writeInt(u16, out[18..20], id, .big);
    const flags_and_offset: u16 = (if (more) @as(u16, 0x2000) else 0) | (@as(u16, offset_units) & 0x1FFF);
    std.mem.writeInt(u16, out[20..22], flags_and_offset, .big);
    out[22] = 64;
    out[23] = @intFromEnum(types.Proto.udp);
    std.mem.writeInt(u32, out[26..30], 0xC0A80101, .big);
    std.mem.writeInt(u32, out[30..34], 0xC0A80102, .big);
    @memcpy(out[34 .. 34 + payload.len], payload);
    return out[0..total];
}

test "engine: engine reassembles ipv6 fragments in order" {
    const testing = std.testing;

    var engine = try Engine.init(testing.allocator, config_mod.defaultConfig());
    defer engine.deinit();

    // UDP 头(8B) + 16B 数据，按 8 字节边界切成两片
    const frag_src: types.Ipv6Addr = [_]u8{ 0x20, 0x01 } ++ [_]u8{0} ** 14;
    const frag_dst: types.Ipv6Addr = [_]u8{ 0x20, 0x02 } ++ [_]u8{0} ** 14;
    var udp_payload = [_]u8{
        0x13, 0x88, 0x14, 0xe9, 0x00, 0x18, 0x00, 0x00,
        'a',  'b',  'c',  'd',  'e',  'f',  'g',  'h',
        'i',  'j',  'k',  'l',  'm',  'n',  'o',  'p',
    };
    setIpv6UdpChecksum(&udp_payload, frag_src, frag_dst, 24);
    var first_buf: [128]u8 = undefined;
    const first = buildIpv6FragFrame(&first_buf, 0, true, 0xAABBCCDD, udp_payload[0..16]);
    var second_buf: [128]u8 = undefined;
    const second = buildIpv6FragFrame(&second_buf, 2, false, 0xAABBCCDD, udp_payload[16..24]);

    try ingestOneForTest(&engine, first);
    try ingestOneForTest(&engine, second);

    var got_recv = false;
    while (engine.pollEvent()) |ev| {
        if (ev.typ == .recv_ready) {
            got_recv = true;
            try testing.expectEqual(@as(u32, 16), ev.readable_bytes);
            try testing.expectEqual(EventL4Proto.udp, ev.l4_proto.?);
        }
    }
    try testing.expect(got_recv);
    // 2 个分片 + 重组后的整包再次进入 processFrame
    try testing.expectEqual(@as(u64, 3), engine.getStats().rx_frames);
}

test "engine: engine reassembles out-of-order ipv6 fragments" {
    const testing = std.testing;

    var engine = try Engine.init(testing.allocator, config_mod.defaultConfig());
    defer engine.deinit();

    const frag_src: types.Ipv6Addr = [_]u8{ 0x20, 0x01 } ++ [_]u8{0} ** 14;
    const frag_dst: types.Ipv6Addr = [_]u8{ 0x20, 0x02 } ++ [_]u8{0} ** 14;
    var udp_payload = [_]u8{
        0x13, 0x88, 0x14, 0xe9, 0x00, 0x18, 0x00, 0x00,
        'a',  'b',  'c',  'd',  'e',  'f',  'g',  'h',
        'i',  'j',  'k',  'l',  'm',  'n',  'o',  'p',
    };
    setIpv6UdpChecksum(&udp_payload, frag_src, frag_dst, 24);
    var first_buf: [128]u8 = undefined;
    const first = buildIpv6FragFrame(&first_buf, 0, true, 0x0f0f, udp_payload[0..16]);
    var second_buf: [128]u8 = undefined;
    const second = buildIpv6FragFrame(&second_buf, 2, false, 0x0f0f, udp_payload[16..24]);

    // 后片先到
    try ingestOneForTest(&engine, second);
    try ingestOneForTest(&engine, first);

    var got_recv = false;
    while (engine.pollEvent()) |ev| {
        if (ev.typ == .recv_ready) {
            got_recv = true;
            try testing.expectEqual(@as(u32, 16), ev.readable_bytes);
            try testing.expectEqual(EventL4Proto.udp, ev.l4_proto.?);
        }
    }
    try testing.expect(got_recv);
    try testing.expectEqual(@as(u64, 3), engine.getStats().rx_frames);
}

test "engine: engine reassembles ipv4 fragments and reseals l2 header" {
    const testing = std.testing;

    var engine = try Engine.init(testing.allocator, config_mod.defaultConfig());
    defer engine.deinit();

    // 首片：UDP 头(8B) + 8B 数据 = 16B；后续片：8B 数据（偏移 16B = 2 个 8 字节单位）
    var first_buf: [128]u8 = undefined;
    const first = buildIpv4FragFrame(&first_buf, 0, true, 0x4242, &[_]u8{
        0x13, 0x88, 0x14, 0xe9, 0x00, 0x18, 0x00, 0x00, // UDP：len=24、checksum=0
        'a',  'b',  'c',  'd',  'e',  'f',  'g',  'h',
    });
    var second_buf: [128]u8 = undefined;
    const second = buildIpv4FragFrame(&second_buf, 2, false, 0x4242, "ijklmnop");

    try ingestOneForTest(&engine, first);
    try ingestOneForTest(&engine, second);

    // 重组交付必须补齐二层头，否则 processFrame 会因 L2 长度不足丢弃
    var got_recv = false;
    while (engine.pollEvent()) |ev| {
        if (ev.typ == .recv_ready) {
            got_recv = true;
            try testing.expectEqual(@as(u32, 16), ev.readable_bytes);
            try testing.expectEqual(EventL4Proto.udp, ev.l4_proto.?);
        }
    }
    try testing.expect(got_recv);
    try testing.expectEqual(@as(u64, 3), engine.getStats().rx_frames);
}

/// 构造一个只带 SYN 标志、无选项的 IPv4 TCP 首包（54B）
fn buildIpv4SynFrame(out: []u8, src_port: u16, dst_port: u16, seq: u32) []u8 {
    @memset(out[0..54], 0);
    @memcpy(out[0..6], &[_]u8{ 0x00, 0x11, 0x22, 0x33, 0x44, 0x55 });
    out[12] = 0x08;
    out[13] = 0x00;
    out[14] = 0x45;
    std.mem.writeInt(u16, out[16..18], 40, .big);
    out[22] = 64;
    out[23] = @intFromEnum(types.Proto.tcp);
    std.mem.writeInt(u32, out[26..30], 0xC0A80101, .big);
    std.mem.writeInt(u32, out[30..34], 0x00000000, .big);
    std.mem.writeInt(u16, out[34..36], src_port, .big);
    std.mem.writeInt(u16, out[36..38], dst_port, .big);
    std.mem.writeInt(u32, out[38..42], seq, .big);
    out[46] = 0x50;
    out[47] = tcp_mod.TCP_FLAG_SYN;
    std.mem.writeInt(u16, out[48..50], 65535, .big);
    return out[0..54];
}

test "engine: engine syn-ack advertises mtu-derived mss and configured options" {
    const testing = std.testing;

    var engine = try Engine.init(testing.allocator, config_mod.defaultConfig());
    defer engine.deinit();

    _ = try engine.listen(8080);
    _ = engine.pollEvent();

    var syn_buf: [64]u8 = undefined;
    try ingestOneForTest(&engine, buildIpv4SynFrame(&syn_buf, 0x1234, 8080, 1));

    const synack = engine.tx.tx_ring.pop() orelse return error.TestUnexpectedResult;
    defer engine.getPool().free(synack);

    const f = synack.buf_addr[synack.data_off .. synack.data_off + synack.data_len];
    const tcp_off: usize = 14 + 20;
    // 数据偏移 = 8 words（20 + 12B 选项）
    try testing.expectEqual(@as(u8, 8), f[tcp_off + 12] >> 4);
    // MSS = MTU(1500) - IP(20) - TCP(20) = 1460
    try testing.expectEqualSlices(u8, &[_]u8{ 0x02, 0x04, 0x05, 0xB4 }, f[tcp_off + 20 .. tcp_off + 24]);
    // NOP + Window Scale = 配置的 rcv_wscale
    try testing.expectEqualSlices(u8, &[_]u8{ 0x01, 0x03, 0x03, engine.cfg.tcp.rcv_wscale }, f[tcp_off + 24 .. tcp_off + 28]);
    // SACK-Permitted
    try testing.expectEqualSlices(u8, &[_]u8{ 0x04, 0x02 }, f[tcp_off + 28 .. tcp_off + 30]);
}

test "engine: engine syn-ack mss follows jumbo mtu instead of 1460" {
    const testing = std.testing;

    var cfg = config_mod.defaultConfig();
    cfg.iface.mtu = 9000;
    cfg.tcp.tx_inline_payload_cap = 9000;
    var engine = try Engine.init(testing.allocator, cfg);
    defer engine.deinit();

    _ = try engine.listen(8080);
    _ = engine.pollEvent();

    var syn_buf: [64]u8 = undefined;
    try ingestOneForTest(&engine, buildIpv4SynFrame(&syn_buf, 0x1234, 8080, 1));

    const synack = engine.tx.tx_ring.pop() orelse return error.TestUnexpectedResult;
    defer engine.getPool().free(synack);

    const f = synack.buf_addr[synack.data_off .. synack.data_off + synack.data_len];
    const tcp_off: usize = 14 + 20;
    // MSS = 9000 - 40 = 8960
    try testing.expectEqual(@as(u16, 8960), std.mem.readInt(u16, f[tcp_off + 22 .. tcp_off + 24][0..2], .big));
}

test "engine: engine passive handshake clears window scale state when rcv_wscale is zero" {
    const testing = std.testing;

    var cfg = config_mod.defaultConfig();
    cfg.tcp.rcv_wscale = 0;
    cfg.tcp.enable_sack = false;
    var engine = try Engine.init(testing.allocator, cfg);
    defer engine.deinit();

    const listener = try engine.listen(8080);
    _ = engine.pollEvent();

    var syn_buf: [64]u8 = undefined;
    try ingestOneForTest(&engine, buildIpv4SynFrame(&syn_buf, 0x4321, 8080, 7));

    const synack = engine.tx.tx_ring.pop() orelse return error.TestUnexpectedResult;
    const f = synack.buf_addr[synack.data_off .. synack.data_off + synack.data_len];
    // 24B TCP 头：仅有 4B MSS 选项
    try testing.expectEqual(@as(u8, 6), f[14 + 20 + 12] >> 4);
    try testing.expectEqualSlices(u8, &[_]u8{ 0x02, 0x04 }, f[14 + 20 + 20 .. 14 + 20 + 22]);
    engine.getPool().free(synack);

    // 完成握手：会话侧不得留下 wscale 状态，MSS 取本端推导值
    const cookie = syn_cookie.SynCookie.init(
        engine.syn_cookie_key,
        engine.cfg.tcp.syn_cookie_slot_seconds,
        engine.cfg.tcp.syn_cookie_accepted_slots,
    );
    const isn = cookie.generateWithOptions(0xC0A80101, 0x00000000, 0x4321, 8080, cookie.getTimestampSlot(engine.last_now_ns), null);
    var ack_buf: [64]u8 = undefined;
    _ = buildIpv4SynFrame(&ack_buf, 0x4321, 8080, 8);
    ack_buf[47] = tcp_mod.TCP_FLAG_ACK;
    std.mem.writeInt(u32, ack_buf[42..46], isn +% 1, .big);
    try ingestOneForTest(&engine, ack_buf[0..]);

    const conn = try engine.accept(listener);
    const session = engine.sessions.getByConnHandle(conn) orelse return error.TestUnexpectedResult;
    const ctrl = engine.sessions.getTcpCtrl(session);
    try testing.expect(!ctrl.wscale_ok);
    try testing.expectEqual(@as(u8, 0), ctrl.snd_wscale);
    try testing.expectEqual(@as(u8, 0), ctrl.rcv_wscale);
    try testing.expectEqual(@as(u16, 0), ctrl.peer_mss);
    try testing.expectEqual(@as(u16, 1460), ctrl.snd_mss);
}

test "engine: SYN cookie ACK paths preserve initialization and payload ownership" {
    const testing = std.testing;
    const peer_mac = [_]u8{ 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb };
    for ([_]bool{ false, true }) |enable_options| {
        for ([_]bool{ false, true }) |with_payload| {
            var cfg = config_mod.defaultConfig();
            cfg.tcp.rcv_wscale = if (enable_options) 7 else 0;
            cfg.tcp.enable_sack = enable_options;
            var engine = try Engine.init(testing.allocator, cfg);
            defer engine.deinit();
            const listener = try engine.listen(8080);
            _ = engine.pollEvent();
            const baseline = engine.getPool().available();

            var syn_buf: [64]u8 = undefined;
            _ = buildIpv4SynFrame(&syn_buf, 0x4321, 8080, 7);
            @memcpy(syn_buf[6..12], &peer_mac);
            const syn_len: usize = if (enable_options) 58 else 54;
            if (enable_options) {
                std.mem.writeInt(u16, syn_buf[16..18], 44, .big);
                syn_buf[46] = 0x60;
                syn_buf[47] |= tcp_mod.TCP_FLAG_ECE | tcp_mod.TCP_FLAG_CWR;
                @memcpy(syn_buf[54..58], &[_]u8{ 0x01, 0x03, 0x03, 10 });
            }
            try ingestOneForTest(&engine, syn_buf[0..syn_len]);
            const isn = blk: {
                const synack = engine.tx.tx_ring.pop() orelse return error.TestUnexpectedResult;
                defer engine.getPool().free(synack);
                const frame = synack.buf_addr[synack.data_off .. synack.data_off + synack.data_len];
                break :blk std.mem.readInt(u32, frame[38..42], .big);
            };

            // 两条路径使用相同的第三 ACK，仅改变是否在 accept 前携带数据。
            const payload: []const u8 = if (with_payload) "GET / HTTP/1.1\r\n\r\n" else "";
            var ack_buf: [80]u8 = undefined;
            _ = buildIpv4SynFrame(&ack_buf, 0x4321, 8080, 8);
            @memcpy(ack_buf[6..12], &peer_mac);
            ack_buf[47] = tcp_mod.TCP_FLAG_ACK;
            if (enable_options) ack_buf[47] |= tcp_mod.TCP_FLAG_ECE;
            std.mem.writeInt(u32, ack_buf[42..46], isn +% 1, .big);
            std.mem.writeInt(u16, ack_buf[48..50], 63, .big);
            std.mem.writeInt(u16, ack_buf[16..18], @intCast(40 + payload.len), .big);
            @memcpy(ack_buf[54..][0..payload.len], payload);
            try ingestOneForTest(&engine, ack_buf[0 .. 54 + payload.len]);

            var accept_notifications: usize = 0;
            while (engine.pollEvent()) |event| {
                try testing.expect(event.typ != .connected);
                if (event.typ == .accept_ready) accept_notifications += 1;
            }
            try testing.expectEqual(@as(usize, 1), accept_notifications);
            // accept 会再次初始化 CC 和 ACK 模板，必须在此前检查第三 ACK 的初始化结果。
            const session = engine.sessions.findTcpConnForPacketFamily(0, 8080, 0xC0A80101, 0x4321, .ipv4, null) orelse return error.TestUnexpectedResult;
            const ctrl = engine.sessions.getTcpCtrl(session);
            try testing.expect(!ctrl.is_accepted);
            try testing.expectEqual(session_types_mod.TcpState.established, session.tcp_state);
            try testing.expectEqual(@as(u32, @intCast(8 + payload.len)), ctrl.rcv_nxt);
            try testing.expectEqual(isn +% 1, ctrl.snd_nxt);
            try testing.expectEqual(isn +% 1, ctrl.snd_una);
            try testing.expectEqualSlices(u8, &peer_mac, &ctrl.dst_mac);
            try testing.expectEqual(enable_options, ctrl.sack_permitted);
            try testing.expectEqual(enable_options, ctrl.ecn_enabled);
            try testing.expectEqual(enable_options, ctrl.wscale_ok);
            try testing.expectEqual(@as(u8, if (enable_options) 10 else 0), ctrl.snd_wscale);
            try testing.expectEqual(@as(u32, if (enable_options) 63 << 10 else 63), ctrl.snd_wnd);
            try testing.expectEqual(@as(u32, 0xC0A80101), session.key.remote_ip);
            try testing.expectEqual(@as(u16, 0x4321), session.key.remote_port);
            try testing.expectEqual(engine.cc.algo, ctrl.cc_algo);
            try testing.expect(ctrl.ack_template_valid);
            const conn = try engine.accept(listener);
            if (with_payload) {
                const packet = try engine.recvPacket(conn);
                defer engine.getPool().free(packet);
                try testing.expectEqualSlices(u8, payload, packet.buf_addr[packet.data_off .. packet.data_off + packet.data_len]);
            }
            try testing.expectEqual(@as(u16, 0), queueLenForTest(&engine, conn));
            try engine.abort(conn);
            drainTxForTest(&engine);
            try testing.expectEqual(baseline, engine.getPool().available());
        }
    }
}

test "engine: passive SYN cookie restores scaled peer window before HTTP response" {
    const testing = std.testing;
    var engine = try Engine.init(testing.allocator, config_mod.defaultConfig());
    defer engine.deinit();
    const listener = try engine.listen(8080);
    _ = engine.pollEvent();

    var syn_buf: [64]u8 = undefined;
    _ = buildIpv4SynFrame(&syn_buf, 0x4321, 8080, 7);
    std.mem.writeInt(u16, syn_buf[16..18], 44, .big);
    syn_buf[46] = 0x60;
    @memcpy(syn_buf[54..58], &[_]u8{ 0x01, 0x03, 0x03, 10 });
    try ingestOneForTest(&engine, syn_buf[0..58]);

    const synack = engine.tx.tx_ring.pop() orelse return error.TestUnexpectedResult;
    const f = synack.buf_addr[synack.data_off .. synack.data_off + synack.data_len];
    const isn = std.mem.readInt(u32, f[38..42], .big);
    engine.getPool().free(synack);

    var ack_buf: [64]u8 = undefined;
    _ = buildIpv4SynFrame(&ack_buf, 0x4321, 8080, 8);
    ack_buf[47] = tcp_mod.TCP_FLAG_ACK;
    std.mem.writeInt(u16, ack_buf[48..50], 63, .big);
    std.mem.writeInt(u32, ack_buf[42..46], isn +% 1, .big);
    try ingestOneForTest(&engine, ack_buf[0..54]);

    const conn = try engine.accept(listener);
    const session = engine.sessions.getByConnHandle(conn) orelse return error.TestUnexpectedResult;
    const ctrl = engine.sessions.getTcpCtrl(session);
    try testing.expect(ctrl.wscale_ok);
    try testing.expectEqual(@as(u8, 10), ctrl.snd_wscale);
    try testing.expectEqual(@as(u32, 63 << 10), ctrl.snd_wnd);
    try testing.expectEqual(@as(usize, 92), try engine.send(conn, "x" ** 92));
}

test "engine: engine connect syn carries mss and window scale options" {
    const testing = std.testing;

    var engine = try Engine.init(testing.allocator, config_mod.defaultConfig());
    defer engine.deinit();

    engine.arp_cache.insert(0xC0A80102, [_]u8{ 6, 7, 8, 9, 10, 11 }, 0);
    _ = try engine.connect(0xC0A80102, 443);

    const meta = engine.tx.pending_tx orelse return error.TestUnexpectedResult;
    // ETH(14) + IP(20) + TCP(20 + 12)
    try testing.expectEqual(@as(u16, 66), meta.frame_len);
    try testing.expectEqual(@as(u8, 12), meta.tcp_opt_len);

    // 选项字节不随 meta 携带，由 serializeTx 按同一份 Config 生成，故直接校验线上字节
    var frame_buf: [128]u8 = undefined;
    const written = try tx_mod.serializeTx(frame_buf[0..], meta, null, engine.cfg, &engine.arp_cache);
    try testing.expectEqual(@as(usize, 66), written);
    const opt_off = 14 + 20 + 20;
    try testing.expectEqualSlices(u8, &[_]u8{ 0x02, 0x04, 0x05, 0xB4 }, frame_buf[opt_off .. opt_off + 4]);
    try testing.expectEqual(@as(u8, 0x03), frame_buf[opt_off + 5]); // WS kind
    try testing.expectEqual(engine.cfg.tcp.rcv_wscale, frame_buf[opt_off + 7]);
    // 数据偏移 = (20 + 12) / 4 = 8 个字
    try testing.expectEqual(@as(u8, 8), frame_buf[14 + 20 + 12] >> 4);
}

test "engine: engine active open consumes peer mss and clamps send chunk" {
    const testing = std.testing;

    var engine = try Engine.init(testing.allocator, config_mod.defaultConfig());
    defer engine.deinit();

    const peer_ip: u32 = 0xC0A80102;
    engine.arp_cache.insert(peer_ip, [_]u8{ 6, 7, 8, 9, 10, 11 }, 0);
    const conn = try engine.connect(peer_ip, 443);
    const session = engine.sessions.getByConnHandle(conn) orelse return error.TestUnexpectedResult;
    const ctrl = engine.sessions.getTcpCtrl(session);
    const client_isn = ctrl.snd_nxt;
    const local_port = session.key.local_port;

    // SYN-ACK：MSS 1400 + NOP/WS=3，窗口 65535
    var synack: [62]u8 = undefined;
    @memset(synack[0..], 0);
    @memcpy(synack[0..6], &[_]u8{ 0x00, 0x11, 0x22, 0x33, 0x44, 0x55 });
    synack[12] = 0x08;
    synack[13] = 0x00;
    synack[14] = 0x45;
    std.mem.writeInt(u16, synack[16..18], 20 + 28, .big);
    synack[22] = 64;
    synack[23] = @intFromEnum(types.Proto.tcp);
    std.mem.writeInt(u32, synack[26..30], peer_ip, .big);
    std.mem.writeInt(u32, synack[30..34], engine.cfg.iface.ip, .big);
    std.mem.writeInt(u16, synack[34..36], 443, .big);
    std.mem.writeInt(u16, synack[36..38], local_port, .big);
    std.mem.writeInt(u32, synack[38..42], 0x11223344, .big);
    std.mem.writeInt(u32, synack[42..46], client_isn +% 1, .big);
    synack[46] = 0x70; // 7 words
    synack[47] = tcp_mod.TCP_FLAG_SYN | tcp_mod.TCP_FLAG_ACK;
    std.mem.writeInt(u16, synack[48..50], 65535, .big);
    @memcpy(synack[54..58], &[_]u8{ 0x02, 0x04, 0x05, 0x78 }); // MSS 1400
    @memcpy(synack[58..62], &[_]u8{ 0x01, 0x03, 0x03, 0x03 }); // NOP + WS=3
    try ingestOneForTest(&engine, synack[0..]);

    try testing.expectEqual(@as(u16, 1400), ctrl.peer_mss);
    try testing.expectEqual(@as(u16, 1400), ctrl.snd_mss);
    try testing.expect(ctrl.wscale_ok);
    try testing.expectEqual(@as(u8, 3), ctrl.snd_wscale);
    try testing.expectEqual(engine.cfg.tcp.rcv_wscale, ctrl.rcv_wscale);

    // 单段被压到协商 MSS
    var payload: [3000]u8 = undefined;
    @memset(payload[0..], 'x');
    try testing.expectEqual(@as(usize, 1400), try engine.send(conn, payload[0..]));
}

/// 构造一个带正确 IP/UDP 校验和的 IPv4 UDP 帧（RX 路径默认会校校验和）
fn buildIpv4UdpFrameForTest(
    out: []u8,
    src_ip: types.Ipv4Addr,
    dst_ip: types.Ipv4Addr,
    src_port: u16,
    dst_port: u16,
    payload: []const u8,
) []u8 {
    const total = 14 + 20 + 8 + payload.len;
    @memset(out[0..total], 0);
    @memcpy(out[0..6], &[_]u8{ 0x00, 0x11, 0x22, 0x33, 0x44, 0x55 });
    @memcpy(out[6..12], &[_]u8{ 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb });
    out[12] = 0x08;
    out[13] = 0x00;
    out[14] = 0x45;
    std.mem.writeInt(u16, out[16..18], @intCast(20 + 8 + payload.len), .big);
    out[22] = 64;
    out[23] = @intFromEnum(types.Proto.udp);
    std.mem.writeInt(u32, out[26..30], src_ip, .big);
    std.mem.writeInt(u32, out[30..34], dst_ip, .big);
    std.mem.writeInt(u16, out[24..26], ipv4_mod.computeChecksumBytes(out[14..34]), .big);

    std.mem.writeInt(u16, out[34..36], src_port, .big);
    std.mem.writeInt(u16, out[36..38], dst_port, .big);
    std.mem.writeInt(u16, out[38..40], @intCast(8 + payload.len), .big);
    @memcpy(out[42 .. 42 + payload.len], payload);
    // udp_mod.checksumIpv4 返回未取反的折叠和，写入字段需取反；0 保留给“未计算”
    var cs = ~udp_mod.checksumIpv4(src_ip, dst_ip, @intCast(8 + payload.len), out[34 .. 42 + payload.len]);
    if (cs == 0) cs = 0xFFFF;
    std.mem.writeInt(u16, out[40..42], cs, .big);
    return out[0..total];
}

// 端到端：带 Hop-by-Hop 扩展头的 IPv6 UDP 包能被解析并投递到 IPv6 UDP 会话
// （Phase 1 在 engine_test.zig 重建时丢失的一条 e2e，Phase 3 补回）
test "engine: engine delivers ipv6 udp carrying hop-by-hop header" {
    const testing = std.testing;

    const local_ip: types.Ipv6Addr = [_]u8{ 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2 };
    const remote_ip: types.Ipv6Addr = [_]u8{ 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 };

    var cfg = config_mod.defaultConfig();
    cfg.ipv6_addr = local_ip;
    var engine = try Engine.init(testing.allocator, cfg);
    defer engine.deinit();

    const conn = try engine.openUdp6(5353);
    _ = engine.pollEvent();

    // ETH(14) + IPv6(40) + HBH(8) + UDP(8) + payload(4)
    var frame: [14 + 40 + 8 + 8 + 4]u8 = [_]u8{0} ** (14 + 40 + 8 + 8 + 4);
    @memcpy(frame[0..6], &[_]u8{ 0x00, 0x11, 0x22, 0x33, 0x44, 0x55 });
    @memcpy(frame[6..12], &[_]u8{ 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb });
    frame[12] = 0x86;
    frame[13] = 0xdd;
    frame[14] = 0x60;
    std.mem.writeInt(u16, frame[18..20], 8 + 8 + 4, .big);
    frame[20] = 0; // Next Header = Hop-by-Hop Options
    frame[21] = 64;
    @memcpy(frame[22..38], &remote_ip);
    @memcpy(frame[38..54], &local_ip);
    frame[54] = @intFromEnum(types.Proto.udp); // HBH 之后是 UDP
    frame[55] = 0; // Hdr Ext Len = 0 → 8 字节
    // 选项区保持 Pad1（全 0）
    std.mem.writeInt(u16, frame[62..64], 40000, .big);
    std.mem.writeInt(u16, frame[64..66], 5353, .big);
    std.mem.writeInt(u16, frame[66..68], 12, .big);
    @memcpy(frame[70..74], "pong");
    var udp_csum = ~udp_mod.checksumIpv6(remote_ip, local_ip, 12, frame[62..74]);
    if (udp_csum == 0) udp_csum = 0xFFFF;
    std.mem.writeInt(u16, frame[68..70], udp_csum, .big);

    try ingestOneForTest(&engine, frame[0..]);

    var got = false;
    while (engine.pollEvent()) |ev| {
        try testing.expect(ev.typ != .err);
        if (ev.typ == .recv_ready) {
            got = true;
            try testing.expectEqual(conn, ev.conn.?);
            try testing.expectEqual(EventL3Proto.ipv6, ev.l3_proto.?);
            try testing.expectEqual(EventL4Proto.udp, ev.l4_proto.?);
            try testing.expectEqual(@as(u32, 4), ev.readable_bytes);
        }
    }
    try testing.expect(got);
    try testing.expectEqual(@as(u64, 0), engine.getStats().rx_dropped_unsupported_proto);
}

// 无监听会话的 UDP 包应回 ICMPv4 Destination Unreachable / Code 3（Port Unreachable）
test "engine: engine replies icmpv4 port unreachable for unlistened udp" {
    const testing = std.testing;

    var engine = try Engine.init(testing.allocator, config_mod.defaultConfig());
    defer engine.deinit();

    var frame_buf: [128]u8 = undefined;
    const frame = buildIpv4UdpFrameForTest(&frame_buf, 0xC0A80101, 0xC0A80102, 0x1234, 5353, "dns!");
    try ingestOneForTest(&engine, frame);
    while (engine.pollEvent() != null) {}

    try testing.expectEqual(@as(u64, 1), engine.getStats().icmp_errors_sent);

    const pkt = engine.tx.tx_ring.pop() orelse return error.TestUnexpectedResult;
    defer engine.getPool().free(pkt);
    const data = pkt.buf_addr[pkt.data_off .. pkt.data_off + pkt.data_len];

    // L2：目的 MAC 换成原始包的源 MAC，类型 IPv4
    try testing.expectEqualSlices(u8, frame[6..12], data[0..6]);
    try testing.expectEqual(ethernet.ETHER_TYPE_IPV4, std.mem.readInt(u16, data[12..14], .big));
    // IPv4：源/目的互换，协议为 ICMP
    try testing.expectEqual(@as(u8, 0x45), data[14]);
    try testing.expectEqual(@as(u8, @intFromEnum(types.Proto.icmp)), data[23]);
    try testing.expectEqual(@as(u32, 0xC0A80102), std.mem.readInt(u32, data[26..30], .big));
    try testing.expectEqual(@as(u32, 0xC0A80101), std.mem.readInt(u32, data[30..34], .big));
    try testing.expectEqual(@as(u16, 20 + 8 + 32), std.mem.readInt(u16, data[16..18], .big));
    // ICMP：Type 3 / Code 3，校验和自校验
    try testing.expectEqual(icmpv4_mod.ICMPV4_DEST_UNREACH, data[34]);
    try testing.expectEqual(icmpv4_mod.ICMPV4_CODE_PORT_UNREACH, data[35]);
    try testing.expectEqual(@as(u16, 0xFFFF), icmpv4_mod.checksum(data[34..]));
    // 回填内容就是原始 IP 包（IP 头 + UDP 头 + 载荷）
    try testing.expectEqualSlices(u8, frame[14..], data[42..]);
}

// 无监听会话的 IPv6 UDP 包应回 ICMPv6 Destination Unreachable / Code 4（Port Unreachable）
test "engine: engine replies icmpv6 port unreachable for unlistened udp" {
    const testing = std.testing;

    const local_ip: types.Ipv6Addr = [_]u8{ 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2 };
    const remote_ip: types.Ipv6Addr = [_]u8{ 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 };

    var cfg = config_mod.defaultConfig();
    cfg.ipv6_addr = local_ip;
    var engine = try Engine.init(testing.allocator, cfg);
    defer engine.deinit();

    var frame: [14 + 40 + 8 + 4]u8 = [_]u8{0} ** (14 + 40 + 8 + 4);
    @memcpy(frame[0..6], &[_]u8{ 0x00, 0x11, 0x22, 0x33, 0x44, 0x55 });
    @memcpy(frame[6..12], &[_]u8{ 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb });
    frame[12] = 0x86;
    frame[13] = 0xdd;
    frame[14] = 0x60;
    std.mem.writeInt(u16, frame[18..20], 8 + 4, .big);
    frame[20] = @intFromEnum(types.Proto.udp);
    frame[21] = 64;
    @memcpy(frame[22..38], &remote_ip);
    @memcpy(frame[38..54], &local_ip);
    std.mem.writeInt(u16, frame[54..56], 40000, .big);
    std.mem.writeInt(u16, frame[56..58], 5353, .big);
    std.mem.writeInt(u16, frame[58..60], 12, .big);
    @memcpy(frame[62..66], "abcd");
    var udp_csum = ~udp_mod.checksumIpv6(remote_ip, local_ip, 12, frame[54..66]);
    if (udp_csum == 0) udp_csum = 0xFFFF;
    std.mem.writeInt(u16, frame[60..62], udp_csum, .big);

    try ingestOneForTest(&engine, frame[0..]);
    while (engine.pollEvent() != null) {}

    try testing.expectEqual(@as(u64, 1), engine.getStats().icmp_errors_sent);

    const pkt = engine.tx.tx_ring.pop() orelse return error.TestUnexpectedResult;
    defer engine.getPool().free(pkt);
    const data = pkt.buf_addr[pkt.data_off .. pkt.data_off + pkt.data_len];

    try testing.expectEqualSlices(u8, frame[6..12], data[0..6]);
    try testing.expectEqual(ethernet.ETHER_TYPE_IPV6, std.mem.readInt(u16, data[12..14], .big));
    try testing.expectEqual(@as(u8, 0x60), data[14]);
    try testing.expectEqual(ipv6_mod.IPV6_NEXT_ICMPV6, data[20]);
    try testing.expectEqualSlices(u8, &local_ip, data[22..38]); // 源 = 原始包目的地址
    try testing.expectEqualSlices(u8, &remote_ip, data[38..54]); // 目的 = 原始包源地址
    // ICMPv6：Type 1 / Code 4，校验和含伪首部
    try testing.expectEqual(icmpv6_mod.ICMPV6_DEST_UNREACH, data[54]);
    try testing.expectEqual(icmpv6_mod.ICMPV6_CODE_PORT_UNREACH, data[55]);
    try testing.expectEqual(@as(u16, 0xFFFF), icmpv6_mod.checksumIpv6(local_ip, remote_ip, data[54..]));
    // 回填内容就是原始 IP 包
    try testing.expectEqualSlices(u8, frame[14..], data[62..]);
}

// RFC 1122 §3.2.2：多播源不得触发 ICMP 差错
test "engine: engine suppresses icmp error for multicast ipv4 source" {
    const testing = std.testing;

    var engine = try Engine.init(testing.allocator, config_mod.defaultConfig());
    defer engine.deinit();

    var frame_buf: [128]u8 = undefined;
    const frame = buildIpv4UdpFrameForTest(&frame_buf, 0xEF010101, 0xC0A80102, 0x1234, 5353, "dns!");
    try ingestOneForTest(&engine, frame);
    while (engine.pollEvent() != null) {}

    const stats = engine.getStats();
    try testing.expectEqual(@as(u64, 0), stats.icmp_errors_sent);
    try testing.expectEqual(@as(u64, 1), stats.icmp_errors_suppressed);
    try testing.expectEqual(@as(?*buffer_mod.PacketBuf, null), engine.tx.tx_ring.pop());
}

// 限速：rx_frames 落在预算之外的窗口位置时不再生成差错
test "engine: engine rate limits icmp port unreachable by rx window" {
    const testing = std.testing;

    var cfg = config_mod.defaultConfig();
    cfg.tcp.icmp_rate_window_frames = 4;
    cfg.tcp.icmp_rate_budget_frames = 1;

    var engine = try Engine.init(testing.allocator, cfg);
    defer engine.deinit();

    var frame_buf: [128]u8 = undefined;
    const frame = buildIpv4UdpFrameForTest(&frame_buf, 0xC0A80101, 0xC0A80102, 0x1234, 5353, "dns!");

    // 下一帧的 rx_frames 计为 3 → 3 % 4 = 3 > 1 → 限速
    engine.stats.rx_frames = 2;
    try ingestOneForTest(&engine, frame);
    while (engine.pollEvent() != null) {}
    try testing.expectEqual(@as(u64, 0), engine.getStats().icmp_errors_sent);
    try testing.expectEqual(@as(u64, 1), engine.getStats().icmp_errors_suppressed);

    // 再下一帧 rx_frames = 4 → 4 % 4 = 0 → 允许
    try ingestOneForTest(&engine, frame);
    while (engine.pollEvent() != null) {}
    try testing.expectEqual(@as(u64, 1), engine.getStats().icmp_errors_sent);
}

// ZL-06：timers/tcp 三个"说谎字段"必须真正进入运行时对象
test "engine: engine wires arp/ndp timeouts and tcp init cwnd from config" {
    const testing = std.testing;

    var cfg = config_mod.defaultConfig();
    cfg.iface.mac = [_]u8{ 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff };
    cfg.timers.arp_cache_timeout_ms = 1500;
    cfg.timers.ndp_cache_timeout_ms = 2500;
    cfg.tcp.init_cwnd_segments = 3;

    var engine = try Engine.init(testing.allocator, cfg);
    defer engine.deinit();

    // cfg.timers.arp_cache_timeout_ms → ArpCache 老化时间
    try testing.expectEqual(@as(u64, 1500) * std.time.ns_per_ms, engine.arp_cache.timeout_ns);
    engine.arp_cache.insert(0xC0A80102, [_]u8{ 6, 7, 8, 9, 10, 11 }, 0);
    try testing.expect(engine.arp_cache.lookup(0xC0A80102, 1400 * std.time.ns_per_ms) != null);
    try testing.expect(engine.arp_cache.lookup(0xC0A80102, 1600 * std.time.ns_per_ms) == null);

    // cfg.timers.ndp_cache_timeout_ms → NeighborCache REACHABLE 期
    try testing.expectEqual(@as(u64, 2500) * std.time.ns_per_ms, engine.ndp_cache.reachable_time_ns);
    const peer6 = [_]u8{ 0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x22 };
    engine.ndp_cache.insert(peer6, [_]u8{ 2, 0, 0, 0, 0, 0x22 }, false, 0);
    try testing.expect(engine.ndp_cache.lookup(peer6, 2400 * std.time.ns_per_ms) != null);
    try testing.expect(engine.ndp_cache.lookup(peer6, 2600 * std.time.ns_per_ms) == null);

    // cfg.tcp.init_cwnd_segments → initCc 初值（ccInit 重置后仍保持）
    const tcp_ctrl = &engine.sessions.tcp.cold[0];
    tcp_ctrl.initCc(.newreno, 1460, 0, cfg.tcp.init_cwnd_segments);
    try testing.expectEqual(@as(u32, 1460 * 3), tcp_ctrl.newreno.cwnd);
    const cc = tcp_ctrl.getCc(traits_mod.noop());
    cc.init(cc.ctx);
    try testing.expectEqual(@as(u32, 1460 * 3), cc.cwnd(cc.ctx));
}

// ZL-07：listener_buckets/listener_groups 删掉后，监听器统计必须复用 TCP 表的真实桶深
//
// F-17（2026-10-31 已修）：`ProtocolTable.bucketStatsAll()` 以前只遍历 `shard.buckets`，
// 而插入实际走 `level1_groups/level2_groups`，导致统计恒为 0。现在组相联组的占用路数
// 也计入承载槽，因此单个监听器条目就能让统计变成 1。
test "engine: listener collision stats reflect the shared tcp table" {
    const testing = std.testing;
    var cfg = config_mod.defaultConfig();
    cfg.iface.mac = [_]u8{ 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff };

    var engine = try Engine.init(testing.allocator, cfg);
    defer engine.deinit();

    // 空表：没有任何承载槽被占用
    try testing.expectEqual(@as(u32, 0), engine.sessions.getMaxCollisionChainLength(true));

    _ = try engine.listen(8080);

    // 监听器条目落进 Level-1 组相联，必须被统计到（修复前这里恒为 0）
    try testing.expectEqual(@as(u32, 1), engine.sessions.getMaxCollisionChainLength(true));
    try testing.expectEqual(@as(u32, 100), engine.sessions.getAverageBucketDepthX100(true));

    try testing.expectEqual(
        engine.sessions.getMaxCollisionChainLength(false),
        engine.sessions.getMaxCollisionChainLength(true),
    );
    try testing.expectEqual(
        engine.sessions.getAverageBucketDepthX100(false),
        engine.sessions.getAverageBucketDepthX100(true),
    );
}

// F-17：`bucketStatsAll()` 必须把“组相联组的占用路数”和“主桶链的链长”都算进来
// 同一条 full_hash 连插 17 个条目：8 个填满 Level-1 组、8 个填满 Level-2 组、
// 第 17 个落主桶链，因此单槽最大条目数为 8，非空槽平均条目数为 17/3。
test "engine: ProtocolTable.bucketStatsAll counts groups and the main bucket chain" {
    const testing = std.testing;
    const Hot = struct {
        key: session_types_mod.PcbKey = .{ .proto = .tcp, .family = .ipv4, .local_ip = 0, .local_port = 0, .remote_ip = 0, .remote_port = 0 },
        next: u32 = session_common_mod.INVALID_IDX,
        slot_index: u32 = 0,
        in_use: bool = false,
    };
    const Cold = struct {};

    var table = try session_common_mod.ProtocolTable(.tcp, Hot, Cold).init(testing.allocator, 64, 32);
    defer table.deinit();

    try testing.expectEqual(@as(u32, 0), table.bucketStatsAll().max_chain);
    try testing.expectEqual(@as(u32, 0), table.bucketStatsAll().avg_depth_x100);

    for (0..17) |i| {
        const idx = try table.alloc();
        const s = &table.hot[idx];
        s.key.local_port = @intCast(i + 1);
        table.bind(s, 0);
    }

    const stats = table.bucketStatsAll();
    try testing.expectEqual(@as(u32, 8), stats.max_chain);
    try testing.expectEqual(@as(u32, 566), stats.avg_depth_x100); // (8 + 8 + 1) * 100 / 3
}

// ZL-08：监听器与 TCP 连接共用槽位池；槽位用尽时 connect() 必须明确失败
test "engine: listen consumes the tcp slot pool and connect reports NoMem" {
    const testing = std.testing;
    var cfg = config_mod.defaultConfig();
    cfg.iface.mac = [_]u8{ 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff };
    cfg.tables.max_tcp_conn = 1;
    cfg.tables.max_listeners = 1;

    var engine = try Engine.init(testing.allocator, cfg);
    defer engine.deinit();

    _ = try engine.listen(8080);
    try testing.expectError(types.Error.NoMem, engine.connect(0xC0A80102, 80));
}

// ZL-10：core/validation.zig 已删除，lib.zig 不得再导出它（防回滚）
test "engine: lib does not re-export the removed validation module" {
    const testing = std.testing;
    const lib_src = @embedFile("../lib.zig");
    try testing.expect(std.mem.indexOf(u8, lib_src, "validation.zig") == null);
}

test "engine: udp send does not reuse another destination MAC" {
    const testing = std.testing;
    var engine = try Engine.init(testing.allocator, config_mod.defaultConfig());
    defer engine.deinit();
    const conn = try engine.openUdp(5353);
    _ = engine.pollEvent();
    engine.getArpCache().insertPermanent(0xC0A80102, .{ 2, 3, 4, 5, 6, 7 });
    try testing.expectEqual(@as(usize, 1), try engine.sendTo(conn, 0xC0A80102, 53, "a"));
    drainTxForTest(&engine);
    try testing.expectError(types.Error.ArpIncomplete, engine.sendTo(conn, 0xC0A80103, 53, "b"));
    try testing.expectEqual(@as(usize, 0), flushTxCountForTest(&engine));
    const second_mac = [_]u8{ 8, 9, 10, 11, 12, 13 };
    engine.getArpCache().insertPermanent(0xC0A80103, second_mac);
    try testing.expectEqual(@as(usize, 1), try engine.sendTo(conn, 0xC0A80103, 53, "b"));
    var frame: [1518]u8 = undefined;
    const size = try engine.writeNextTx(&frame);
    try testing.expect(size >= 42);
    try testing.expectEqualSlices(u8, &second_mac, frame[0..6]);
}

test "engine: ARP requests are broadcast bounded and owner released" {
    const testing = std.testing;
    var engine = try Engine.init(testing.allocator, config_mod.defaultConfig());
    defer engine.deinit();
    try testing.expectError(types.Error.Invalid, engine.requestArp(0, 1));
    try testing.expect(try engine.requestArp(0xC0A80102, 1));
    try testing.expect(!try engine.requestArp(0xC0A80103, 2));
    var frame: [1518]u8 = undefined;
    const size = try engine.writeNextTx(&frame);
    try testing.expectEqual(@as(usize, 60), size);
    try testing.expectEqualSlices(u8, &([_]u8{0xff} ** 6), frame[0..6]);
    try testing.expectEqual(@as(u16, ethernet.ETHER_TYPE_ARP), std.mem.readInt(u16, frame[12..14], .big));
    try testing.expectEqual(@as(u16, 1), std.mem.readInt(u16, frame[20..22], .big));
    try testing.expectEqual(@as(u32, 0xC0A80102), std.mem.readInt(u32, frame[38..42], .big));
    try testing.expect(try engine.requestArp(0xC0A80103, 100 * std.time.ns_per_ms + 1));
    try testing.expectEqual(@as(usize, 1), flushTxCountForTest(&engine));
}

test "engine: ARP request ring pressure returns buffer and permits retry" {
    const testing = std.testing;
    var cfg = config_mod.defaultConfig();
    cfg.tables.max_pending_tx = 2;
    var engine = try Engine.init(testing.allocator, cfg);
    defer engine.deinit();
    const initial = engine.getPool().available256();
    try testing.expect(try engine.requestArp(0xC0A80102, 1));
    try testing.expect(try engine.requestArp(0xC0A80103, 100 * std.time.ns_per_ms + 1));
    const before_full = engine.getPool().available256();
    const retry_at = 200 * std.time.ns_per_ms + 1;
    try testing.expectError(types.Error.QueueFull, engine.requestArp(0xC0A80104, retry_at));
    try testing.expectEqual(before_full, engine.getPool().available256());
    try testing.expectEqual(@as(usize, 2), flushTxCountForTest(&engine));
    try testing.expectEqual(initial, engine.getPool().available256());
    try testing.expect(try engine.requestArp(0xC0A80104, retry_at));
    try testing.expectEqual(@as(usize, 1), flushTxCountForTest(&engine));
    try testing.expectEqual(initial, engine.getPool().available256());
}

test "engine: UDP off-link destination uses gateway MAC but preserves destination IP" {
    const testing = std.testing;
    var cfg = config_mod.defaultConfig();
    cfg.iface.ip = 0x0a460001;
    cfg.iface.netmask = 0xffffff00;
    cfg.iface.gw = 0x0a460002;
    var engine = try Engine.init(testing.allocator, cfg);
    defer engine.deinit();
    const conn = try engine.openUdp(53080);
    _ = engine.pollEvent();
    const gateway_mac = [_]u8{ 2, 3, 4, 5, 6, 7 };
    engine.getArpCache().insertPermanent(0x0a460002, gateway_mac);
    try testing.expectEqual(@as(usize, 1), try engine.sendTo(conn, 0x01010101, 53, "x"));
    var frame: [1518]u8 = undefined;
    const size = try engine.writeNextTx(&frame);
    try testing.expect(size >= 43);
    try testing.expectEqualSlices(u8, &gateway_mac, frame[0..6]);
    try testing.expectEqual(@as(u32, 0x01010101), std.mem.readInt(u32, frame[30..34], .big));

    // 复用的 UDP 模板必须跟随已变更的网关邻居 MAC。
    const replacement_mac = [_]u8{ 2, 9, 10, 11, 12, 13 };
    engine.getArpCache().insertPermanent(0x0a460002, replacement_mac);
    try testing.expectEqual(@as(usize, 1), try engine.sendTo(conn, 0x01010101, 53, "y"));
    _ = try engine.writeNextTx(&frame);
    try testing.expectEqualSlices(u8, &replacement_mac, frame[0..6]);
    engine.getArpCache().remove(0x0a460002);
    try testing.expectError(types.Error.ArpIncomplete, engine.sendTo(conn, 0x01010101, 53, "z"));
    try testing.expectEqual(@as(usize, 0), flushTxCountForTest(&engine));

    // 显式默认路由可能选择不同的下一跳网关。
    const route_mac = [_]u8{ 2, 20, 21, 22, 23, 24 };
    try engine.routes.addRoute(0, 0, 0x0a460004, 0, 1);
    engine.getArpCache().insertPermanent(0x0a460004, route_mac);
    try testing.expectEqual(@as(usize, 1), try engine.sendTo(conn, 0x01010101, 53, "r"));
    _ = try engine.writeNextTx(&frame);
    try testing.expectEqualSlices(u8, &route_mac, frame[0..6]);
}

test "engine: connected UDP route takes precedence over a default gateway route" {
    const testing = std.testing;
    var cfg = config_mod.defaultConfig();
    cfg.iface.ip = 0x0a460001;
    cfg.iface.netmask = 0xffffff00;
    cfg.iface.gw = 0x0a460002;
    var engine = try Engine.init(testing.allocator, cfg);
    defer engine.deinit();
    try engine.routes.addRoute(0, 0, 0x0a460002, 0, 1);
    const conn = try engine.openUdp(53080);
    _ = engine.pollEvent();
    const direct_mac = [_]u8{ 2, 11, 12, 13, 14, 15 };
    engine.getArpCache().insertPermanent(0x0a460003, direct_mac);
    try testing.expectEqual(@as(usize, 1), try engine.sendTo(conn, 0x0a460003, 53, "x"));
    var frame: [1518]u8 = undefined;
    _ = try engine.writeNextTx(&frame);
    try testing.expectEqualSlices(u8, &direct_mac, frame[0..6]);
}
