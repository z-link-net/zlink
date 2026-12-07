/// Engine 单元测试
/// Engine unit tests
///
/// 该文件包含 Engine 的所有测试用例。
/// 测试通过公开的 API 访问 Engine 功能。
pub const std = @import("std");
pub const types = @import("types.zig");
pub const config_mod = @import("config.zig");
pub const handles = @import("handles.zig");
pub const event_mod = @import("event.zig");
pub const engine_mod = @import("engine.zig");
pub const buffer_mod = @import("../mem/buffer.zig");
pub const ethernet = @import("../l2/ethernet.zig");
pub const ipv4_mod = @import("../l3/ipv4.zig");
pub const ipv6_mod = @import("../l3/ipv6.zig");
pub const icmpv4_mod = @import("../l3/icmpv4.zig");
pub const icmpv6_mod = @import("../l3/icmpv6.zig");
pub const udp_mod = @import("../l4/udp/udp.zig");
pub const tcp_mod = @import("../l4/tcp/tcp.zig");
pub const deliver_mod = @import("../session/deliver.zig");
pub const session_types_mod = @import("../session/types.zig");
pub const session_common_mod = @import("../session/common.zig");
pub const traits_mod = @import("traits.zig");
pub const session_api = @import("engine_session_api.zig");
pub const syn_cookie = @import("../l4/tcp/tcp_syn_cookie.zig");
pub const tx_mod = @import("tx/engine_tx.zig");

pub const helpers = @import("engine_helpers.zig");

pub const Engine = engine_mod.Engine;
pub const Config = config_mod.Config;
pub const ConnHandle = handles.ConnHandle;
pub const ListenerHandle = handles.ListenerHandle;
pub const Event = event_mod.Event;
pub const EventType = event_mod.EventType;
pub const EventL3Proto = event_mod.EventL3Proto;
pub const EventL4Proto = event_mod.EventL4Proto;
pub const TxFrameMeta = event_mod.TxFrameMeta;

pub fn packetHeadroom(cfg: config_mod.Config) u16 {
    return cfg.memory.packet_headroom;
}

pub fn ingestOneForTest(engine: *Engine, frame: []const u8) types.Error!void {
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

pub fn queueLenForTest(engine: *Engine, conn: ConnHandle) u16 {
    return deliver_mod.queueLenConn(engine.rx.conn_rx_queues, conn);
}

pub fn drainTxForTest(engine: *Engine) void {
    var out: [64]*buffer_mod.PacketBuf = undefined;
    while (true) {
        const n = engine.flushTx(out[0..]);
        if (n == 0) break;
        var i: usize = 0;
        while (i < n) : (i += 1) engine.getPool().free(out[i]);
    }
}

pub fn flushTxCountForTest(engine: *Engine) usize {
    var out: [64]*buffer_mod.PacketBuf = undefined;
    const n = engine.flushTx(out[0..]);
    var i: usize = 0;
    while (i < n) : (i += 1) engine.getPool().free(out[i]);
    return n;
}

pub fn enqueueOwnedPacketForTest(engine: *Engine, conn: ConnHandle, payload: []const u8) types.Error!void {
    const pkt = try engine.getPool().alloc(0, @intCast(payload.len));
    errdefer engine.getPool().free(pkt);
    try buffer_mod.copyFrom(pkt, payload);
    try deliver_mod.enqueuePacketToConn(engine.rx.conn_rx_queues, conn, pkt);
}

pub fn simulateInboundHandshakeFrom(engine: *Engine, port: u16, client_port: u16, client_seq: u32) !void {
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
    const isn = cookie.generateWithOptions(0xC0A80101, 0xC0A80102, client_port, port, slot, null);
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

pub fn simulateInboundHandshake(engine: *Engine, port: u16) !void {
    try simulateInboundHandshakeFrom(engine, port, 0x1234, 1);
}

pub fn simulateInboundHandshakeV6(engine: *Engine, port: u16) !void {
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
    const isn = cookie.generateV6WithOptions(src_ip, dst_ip, 0x1234, port, cookie.getTimestampSlot(engine.last_now_ns), null);
    std.mem.writeInt(u32, frame[58..62], 2, .big);
    std.mem.writeInt(u32, frame[62..66], isn +% 1, .big);
    frame[67] = tcp_mod.TCP_FLAG_ACK;
    try ingestOneForTest(engine, frame[0..]);
}
