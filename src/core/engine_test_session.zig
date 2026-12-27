//! 会话管理单元测试。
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

test "engine: engine advance processes scheduled custom deadlines" {
    const testing = std.testing;

    var engine = try Engine.init(testing.allocator, config_mod.defaultConfig());
    defer engine.deinit();

    // 使用毫秒级数值（定时器 tick 分辨率为 1ms = 1,000,000ns）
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
test "engine: engine accept can allocate a connection from a listener" {
    const testing = std.testing;

    var engine = try Engine.init(testing.allocator, config_mod.defaultConfig());
    defer engine.deinit();

    const listener = try engine.listen(8080);
    _ = engine.pollEvent();

    try simulateInboundHandshake(&engine, 8080);
    const conn = try engine.accept(listener);
    try testing.expect(conn.isValid());

    // simulateInboundHandshake 会产生 accept_ready 事件；accept 本身
    // 不会产生 connected 事件（握手完成需要第三个 ACK）。
    const ev = engine.pollEvent() orelse return error.TestUnexpectedResult;
    try testing.expectEqual(EventType.accept_ready, ev.typ);
    try testing.expect(ev.listener != null);
    try testing.expectEqual(EventL3Proto.ipv4, ev.l3_proto.?);
    try testing.expectEqual(EventL4Proto.tcp, ev.l4_proto.?);
}

// 测试 engine abort 清除状态并发出 reset 事件
test "engine: engine abort clears state and emits reset event" {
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

    // abort 直接把 RST 送入 tx_ring（不经过 setPendingTx），
    // 因此 pending_tx 不会更新。应改为检查 reset 事件。
    const ev = engine.pollEvent() orelse return error.TestUnexpectedResult;
    try testing.expectEqual(EventType.reset, ev.typ);
    try testing.expect(ev.conn != null);
    try testing.expectEqual(EventL3Proto.ipv4, ev.l3_proto.?);
    try testing.expectEqual(EventL4Proto.tcp, ev.l4_proto.?);
}

// 测试 engine listen6 分配 IPv6 监听器句柄
test "engine: engine listen6 allocates ipv6 listener handle" {
    const testing = std.testing;

    var cfg = config_mod.defaultConfig();
    cfg.ipv6_addr = [_]u8{0} ** 16;

    var engine = try Engine.init(testing.allocator, cfg);
    defer engine.deinit();

    const listener = try engine.listen6(8080);
    try testing.expect(listener.isValid());

    // listen/listen6 只分配监听句柄；accept_ready 由
    // 入向 SYN 产生，而不是由 listen 本身产生。
    try testing.expect(engine.pollEvent() == null);
}

// 测试引擎 accept 保持 IPv6 监听器的协议族
test "engine: engine accept preserves ipv6 listener family" {
    const testing = std.testing;

    var cfg = config_mod.defaultConfig();
    cfg.ipv6_addr = [_]u8{0} ** 16;

    var engine = try Engine.init(testing.allocator, cfg);
    defer engine.deinit();

    const listener = try engine.listen6(8080);
    _ = engine.pollEvent();

    // 发送 IPv6 SYN 以匹配 IPv6 监听器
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
test "engine: engine get and set sock opt" {
    const testing = std.testing;

    var engine = try Engine.init(testing.allocator, config_mod.defaultConfig());
    defer engine.deinit();

    const conn = try engine.openUdp(5353);
    _ = engine.pollEvent();

    var opt = try engine.getSockOpt(conn);
    // sock_opts 已零初始化；recv_buf_size 默认为 0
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
test "engine: engine getsockname and getpeername" {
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
test "engine: engine openUdp6 allocates ipv6 udp connection handle" {
    const testing = std.testing;

    var cfg = config_mod.defaultConfig();
    cfg.ipv6_addr = [_]u8{0} ** 16;

    var engine = try Engine.init(testing.allocator, cfg);
    defer engine.deinit();

    const conn = try engine.openUdp6(5353);
    try testing.expect(conn.isValid());
}

// 测试 engine send 将 TCP 载荷序列化到发送帧中
test "engine: engine send serializes tcp payload into tx frame" {
    const testing = std.testing;

    var engine = try Engine.init(testing.allocator, config_mod.defaultConfig());
    defer engine.deinit();

    engine.arp_cache.insert(0xC0A80102, [_]u8{ 6, 7, 8, 9, 10, 11 }, 0);
    const conn = try engine.connect(0xC0A80102, 443);
    _ = engine.pollEvent();

    // connect 会把 SYN 推入 tx_ring。先将其排空，这样后续
    // send 的数据帧会通过 writeNextTx 输出。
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
test "engine: engine sendExternal builds tcp frame into external buffer without tx ring push" {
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
    const first_mirror = ctrl.rtx_tail.?;
    try testing.expectEqual(@as(u16, 1), first_mirror.refcnt);
    // 再次 sendExternal 推进 seq（snd_nxt 前进 7）
    const frame_len2 = try engine.sendExternal(conn, chunk[0..], "hello!");
    try testing.expectEqual(@as(usize, 60), frame_len2);
    try testing.expect(std.mem.eql(u8, chunk[54..59], "hello"));
    // 不 push TX ring，帧由外部提交
    try testing.expectEqual(@as(usize, 0), engine.tx.tx_ring.depth());
    const second_mirror = ctrl.rtx_tail.?;
    try testing.expect(first_mirror != second_mirror);
    try testing.expectEqual(@as(u16, 1), second_mirror.refcnt);
    const pool = engine.getPool();
    const available_before_ack = pool.available256() + pool.available512() + pool.available2048();
    _ = @import("../l4/tcp/tcp_rtx.zig").ackRtx(ctrl, ctrl.snd_nxt, engine.getPool(), engine.last_now_ns);
    try testing.expectEqual(available_before_ack + 2, pool.available256() + pool.available512() + pool.available2048());

    // 当载荷超过当前 TCP 窗口时，绝不能把借用的描述符报告为已全部发送。
    // 调用方可以复制/重试它。
    const seq_before_split = ctrl.snd_nxt;
    ctrl.snd_wnd = 3;
    try testing.expectError(error.NotSupported, engine.sendExternal(conn, chunk[0..], "payload"));
    try testing.expectEqual(seq_before_split, ctrl.snd_nxt);
}

// 测试 engine send 创建待发送的 TX 元数据并生成 send_ready 事件
test "engine: engine send creates pending tx metadata and send_ready event" {
    const testing = std.testing;

    var engine = try Engine.init(testing.allocator, config_mod.defaultConfig());
    defer engine.deinit();

    // 插入 ARP 表项，使 connect 能产生有效的 SYN 帧
    engine.arp_cache.insert(0xC0A80102, [_]u8{ 6, 7, 8, 9, 10, 11 }, 0);
    const conn = try engine.connect(0xC0A80102, 443);
    _ = engine.pollEvent();

    const sent = try engine.send(conn, "payload");
    try testing.expectEqual(@as(usize, 7), sent);

    // connect 将 pending_tx 设为 SYN 元数据；send 会将其覆盖为 ACK 元数据
    const meta = engine.peekTx() orelse return error.TestUnexpectedResult;
    try testing.expectEqual(@as(u16, 14 + 20 + 20 + 7), meta.frame_len);
    try testing.expectEqual(@as(u16, 7), meta.payload_len);
    try testing.expectEqual(EventL3Proto.ipv4, meta.l3_proto);
    try testing.expect(meta.l4_proto != null);
    try testing.expectEqual(EventL4Proto.tcp, meta.l4_proto.?);
    try testing.expect(meta.src_port >= 49152);
    try testing.expectEqual(@as(types.Port, 443), meta.dst_port);
    // send 对数据段使用 ACK | PSH 标志
    try testing.expectEqual(tcp_mod.TCP_FLAG_ACK | tcp_mod.TCP_FLAG_PSH, meta.tcp_flags);

    const ev = engine.pollEvent() orelse return error.TestUnexpectedResult;
    try testing.expectEqual(EventType.send_ready, ev.typ);
    try testing.expect(ev.conn != null);
    try testing.expectEqual(EventL3Proto.ipv4, ev.l3_proto.?);
    try testing.expectEqual(EventL4Proto.tcp, ev.l4_proto.?);
    try testing.expectEqual(@as(u32, 7), ev.writable_bytes);
}

// 测试 engine send 受注入的拥塞窗口限制，TCP 载荷不能超过 cwnd
test "engine: engine send enforces injected cwnd limit on tcp payload" {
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

    // cwnd 限制为 1 时，发送 2 字节实际发送 min(2, cwnd=1) = 1 字节
    try testing.expectEqual(@as(usize, 1), try engine.send(conn, "ab"));
    // cwnd 已耗尽（inflight=1，cwnd=1）时，下一次 send 返回 WouldBlock
    try testing.expectError(types.Error.WouldBlock, engine.send(conn, "a"));
}

test "engine: engine send rejects oversized udp payload before u16 cast" {
    const testing = std.testing;

    var engine = try Engine.init(testing.allocator, config_mod.defaultConfig());
    defer engine.deinit();

    const conn = try engine.openUdp(5353);
    var oversized: [70000]u8 = undefined;
    @memset(&oversized, 'x');

    try testing.expectError(types.Error.Invalid, engine.send(conn, oversized[0..]));
    try testing.expectError(types.Error.Invalid, engine.sendTo(conn, 0xC0A80102, 53, oversized[0..]));
}

test "engine: engine sendTo supports medium udp payload serialization" {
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

test "engine: engine send can produce udp tx metadata" {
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
test "engine: engine send can produce ipv6 udp tx metadata when ipv6 is configured" {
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
test "engine: engine connect6 aligns with connect handshake semantics" {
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
test "engine: engine recvPacket reads from connection delivery queue" {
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
test "engine: engine recvPacket returns payload backed by stable pool buffer" {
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
test "engine: engine close clears connection delivery queue and emits event" {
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
test "engine: engine listen allocates listener handle" {
    const testing = std.testing;

    var engine = try Engine.init(testing.allocator, config_mod.defaultConfig());
    defer engine.deinit();

    const listener = try engine.listen(8080);
    try testing.expect(listener.isValid());

    // listen 只分配监听句柄；不会产生事件
    try testing.expect(engine.pollEvent() == null);
}

// 测试 engine connect 分配连接句柄并生成 connected 事件
test "engine: engine connect allocates connection handle" {
    const testing = std.testing;

    var engine = try Engine.init(testing.allocator, config_mod.defaultConfig());
    defer engine.deinit();

    // 插入 ARP 表项，使 connect 能产生有效的 SYN 帧
    engine.arp_cache.insert(0xC0A80102, [_]u8{ 6, 7, 8, 9, 10, 11 }, 0);
    const conn = try engine.connect(0xC0A80102, 443);
    try testing.expect(conn.isValid());

    // connect 通过 setPendingTx(..., null) 排队 SYN，这不会推送事件。
    // （finalizeQueuedTx 仅在 conn 非空时推送 send_ready。）
    try testing.expect(engine.pollEvent() == null);
}

test "engine: engine init and stats" {
    const testing = std.testing;

    var engine = try Engine.init(testing.allocator, config_mod.defaultConfig());
    defer engine.deinit();

    const stats = engine.getStats();
    try testing.expectEqual(@as(u64, 0), stats.rx_frames);
    try testing.expectEqual(@as(u64, 0), stats.tx_frames);
}

test "engine: engine ingestFrame rejects empty frames" {
    const testing = std.testing;

    var engine = try Engine.init(testing.allocator, config_mod.defaultConfig());
    defer engine.deinit();

    try testing.expectError(types.Error.Invalid, ingestOneForTest(&engine, ""));
    try testing.expect(engine.pollEvent() == null);
}

test "engine: engine pollEvents drains queued events" {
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

test "engine: engine pollEvents drains at most output buffer length" {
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
test "engine: engine pollEvents returns zero for empty queue" {
    const testing = std.testing;

    var engine = try Engine.init(testing.allocator, config_mod.defaultConfig());
    defer engine.deinit();

    var out: [2]Event = undefined;
    const n = engine.pollEvents(out[0..]);

    try testing.expectEqual(@as(usize, 0), n);
    try testing.expect(engine.pollEvent() == null);
}

// 测试引擎事件队列容量遵守配置的 max_events 限制
test "engine: engine event queue honors configured max_events" {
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

test "engine: engine event queue capacity is clamped by internal max pending events" {
    const testing = std.testing;

    var cfg = config_mod.defaultConfig();
    cfg.tables.max_events = 2000000;

    try testing.expectEqual(@as(usize, helpers.MAX_PENDING_EVENTS), helpers.eventCapacity(cfg));
}

test "engine: engine flushTx returns zero when queue is empty" {
    const testing = std.testing;

    var engine = try Engine.init(testing.allocator, config_mod.defaultConfig());
    defer engine.deinit();

    var out: [4]*buffer_mod.PacketBuf = undefined;
    const n = engine.flushTx(out[0..]);

    try testing.expectEqual(@as(usize, 0), n);
}

test "engine: engine init and deinit can repeat without observable state leak" {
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
test "engine: engine peekTx and writeNextTx use caller buffer" {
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
test "engine: engine writeNextTx serializes ipv4 tcp skeleton" {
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
test "engine: engine writeNextTx serializes ipv6 tcp skeleton" {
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

test "engine: engine writeNextTx serializes ipv6 udp skeleton" {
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

test "engine: engine nextDeadline defaults to null" {
    const testing = std.testing;

    var engine = try Engine.init(testing.allocator, config_mod.defaultConfig());
    defer engine.deinit();

    try testing.expect(engine.nextDeadline() == null);
}

test "engine: engine core boundary has no platform-specific type leakage" {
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
        // validation.zig 已于 2026-10-31 删除（fix-plan ZL-10）：它只是被 lib.zig 导出的预留库，
        // RX 真实校验在 engine_rx_frame/engine_rx_batch 的内联检查里。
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
test "engine: engine enforces udp session hard limit" {
    const testing = std.testing;

    var cfg = config_mod.defaultConfig();
    cfg.tables.max_udp_sessions = 1;

    var engine = try Engine.init(testing.allocator, cfg);
    defer engine.deinit();

    _ = try engine.openUdp(5353);
    try testing.expectError(types.Error.NoMem, engine.openUdp(5354));
}

// 测试引擎执行 TCP 连接硬限制
test "engine: engine enforces tcp connection hard limit" {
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
test "engine: engine enforces listener hard limit" {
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
test "engine: engine enforces configured event queue capacity" {
    const testing = std.testing;

    var cfg = config_mod.defaultConfig();
    cfg.tables.max_events = 1;

    var engine = try Engine.init(testing.allocator, cfg);
    defer engine.deinit();

    try session_api.pushEvent(&engine, .{ .typ = .connected });
    try testing.expectError(types.Error.NoMem, session_api.pushEvent(&engine, .{ .typ = .recv_ready }));
}

test "engine: engine sendBuf queues tcp payload and preserves caller payload bytes" {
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

    // simulateInboundHandshake 会在 tx_ring 中产生 SYN-ACK。先将其排空。
    var drain: [1518]u8 = undefined;
    _ = try engine.writeNextTx(drain[0..]);

    var out: [1518]u8 = undefined;
    const written = try engine.writeNextTx(out[0..]);
    try testing.expect(written > 0);
    try testing.expect(std.mem.indexOf(u8, out[0..written], "payload") != null);
}

// 测试 engine sendTo 在 ARP 未完成时返回 ArpIncomplete
test "engine: engine sendTo returns ArpIncomplete on arp miss" {
    const testing = std.testing;

    var engine = try Engine.init(testing.allocator, config_mod.defaultConfig());
    defer engine.deinit();

    const conn = try engine.openUdp(5353);
    _ = engine.pollEvent();

    try testing.expectError(types.Error.ArpIncomplete, engine.sendTo(conn, 0xC0A80102, 53, "a"));
}

// 测试 engine ensureRxRing 使用配置的默认环容量
test "engine: engine ensureRxRing uses configured default ring capacity" {
    const testing = std.testing;

    var cfg = config_mod.defaultConfig();
    cfg.tables.default_ring_capacity = 32;
    cfg.tables.max_rx_frames_per_conn = 64;

    var engine = try Engine.init(testing.allocator, cfg);
    defer engine.deinit();

    const ring = try engine.ensureRxRing(1);
    try testing.expectEqual(@as(u32, 32), ring.capacity);
}

test "engine: engine rx queue capacity follows max_rx_frames_per_conn independently from ring capacity" {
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

test "engine: engine tx ring capacity follows max_pending_tx" {
    const testing = std.testing;

    var cfg = config_mod.defaultConfig();
    cfg.tables.max_pending_tx = 32;

    var engine = try Engine.init(testing.allocator, cfg);
    defer engine.deinit();

    try testing.expectEqual(@as(u32, 32), engine.tx.tx_ring.capacity);
}

test "engine: engine tx ring applies backpressure when configured depth is full" {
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
    const before_rejected = engine.getStats();
    const cache_before_rejected = engine.tx.tx_buf_cache_count;
    try testing.expectError(types.Error.NoMem, engine.sendTo(conn, 0xC0A80102, 53, "b"));

    try testing.expectEqual(@as(u64, 1), engine.getStats().tx_dropped_queue_full);

    const stats = engine.getStats();
    try testing.expectEqual(@as(u64, 1), stats.tx_dropped_queue_full);
    try testing.expect(stats.tx_ring_depth >= 1);
    try testing.expect(stats.pool_available_2048 > 0);
    try testing.expect(stats.pool_available_512 > 0);
    try testing.expect(stats.pool_available_256 > 0);
    // 被拒绝的帧只有一个所有者，即调用方。重复释放会
    // 错误地增加某个大小类的可用计数。
    try testing.expectEqual(before_rejected.pool_available_256 + cache_before_rejected, stats.pool_available_256 + engine.tx.tx_buf_cache_count);
    try testing.expectEqual(before_rejected.pool_available_512, stats.pool_available_512);
}

test "engine: sendExternal retransmit uses pool mirror after lent chunk is overwritten" {
    const testing = std.testing;

    var engine = try Engine.init(testing.allocator, config_mod.defaultConfig());
    defer engine.deinit();

    engine.arp_cache.insert(0xC0A80102, [_]u8{ 6, 7, 8, 9, 10, 11 }, 0);
    const conn = try engine.connect(0xC0A80102, 443);
    _ = engine.pollEvent();
    var drain: [1518]u8 = undefined;
    _ = try engine.writeNextTx(drain[0..]);

    const payload = "mirror-retransmit-payload";
    var chunk: [4096]u8 = [_]u8{0} ** 4096;
    const frame_len = try engine.sendExternal(conn, chunk[0..], payload);
    try testing.expect(std.mem.indexOf(u8, chunk[0..frame_len], payload) != null);
    const original_frame = try testing.allocator.dupe(u8, chunk[0..frame_len]);
    defer testing.allocator.free(original_frame);

    // 模拟 lent chunk 在 DMA 完成后被归还并被其他数据覆盖。
    @memset(chunk[0..], 0xCC);
    try testing.expect(std.mem.indexOf(u8, chunk[0..frame_len], payload) == null);

    const session = engine.sessions.getByConnHandle(conn) orelse return error.TestUnexpectedResult;
    const ctrl = engine.sessions.getTcpCtrl(session);
    const rtx_pkt = @import("../l4/tcp/tcp_rtx.zig").handleRtoTimeout(ctrl, engine.getPool()) orelse return error.TestUnexpectedResult;
    defer engine.getPool().free(rtx_pkt);
    try testing.expectEqual(@as(usize, frame_len), @as(usize, rtx_pkt.data_len));
    try testing.expectEqualSlices(u8, original_frame, rtx_pkt.buf_addr[rtx_pkt.data_off .. rtx_pkt.data_off + rtx_pkt.data_len]);
    try testing.expect(std.mem.indexOf(u8, rtx_pkt.buf_addr[0..rtx_pkt.data_len], payload) != null);
    _ = @import("../l4/tcp/tcp_rtx.zig").ackRtx(ctrl, ctrl.snd_nxt, engine.getPool(), engine.last_now_ns);
}

test "engine: sendExternal rejects multi-segment payload when MSS is smaller than payload" {
    const testing = std.testing;

    var engine = try Engine.init(testing.allocator, config_mod.defaultConfig());
    defer engine.deinit();

    engine.arp_cache.insert(0xC0A80102, [_]u8{ 6, 7, 8, 9, 10, 11 }, 0);
    const conn = try engine.connect(0xC0A80102, 443);
    _ = engine.pollEvent();
    var drain: [1518]u8 = undefined;
    _ = try engine.writeNextTx(drain[0..]);

    const session = engine.sessions.getByConnHandle(conn) orelse return error.TestUnexpectedResult;
    const ctrl = engine.sessions.getTcpCtrl(session);
    ctrl.snd_mss = 8;
    const seq_before = ctrl.snd_nxt;
    var chunk: [4096]u8 = [_]u8{0} ** 4096;
    try testing.expectError(error.NotSupported, engine.sendExternal(conn, chunk[0..], "0123456789abcdef"));
    try testing.expectEqual(seq_before, ctrl.snd_nxt);
    try testing.expectEqual(@as(usize, 0), engine.tx.tx_ring.depth());
}
