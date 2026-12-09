//! ZLink 性能探针测试。
///
/// 目标：
/// - 仅覆盖当前稳定 API 的真实调用路径
/// - 性能数据仅作趋势参考，不作回归门槛（Debug 模式）
/// - 区分 correctness（单测）/ integration（integration_test）/ perf（本文件）
///
/// ═══════════════════════════════════════════════════════════
/// 前提条件 (Prerequisites)
/// ═══════════════════════════════════════════════════════════
///
/// 构建模式：
/// - 当前在 Debug 模式下运行，数据不可作基准
/// - 如需正式性能结论，请使用 -Doptimize=ReleaseFast
///
/// 环境要求：
/// - 需要支持 std.os.linux.clock_gettime 的 Linux 环境
/// - 测试结果受系统负载影响，仅供参考
///
/// 性能基准（Debug build，仅供参考）：
/// - 以太网解析: ~80 ns/op
/// - IPv4 解析: ~260 ns/op
/// - TCP 往返: ~450 ns/op
/// - Session 查找: ~35 ns/op (O(n))
/// - 内存拷贝: ~16 ns/op (64 字节)
///
/// ═══════════════════════════════════════════════════════════
/// 测试覆盖范围 (Test Coverage)
/// ═══════════════════════════════════════════════════════════
///
/// 仅覆盖当前真实存在且稳定的模块：
/// - 以太网帧解析（L2）
/// - IPv4 头解析（L3）
/// - TCP 头写入与解析（L4 write+parse 往返）
/// - Session 查找（会话表）
/// - 内存拷贝基准（参照基线）
///
/// ═══════════════════════════════════════════════════════════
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
    const n = @min(out.len, pkt.data_len);
    @memcpy(out[0..n], pkt.buf_addr[pkt.data_off .. pkt.data_off + n]);
    return n;
}

/// 性能计时器（使用 std.os.linux.clock_gettime 避免版本兼容问题）
const PerfTimer = struct {
    start_ns: u64,

    fn nowNs() u64 {
        var ts: std.os.linux.timespec = undefined;
        _ = std.os.linux.clock_gettime(.MONOTONIC, &ts);
        return @as(u64, @intCast(ts.sec)) * 1_000_000_000 + @as(u64, @intCast(ts.nsec));
    }

    pub fn begin() PerfTimer {
        return PerfTimer{ .start_ns = nowNs() };
    }

    pub fn elapsedNs(self: *const PerfTimer) u64 {
        const now = nowNs();
        return now - self.start_ns;
    }
};

/// 性能结果
const PerfResult = struct {
    name: []const u8,
    iterations: u64,
    total_ns: u64,
    avg_ns: u64,
    ops_per_sec: u64,

    pub fn report(self: *const PerfResult) void {
        std.debug.print(
            \\[perf] {s}
            \\  iterations : {d}
            \\  total_ns   : {d} ns ({d} ms)
            \\  avg_ns     : {d} ns/op
            \\  throughput : {d} ops/s
            \\  note: Debug build — trend only, not a performance gate
            \\
        , .{
            self.name,
            self.iterations,
            self.total_ns,
            self.total_ns / 1_000_000,
            self.avg_ns,
            self.ops_per_sec,
        });
    }
};

fn runProbe(
    name: []const u8,
    iterations: u64,
    ctx: anytype,
    comptime probe: fn (@TypeOf(ctx)) void,
) PerfResult {
    const timer = PerfTimer.begin();
    var i: u64 = 0;
    while (i < iterations) : (i += 1) {
        probe(ctx);
    }
    const total_ns = timer.elapsedNs();
    const avg_ns = if (iterations > 0) total_ns / iterations else 0;
    const ops_per_sec = if (avg_ns > 0) 1_000_000_000 / avg_ns else 0;
    return PerfResult{
        .name = name,
        .iterations = iterations,
        .total_ns = total_ns,
        .avg_ns = avg_ns,
        .ops_per_sec = ops_per_sec,
    };
}

// ============================================================================
// 以太网帧解析
// ============================================================================

// 性能探针：以太网帧解析基线
test "perf: ethernet frame parse" {
    // 构造一个合法的以太网帧缓冲区（head=0，len=64）
    var raw: [64]u8 = [_]u8{0} ** 64;
    // 目的 MAC
    raw[0] = 0x00;
    raw[1] = 0x11;
    raw[2] = 0x22;
    raw[3] = 0x33;
    raw[4] = 0x44;
    raw[5] = 0x55;
    // 源 MAC
    raw[6] = 0x66;
    raw[7] = 0x77;
    raw[8] = 0x88;
    raw[9] = 0x99;
    raw[10] = 0xAA;
    raw[11] = 0xBB;
    // 以太类型 IPv4（大端）
    raw[12] = 0x08;
    raw[13] = 0x00;

    var buf = zlink.buffer.Buffer.init(&raw);
    buf.data_len = 64;
    buf.buf_len = 64;
    buf.refcnt = 1;

    const Ctx = struct { buf: *zlink.buffer.Buffer };
    const ctx = Ctx{ .buf = &buf };

    const result = runProbe("以太网帧解析 (parse)", 1_000_000, ctx, struct {
        fn run(c: Ctx) void {
            _ = zlink.ethernet.parse(c.buf) catch {};
        }
    }.run);

    result.report();
    // Debug 模式下不设置硬性门槛，仅确保可运行
    try std.testing.expect(result.iterations > 0);
}

// ============================================================================
// IPv4 头解析
// ============================================================================

// 性能探针：IPv4 头解析基线
test "perf: ipv4 header parse" {
    // 构造一个最小有效 IPv4 头（20 字节）
    var raw: [64]u8 = [_]u8{0} ** 64;
    raw[0] = 0x45; // version=4, IHL=5
    raw[1] = 0; // DSCP/ECN
    raw[2] = 0x00;
    raw[3] = 0x28; // total_len = 40 (big-endian)
    raw[4] = 0;
    raw[5] = 0; // id
    raw[6] = 0;
    raw[7] = 0; // flags/frag
    raw[8] = 64; // TTL
    raw[9] = 17; // proto = UDP
    // checksum 置零（parse 不验证）
    raw[12] = 0xC0;
    raw[13] = 0xA8;
    raw[14] = 0x01;
    raw[15] = 0x01; // src
    raw[16] = 0xC0;
    raw[17] = 0xA8;
    raw[18] = 0x01;
    raw[19] = 0x02; // dst

    var buf = zlink.buffer.Buffer.init(&raw);
    buf.data_len = 64;
    buf.buf_len = 64;
    buf.refcnt = 1;

    const Ctx = struct { buf: *zlink.buffer.Buffer };
    const ctx = Ctx{ .buf = &buf };

    const result = runProbe("IPv4 头解析 (parse)", 1_000_000, ctx, struct {
        fn run(c: Ctx) void {
            _ = zlink.ipv4.parse(c.buf) catch {};
        }
    }.run);

    result.report();
    try std.testing.expect(result.iterations > 0);
}

// ============================================================================
// TCP 头写入 + 解析往返
// ============================================================================

test "perf: tcp write+parse roundtrip" {
    var storage: [128]u8 = undefined;

    const Ctx = struct { storage: []u8 };
    const ctx = Ctx{ .storage = storage[0..] };

    const result = runProbe("TCP 头写入+解析往返", 500_000, ctx, struct {
        fn run(c: Ctx) void {
            var buf = zlink.buffer.Buffer.init(c.storage.ptr);
            buf.data_off = @intCast(c.storage.len);
            buf.data_len = 0;
            buf.buf_len = @intCast(c.storage.len);
            buf.refcnt = 1;
            const offset_flags = zlink.tcp.buildOffsetFlags(5, zlink.tcp.TCP_FLAG_ACK);
            zlink.tcp.write(&buf, .{
                .src_port = 12345,
                .dst_port = 80,
                .seq_num = 1000,
                .ack_num = 0,
                .data_offset_flags = offset_flags,
                .window = 65535,
                .checksum = 0,
                .urgent_ptr = 0,
            }) catch return;
            _ = zlink.tcp.parse(&buf) catch {};
        }
    }.run);

    result.report();
    try std.testing.expect(result.iterations > 0);
}

// ============================================================================
// Session 表查找
// ============================================================================

// 性能探针：Session 表按端口查找
test "perf: session table lookup by port" {
    var table = try zlink.engine.SessionTable.init(std.testing.allocator, zlink.defaultConfig());
    defer table.deinit();

    var i: u16 = 0;
    while (i < 1000) : (i += 1) {
        _ = try table.createUdpHandle(10000 + i);
    }

    const timer = PerfTimer.begin();
    const iterations: u64 = 1_000_000;
    var j: u64 = 0;
    while (j < iterations) : (j += 1) {
        _ = table.findUdpByLocalPort(10500);
    }
    const total_ns = timer.elapsedNs();
    const avg_ns = total_ns / iterations;

    std.debug.print(
        \\[perf] Session 表查找 (findUdpByLocalPort)
        \\  iterations : {d}
        \\  avg_ns     : {d} ns/op
        \\  note: O(1) 哈希查找，Debug build — 趋势参考
        \\
    , .{ iterations, avg_ns });

    try std.testing.expect(iterations > 0);
}

test "perf: session table lookup by socket id" {
    var table = try zlink.engine.SessionTable.init(std.testing.allocator, zlink.defaultConfig());
    defer table.deinit();

    var sockets: [1000]zlink.ConnHandle = undefined;
    var i: u16 = 0;
    while (i < 1000) : (i += 1) {
        sockets[i] = try table.createUdpHandle(10000 + i);
    }

    const target_socket = sockets[500].slot;

    const timer = PerfTimer.begin();
    const iterations: u64 = 1_000_000;
    var j: u64 = 0;
    while (j < iterations) : (j += 1) {
        _ = table.getBySocket(target_socket);
    }
    const total_ns = timer.elapsedNs();
    const avg_ns = total_ns / iterations;

    std.debug.print(
        \\[perf] Session 表查找 (getBySocket)
        \\  iterations : {d}
        \\  avg_ns     : {d} ns/op
        \\  note: O(1) 哈希查找，Debug build — 趋势参考
        \\
    , .{ iterations, avg_ns });

    try std.testing.expect(iterations > 0);
}

fn runRouteLookupBenchmark(name: []const u8, route_count: usize, iterations: u64) !void {
    var rt = try zlink.route.RouteTable.init(std.testing.allocator);
    defer rt.deinit();

    var i: usize = 0;
    while (i < route_count) : (i += 1) {
        const prefix: u32 = 0x0A000000 + (@as(u32, @intCast(i)) << 8);
        try rt.addRoute(prefix, 24, 0, 0, @intCast(i));
    }

    const timer = PerfTimer.begin();
    var j: u64 = 0;
    while (j < iterations) : (j += 1) {
        const ip = 0x0A000001 + (@as(u32, @intCast(j % @as(u64, @intCast(route_count)))) << 8);
        _ = rt.lookup(ip);
    }
    const total_ns = timer.elapsedNs();
    const avg_ns = total_ns / iterations;

    std.debug.print(
        \\[perf] {s}
        \\  routes     : {d}
        \\  iterations : {d}
        \\  avg_ns     : {d} ns/op
        \\  note: 24-8 route table cache-pressure trend reference
        \\
    , .{ name, route_count, iterations, avg_ns });
}

// 性能探针：小规模路由表查找（16 条路由）
test "perf: route table lookup small" {
    try runRouteLookupBenchmark("RouteTable lookup (small)", 16, 500_000);
}

// 性能探针：中等规模路由表查找（512 条路由）
test "perf: route table lookup medium" {
    try runRouteLookupBenchmark("RouteTable lookup (medium)", 512, 500_000);
}

// 性能探针：大规模路由表查找（4096 条路由）
test "perf: route table lookup large" {
    try runRouteLookupBenchmark("RouteTable lookup (large)", 4096, 500_000);
}

// ============================================================================
// 内存拷贝基准（参照基线）
// ============================================================================

test "perf: memcpy 64 bytes baseline" {
    const size = 64;
    var src: [size]u8 = undefined;
    var dst: [size]u8 = undefined;
    @memset(&src, 0xAB);
    @memset(&dst, 0);

    const Ctx = struct { src: *[size]u8, dst: *[size]u8 };
    const ctx = Ctx{ .src = &src, .dst = &dst };

    const result = runProbe("内存拷贝 64 字节 (memcpy baseline)", 1_000_000, ctx, struct {
        fn run(c: Ctx) void {
            @memcpy(c.dst, c.src);
        }
    }.run);

    result.report();
    const bytes_per_sec = result.ops_per_sec * size;
    std.debug.print("  bandwidth  : {d} MB/s\n", .{bytes_per_sec / 1_000_000});
    try std.testing.expect(result.iterations > 0);
}

// 性能测试：TCP RX 纯协议栈吞吐量（SPSC 环 + OOO 重组），100K 连续报文
test "perf: tcp rx throughput (spsc_ring + ooo assembly)" {
    const testing = std.testing;
    var cfg = zlink.defaultConfig();
    cfg.debug_mode = false;
    cfg.zero_copy = true;
    var server = try zlink.Engine.init(testing.allocator, cfg);
    defer server.deinit();

    _ = try server.listen(8080);
    const conn = try server.createAcceptedTcp(8080);
    try server.setTcpRecvNext(conn, 1000);
    if (server.sessions.getByConnHandle(conn)) |session| {
        session.tcp_state = .established;
        session.fast_path_expected = 1000;
        const tcp_ctrl = server.sessions.getTcpCtrl(session);
        tcp_ctrl.rcv_wnd = 65535;
        tcp_ctrl.snd_una = 1;
        tcp_ctrl.snd_nxt = 1;
        // 走启用 SACK 的快路径（FP_MASK_STABLE_SACK）：现代 OS 协议栈
        // 在握手中总会协商 SACK；这是具有生产代表性的路径。
        tcp_ctrl.sack_permitted = true;
        server.sessions.bindTcpConnTuple(session, 0xC0A80102, 0xC0A80101, 12345);
        zlink.engine_tcp.updateFastPathMask(session, tcp_ctrl);
        zlink.engine_tcp.buildAckTemplate(&server, session, .ipv4);
    }

    // 预分配大块载荷以避免开销
    var payload: [1400]u8 = [_]u8{'X'} ** 1400;

    const iterations = 100_000;
    const total_bytes = iterations * payload.len;

    // 为避免内存池耗尽，必须排空 SPSC 环。
    // 我们可以模拟应用持续从环中读取。
    server.resetPerfProbe();

    // 预分配并预构建数据包，从计时中移除构建开销
    const prebuilt_count = 4096;
    var prebuilt_pkts = try testing.allocator.alloc(*zlink.buffer.PacketBuf, prebuilt_count);
    defer testing.allocator.free(prebuilt_pkts);

    std.debug.print("[perf] Pre-building {d} packets (pool limited)...\n", .{prebuilt_count});
    for (prebuilt_pkts, 0..) |*pkt_ptr, idx| {
        const pkt = try server.pool.alloc(0, 1500);
        pkt.data_off = pkt.buf_len;
        pkt.data_len = 0;

        var buf = zlink.buffer.Buffer.init(pkt.buf_addr);
        buf.data_off = pkt.buf_len;
        buf.data_len = 0;
        buf.buf_len = pkt.buf_len;
        buf.refcnt = 1;

        try zlink.buffer.copyFrom(&buf, &payload);
        const offset_flags = zlink.tcp.buildOffsetFlags(5, zlink.tcp.TCP_FLAG_ACK);
        try zlink.tcp.write(&buf, .{
            .src_port = 12345,
            .dst_port = 8080,
            .seq_num = 1000 + @as(u32, @intCast(idx)) * @as(u32, @intCast(payload.len)),
            .ack_num = 1,
            .data_offset_flags = offset_flags,
            .window = 65535,
            .checksum = 0,
            .urgent_ptr = 0,
        });
        try zlink.ipv4.write(&buf, zlink.ipv4.buildHeader(
            0xC0A80101,
            0xC0A80102,
            @intFromEnum(zlink.Proto.tcp),
            zlink.tcp.TCP_HDR_MIN_SIZE + @as(u16, @intCast(payload.len)),
        ));
        try zlink.ethernet.buildFrame(&buf, .{ 0x00, 0x11, 0x22, 0x33, 0x44, 0x55 }, .{ 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb }, zlink.ethernet.ETHER_TYPE_IPV4);
        pkt.data_off = buf.data_off;
        pkt.data_len = buf.data_len;
        pkt.ol_flags = zlink.buffer.OL_RX_CSUM_OK;
        pkt_ptr.* = pkt;
    }

    const batch_size = 64;
    const orig_data_off = prebuilt_pkts[0].data_off;
    const orig_data_len = prebuilt_pkts[0].data_len;
    var i: usize = 0;

    // 同时开始计时纯协议栈与完整流程
    var ingest_total_ns: u64 = 0;
    const start_ns = PerfTimer.nowNs();

    const loop_count = iterations / prebuilt_count;
    var l: usize = 0;
    while (l < loop_count) : (l += 1) {
        i = 0;
        // 重置接收序列号以复用预构建的报文
        try server.setTcpRecvNext(conn, 1000);

        while (i < prebuilt_count) {
            const current_batch = @min(batch_size, prebuilt_count - i);

            for (prebuilt_pkts[i .. i + current_batch]) |pkt| {
                pkt.data_off = orig_data_off;
                pkt.data_len = orig_data_len;
                pkt.ol_flags = zlink.buffer.OL_RX_CSUM_OK;
                server.pool.ref(pkt);
            }

            const t0 = PerfTimer.nowNs();
            server.ingestBatch(prebuilt_pkts[i .. i + current_batch], 0);
            ingest_total_ns += PerfTimer.nowNs() - t0;

            while (server.pollEvent()) |_| {}

            while (true) {
                const pkt = server.recvPacket(conn) catch |err| {
                    if (err == error.WouldBlock) break;
                    return err;
                };
                server.releaseRxPacket(pkt);
            }

            i += current_batch;
        }

        var tx_out: [64]*zlink.buffer.PacketBuf = undefined;
        while (true) {
            const n = server.flushTx(&tx_out);
            if (n == 0) break;
            for (tx_out[0..n]) |p| server.pool.free(p);
        }
    }

    const end_ns = PerfTimer.nowNs();
    const total_ns = end_ns - start_ns;
    const avg_ns = total_ns / iterations;
    const ops_per_sec = (iterations * std.time.ns_per_s) / total_ns;
    const mb_per_sec = (total_bytes * std.time.ns_per_s) / (total_ns * 1024 * 1024);

    const ingest_avg_ns = ingest_total_ns / iterations;
    const ingest_pps = (iterations * std.time.ns_per_s) / (if (ingest_total_ns == 0) 1 else ingest_total_ns);

    // 释放预构建的报文
    for (prebuilt_pkts) |pkt| {
        server.pool.free(pkt);
    }

    const probe = server.getPerfProbe();
    const probe_packets = if (probe.packets == 0) 1 else probe.packets;

    std.debug.print(
        \\[perf] Pure TCP RX Throughput (Pure Stack Ingest)
        \\  iterations : {d}
        \\  total_ns   : {d} ns ({d} ms)
        \\  avg_ns     : {d} ns/pkt
        \\  throughput : {d} pkts/s
        \\
        \\[perf] Full Flow TCP RX (Ingest + Poll + Recv)
        \\  iterations : {d}
        \\  total_ns   : {d} ns ({d} ms)
        \\  avg_ns     : {d} ns/pkt
        \\  throughput : {d} pkts/s
        \\  bandwidth  : {d} MB/s
        \\  probe_process_frame_batch: {d} ns/pkt
        \\  probe_process_frame: {d} ns/pkt
        \\  probe_l2_parse: {d} ns/pkt
        \\  probe_l3_parse: {d} ns/pkt
        \\  probe_tcp_dispatch: {d} ns/pkt
        \\  probe_tcp_parse: {d} ns/pkt
        \\  probe_session_lookup: {d} ns/pkt
        \\  probe_tcp_state_path: {d} ns/pkt
        \\  probe_ring_ops: {d} ns/pkt
        \\
    , .{
        iterations,
        ingest_total_ns,
        ingest_total_ns / std.time.ns_per_ms,
        ingest_avg_ns,
        ingest_pps,
        iterations,
        total_ns,
        total_ns / std.time.ns_per_ms,
        avg_ns,
        ops_per_sec,
        mb_per_sec,
        probe.process_frame_batch_ns / probe_packets,
        probe.process_frame_ns / probe_packets,
        probe.l2_parse_ns / probe_packets,
        probe.l3_parse_ns / probe_packets,
        probe.tcp_dispatch_ns / probe_packets,
        probe.tcp_parse_ns / probe_packets,
        probe.session_lookup_ns / probe_packets,
        probe.tcp_state_path_ns / probe_packets,
        probe.ring_ops_ns / probe_packets,
    });

    const stats = server.getStats();
    std.debug.print(
        \\[stats] rx_frames={d} last_flow_hits={d} flow_cache_hits={d} flow_cache_misses={d} deliver_ok={d} dropped={d}
        \\
    , .{
        stats.rx_frames,
        stats.tcp_last_flow_hits,
        stats.tcp_flow_cache_hits,
        stats.tcp_flow_cache_misses,
        stats.stage_deliver_ok,
        stats.dropped_frames,
    });
}

// 性能测试：TCP RX 乱序压力（100% 交错顺序）
test "perf: tcp rx ooo stress" {
    const testing = std.testing;
    var cfg = zlink.defaultConfig();
    cfg.debug_mode = false;
    cfg.zero_copy = true;
    cfg.tables.max_rx_frames_per_conn = 8192;
    var server = try zlink.Engine.init(testing.allocator, cfg);
    defer server.deinit();

    // 直接构造已接受连接，避免在 perf harness 中因为未完成握手而触发 NotFound。
    const conn = try server.createAcceptedTcp(8080);
    try server.setTcpRecvNext(conn, 1000);
    if (server.sessions.getByConnHandle(conn)) |session| {
        session.tcp_state = .established;
        session.fast_path_expected = 1000;
        const tcp_ctrl = server.sessions.getTcpCtrl(session);
        tcp_ctrl.rcv_wnd = 65535;
        tcp_ctrl.snd_una = 1;
        tcp_ctrl.snd_nxt = 1;
        server.sessions.bindTcpConnTuple(session, 0xC0A80102, 0xC0A80101, 12345);
        zlink.engine_tcp.updateFastPathMask(session, tcp_ctrl);
        zlink.engine_tcp.buildAckTemplate(&server, session, .ipv4);
    }

    const iterations = 4096; // 必须小于 pool size
    const payload: [1400]u8 = [_]u8{'X'} ** 1400;

    const prebuilt_pkts = try testing.allocator.alloc(*zlink.buffer.PacketBuf, iterations);
    defer testing.allocator.free(prebuilt_pkts);

    // 构建交错序列: [1000 + 1400, 1000, 1000 + 4200, 1000 + 2800, ...]
    for (prebuilt_pkts, 0..) |*pkt_ptr, idx| {
        const base_seq = 1000;
        const reorder_idx = if (idx % 2 == 0) idx + 1 else idx - 1;
        const seq = base_seq + @as(u32, @intCast(reorder_idx)) * 1400;

        const pkt = try server.pool.alloc(0, 1500);
        pkt.data_off = pkt.buf_len;
        pkt.data_len = 0;

        var buf = zlink.buffer.Buffer.init(pkt.buf_addr);
        buf.data_off = pkt.buf_len;
        buf.data_len = 0;
        buf.buf_len = pkt.buf_len;
        buf.refcnt = 1;

        try zlink.buffer.copyFrom(&buf, &payload);
        try zlink.tcp.write(&buf, .{
            .src_port = 12345,
            .dst_port = 8080,
            .seq_num = seq,
            .ack_num = 1,
            .data_offset_flags = zlink.tcp.buildOffsetFlags(5, zlink.tcp.TCP_FLAG_ACK),
            .window = 65535,
            .checksum = 0,
            .urgent_ptr = 0,
        });
        try zlink.ipv4.write(&buf, zlink.ipv4.buildHeader(0xC0A80101, 0xC0A80102, @intFromEnum(zlink.Proto.tcp), @intCast(buf.data_len)));
        try zlink.ethernet.buildFrame(&buf, [_]u8{0} ** 6, [_]u8{0} ** 6, zlink.ethernet.ETHER_TYPE_IPV4);
        pkt.data_off = buf.data_off;
        pkt.data_len = buf.data_len;
        pkt.ol_flags = zlink.buffer.OL_RX_CSUM_OK;
        pkt_ptr.* = pkt;
    }

    const t0 = PerfTimer.nowNs();
    server.ingestBatch(prebuilt_pkts, 0);
    const ingest_ns = PerfTimer.nowNs() - t0;
    _ = server.pollEvent();

    var received: usize = 0;
    const t1 = PerfTimer.nowNs();
    while (true) {
        const pkt = server.recvPacket(conn) catch |err| {
            if (err == error.WouldBlock) break;
            return err;
        };
        received += 1;
        server.releaseRxPacket(pkt);
    }
    const recv_ns = PerfTimer.nowNs() - t1;
    const total_ns = ingest_ns + recv_ns;

    std.debug.print("\n[perf] TCP RX OOO Stress (100% reordered)\n", .{});
    std.debug.print("  iterations : {d} (received {d})\n", .{ iterations, received });
    std.debug.print("  ingest_ns  : {d} ns/pkt ({d} pkts/s)\n", .{ ingest_ns / iterations, (iterations * 1_000_000_000) / ingest_ns });
    std.debug.print("  recv_ns    : {d} ns/pkt\n", .{recv_ns / iterations});
    std.debug.print("  avg_ns     : {d} ns/pkt\n", .{total_ns / iterations});
    std.debug.print("  throughput : {d} pkts/s\n", .{(iterations * 1_000_000_000) / total_ns});
}

// 性能测试：TCP RX 多连接压力（10,000 个连接，120,000 个报文）
test "perf: tcp rx multi-conn stress" {
    var cfg = zlink.defaultConfig();
    cfg.debug_mode = false;
    cfg.zero_copy = true;
    cfg.tables.max_tcp_conn = 20000;
    cfg.tables.max_events = 65536;
    var server = try zlink.Engine.init(std.heap.page_allocator, cfg);
    defer server.deinit();

    const conn_count = 10000;
    const conns = try std.heap.page_allocator.alloc(zlink.ConnHandle, conn_count);
    defer std.heap.page_allocator.free(conns);

    _ = try server.listen(8080);
    for (conns, 0..) |*c, idx| {
        c.* = try server.createAcceptedTcp(8080);
        try server.setTcpRecvNext(c.*, 1000);
        if (server.sessions.getByConnHandle(c.*)) |session| {
            session.tcp_state = .established;
            session.fast_path_expected = 1000;
            const tcp_ctrl = server.sessions.getTcpCtrl(session);
            tcp_ctrl.rcv_wnd = 65535;
            tcp_ctrl.snd_una = 1;
            tcp_ctrl.snd_nxt = 1;
            server.sessions.bindTcpConnTuple(
                session,
                0xC0A80102,
                0x01020304 + @as(u32, @intCast(idx)),
                @as(u16, @intCast(10000 + idx)),
            );
            zlink.engine_tcp.updateFastPathMask(session, tcp_ctrl);
            zlink.engine_tcp.buildAckTemplate(&server, session, .ipv4);
        }
        if (idx % 1000 == 0) {
            while (server.pollEvent()) |_| {}
        }
    }
    std.debug.print("\n[debug] Created {d} conns successfully\n", .{conn_count});

    const total_iterations = 120000;
    const payload: [100]u8 = [_]u8{'X'} ** 100;
    const frame_len = 14 + 20 + 20 + payload.len;
    const templates = try std.heap.page_allocator.alloc([160]u8, conn_count);
    defer std.heap.page_allocator.free(templates);

    for (templates, 0..) |*storage, conn_idx| {
        var tmp: [160]u8 = undefined;
        var buf = zlink.buffer.Buffer.init(tmp[0..].ptr);
        buf.data_off = @intCast(tmp.len);
        buf.data_len = 0;
        buf.buf_len = @intCast(tmp.len);
        buf.refcnt = 1;

        try zlink.buffer.copyFrom(&buf, &payload);
        try zlink.tcp.write(&buf, .{
            .src_port = @as(u16, @intCast(10000 + conn_idx)),
            .dst_port = 8080,
            .seq_num = 1000,
            .ack_num = 1,
            .data_offset_flags = zlink.tcp.buildOffsetFlags(5, zlink.tcp.TCP_FLAG_ACK),
            .window = 65535,
            .checksum = 0,
            .urgent_ptr = 0,
        });
        try zlink.ipv4.write(&buf, zlink.ipv4.buildHeader(0x01020304 + @as(u32, @intCast(conn_idx)), 0xC0A80102, @intFromEnum(zlink.Proto.tcp), @intCast(buf.data_len)));
        try zlink.ethernet.buildFrame(&buf, [_]u8{0} ** 6, [_]u8{0} ** 6, zlink.ethernet.ETHER_TYPE_IPV4);

        if (buf.data_len != frame_len) return error.TestUnexpectedResult;
        const frame = zlink.buffer.sliceConst(&buf);
        @memcpy(storage[0..frame.len], frame);
    }

    var out_bufs: [32]?*zlink.buffer.PacketBuf = undefined;
    var events: [256]zlink.Event = undefined;

    // 预热每个连接的 RX ring / event 路径，避免把首次分配成本算进吞吐
    var warm_idx: usize = 0;
    while (warm_idx < conn_count) {
        try server.setTcpRecvNext(conns[warm_idx], 1000);
        const pkt = try server.pool.alloc(0, 512);
        @memcpy(pkt.buf_addr[0..frame_len], templates[warm_idx][0..frame_len]);
        pkt.data_off = 0;
        pkt.data_len = @intCast(frame_len);
        pkt.ol_flags = zlink.buffer.OL_RX_CSUM_OK;
        var one = [_]*zlink.buffer.PacketBuf{pkt};
        server.ingestBatch(one[0..], 0);

        while (true) {
            const ev_count = server.pollEvents(events[0..]);
            if (ev_count == 0) break;
            for (events[0..ev_count]) |ev| {
                if (ev.typ == .recv_ready and ev.conn != null) {
                    while (true) {
                        const recv_n = server.recvBatch(ev.conn.?, out_bufs[0..]) catch |err| {
                            if (err == error.WouldBlock) break;
                            return err;
                        };
                        for (out_bufs[0..recv_n]) |maybe_pkt| {
                            if (maybe_pkt) |p| server.releaseRxPacket(p);
                        }
                    }
                }
            }
        }
        warm_idx += 1;
    }

    var prep_total_ns: u64 = 0;
    var ingest_total_ns: u64 = 0;
    var recv_total_ns: u64 = 0;
    const start_ns = PerfTimer.nowNs();

    var i: usize = 0;
    while (i < total_iterations) {
        const batch = @min(64, total_iterations - i);
        var batch_pkts: [64]*zlink.buffer.PacketBuf = undefined;

        const t_prep = PerfTimer.nowNs();
        for (0..batch) |j| {
            const conn_idx = (i + j) % conn_count;
            try server.setTcpRecvNext(conns[conn_idx], 1000);
            const pkt = try server.pool.alloc(0, 512);
            @memcpy(pkt.buf_addr[0..frame_len], templates[conn_idx][0..frame_len]);
            pkt.data_off = 0;
            pkt.data_len = @intCast(frame_len);
            pkt.ol_flags = zlink.buffer.OL_RX_CSUM_OK;
            batch_pkts[j] = pkt;
        }
        prep_total_ns += PerfTimer.nowNs() - t_prep;

        const t_ingest = PerfTimer.nowNs();
        server.ingestBatch(batch_pkts[0..batch], 0);
        ingest_total_ns += PerfTimer.nowNs() - t_ingest;

        const t_recv = PerfTimer.nowNs();
        while (true) {
            const ev_count = server.pollEvents(events[0..]);
            if (ev_count == 0) break;
            for (events[0..ev_count]) |ev| {
                if (ev.typ == .recv_ready and ev.conn != null) {
                    while (true) {
                        const recv_n = server.recvBatch(ev.conn.?, out_bufs[0..]) catch |err| {
                            if (err == error.WouldBlock) break;
                            return err;
                        };
                        for (out_bufs[0..recv_n]) |maybe_pkt| {
                            if (maybe_pkt) |pkt| server.releaseRxPacket(pkt);
                        }
                    }
                }
            }
        }
        recv_total_ns += PerfTimer.nowNs() - t_recv;

        i += batch;
    }

    const total_ns = PerfTimer.nowNs() - start_ns;

    std.debug.print("\n[perf] TCP RX Multi-Conn Stress (10000 conns)\n", .{});
    std.debug.print("  iterations : {d}\n", .{total_iterations});
    std.debug.print("  prep_ns    : {d} ns/pkt (alloc + memcpy + setRecvNext)\n", .{prep_total_ns / total_iterations});
    std.debug.print("  ingest_ns  : {d} ns/pkt ({d} pkts/s pure stack)\n", .{ ingest_total_ns / total_iterations, (total_iterations * 1_000_000_000) / ingest_total_ns });
    std.debug.print("  recv_ns    : {d} ns/pkt\n", .{recv_total_ns / total_iterations});
    std.debug.print("  avg_ns     : {d} ns/pkt\n", .{total_ns / total_iterations});
    std.debug.print("  throughput : {d} pkts/s\n", .{(total_iterations * 1_000_000_000) / total_ns});
}

// ============================================================================
// UDP RX 吞吐量
// ============================================================================

test "perf: udp rx throughput" {
    var server = try zlink.Engine.init(std.testing.allocator, zlink.defaultConfig());
    defer server.deinit();

    const iterations = 100000;
    var pkts: [64]*zlink.buffer.PacketBuf = undefined;

    // 构造一个 UDP 包
    var raw: [128]u8 = [_]u8{0} ** 128;
    var buf = zlink.buffer.Buffer.init(&raw);
    buf.data_off = 64;
    buf.buf_len = 128;
    try zlink.udp.write(&buf, .{ .src_port = 12345, .dst_port = 80, .length = 8 + 32, .checksum = 0 });
    try zlink.ipv4.write(&buf, zlink.ipv4.buildHeader(0xC0A80101, 0xC0A80102, @intFromEnum(zlink.Proto.udp), 8 + 32));
    try zlink.ethernet.buildFrame(&buf, [_]u8{0} ** 6, [_]u8{0} ** 6, zlink.ethernet.ETHER_TYPE_IPV4);

    const timer = PerfTimer.begin();
    var i: usize = 0;
    while (i < iterations) : (i += 64) {
        const batch = @min(64, iterations - i);
        for (0..batch) |j| {
            const p = try server.pool.alloc(0, 128);
            @memcpy(p.buf_addr[buf.data_off .. buf.data_off + buf.data_len], buf.buf_addr[buf.data_off .. buf.data_off + buf.data_len]);
            p.data_off = buf.data_off;
            p.data_len = buf.data_len;
            pkts[j] = p;
        }
        server.ingestBatch(pkts[0..batch], 0);
    }
    const total_ns = timer.elapsedNs();

    std.debug.print("\n[perf] UDP RX Throughput (Stack Only)\n", .{});
    std.debug.print("  iterations : {d}\n", .{iterations});
    std.debug.print("  avg_ns     : {d} ns/pkt\n", .{total_ns / iterations});
    std.debug.print("  throughput : {d} pkts/s\n", .{(iterations * 1_000_000_000) / total_ns});
}

// 性能测试：UDP RX 多连接压力（10,000 个 UPD 会话，120,000 个报文）
test "perf: udp rx multi-conn stress" {
    var cfg = zlink.defaultConfig();
    cfg.tables.max_udp_sessions = 20000;
    cfg.tables.max_events = 65536;
    var server = try zlink.Engine.init(std.heap.page_allocator, cfg);
    defer server.deinit();

    const conn_count = 10000;
    const total_iterations = 120000;
    const conns = try std.heap.page_allocator.alloc(zlink.ConnHandle, conn_count);
    defer std.heap.page_allocator.free(conns);

    for (0..conn_count) |i| {
        conns[i] = try server.openUdp(@intCast(10000 + i));
    }

    const templates = try std.heap.page_allocator.alloc([128]u8, conn_count);
    defer std.heap.page_allocator.free(templates);
    var frame_len: usize = 0;
    for (0..conn_count) |i| {
        var raw: [128]u8 = [_]u8{0} ** 128;
        var buf = zlink.buffer.Buffer.init(&raw);
        buf.data_off = 64;
        buf.buf_len = 128;
        try zlink.udp.write(&buf, .{ .src_port = 54321, .dst_port = @intCast(10000 + i), .length = 8 + 32, .checksum = 0 });
        try zlink.ipv4.write(&buf, zlink.ipv4.buildHeader(0xC0A80101, 0xC0A80102, @intFromEnum(zlink.Proto.udp), 8 + 32));
        try zlink.ethernet.buildFrame(&buf, [_]u8{0} ** 6, [_]u8{0} ** 6, zlink.ethernet.ETHER_TYPE_IPV4);
        if (frame_len == 0) frame_len = buf.data_len;
        @memcpy(templates[i][0..buf.data_len], raw[buf.data_off .. buf.data_off + buf.data_len]);
    }

    var events: [256]zlink.Event = undefined;
    var out_bufs: [32]?*zlink.buffer.PacketBuf = undefined;
    const timer = PerfTimer.begin();
    var i: usize = 0;
    while (i < total_iterations) {
        const batch = @min(64, total_iterations - i);
        var batch_pkts: [64]*zlink.buffer.PacketBuf = undefined;

        for (0..batch) |j| {
            const conn_idx = (i + j) % conn_count;
            const pkt = try server.pool.alloc(0, 128);
            @memcpy(pkt.buf_addr[64 .. 64 + frame_len], templates[conn_idx][0..frame_len]);
            pkt.data_off = 64;
            pkt.data_len = @intCast(frame_len);
            batch_pkts[j] = pkt;
        }

        server.ingestBatch(batch_pkts[0..batch], 0);
        while (true) {
            const ev_count = server.pollEvents(events[0..]);
            if (ev_count == 0) break;
            for (events[0..ev_count]) |ev| {
                if (ev.typ == .recv_ready and ev.conn != null) {
                    while (true) {
                        const recv_n = server.recvBatch(ev.conn.?, out_bufs[0..]) catch |err| {
                            if (err == error.WouldBlock) break;
                            return err;
                        };
                        for (out_bufs[0..recv_n]) |maybe_pkt| {
                            if (maybe_pkt) |pkt| server.releaseRxPacket(pkt);
                        }
                    }
                }
            }
        }

        i += batch;
    }
    const total_ns = timer.elapsedNs();

    std.debug.print("\n[perf] UDP RX Multi-Conn Stress (10000 conns)\n", .{});
    std.debug.print("  iterations : {d}\n", .{total_iterations});
    std.debug.print("  avg_ns     : {d} ns/pkt\n", .{total_ns / total_iterations});
    std.debug.print("  throughput : {d} pkts/s\n", .{(total_iterations * 1_000_000_000) / total_ns});
}
