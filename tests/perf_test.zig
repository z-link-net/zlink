/// ZLink 性能探针测试
/// ZLink performance probe tests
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

// ─── 以太网帧解析 ──────────────────────────────────────────────────────────────

test "perf: ethernet frame parse" {
    // 构造一个合法的以太网帧缓冲区（head=0，len=64）
    var raw: [64]u8 = [_]u8{0} ** 64;
    // dst MAC
    raw[0] = 0x00;
    raw[1] = 0x11;
    raw[2] = 0x22;
    raw[3] = 0x33;
    raw[4] = 0x44;
    raw[5] = 0x55;
    // src MAC
    raw[6] = 0x66;
    raw[7] = 0x77;
    raw[8] = 0x88;
    raw[9] = 0x99;
    raw[10] = 0xAA;
    raw[11] = 0xBB;
    // ethertype IPv4 (big-endian)
    raw[12] = 0x08;
    raw[13] = 0x00;

    var buf = zlink.buffer.Buffer{
        .buf_addr = &raw,
        .data_off = 0,
        .data_len = 64,
        .buf_len = 64,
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

// ─── IPv4 头解析 ───────────────────────────────────────────────────────────────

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

    var buf = zlink.buffer.Buffer{
        .buf_addr = &raw,
        .data_off = 0,
        .data_len = 64,
        .buf_len = 64,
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

// ─── TCP 头写入 + 解析往返 ───────────────────────────────────────────────────────

test "perf: tcp write+parse roundtrip" {
    var storage: [128]u8 = undefined;

    const Ctx = struct { storage: []u8 };
    const ctx = Ctx{ .storage = storage[0..] };

    const result = runProbe("TCP 头写入+解析往返", 500_000, ctx, struct {
        fn run(c: Ctx) void {
            var buf = zlink.buffer.Buffer{
                .buf_addr = c.storage.ptr,
                .data_off = @intCast(c.storage.len),
                .data_len = 0,
                .buf_len = @intCast(c.storage.len),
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

// ─── Session 表查找 ───────────────────────────────────────────────────────────

test "perf: session table lookup by port" {
    var table = try zlink.engine.SessionTable.init(std.testing.allocator);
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
    var table = try zlink.engine.SessionTable.init(std.testing.allocator);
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

test "perf: route table lookup small" {
    try runRouteLookupBenchmark("RouteTable lookup (small)", 16, 500_000);
}

test "perf: route table lookup medium" {
    try runRouteLookupBenchmark("RouteTable lookup (medium)", 512, 500_000);
}

test "perf: route table lookup large" {
    try runRouteLookupBenchmark("RouteTable lookup (large)", 4096, 500_000);
}

// ─── 内存拷贝基准（参照基线） ──────────────────────────────────────────────────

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

test "perf: tcp rx throughput (spsc_ring + ooo assembly)" {
    const testing = std.testing;
    var cfg = zlink.defaultConfig();
    cfg.debug_mode = false;
    var server = try zlink.Engine.init(testing.allocator, cfg);
    defer server.deinit();

    _ = try server.listen(8080);
    const conn = try server.createAcceptedTcp(8080);
    try server.setTcpRecvNext(conn, 1000);

    // Pre-allocate a large chunk of payload to avoid overhead
    var payload: [1400]u8 = [_]u8{'X'} ** 1400;

    const iterations = 100_000;
    const total_bytes = iterations * payload.len;

    // To prevent pool exhaustion, we must drain the SPSC ring.
    // We can simulate an application reading from the ring continuously.
    var out_buf: [2048]u8 = undefined;
    server.resetPerfProbe();

    const timer = PerfTimer.begin();
    var alloc_pkt_ns: u64 = 0;
    var build_ns: u64 = 0;
    var ingest_batch_ns: u64 = 0;
    var poll_ns: u64 = 0;
    var drain_recv_ns: u64 = 0;

    var seq: u32 = 1000;
    var i: usize = 0;
    while (i < iterations) : (i += 1) {
        const t0 = PerfTimer.nowNs();
        const pkt = try server.pool.alloc(0, 1500);
        pkt.data_off = pkt.buf_len;
        pkt.data_len = 0;
        const t1 = PerfTimer.nowNs();

        var buf = zlink.buffer.Buffer{
            .buf_addr = pkt.buf_addr,
            .data_off = pkt.buf_len,
            .data_len = 0,
            .buf_len = pkt.buf_len,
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
        try zlink.ipv4.write(&buf, zlink.ipv4.buildHeader(
            0xC0A80101,
            0xC0A80102,
            @intFromEnum(zlink.Proto.tcp),
            zlink.tcp.TCP_HDR_MIN_SIZE + @as(u16, @intCast(payload.len)),
        ));
        try zlink.ethernet.buildFrame(&buf, .{ 0x00, 0x11, 0x22, 0x33, 0x44, 0x55 }, .{ 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb }, zlink.ethernet.ETHER_TYPE_IPV4);
        pkt.data_off = buf.data_off;
        pkt.data_len = buf.data_len;
        const t2 = PerfTimer.nowNs();

        var arr = [_]*zlink.buffer.PacketBuf{pkt};
        server.ingestBatch(arr[0..], 0);
        const t3 = PerfTimer.nowNs();

        _ = server.pollEvent();
        const t4 = PerfTimer.nowNs();
        while (true) {
            const n = recvInto(&server, conn, out_buf[0..]) catch |err| {
                if (err == error.WouldBlock) break;
                return err;
            };
            _ = n;
        }
        const t5 = PerfTimer.nowNs();

        alloc_pkt_ns += t1 - t0;
        build_ns += t2 - t1;
        ingest_batch_ns += t3 - t2;
        poll_ns += t4 - t3;
        drain_recv_ns += t5 - t4;

        seq += payload.len;
    }

    const total_ns = timer.elapsedNs();
    const avg_ns = total_ns / iterations;
    const ops_per_sec = (iterations * std.time.ns_per_s) / total_ns;
    const mb_per_sec = (total_bytes * std.time.ns_per_s) / (total_ns * 1024 * 1024);
    const alloc_pkt_avg_ns = alloc_pkt_ns / iterations;
    const build_avg_ns = build_ns / iterations;
    const ingest_batch_avg_ns = ingest_batch_ns / iterations;
    const poll_avg_ns = poll_ns / iterations;
    const drain_recv_avg_ns = drain_recv_ns / iterations;
    const alloc_pkt_pct = (alloc_pkt_ns * 100) / total_ns;
    const build_pct = (build_ns * 100) / total_ns;
    const ingest_batch_pct = (ingest_batch_ns * 100) / total_ns;
    const poll_pct = (poll_ns * 100) / total_ns;
    const drain_recv_pct = (drain_recv_ns * 100) / total_ns;
    const probe = server.getPerfProbe();
    const probe_packets = if (probe.packets == 0) 1 else probe.packets;

    std.debug.print(
        \\[perf] TCP RX Throughput (Fast-Path + OOO + SPSC Ring)
        \\  iterations : {d}
        \\  total_ns   : {d} ns ({d} ms)
        \\  avg_ns     : {d} ns/pkt
        \\  throughput : {d} pkts/s
        \\  bandwidth  : {d} MB/s
        \\  stage_alloc_pkt: {d} ns/pkt ({d}%)
        \\  stage_build: {d} ns/pkt ({d}%)
        \\  stage_ingest_batch: {d} ns/pkt ({d}%)
        \\  stage_poll_event: {d} ns/pkt ({d}%)
        \\  stage_drain_recv: {d} ns/pkt ({d}%)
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
        total_ns,
        total_ns / std.time.ns_per_ms,
        avg_ns,
        ops_per_sec,
        mb_per_sec,
        alloc_pkt_avg_ns,
        alloc_pkt_pct,
        build_avg_ns,
        build_pct,
        ingest_batch_avg_ns,
        ingest_batch_pct,
        poll_avg_ns,
        poll_pct,
        drain_recv_avg_ns,
        drain_recv_pct,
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
}
