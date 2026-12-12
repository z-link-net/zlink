/// ZLink 基准测试通用工具和共享逻辑
///
/// 包含所有基准测试的公共组件：
/// - 配置预设（benchmarkConfigTcp/Udp 等）
/// - 辅助函数（drainTx、drainEvents、buildUdpFrame）
/// - 各方向基准测试驱动（runTcpTxBenchmarkWithEngine、runUdpRxV4BenchmarkWithEngine 等）
/// - 顶层入口函数（runTcpTxBenchmarkDirect、runUdpBenchmarkDirect 等）
///
/// benchmark_tcp.zig / benchmark_udp.zig / benchmark_*.zig 文件
/// 作为薄入口层调用本模块的函数。
const std = @import("std");
const zlink = @import("zlink");
const swallowed = @import("../src/utils/swallowed.zig");

pub const engine_mod = zlink.engine;
pub const config_mod = zlink.config;
pub const buffer_mod = zlink.buffer;
pub const tcp_rtx = zlink.tcp_rtx;
pub const traits_mod = zlink.traits;

pub fn getTimeNs() u64 {
    var ts: std.os.linux.timespec = undefined;
    _ = std.os.linux.clock_gettime(.MONOTONIC, &ts);
    return @as(u64, @intCast(ts.sec)) * 1_000_000_000 + @as(u64, @intCast(ts.nsec));
}

fn benchmarkProbeMode() bool {
    return false;
}

fn formatCommonStats(stats: engine_mod.Stats) struct {
    pool_alloc_failures: u64,
    rx_ring_alloc_failures: u64,
    event_queue_dropped: u64,
    event_queue_depth: u32,
    reassembly_dropped: u64,
} {
    return .{
        .pool_alloc_failures = stats.pool_alloc_failures,
        .rx_ring_alloc_failures = stats.rx_ring_alloc_failures,
        .event_queue_dropped = stats.event_queue_dropped,
        .event_queue_depth = stats.event_queue_depth,
        .reassembly_dropped = stats.reassembly_dropped,
    };
}

pub fn benchmarkConfigTcp() config_mod.Config {
    var cfg = config_mod.defaultConfig();
    cfg.debug_mode = false;
    cfg.offload.rx_checksum = false;
    cfg.memory.pool_size_2048 = 131072;
    cfg.memory.pool_size_512 = 8192;
    cfg.memory.pool_size_256 = 8192;
    cfg.tables.max_tcp_conn = 512;
    cfg.tables.max_udp_sessions = 64;
    cfg.tables.max_listeners = 64;
    cfg.tables.max_pending_tx = 8192;
    cfg.tables.max_events = 1024;
    cfg.tables.timer_capacity = 1024;
    cfg.tables.default_ring_capacity = 1024;
    cfg.tables.max_rx_frames_per_conn = 1024;
    return cfg;
}

pub fn benchmarkConfigTcpProbe() config_mod.Config {
    var cfg = benchmarkConfigTcp();
    cfg.debug_mode = true;
    return cfg;
}

pub fn benchmarkConfigUdp() config_mod.Config {
    var cfg = config_mod.defaultConfig();
    cfg.debug_mode = false;
    cfg.memory.pool_size_2048 = 131072;
    cfg.memory.pool_size_512 = 8192;
    cfg.memory.pool_size_256 = 8192;
    cfg.tables.max_tcp_conn = 512;
    cfg.tables.max_udp_sessions = 2048;
    cfg.tables.max_listeners = 64;
    cfg.tables.max_events = 1024;
    cfg.tables.timer_capacity = 1024;
    cfg.tables.default_ring_capacity = 256;
    cfg.tables.max_rx_frames_per_conn = 256;
    return cfg;
}

pub fn benchmarkConfigUdpProbe() config_mod.Config {
    var cfg = benchmarkConfigUdp();
    cfg.debug_mode = true;
    return cfg;
}

pub fn drainTx(engine: *engine_mod.Engine) void {
    var out: [128]*buffer_mod.PacketBuf = undefined;
    while (true) {
        const n = engine.flushTx(&out);
        if (n == 0) break;
        for (out[0..n]) |pkt| engine.pool.free(pkt);
    }
}

pub fn drainEvents(engine: *engine_mod.Engine) void {
    while (engine.pollEvent()) |ev| {
        if (ev.typ == .recv_ready and ev.conn != null) {
            while (true) {
                const pkt = engine.recvPacket(ev.conn.?) catch break;
                engine.releaseRxPacket(pkt);
            }
        }
    }
}

pub fn buildUdpFrame() [64]u8 {
    var frame: [64]u8 = [_]u8{0} ** 64;
    frame[12] = 0x08;
    frame[13] = 0x00;
    frame[14] = 0x45;
    frame[23] = 17;
    std.mem.writeInt(u16, frame[16..18], 40, .big);
    std.mem.writeInt(u32, frame[26..30], 0x01010101, .big);
    std.mem.writeInt(u32, frame[30..34], 0x7f000001, .big);
    std.mem.writeInt(u16, frame[34..36], 12345, .big);
    std.mem.writeInt(u16, frame[36..38], 53, .big);
    std.mem.writeInt(u16, frame[38..40], 20, .big);
    return frame;
}

fn runTcpTxBenchmarkWithEngine(engine: *engine_mod.Engine) !f64 {
    const iterations = 500_000;
    const batch_size = zlink.batch.BATCH_SIZE;
    const batch_iterations = iterations / batch_size;

    std.debug.print("\n--- ZLink TCP Stress Test ({d} iterations, BATCH={d}) ---\n", .{ iterations, batch_size });

    const remote_ip: u32 = 0x01010101;
    const fake_mac = [_]u8{ 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF };
    engine.arp_cache.insert(remote_ip, fake_mac, 0);

    const handle = try engine.connect(remote_ip, 80);
    const session = engine.sessions.getByConnHandle(handle).?;
    session.tcp_state = .established;
    const tcp_ctrl = engine.sessions.getTcpCtrl(session);
    tcp_ctrl.snd_wnd = 1 << 30;
    tcp_ctrl.rcv_wnd = 65535;
    tcp_ctrl.dst_mac = fake_mac;

    drainTx(engine);
    drainEvents(engine);

    const payload = "benchmark";
    const start = getTimeNs();
    for (0..batch_iterations) |_| {
        for (0..batch_size) |_| {
            _ = try engine.send(handle, payload);
        }
        _ = tcp_rtx.ackRtx(tcp_ctrl, tcp_ctrl.snd_nxt, &engine.pool, 0);
        drainTx(engine);
        drainEvents(engine);
    }

    const elapsed_ns = getTimeNs() - start;
    const mpps = (@as(f64, @floatFromInt(iterations)) / (@as(f64, @floatFromInt(elapsed_ns)) / 1e9)) / 1e6;
    const frame_bytes: u64 = payload.len + 14 + 20 + 20;
    const gbps = (@as(f64, @floatFromInt(iterations * frame_bytes)) * 8.0) /
        (@as(f64, @floatFromInt(elapsed_ns)) / 1e9) / 1e9;
    const stats = engine.getStats();
    const common = formatCommonStats(stats);
    std.debug.print(
        "TCP TX [Batch={d}]: {d:2.3} Mpps  |  {d:2.2} Gbps  (payload={d}B frame={d}B)  [cache hit={d} miss={d} qdrop={d} tx_depth={d} pool_fail={d} ring_fail={d} ev_drop={d} ev_depth={d}]\n",
        .{ batch_size, mpps, gbps, payload.len, frame_bytes, stats.tcp_flow_cache_hits, stats.tcp_flow_cache_misses, stats.rx_queue_dropped, stats.tx_ring_depth, common.pool_alloc_failures, common.rx_ring_alloc_failures, common.event_queue_dropped, common.event_queue_depth },
    );
    return mpps;
}

fn runTcpV6TxBenchmarkWithEngine(engine: *engine_mod.Engine) !f64 {
    const iterations = 200_000;
    const batch_size = zlink.batch.BATCH_SIZE;
    const batch_iterations = iterations / batch_size;

    const remote_ip6 = [_]u8{ 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 };
    const fake_mac = [_]u8{ 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF };
    const handle = try engine.connect6(remote_ip6, 80);
    const session = engine.sessions.getByConnHandle(handle).?;
    session.tcp_state = .established;
    const tcp_ctrl = engine.sessions.getTcpCtrl(session);
    tcp_ctrl.snd_wnd = 1 << 30;
    tcp_ctrl.rcv_wnd = 65535;
    tcp_ctrl.dst_mac = fake_mac;

    drainTx(engine);
    drainEvents(engine);

    const payload = "benchmark";
    const start = getTimeNs();
    for (0..batch_iterations) |_| {
        for (0..batch_size) |_| {
            _ = try engine.send(handle, payload);
        }
        _ = tcp_rtx.ackRtx(tcp_ctrl, tcp_ctrl.snd_nxt, &engine.pool, 0);
        drainTx(engine);
        drainEvents(engine);
    }
    const elapsed_ns = getTimeNs() - start;
    const mpps = (@as(f64, @floatFromInt(iterations)) / (@as(f64, @floatFromInt(elapsed_ns)) / 1e9)) / 1e6;
    const stats = engine.getStats();
    const common = formatCommonStats(stats);
    std.debug.print("TCPv6 TX [Batch={d}]: {d:2.3} Mpps  [cache hit={d} miss={d} tx_drop={d} tx_depth={d} pool_fail={d} ring_fail={d} ev_drop={d} ev_depth={d}]\n", .{ batch_size, mpps, stats.tcp_flow_cache_hits, stats.tcp_flow_cache_misses, stats.tx_dropped_queue_full, stats.tx_ring_depth, common.pool_alloc_failures, common.rx_ring_alloc_failures, common.event_queue_dropped, common.event_queue_depth });
    return mpps;
}

fn runTcpRxBenchmarkWithEngine(engine: *engine_mod.Engine) !f64 {
    const iterations = 4096;
    const batch_size = zlink.batch.BATCH_SIZE;
    const prebuilt_count = 512;
    const payload_len = 1400;
    const payload = [_]u8{'X'} ** payload_len;

    std.debug.print("\n--- ZLink TCP RX Stress Test ({d} iterations, BATCH={d}) ---\n", .{ iterations, batch_size });

    // 该基准只测量 TCP RX 处理路径，不依赖真实 listen->accept 握手。
    // 直接创建已接受连接可避免 accept() 因没有 pending accept 而返回 NotFound。
    const conn = try engine.createAcceptedTcp(8080);
    try engine.setTcpRecvNext(conn, 1000);
    drainTx(engine);
    drainEvents(engine);
    engine.resetPerfProbe();

    const prebuilt_pkts = try engine.allocator.alloc(*buffer_mod.PacketBuf, prebuilt_count);
    defer engine.allocator.free(prebuilt_pkts);
    defer for (prebuilt_pkts) |pkt| engine.pool.free(pkt);

    for (prebuilt_pkts, 0..) |*pkt_ptr, idx| {
        const pkt = try engine.pool.alloc(0, 1500);
        pkt.data_off = pkt.buf_len;
        pkt.data_len = 0;

        var buf = buffer_mod.Buffer.init(pkt.buf_addr);
        buf.data_off = pkt.buf_len;
        buf.data_len = 0;
        buf.buf_len = pkt.buf_len;
        buf.refcnt = 1;

        try buffer_mod.copyFrom(&buf, &payload);
        try zlink.tcp.write(&buf, .{
            .src_port = 12345,
            .dst_port = 8080,
            .seq_num = 1000 + @as(u32, @intCast(idx)) * payload_len,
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
            zlink.tcp.TCP_HDR_MIN_SIZE + payload_len,
        ));
        try zlink.ethernet.buildFrame(&buf, .{ 0x00, 0x11, 0x22, 0x33, 0x44, 0x55 }, .{ 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb }, zlink.ethernet.ETHER_TYPE_IPV4);
        pkt.data_off = buf.data_off;
        pkt.data_len = buf.data_len;
        pkt_ptr.* = pkt;
    }

    const start_ns = getTimeNs();
    const loop_count = iterations / prebuilt_count;

    for (0..loop_count) |_| {
        try engine.setTcpRecvNext(conn, 1000);

        var i: usize = 0;
        while (i < prebuilt_count) {
            const current_batch = @min(batch_size, prebuilt_count - i);
            for (prebuilt_pkts[i .. i + current_batch]) |pkt| {
                engine.pool.ref(pkt);
            }
            engine.ingestBatch(prebuilt_pkts[i .. i + current_batch], 0);
            _ = engine.pollEvent();

            var received_in_batch: usize = 0;
            while (received_in_batch < current_batch) {
                const pkt = engine.recvPacket(conn) catch |err| {
                    if (err == error.WouldBlock) break;
                    return err;
                };
                engine.releaseRxPacket(pkt);
                received_in_batch += 1;
            }

            i += current_batch;
        }
    }

    const elapsed_ns = getTimeNs() - start_ns;
    const mpps = (@as(f64, @floatFromInt(iterations)) / (@as(f64, @floatFromInt(elapsed_ns)) / 1e9)) / 1e6;
    const total_bytes = iterations * payload_len;
    const mbps = (@as(f64, @floatFromInt(total_bytes)) / (@as(f64, @floatFromInt(elapsed_ns)) / 1e9)) / (1024.0 * 1024.0);
    const probe = engine.getPerfProbe();
    const probe_packets = if (probe.packets == 0) 1 else probe.packets;
    const stats = engine.getStats();
    const common = formatCommonStats(stats);

    std.debug.print(
        "TCP RX [Batch={d}]: {d:2.3} Mpps  |  {d:2.0} MB/s  [lookup={d}ns parse={d}ns ring={d}ns cache_hit={d} cache_miss={d} coll={d} depth_x100={d} qdrop={d} tx_depth={d} pool_fail={d} ring_fail={d} ev_drop={d} ev_depth={d} reasm_drop={d}]\n",
        .{
            batch_size,
            mpps,
            mbps,
            probe.session_lookup_ns / probe_packets,
            probe.tcp_parse_ns / probe_packets,
            probe.ring_ops_ns / probe_packets,
            stats.tcp_flow_cache_hits,
            stats.tcp_flow_cache_misses,
            stats.max_exact_collision_chain,
            stats.avg_exact_bucket_depth_x100,
            stats.rx_queue_dropped,
            stats.tx_ring_depth,
            common.pool_alloc_failures,
            common.rx_ring_alloc_failures,
            common.event_queue_dropped,
            common.event_queue_depth,
            common.reassembly_dropped,
        },
    );
    return mpps;
}

fn runUdpRxV4BenchmarkWithEngine(rx_engine: *engine_mod.Engine) !void {
    const iterations = 500_000;
    const batch_size = zlink.batch.BATCH_SIZE;
    const batch_iterations = iterations / batch_size;

    std.debug.print("\n--- ZLink UDPv4 RX Stress Test ({d} iterations, BATCH={d}) ---\n", .{ iterations, batch_size });

    _ = try rx_engine.openUdp(53);
    const frame = buildUdpFrame();
    const rx_start = getTimeNs();
    const batch = try rx_engine.allocator.alloc(*buffer_mod.PacketBuf, batch_size);
    defer rx_engine.allocator.free(batch);

    for (0..batch_iterations) |_| {
        for (0..batch_size) |k| {
            const buf = try rx_engine.pool.alloc(0, @intCast(frame.len));
            @memcpy(buf.buf_addr[0..frame.len], &frame);
            buf.data_off = 0;
            buf.data_len = @intCast(frame.len);
            batch[k] = buf;
        }
        rx_engine.ingestBatch(batch, 0);
        drainEvents(rx_engine);
    }
    const rx_mpps = (@as(f64, @floatFromInt(iterations)) / (@as(f64, @floatFromInt(getTimeNs() - rx_start)) / 1e9)) / 1e6;
    const stats = rx_engine.getStats();
    const common = formatCommonStats(stats);
    std.debug.print(
        "UDPv4 RX [Batch={d}]: {d:2.2} Mpps  [listener hit={d} miss={d} coll={d} depth_x100={d} qdrop={d} tx_depth={d} pool_fail={d} ring_fail={d} ev_drop={d} ev_depth={d} reasm_drop={d}]\n",
        .{ batch_size, rx_mpps, stats.listener_lookup_hits, stats.listener_lookup_misses, stats.max_listener_collision_chain, stats.avg_listener_bucket_depth_x100, stats.rx_queue_dropped, stats.tx_ring_depth, common.pool_alloc_failures, common.rx_ring_alloc_failures, common.event_queue_dropped, common.event_queue_depth, common.reassembly_dropped },
    );
}

fn runUdpTxV4BenchmarkWithEngine(tx_engine: *engine_mod.Engine) !void {
    const iterations = 500_000;
    const batch_size = zlink.batch.BATCH_SIZE;
    const batch_iterations = iterations / batch_size;

    std.debug.print("\n--- ZLink UDPv4 TX Stress Test ({d} iterations, BATCH={d}) ---\n", .{ iterations, batch_size });

    const handle = try tx_engine.openUdp(12345);
    const remote_ip: u32 = 0x01010101;
    const fake_mac = [_]u8{ 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF };
    tx_engine.arp_cache.insert(remote_ip, fake_mac, 0);

    const payload = "benchmark";
    const tx_start = getTimeNs();
    for (0..batch_iterations) |_| {
        for (0..batch_size) |_| {
            _ = tx_engine.sendTo(handle, 0x01010101, 12345, payload) catch {
                swallowed.note(.tx_send);
            };
        }
        drainTx(tx_engine);
        drainEvents(tx_engine);
    }
    const tx_mpps = (@as(f64, @floatFromInt(iterations)) / (@as(f64, @floatFromInt(getTimeNs() - tx_start)) / 1e9)) / 1e6;
    const stats = tx_engine.getStats();
    const common = formatCommonStats(stats);
    std.debug.print(
        "UDPv4 TX [Batch={d}]: {d:2.2} Mpps  [listener hit={d} miss={d} tx_drop={d} tx_depth={d} pool_fail={d} ring_fail={d} ev_drop={d} ev_depth={d}]\n",
        .{ batch_size, tx_mpps, stats.listener_lookup_hits, stats.listener_lookup_misses, stats.tx_dropped_queue_full, stats.tx_ring_depth, common.pool_alloc_failures, common.rx_ring_alloc_failures, common.event_queue_dropped, common.event_queue_depth },
    );
}

fn runUdpTxV6BenchmarkWithEngine(tx_engine: *engine_mod.Engine) !void {
    const iterations = 200_000;
    const batch_size = zlink.batch.BATCH_SIZE;
    const batch_iterations = iterations / batch_size;
    std.debug.print("\n--- ZLink UDPv6 TX Stress Test ({d} iterations, BATCH={d}) ---\n", .{ iterations, batch_size });
    const handle = try tx_engine.openUdp6(12345);
    const dst_ip6 = [_]u8{ 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2 };
    const payload = "benchmark";
    const tx_start = getTimeNs();
    for (0..batch_iterations) |_| {
        for (0..batch_size) |_| {
            _ = tx_engine.sendTo6(handle, dst_ip6, 12345, payload) catch {
                swallowed.note(.tx_send);
            };
        }
        drainTx(tx_engine);
        drainEvents(tx_engine);
    }
    const tx_mpps = (@as(f64, @floatFromInt(iterations)) / (@as(f64, @floatFromInt(getTimeNs() - tx_start)) / 1e9)) / 1e6;
    const stats = tx_engine.getStats();
    const common = formatCommonStats(stats);
    std.debug.print("UDPv6 TX [Batch={d}]: {d:2.2} Mpps  [listener hit={d} miss={d} tx_drop={d} tx_depth={d} pool_fail={d} ring_fail={d} ev_drop={d} ev_depth={d}]\n", .{ batch_size, tx_mpps, stats.listener_lookup_hits, stats.listener_lookup_misses, stats.tx_dropped_queue_full, stats.tx_ring_depth, common.pool_alloc_failures, common.rx_ring_alloc_failures, common.event_queue_dropped, common.event_queue_depth });
}

fn runUdpBenchmarkWithEngine(rx_engine: *engine_mod.Engine, tx_engine: *engine_mod.Engine) !void {
    try runUdpRxV4BenchmarkWithEngine(rx_engine);
    try runUdpTxV4BenchmarkWithEngine(tx_engine);
}

pub fn runTcpTxBenchmarkForTests(allocator: std.mem.Allocator) !void {
    const cfg = benchmarkConfigTcp();
    var engine = try engine_mod.Engine.init(allocator, cfg);
    defer engine.deinit();
    try runTcpTxBenchmarkWithEngine(&engine);
    try runTcpV6TxBenchmarkWithEngine(&engine);
}

pub fn runTcpTxBenchmarkDirect(allocator: std.mem.Allocator) !void {
    var cfg = benchmarkConfigTcp();
    cfg.ipv6_addr = [_]u8{0} ** 16;
    var engine = try engine_mod.Engine.initWithFull(allocator, cfg, traits_mod.noop(), traits_mod.defaultPlatform());
    defer engine.deinit();
    _ = try runTcpTxBenchmarkWithEngine(&engine);
    _ = try runTcpV6TxBenchmarkWithEngine(&engine);
    _ = try runTcpRxBenchmarkWithEngine(&engine);
}

pub fn runTcpTxBenchmarkProbe(allocator: std.mem.Allocator) !void {
    var cfg = benchmarkConfigTcpProbe();
    cfg.ipv6_addr = [_]u8{0} ** 16;
    var engine = try engine_mod.Engine.initWithFull(allocator, cfg, traits_mod.noop(), traits_mod.defaultPlatform());
    defer engine.deinit();
    _ = try runTcpTxBenchmarkWithEngine(&engine);
    _ = try runTcpV6TxBenchmarkWithEngine(&engine);
    _ = try runTcpRxBenchmarkWithEngine(&engine);
}

pub fn runUdpRxV4BenchmarkDirect(allocator: std.mem.Allocator) !void {
    var cfg = benchmarkConfigUdp();
    cfg.ipv6_addr = [_]u8{0} ** 16;
    var rx_engine = try engine_mod.Engine.initWithFull(allocator, cfg, traits_mod.noop(), traits_mod.defaultPlatform());
    defer rx_engine.deinit();
    try runUdpRxV4BenchmarkWithEngine(&rx_engine);
}

pub fn runUdpTxV4BenchmarkDirect(allocator: std.mem.Allocator) !void {
    var cfg = benchmarkConfigUdp();
    cfg.ipv6_addr = [_]u8{0} ** 16;
    var tx_engine = try engine_mod.Engine.initWithFull(allocator, cfg, traits_mod.noop(), traits_mod.defaultPlatform());
    defer tx_engine.deinit();
    try runUdpTxV4BenchmarkWithEngine(&tx_engine);
}

pub fn runUdpTxV6BenchmarkDirect(allocator: std.mem.Allocator) !void {
    var cfg = benchmarkConfigUdp();
    cfg.ipv6_addr = [_]u8{0} ** 16;
    var tx_engine = try engine_mod.Engine.initWithFull(allocator, cfg, traits_mod.noop(), traits_mod.defaultPlatform());
    defer tx_engine.deinit();
    try runUdpTxV6BenchmarkWithEngine(&tx_engine);
}

pub fn runUdpBenchmarkForTests(allocator: std.mem.Allocator) !void {
    var cfg = benchmarkConfigUdp();
    cfg.ipv6_addr = [_]u8{0} ** 16;
    var rx_engine = try engine_mod.Engine.init(allocator, cfg);
    defer rx_engine.deinit();
    var tx_engine = try engine_mod.Engine.init(allocator, cfg);
    defer tx_engine.deinit();
    try runUdpBenchmarkWithEngine(&rx_engine, &tx_engine);
    try runUdpTxV6BenchmarkWithEngine(&tx_engine);
}

pub fn runUdpBenchmarkDirect(allocator: std.mem.Allocator) !void {
    var cfg = benchmarkConfigUdp();
    cfg.ipv6_addr = [_]u8{0} ** 16;

    var rx_engine = try engine_mod.Engine.initWithFull(allocator, cfg, traits_mod.noop(), traits_mod.defaultPlatform());
    defer rx_engine.deinit();
    try runUdpRxV4BenchmarkWithEngine(&rx_engine);

    var tx_engine = try engine_mod.Engine.initWithFull(allocator, cfg, traits_mod.noop(), traits_mod.defaultPlatform());
    defer tx_engine.deinit();
    try runUdpTxV4BenchmarkWithEngine(&tx_engine);

    var tx6_engine = try engine_mod.Engine.initWithFull(allocator, cfg, traits_mod.noop(), traits_mod.defaultPlatform());
    defer tx6_engine.deinit();
    try runUdpTxV6BenchmarkWithEngine(&tx6_engine);
}

pub fn runUdpBenchmarkProbe(allocator: std.mem.Allocator) !void {
    var cfg = benchmarkConfigUdpProbe();
    cfg.ipv6_addr = [_]u8{0} ** 16;

    var rx_engine = try engine_mod.Engine.initWithFull(allocator, cfg, traits_mod.noop(), traits_mod.defaultPlatform());
    defer rx_engine.deinit();
    try runUdpRxV4BenchmarkWithEngine(&rx_engine);

    var tx_engine = try engine_mod.Engine.initWithFull(allocator, cfg, traits_mod.noop(), traits_mod.defaultPlatform());
    defer tx_engine.deinit();
    try runUdpTxV4BenchmarkWithEngine(&tx_engine);

    var tx6_engine = try engine_mod.Engine.initWithFull(allocator, cfg, traits_mod.noop(), traits_mod.defaultPlatform());
    defer tx6_engine.deinit();
    try runUdpTxV6BenchmarkWithEngine(&tx6_engine);
}
