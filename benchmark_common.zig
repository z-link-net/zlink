const std = @import("std");
const zlink = @import("zlink");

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

pub fn benchmarkConfigTcp() config_mod.Config {
    var cfg = config_mod.defaultConfig();
    cfg.memory.pool_size_2048 = 4096;
    cfg.memory.pool_size_512 = 2048;
    cfg.memory.pool_size_256 = 2048;
    cfg.tables.max_tcp_conn = 1024;
    cfg.tables.max_udp_sessions = 256;
    cfg.tables.max_listeners = 64;
    cfg.tables.max_events = 1024;
    cfg.tables.timer_capacity = 1024;
    cfg.tables.default_ring_capacity = 256;
    cfg.tables.max_rx_frames_per_conn = 256;
    return cfg;
}

pub fn benchmarkConfigUdp() config_mod.Config {
    var cfg = config_mod.defaultConfig();
    cfg.memory.pool_size_2048 = 4096;
    cfg.memory.pool_size_512 = 2048;
    cfg.memory.pool_size_256 = 2048;
    cfg.tables.max_tcp_conn = 512;
    cfg.tables.max_udp_sessions = 2048;
    cfg.tables.max_listeners = 64;
    cfg.tables.max_events = 1024;
    cfg.tables.timer_capacity = 1024;
    cfg.tables.default_ring_capacity = 256;
    cfg.tables.max_rx_frames_per_conn = 256;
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

fn runTcpTxBenchmarkWithEngine(engine: *engine_mod.Engine) !void {
    const iterations = 500_000;
    const batch_size = 64;
    const batch_iterations = iterations / batch_size;

    std.debug.print("\n--- ZLink TCP Stress Test ({d} iterations) ---\n", .{iterations});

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
    std.debug.print("TCP TX [Batch=64]: {d:2.3} Mpps  |  {d:2.2} Gbps  (payload={d}B frame={d}B)  [cache hit={d} miss={d}]\n", .{ mpps, gbps, payload.len, frame_bytes, stats.tcp_flow_cache_hits, stats.tcp_flow_cache_misses });
}

fn runTcpV6TxBenchmarkWithEngine(engine: *engine_mod.Engine) !void {
    const iterations = 200_000;
    const batch_size = 64;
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
    std.debug.print("TCPv6 TX [Batch=64]: {d:2.3} Mpps\n", .{mpps});
}

fn runUdpRxV4BenchmarkWithEngine(rx_engine: *engine_mod.Engine) !void {
    const iterations = 500_000;
    const batch_size = 64;
    const batch_iterations = iterations / batch_size;

    std.debug.print("\n--- ZLink UDPv4 RX Stress Test ({d} iterations) ---\n", .{iterations});

    _ = try rx_engine.openUdp(53);
    const frame = buildUdpFrame();
    const rx_start = getTimeNs();
    for (0..batch_iterations) |_| {
        var batch: [batch_size]*buffer_mod.PacketBuf = undefined;
        for (0..batch_size) |k| {
            const buf = try rx_engine.pool.alloc(0, @intCast(frame.len));
            @memcpy(buf.buf_addr[0..frame.len], &frame);
            buf.data_len = @intCast(frame.len);
            batch[k] = buf;
        }
        rx_engine.ingestBatch(&batch, 0);
        drainEvents(rx_engine);
    }
    const rx_mpps = (@as(f64, @floatFromInt(iterations)) / (@as(f64, @floatFromInt(getTimeNs() - rx_start)) / 1e9)) / 1e6;
    const stats = rx_engine.getStats();
    std.debug.print("UDPv4 RX [Batch=64]: {d:2.2} Mpps  [cache hit={d} miss={d}]\n", .{ rx_mpps, stats.udp_flow_cache_hits, stats.udp_flow_cache_misses });
}

fn runUdpTxV4BenchmarkWithEngine(tx_engine: *engine_mod.Engine) !void {
    const iterations = 500_000;
    const batch_size = 64;
    const batch_iterations = iterations / batch_size;

    std.debug.print("\n--- ZLink UDPv4 TX Stress Test ({d} iterations) ---\n", .{iterations});

    const handle = try tx_engine.openUdp(12345);
    const remote_ip: u32 = 0x01010101;
    const fake_mac = [_]u8{ 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF };
    tx_engine.arp_cache.insert(remote_ip, fake_mac, 0);

    const payload = "benchmark";
    const tx_start = getTimeNs();
    for (0..batch_iterations) |_| {
        for (0..batch_size) |_| {
            _ = tx_engine.sendTo(handle, 0x01010101, 12345, payload) catch {};
        }
        drainTx(tx_engine);
        drainEvents(tx_engine);
    }
    const tx_mpps = (@as(f64, @floatFromInt(iterations)) / (@as(f64, @floatFromInt(getTimeNs() - tx_start)) / 1e9)) / 1e6;
    const stats = tx_engine.getStats();
    std.debug.print("UDPv4 TX [Batch=64]: {d:2.2} Mpps  [cache hit={d} miss={d}]\n", .{ tx_mpps, stats.udp_flow_cache_hits, stats.udp_flow_cache_misses });
}

fn runUdpTxV6BenchmarkWithEngine(tx_engine: *engine_mod.Engine) !void {
    const iterations = 200_000;
    const batch_size = 64;
    const batch_iterations = iterations / batch_size;
    std.debug.print("\n--- ZLink UDPv6 TX Stress Test ({d} iterations) ---\n", .{iterations});
    const handle = try tx_engine.openUdp6(12345);
    const dst_ip6 = [_]u8{ 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2 };
    const payload = "benchmark";
    const tx_start = getTimeNs();
    for (0..batch_iterations) |_| {
        for (0..batch_size) |_| {
            _ = tx_engine.sendTo6(handle, dst_ip6, 12345, payload) catch {};
        }
        drainTx(tx_engine);
        drainEvents(tx_engine);
    }
    const tx_mpps = (@as(f64, @floatFromInt(iterations)) / (@as(f64, @floatFromInt(getTimeNs() - tx_start)) / 1e9)) / 1e6;
    std.debug.print("UDPv6 TX [Batch=64]: {d:2.2} Mpps\n", .{tx_mpps});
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
    try runTcpTxBenchmarkWithEngine(&engine);
    try runTcpV6TxBenchmarkWithEngine(&engine);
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
    var tx_engine = try engine_mod.Engine.initWithFull(allocator, cfg, traits_mod.noop(), traits_mod.defaultPlatform());
    defer tx_engine.deinit();
    try runUdpBenchmarkWithEngine(&rx_engine, &tx_engine);
    try runUdpTxV6BenchmarkWithEngine(&tx_engine);
}
