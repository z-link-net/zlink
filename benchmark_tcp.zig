const std = @import("std");
const zlink = @import("zlink");
const engine_mod = zlink.engine;
const config_mod = zlink.config;
const buffer_mod = zlink.buffer;
const tcp_rtx = zlink.tcp_rtx;
const traits_mod = zlink.traits;

fn getTimeNs() u64 {
    var ts: std.os.linux.timespec = undefined;
    _ = std.os.linux.clock_gettime(.MONOTONIC, &ts);
    return @as(u64, @intCast(ts.sec)) * 1_000_000_000 + @as(u64, @intCast(ts.nsec));
}

fn drainTx(engine: *engine_mod.Engine) void {
    var out: [128]*buffer_mod.PacketBuf = undefined;
    while (true) {
        const n = engine.flushTx(&out);
        if (n == 0) break;
        for (out[0..n]) |pkt| {
            engine.pool.free(pkt);
        }
    }
}

fn drainEvents(engine: *engine_mod.Engine) void {
    while (engine.pollEvent()) |_| {}
}

fn benchmarkConfig() config_mod.Config {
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

fn runBenchmark() !void {
    const allocator = std.heap.page_allocator;
    const iterations = 500_000;
    const batch_size = 64;
    const batch_iterations = iterations / batch_size;

    std.debug.print("\n--- ZLink TCP Stress Test ({d} iterations) ---\n", .{iterations});

    const cfg = benchmarkConfig();
    var engine = try engine_mod.Engine.init(allocator, cfg);
    defer engine.deinit();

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

    drainTx(&engine);
    drainEvents(&engine);

    const payload = "benchmark";
    const start = getTimeNs();

    for (0..batch_iterations) |_| {
        for (0..batch_size) |_| {
            _ = try engine.send(handle, payload);
        }
        _ = tcp_rtx.ackRtx(tcp_ctrl, tcp_ctrl.snd_nxt, &engine.pool, 0);
        drainTx(&engine);
        drainEvents(&engine);
    }

    const elapsed_ns = getTimeNs() - start;
    const mpps = (@as(f64, @floatFromInt(iterations)) /
        (@as(f64, @floatFromInt(elapsed_ns)) / 1e9)) / 1e6;
    const frame_bytes: u64 = payload.len + 14 + 20 + 20;
    const gbps = (@as(f64, @floatFromInt(iterations * frame_bytes)) * 8.0) /
        (@as(f64, @floatFromInt(elapsed_ns)) / 1e9) / 1e9;
    std.debug.print(
        "TCP TX [Batch=64]: {d:2.3} Mpps  |  {d:2.2} Gbps  (payload={d}B frame={d}B)\n",
        .{ mpps, gbps, payload.len, frame_bytes },
    );
}

pub fn main() !void {
    const allocator = std.heap.page_allocator;
    const iterations = 500_000;
    const batch_size = 64;
    const batch_iterations = iterations / batch_size;

    std.debug.print("\n--- ZLink TCP Stress Test ({d} iterations) ---\n", .{iterations});

    const cfg = benchmarkConfig();
    var engine = try engine_mod.Engine.initWithFull(allocator, cfg, traits_mod.noop(), traits_mod.defaultPlatform());
    defer engine.deinit();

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

    drainTx(&engine);
    drainEvents(&engine);

    const payload = "benchmark";
    const start = getTimeNs();

    for (0..batch_iterations) |_| {
        for (0..batch_size) |_| {
            _ = try engine.send(handle, payload);
        }
        _ = tcp_rtx.ackRtx(tcp_ctrl, tcp_ctrl.snd_nxt, &engine.pool, 0);
        drainTx(&engine);
        drainEvents(&engine);
    }

    const elapsed_ns = getTimeNs() - start;
    const mpps = (@as(f64, @floatFromInt(iterations)) /
        (@as(f64, @floatFromInt(elapsed_ns)) / 1e9)) / 1e6;
    const frame_bytes: u64 = payload.len + 14 + 20 + 20;
    const gbps = (@as(f64, @floatFromInt(iterations * frame_bytes)) * 8.0) /
        (@as(f64, @floatFromInt(elapsed_ns)) / 1e9) / 1e9;
    std.debug.print(
        "TCP TX [Batch=64]: {d:2.3} Mpps  |  {d:2.2} Gbps  (payload={d}B frame={d}B)\n",
        .{ mpps, gbps, payload.len, frame_bytes },
    );
}

test "tcp_throughput_test" {
    try runBenchmark();
}
