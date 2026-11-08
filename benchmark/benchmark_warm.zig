/// Warm Benchmark - 隔离 init/deinit 噪音的稳态吞吐量测试
///
/// 与 benchmark_tcp/udp.zig 的区别：
/// 1. 先初始化引擎 + 建连 + 预热（触发 page fault）
/// 2. 再重新计时，测量纯协议逻辑吞吐量
/// 3. 消除 alloc_anon_folio / clear_page_erms / munmap 对 perf 样本的干扰
const std = @import("std");
const zlink = @import("zlink");
const swallowed = @import("../src/utils/swallowed.zig");
const engine_mod = zlink.engine;
const config_mod = zlink.config;
const buffer_mod = zlink.buffer;
const tcp_rtx = zlink.tcp_rtx;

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
        for (out[0..n]) |pkt| engine.pool.free(pkt);
    }
}

fn drainEvents(engine: *engine_mod.Engine) void {
    while (engine.pollEvent()) |ev| {
        if (ev.typ == .recv_ready) {
            if (ev.conn) |conn| {
                while (true) {
                    const pkt = engine.recvPacket(conn) catch break;
                    engine.releaseRxPacket(pkt);
                }
            }
        }
    }
}

fn buildUdpFrame() [64]u8 {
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

const WARMUP_ITERS = 10_000;
const BENCH_ITERS = 500_000;
const BATCH = 64;

// 预热基准：TCP 发送吞吐量（先 10K 预热消除 page fault，再 500K 计时）
test "benchmark_warm: warm_tcp_tx" {
    const allocator = std.heap.page_allocator;
    std.debug.print("\n--- ZLink Warm TCP TX Benchmark ({d} iterations after {d} warmup) ---\n", .{ BENCH_ITERS, WARMUP_ITERS });

    const remote_ip: u32 = 0x01010101;
    const fake_mac = [_]u8{ 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF };
    const payload = "benchmark";

    const cfg = config_mod.defaultConfig();
    var engine = try engine_mod.Engine.init(allocator, cfg);
    defer engine.deinit();

    engine.arp_cache.insert(remote_ip, fake_mac, 0);
    const handle = try engine.connect(remote_ip, 80);

    const session = engine.sessions.getByConnHandle(handle).?;
    session.tcp_state = .established;
    const tcp_ctrl = engine.sessions.getTcpCtrl(session);
    tcp_ctrl.snd_wnd = 1 << 30;
    tcp_ctrl.rcv_wnd = 65535;
    tcp_ctrl.dst_mac = fake_mac;

    // 初始化 TCP ACK 模板（快速路径）
    var template: [54]u8 = [_]u8{0} ** 54;
    @memcpy(template[0..6], &fake_mac);
    @memcpy(template[6..12], &engine.cfg.iface.mac);
    template[12] = 0x08;
    template[13] = 0x00;
    template[14] = 0x45;
    template[23] = 6;
    std.mem.writeInt(u32, template[26..30], engine.cfg.iface.ip, .big);
    std.mem.writeInt(u32, template[30..34], remote_ip, .big);
    std.mem.writeInt(u16, template[34..36], 12345, .big);
    std.mem.writeInt(u16, template[36..38], 80, .big);
    template[46] = 0x50;
    template[47] = 0x10;
    @memcpy(tcp_ctrl.ack_template[0..54], &template);
    tcp_ctrl.ack_template_valid = true;

    drainTx(&engine);
    drainEvents(&engine);

    // ── 预热阶段：触发 page fault，填充 TLB 和 L1/L2 缓存 ──
    var wi: usize = 0;
    while (wi < WARMUP_ITERS) : (wi += 1) {
        _ = try engine.send(handle, payload);
        if (wi % BATCH == BATCH - 1) {
            _ = tcp_rtx.ackRtx(tcp_ctrl, tcp_ctrl.snd_nxt, &engine.pool, 0);
            drainTx(&engine);
            drainEvents(&engine);
        }
    }
    _ = tcp_rtx.ackRtx(tcp_ctrl, tcp_ctrl.snd_nxt, &engine.pool, 0);
    drainTx(&engine);
    drainEvents(&engine);

    // ── 计时阶段：仅测量纯协议逻辑 ──
    const batch_iters = BENCH_ITERS / BATCH;
    const start = getTimeNs();
    for (0..batch_iters) |_| {
        for (0..BATCH) |_| {
            _ = try engine.send(handle, payload);
        }
        _ = tcp_rtx.ackRtx(tcp_ctrl, tcp_ctrl.snd_nxt, &engine.pool, 0);
        drainTx(&engine);
        drainEvents(&engine);
    }
    const elapsed_ns = getTimeNs() - start;

    const mpps = (@as(f64, @floatFromInt(BENCH_ITERS)) / (@as(f64, @floatFromInt(elapsed_ns)) / 1e9)) / 1e6;
    const frame_bytes: u64 = payload.len + 14 + 20 + 20;
    const gbps = (@as(f64, @floatFromInt(BENCH_ITERS * frame_bytes)) * 8.0) / (@as(f64, @floatFromInt(elapsed_ns)) / 1e9) / 1e9;
    const stats = engine.getStats();
    std.debug.print("TCP TX [Warm 9B, Batch={d}]: {d:2.3} Mpps  |  {d:2.2} Gbps  (payload={d}B frame={d}B) [pool_fail={d} ring_fail={d} ev_drop={d} ev_depth={d}]\n", .{ BATCH, mpps, gbps, payload.len, frame_bytes, stats.pool_alloc_failures, stats.rx_ring_alloc_failures, stats.event_queue_dropped, stats.event_queue_depth });
}

// 预热基准：TCP 发送吞吐量 (1KB 真实业务/HTTP 报文)
test "benchmark_warm: warm_tcp_tx_1kb" {
    const allocator = std.heap.page_allocator;
    std.debug.print("\n--- ZLink Warm TCP TX 1KB Benchmark ({d} iterations after {d} warmup) ---\n", .{ BENCH_ITERS, WARMUP_ITERS });

    const remote_ip: u32 = 0x01010101;
    const fake_mac = [_]u8{ 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF };
    const payload_1k = [_]u8{'X'} ** 1024;

    const cfg = config_mod.defaultConfig();
    var engine = try engine_mod.Engine.init(allocator, cfg);
    defer engine.deinit();

    engine.arp_cache.insert(remote_ip, fake_mac, 0);
    const handle = try engine.connect(remote_ip, 80);

    const session = engine.sessions.getByConnHandle(handle).?;
    session.tcp_state = .established;
    const tcp_ctrl = engine.sessions.getTcpCtrl(session);
    tcp_ctrl.snd_wnd = 1 << 30;
    tcp_ctrl.rcv_wnd = 65535;
    tcp_ctrl.dst_mac = fake_mac;

    // 初始化 TCP ACK 模板（快速路径）
    var template: [54]u8 = [_]u8{0} ** 54;
    @memcpy(template[0..6], &fake_mac);
    @memcpy(template[6..12], &engine.cfg.iface.mac);
    template[12] = 0x08;
    template[13] = 0x00;
    template[14] = 0x45;
    template[23] = 6;
    std.mem.writeInt(u32, template[26..30], engine.cfg.iface.ip, .big);
    std.mem.writeInt(u32, template[30..34], remote_ip, .big);
    std.mem.writeInt(u16, template[34..36], 12345, .big);
    std.mem.writeInt(u16, template[36..38], 80, .big);
    template[46] = 0x50;
    template[47] = 0x10;
    @memcpy(tcp_ctrl.ack_template[0..54], &template);
    tcp_ctrl.ack_template_valid = true;

    drainTx(&engine);
    drainEvents(&engine);

    // 预热阶段
    var wi: usize = 0;
    while (wi < WARMUP_ITERS) : (wi += 1) {
        _ = try engine.send(handle, &payload_1k);
        if (wi % BATCH == BATCH - 1) {
            _ = tcp_rtx.ackRtx(tcp_ctrl, tcp_ctrl.snd_nxt, &engine.pool, 0);
            drainTx(&engine);
            drainEvents(&engine);
        }
    }
    _ = tcp_rtx.ackRtx(tcp_ctrl, tcp_ctrl.snd_nxt, &engine.pool, 0);
    drainTx(&engine);
    drainEvents(&engine);

    // 计时阶段
    const batch_iters = BENCH_ITERS / BATCH;
    const start = getTimeNs();
    for (0..batch_iters) |_| {
        for (0..BATCH) |_| {
            _ = try engine.send(handle, &payload_1k);
        }
        _ = tcp_rtx.ackRtx(tcp_ctrl, tcp_ctrl.snd_nxt, &engine.pool, 0);
        drainTx(&engine);
        drainEvents(&engine);
    }
    const elapsed_ns = getTimeNs() - start;

    const mpps = (@as(f64, @floatFromInt(BENCH_ITERS)) / (@as(f64, @floatFromInt(elapsed_ns)) / 1e9)) / 1e6;
    const frame_bytes: u64 = payload_1k.len + 14 + 20 + 20;
    const gbps = (@as(f64, @floatFromInt(BENCH_ITERS * frame_bytes)) * 8.0) / (@as(f64, @floatFromInt(elapsed_ns)) / 1e9) / 1e9;
    const stats = engine.getStats();
    std.debug.print("TCP TX [Warm 1KB, Batch={d}]: {d:2.3} Mpps  |  {d:2.2} Gbps  (payload={d}B frame={d}B) [pool_fail={d} ring_fail={d} ev_drop={d} ev_depth={d}]\n", .{ BATCH, mpps, gbps, payload_1k.len, frame_bytes, stats.pool_alloc_failures, stats.rx_ring_alloc_failures, stats.event_queue_dropped, stats.event_queue_depth });
}

// 预热基准：UDP 接收吞吐量（先 10K 预热，再 500K 计时）
test "benchmark_warm: warm_udp_rx" {
    const allocator = std.heap.page_allocator;
    std.debug.print("\n--- ZLink Warm UDP RX Benchmark ({d} iterations after {d} warmup) ---\n", .{ BENCH_ITERS, WARMUP_ITERS });

    const cfg = config_mod.defaultConfig();
    var engine = try engine_mod.Engine.init(allocator, cfg);
    defer engine.deinit();
    _ = try engine.openUdp(53);

    const frame = buildUdpFrame();

    // 预热：填充 pool/session/ring
    var wi: usize = 0;
    while (wi < WARMUP_ITERS) : (wi += 1) {
        var batch: [BATCH]*buffer_mod.PacketBuf = undefined;
        for (0..BATCH) |k| {
            const buf = try engine.pool.alloc(0, @intCast(frame.len));
            @memcpy(buf.buf_addr[0..frame.len], &frame);
            buf.data_off = 0;
            buf.data_len = @intCast(frame.len);
            buf.ol_flags = buffer_mod.OL_RX_CSUM_OK;
            batch[k] = buf;
        }
        engine.ingestBatch(&batch, 0);
        drainEvents(&engine);
        wi += BATCH - 1;
    }

    const batch_iters = BENCH_ITERS / BATCH;
    const start = getTimeNs();
    for (0..batch_iters) |_| {
        var batch: [BATCH]*buffer_mod.PacketBuf = undefined;
        for (0..BATCH) |k| {
            const buf = try engine.pool.alloc(0, @intCast(frame.len));
            @memcpy(buf.buf_addr[0..frame.len], &frame);
            buf.data_off = 0;
            buf.data_len = @intCast(frame.len);
            buf.ol_flags = buffer_mod.OL_RX_CSUM_OK;
            batch[k] = buf;
        }
        engine.ingestBatch(&batch, 0);
        drainEvents(&engine);
    }
    const elapsed_ns = getTimeNs() - start;

    const mpps = (@as(f64, @floatFromInt(BENCH_ITERS)) / (@as(f64, @floatFromInt(elapsed_ns)) / 1e9)) / 1e6;
    const stats = engine.getStats();
    std.debug.print("UDP RX [Warm, Batch={d}]: {d:2.2} Mpps [qdrop={d} ring_fail={d} ev_drop={d} reasm_drop={d}]\n", .{ BATCH, mpps, stats.rx_queue_dropped, stats.rx_ring_alloc_failures, stats.event_queue_dropped, stats.reassembly_dropped });
}

test "benchmark_warm: warm_udp_tx" {
    const allocator = std.heap.page_allocator;
    std.debug.print("\n--- ZLink Warm UDP TX Benchmark ({d} iterations after {d} warmup) ---\n", .{ BENCH_ITERS, WARMUP_ITERS });

    const remote_ip: u32 = 0x01010101;
    const fake_mac = [_]u8{ 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF };

    const cfg = config_mod.defaultConfig();
    var engine = try engine_mod.Engine.init(allocator, cfg);
    defer engine.deinit();
    const handle = try engine.openUdp(12345);
    engine.arp_cache.insert(remote_ip, fake_mac, 0);

    const payload = "benchmark";

    // 预热
    var wi: usize = 0;
    while (wi < WARMUP_ITERS) : (wi += 1) {
        _ = engine.sendTo(handle, remote_ip, 12345, payload) catch {
            swallowed.note(.tx_send);
        };
        if (wi % BATCH == BATCH - 1) {
            drainTx(&engine);
            drainEvents(&engine);
        }
    }
    drainTx(&engine);
    drainEvents(&engine);

    const batch_iters = BENCH_ITERS / BATCH;
    const start = getTimeNs();
    for (0..batch_iters) |_| {
        for (0..BATCH) |_| {
            _ = engine.sendTo(handle, remote_ip, 12345, payload) catch {
                swallowed.note(.tx_send);
            };
        }
        drainTx(&engine);
        drainEvents(&engine);
    }
    const elapsed_ns = getTimeNs() - start;

    const mpps = (@as(f64, @floatFromInt(BENCH_ITERS)) / (@as(f64, @floatFromInt(elapsed_ns)) / 1e9)) / 1e6;
    const stats = engine.getStats();
    std.debug.print("UDP TX [Warm, Batch={d}]: {d:2.2} Mpps [tx_drop={d} pool_fail={d} ev_drop={d} ev_depth={d}]\n", .{ BATCH, mpps, stats.tx_dropped_queue_full, stats.pool_alloc_failures, stats.event_queue_dropped, stats.event_queue_depth });
}

fn buildTcpFrame(src_ip: u32, dst_ip: u32, src_port: u16, dst_port: u16, seq: u32, ack: u32) [64]u8 {
    var frame: [64]u8 = [_]u8{0} ** 64;
    // Ethernet
    frame[12] = 0x08;
    frame[13] = 0x00;
    // IPv4
    frame[14] = 0x45;
    frame[23] = 6; // TCP
    std.mem.writeInt(u16, frame[16..18], 40 + 9, .big); // Total Len (Header 40 + Payload 9)
    std.mem.writeInt(u32, frame[26..30], src_ip, .big); // Src IP
    std.mem.writeInt(u32, frame[30..34], dst_ip, .big); // Dst IP
    // TCP
    std.mem.writeInt(u16, frame[34..36], src_port, .big); // Src Port
    std.mem.writeInt(u16, frame[36..38], dst_port, .big); // Dst Port
    std.mem.writeInt(u32, frame[38..42], seq, .big); // Seq
    std.mem.writeInt(u32, frame[42..46], ack, .big); // Ack
    frame[46] = 0x50; // Data Off
    frame[47] = 0x10; // Flags (ACK)
    std.mem.writeInt(u16, frame[48..50], 0xFFFF, .big); // Window
    return frame;
}

// 预热基准：TCP 接收吞吐量（先 10K 预热，再 500K 计时）
test "benchmark_warm: warm_tcp_rx" {
    const allocator = std.heap.page_allocator;
    std.debug.print("\n--- ZLink Warm TCP RX Benchmark ({d} iterations after {d} warmup) ---\n", .{ BENCH_ITERS, WARMUP_ITERS });

    var cfg = config_mod.defaultConfig();
    cfg.iface.ip = 0x0A000001;
    cfg.iface.mac = [_]u8{ 0x02, 0x00, 0x00, 0x00, 0x00, 0x01 };
    cfg.zero_copy = true;
    cfg.debug_mode = false;
    var engine = try engine_mod.Engine.init(allocator, cfg);
    defer engine.deinit();

    // 模拟一个建立好的 TCP 连接
    const remote_ip: u32 = 0x01010101;
    const handle = try engine.connect(remote_ip, 80);
    const session = engine.sessions.getByConnHandle(handle).?;
    session.tcp_state = .established;
    const tcp_ctrl = engine.sessions.getTcpCtrl(session);
    tcp_ctrl.rcv_nxt = 1000;
    tcp_ctrl.snd_nxt = 2000;
    tcp_ctrl.snd_una = 2000;
    session.fast_path_mask = 0b1111;
    session.fast_path_expected = 1000;

    const local_ip = session.key.local_ip;
    const local_port = session.key.local_port;
    const remote_port = session.key.remote_port;

    drainTx(&engine);
    drainEvents(&engine);

    // 预热
    var wi: usize = 0;
    var seq = tcp_ctrl.rcv_nxt;
    while (wi < WARMUP_ITERS) : (wi += 1) {
        var batch: [BATCH]*buffer_mod.PacketBuf = undefined;
        for (0..BATCH) |k| {
            const frame = buildTcpFrame(remote_ip, local_ip, remote_port, local_port, seq, tcp_ctrl.snd_nxt);
            const buf = try engine.pool.alloc(0, 64);
            @memcpy(buf.buf_addr[0..64], &frame);
            buf.data_off = 0;
            buf.data_len = 64;
            buf.ol_flags = buffer_mod.OL_RX_CSUM_OK;
            batch[k] = buf;
            seq +%= 9;
        }
        engine.ingestBatch(&batch, 0);
        drainEvents(&engine);
        wi += BATCH - 1;
    }

    // 计时
    const batch_iters = BENCH_ITERS / BATCH;
    const start = getTimeNs();
    for (0..batch_iters) |_| {
        var batch: [BATCH]*buffer_mod.PacketBuf = undefined;
        for (0..BATCH) |k| {
            const frame = buildTcpFrame(remote_ip, local_ip, remote_port, local_port, seq, tcp_ctrl.snd_nxt);
            const buf = try engine.pool.alloc(0, 64);
            @memcpy(buf.buf_addr[0..64], &frame);
            buf.data_off = 0;
            buf.data_len = 64;
            buf.ol_flags = buffer_mod.OL_RX_CSUM_OK;
            batch[k] = buf;
            seq +%= 9;
        }
        engine.ingestBatch(&batch, 0);
        drainEvents(&engine);
    }
    const elapsed_ns = getTimeNs() - start;

    const mpps = (@as(f64, @floatFromInt(BENCH_ITERS)) / (@as(f64, @floatFromInt(elapsed_ns)) / 1e9)) / 1e6;
    const stats = engine.getStats();
    std.debug.print("TCP RX [Warm, Batch={d}]: {d:2.2} Mpps [last_flow_hit={d} cache_hit={d} cache_miss={d} qdrop={d} ring_fail={d} reasm_drop={d}]\n", .{ BATCH, mpps, stats.tcp_last_flow_hits, stats.tcp_flow_cache_hits, stats.tcp_flow_cache_misses, stats.rx_queue_dropped, stats.rx_ring_alloc_failures, stats.reassembly_dropped });
}
