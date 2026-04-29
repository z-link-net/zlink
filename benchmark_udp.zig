const std = @import("std");
const zlink = @import("zlink");
const engine_mod = zlink.engine;
const config_mod = zlink.config;
const buffer_mod = zlink.buffer;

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
    while (engine.pollEvent()) |ev| {
        if (ev.typ == .recv_ready) {
            while (true) {
                const pkt = engine.recvPacket(ev.conn.?) catch break;
                engine.releaseRxPacket(pkt);
            }
        }
    }
}

fn buildUdpFrame() [64]u8 {
    var frame: [64]u8 = [_]u8{0} ** 64;
    frame[12] = 0x08; frame[13] = 0x00;
    frame[14] = 0x45; frame[23] = 17;
    std.mem.writeInt(u16, frame[16..18], 40, .big);
    std.mem.writeInt(u32, frame[26..30], 0x01010101, .big);
    std.mem.writeInt(u32, frame[30..34], 0x7f000001, .big);
    std.mem.writeInt(u16, frame[34..36], 12345, .big);
    std.mem.writeInt(u16, frame[36..38], 53, .big);
    std.mem.writeInt(u16, frame[38..40], 20, .big);
    return frame;
}

test "udp_stress_test" {
    const allocator = std.testing.allocator;
    const iterations = 500_000;
    const batch_size = 64;
    const batch_iterations = iterations / batch_size;

    std.debug.print("\n--- ZLink UDP Stress Test ({d} iterations) ---\n", .{iterations});

    // UDP RX
    {
        const cfg = config_mod.defaultConfig();
        var engine = try engine_mod.Engine.init(allocator, cfg);
        defer engine.deinit();
        _ = try engine.openUdp(53);
        const frame = buildUdpFrame();
        const start = getTimeNs();
        for (0..batch_iterations) |_| {
            var batch: [batch_size]*buffer_mod.PacketBuf = undefined;
            for (0..batch_size) |k| {
                const buf = try engine.pool.alloc(0, @intCast(frame.len));
                @memcpy(buf.buf_addr[0..frame.len], &frame);
                buf.data_len = @intCast(frame.len);
                batch[k] = buf;
            }
            engine.ingestBatch(&batch, 0);
            drainEvents(&engine);
        }
        const mpps = (@as(f64, @floatFromInt(iterations)) / (@as(f64, @floatFromInt(getTimeNs() - start)) / 1e9)) / 1e6;
        std.debug.print("UDP RX [Batch=64]: {d:2.2} Mpps\n", .{mpps});
    }

    // UDP TX
    {
        const cfg = config_mod.defaultConfig();
        var engine = try engine_mod.Engine.init(allocator, cfg);
        defer engine.deinit();
        const handle = try engine.openUdp(12345);
        
        // 预置 ARP 表项
        const remote_ip: u32 = 0x01010101;
        const fake_mac = [_]u8{ 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF };
        engine.arp_cache.insert(remote_ip, fake_mac, 0);

        const payload = "benchmark";
        const start = getTimeNs();
        for (0..batch_iterations) |_| {
            for (0..batch_size) |_| {
                _ = engine.sendTo(handle, 0x01010101, 12345, payload) catch {};
            }
            drainTx(&engine);
            drainEvents(&engine);
        }
        const mpps = (@as(f64, @floatFromInt(iterations)) / (@as(f64, @floatFromInt(getTimeNs() - start)) / 1e9)) / 1e6;
        std.debug.print("UDP TX [Batch=64]: {d:2.2} Mpps\n", .{mpps});
    }
}
