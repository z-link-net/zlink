const std = @import("std");
const types = @import("src/core/types.zig");
const engine_mod = @import("src/core/engine.zig");
const config_mod = @import("src/core/config.zig");
const buffer_mod = @import("src/mem/buffer.zig");
const ethernet = @import("src/l2/ethernet.zig");
const ipv4_mod = @import("src/l3/ipv4.zig");
const udp_mod = @import("src/l4/udp/udp.zig");

fn getTimeNs() u64 {
    var ts: std.os.linux.timespec = undefined;
    _ = std.os.linux.clock_gettime(.MONOTONIC, &ts);
    return @as(u64, @intCast(ts.sec)) * 1_000_000_000 + @as(u64, @intCast(ts.nsec));
}

fn drainTx(engine: *engine_mod.Engine) void {
    var out: [16]*buffer_mod.PacketBuf = undefined;
    while (true) {
        const n = engine.flushTx(out[0..]);
        if (n == 0) break;
        for (out[0..n]) |pkt| engine.pool.free(pkt);
    }
}

fn drainEvents(engine: *engine_mod.Engine) void {
    var out: [16]engine_mod.Event = undefined;
    while (true) {
        const n = engine.pollEvents(out[0..]);
        if (n == 0) break;
    }
}

test "stress_test_throughput" {
    const iterations = 500000;
    const allocator = std.testing.allocator;

    std.debug.print("\nStarting ZLink Stress Test ({d} iterations)...\n", .{iterations});

    // 1. RX (Software Checksum)
    {
        var cfg = config_mod.defaultConfig();
        cfg.offload.rx_checksum = false;
        var engine = try engine_mod.Engine.init(allocator, cfg);
        defer engine.deinit();
        _ = try engine.openUdp(53);

        const frame = buildUdpFrame();
        const start = getTimeNs();
        var i: usize = 0;
        while (i < iterations) : (i += 1) {
            const buf = try engine.pool.alloc(0, @intCast(frame.len));
            @memcpy(buf.buf_addr[0..frame.len], &frame);
            buf.data_len = @intCast(frame.len);
            engine.ingestBatch(&[_]*buffer_mod.PacketBuf{buf}, 0);
            drainEvents(&engine);
        }
        const end = getTimeNs();
        const elapsed = end - start;
        const mpps = (@as(f64, @floatFromInt(iterations)) / (@as(f64, @floatFromInt(elapsed)) / 1e9)) / 1e6;
        std.debug.print("RX (Software Checksum): {d:2.2} Mpps\n", .{mpps});
    }

    // 2. RX (Hardware Offload)
    {
        var cfg = config_mod.defaultConfig();
        cfg.offload.rx_checksum = true;
        var engine = try engine_mod.Engine.init(allocator, cfg);
        defer engine.deinit();
        _ = try engine.openUdp(53);

        const frame = buildUdpFrame();
        const start = getTimeNs();
        var i: usize = 0;
        while (i < iterations) : (i += 1) {
            const buf = try engine.pool.alloc(0, @intCast(frame.len));
            @memcpy(buf.buf_addr[0..frame.len], &frame);
            buf.data_len = @intCast(frame.len);
            buf.ol_flags |= buffer_mod.OL_RX_CSUM_OK; // 模拟硬件已完成校验
            engine.ingestBatch(&[_]*buffer_mod.PacketBuf{buf}, 0);
            drainEvents(&engine);
        }
        const end = getTimeNs();
        const elapsed = end - start;
        const mpps = (@as(f64, @floatFromInt(iterations)) / (@as(f64, @floatFromInt(elapsed)) / 1e9)) / 1e6;
        std.debug.print("RX (Hardware Offload): {d:2.2} Mpps\n", .{mpps});
    }

    // 3. TX (Software Checksum)
    {
        var cfg = config_mod.defaultConfig();
        cfg.offload.tx_ip_checksum = false;
        cfg.offload.tx_udp_checksum = false;
        var engine = try engine_mod.Engine.init(allocator, cfg);
        defer engine.deinit();
        engine.getArpCache().insert(0xc0a80102, [_]u8{1,2,3,4,5,6}, 0);
        const conn = try engine.openUdp(5353);
        const payload = "benchmark";

        const start = getTimeNs();
        var i: usize = 0;
        while (i < iterations) : (i += 1) {
            _ = engine.sendTo(conn, 0xc0a80102, 53, payload) catch |err| {
                std.debug.print("sendTo failed at iter {d}: {any} (tx_depth={d}, events={d})\n", .{i, err, engine.tx_ring.depth(), engine.pending_event_count});
                return err;
            };
            drainTx(&engine);
            drainEvents(&engine);
        }
        const end = getTimeNs();
        const elapsed = end - start;
        const mpps = (@as(f64, @floatFromInt(iterations)) / (@as(f64, @floatFromInt(elapsed)) / 1e9)) / 1e6;
        std.debug.print("TX (Software Checksum): {d:2.2} Mpps\n", .{mpps});
    }

    // 4. TX (Hardware Offload)
    {
        var cfg = config_mod.defaultConfig();
        cfg.offload.tx_ip_checksum = true;
        cfg.offload.tx_udp_checksum = true;
        var engine = try engine_mod.Engine.init(allocator, cfg);
        defer engine.deinit();
        engine.getArpCache().insert(0xc0a80102, [_]u8{1,2,3,4,5,6}, 0);
        const conn = try engine.openUdp(5353);
        const payload = "benchmark";

        const start = getTimeNs();
        var i: usize = 0;
        while (i < iterations) : (i += 1) {
            _ = engine.sendTo(conn, 0xc0a80102, 53, payload) catch |err| {
                std.debug.print("sendTo failed at iter {d}: {any} (tx_depth={d}, events={d})\n", .{i, err, engine.tx_ring.depth(), engine.pending_event_count});
                return err;
            };
            drainTx(&engine);
            drainEvents(&engine);
        }
        const end = getTimeNs();
        const elapsed = end - start;
        const mpps = (@as(f64, @floatFromInt(iterations)) / (@as(f64, @floatFromInt(elapsed)) / 1e9)) / 1e6;
        std.debug.print("TX (Hardware Offload): {d:2.2} Mpps\n", .{mpps});
    }
}

fn buildUdpFrame() [14+20+8+10]u8 {
    var frame = [_]u8{0} ** (14+20+8+10);
    frame[12] = 0x08; frame[13] = 0x00;
    frame[14] = 0x45; frame[23] = 17;
    frame[26] = 192; frame[27] = 168; frame[28] = 1; frame[29] = 1;
    frame[30] = 192; frame[31] = 168; frame[32] = 1; frame[33] = 2;
    frame[34] = 0x14; frame[35] = 0xe9; 
    frame[36] = 0x00; frame[37] = 0x35; 
    frame[38] = 0x00; frame[39] = 18;   
    return frame;
}

fn ingestOne(engine: *engine_mod.Engine, frame: []const u8) !void {
    var pkt = try engine.pool.alloc(0, 0);
    pkt.data_off = engine.cfg.memory.packet_headroom;
    @memcpy(pkt.buf_addr[pkt.data_off .. pkt.data_off + frame.len], frame);
    pkt.data_len = @intCast(frame.len);
    var batch = [_]*buffer_mod.PacketBuf{pkt};
    engine.ingestBatch(batch[0..], 0);
}

fn ingestOneWithOffload(engine: *engine_mod.Engine, frame: []const u8) !void {
    var pkt = try engine.pool.alloc(0, 0);
    pkt.data_off = engine.cfg.memory.packet_headroom;
    pkt.ol_flags = buffer_mod.OL_RX_CSUM_OK;
    @memcpy(pkt.buf_addr[pkt.data_off .. pkt.data_off + frame.len], frame);
    pkt.data_len = @intCast(frame.len);
    var batch = [_]*buffer_mod.PacketBuf{pkt};
    engine.ingestBatch(batch[0..], 0);
}


