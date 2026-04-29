const std = @import("std");
const zlink = @import("zlink");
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
        for (out[0..n]) |pkt| {
            engine.pool.free(pkt);
        }
    }
}

fn drainEvents(engine: *engine_mod.Engine) void {
    while (engine.pollEvent()) |_| {}
}

test "tcp_throughput_test" {
    const allocator = std.testing.allocator;
    const iterations = 500_000;
    const batch_size = 64;
    const batch_iterations = iterations / batch_size;

    std.debug.print("\n--- ZLink TCP Stress Test ({d} iterations) ---\n", .{iterations});

    // TCP TX Throughput (Established, simulated ACK per batch)
    {
        const cfg = config_mod.defaultConfig();
        var engine = try engine_mod.Engine.init(allocator, cfg);
        defer engine.deinit();

        // 预置 ARP 表项（目标 IP → fake MAC）
        const remote_ip: u32 = 0x01010101;
        const fake_mac = [_]u8{ 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF };
        engine.arp_cache.insert(remote_ip, fake_mac, 0);

        // 建立连接，connectTcpHandle 分配 syn_sent 状态
        const handle = try engine.connect(remote_ip, 80);

        // 强制置为 ESTABLISHED + 无限大发送窗口
        const session = engine.sessions.getByConnHandle(handle).?;
        session.tcp_state = .established;
        const tcp_ctrl = engine.sessions.getTcpCtrl(session);
        tcp_ctrl.snd_wnd = 1 << 30;
        tcp_ctrl.rcv_wnd = 65535;
        tcp_ctrl.dst_mac = fake_mac;

        // 清掉 connect() 产生的 SYN 包和事件
        drainTx(&engine);
        drainEvents(&engine);

        const payload = "benchmark";
        const start = getTimeNs();

        for (0..batch_iterations) |_| {
            for (0..batch_size) |_| {
                _ = try engine.send(handle, payload);
            }
            // 模拟批量 ACK：清空 RTX 重传队列（O(1) 均摊），防止链表退化为 O(n)
            _ = tcp_rtx.ackRtx(tcp_ctrl, tcp_ctrl.snd_nxt, &engine.pool, 0);

            drainTx(&engine);
            drainEvents(&engine);
        }

        const elapsed_ns = getTimeNs() - start;
        const mpps = (@as(f64, @floatFromInt(iterations)) /
            (@as(f64, @floatFromInt(elapsed_ns)) / 1e9)) / 1e6;
        const frame_bytes: u64 = payload.len + 14 + 20 + 20; // ETH+IP+TCP headers
        const gbps = (@as(f64, @floatFromInt(iterations * frame_bytes)) * 8.0) /
            (@as(f64, @floatFromInt(elapsed_ns)) / 1e9) / 1e9;
        std.debug.print(
            "TCP TX [Batch=64]: {d:2.3} Mpps  |  {d:2.2} Gbps  (payload={d}B frame={d}B)\n",
            .{ mpps, gbps, payload.len, frame_bytes },
        );
    }
}
