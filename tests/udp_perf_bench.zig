/// ZLink UDP 性能基准测试（独立可执行程序）
///
/// 测量纯 ZLink 引擎的 UDP 报文接收吞吐量，
/// 包括预热阶段（10,000 次）和正式计时阶段（5,000,000 次）。
/// 测试使用批量处理（BATCH）方式注入报文并处理事件。
/// 输出吞吐量（M PPS）和平均延迟（ns/pkt）。
const std = @import("std");
const zlink = @import("zlink");

pub fn main() !void {
    const allocator = std.heap.page_allocator;

    const cfg = zlink.defaultConfig();

    const cc = zlink.traits.noop();
    var engine = try zlink.Engine.initWithCc(allocator, cfg, cc);
    defer engine.deinit();

    const listen_port: u16 = 8080;
    _ = try engine.openUdp(listen_port);

    const client_ip = 0xC0A80101;
    const server_ip = 0xC0A80102;
    const client_port = 12345;

    const payload = "UDP Performance Test Payload";
    const frame = makeIpv4UdpFrame(client_ip, server_ip, client_port, listen_port, payload);

    const warmup_iters: u64 = 10_000;
    const iterations: u64 = 5_000_000;
    const batch_size = zlink.batch.BATCH_SIZE;

    std.debug.print("Starting Pure ZLink UDP Performance Benchmark (BATCH={d}): {d} warmup + {d} iterations\n", .{ batch_size, warmup_iters, iterations });

    var batch_in: [batch_size]*zlink.buffer.PacketBuf = undefined;

    var wi: u64 = 0;
    while (wi < warmup_iters) : (wi += batch_size) {
        var k: usize = 0;
        while (k < batch_size) : (k += 1) {
            var pkt = try engine.pool.alloc(0, @intCast(frame.len));
            pkt.data_off = 128;
            pkt.data_len = @intCast(frame.len);
            @memcpy(pkt.buf_addr[pkt.data_off .. pkt.data_off + frame.len], &frame);
            batch_in[k] = pkt;
        }

        engine.ingestBatch(batch_in[0..batch_size], 100);

        while (engine.pollEvent()) |ev| {
            if (ev.typ == .recv_ready) {
                while (true) {
                    const p = engine.recvPacket(ev.conn.?) catch break;
                    engine.pool.free(p);
                }
            }
        }
    }

    const start_ns = nowNs();
    var i: u64 = 0;

    while (i < iterations) : (i += batch_size) {
        var k: usize = 0;
        while (k < batch_size) : (k += 1) {
            var pkt = try engine.pool.alloc(0, @intCast(frame.len));
            pkt.data_off = 128;
            pkt.data_len = @intCast(frame.len);
            @memcpy(pkt.buf_addr[pkt.data_off .. pkt.data_off + frame.len], &frame);
            batch_in[k] = pkt;
        }

        engine.ingestBatch(batch_in[0..batch_size], 100);

        while (engine.pollEvent()) |ev| {
            if (ev.typ == .recv_ready) {
                while (true) {
                    const p = engine.recvPacket(ev.conn.?) catch break;
                    engine.pool.free(p);
                }
            }
        }
    }

    const elapsed_ns = nowNs() - start_ns;
    const elapsed_s = @as(f64, @floatFromInt(elapsed_ns)) / 1e9;
    const pps = @as(f64, @floatFromInt(iterations)) / elapsed_s;

    std.debug.print("--- Pure ZLink UDP Benchmark Results ---\n", .{});
    std.debug.print("Total Iterations: {d}\n", .{iterations});
    std.debug.print("Throughput:       {d:.2} M PPS\n", .{pps / 1e6});
    std.debug.print("Avg Latency:      {d:.2} ns/pkt\n", .{@as(f64, @floatFromInt(elapsed_ns)) / @as(f64, @floatFromInt(iterations))});
}

fn nowNs() u64 {
    var ts: std.os.linux.timespec = undefined;
    _ = std.os.linux.clock_gettime(.MONOTONIC, &ts);
    return @as(u64, @intCast(ts.sec)) * 1_000_000_000 + @as(u64, @intCast(ts.nsec));
}

fn makeIpv4UdpFrame(src_ip: u32, dst_ip: u32, src_port: u16, dst_port: u16, payload: []const u8) [14 + 20 + 8 + 64]u8 {
    var frame: [14 + 20 + 8 + 64]u8 = [_]u8{0} ** (14 + 20 + 8 + 64);

    frame[12] = 0x08;
    frame[13] = 0x00;

    frame[14] = 0x45;
    const total_len = 20 + 8 + payload.len;
    frame[16] = @intCast((total_len >> 8) & 0xFF);
    frame[17] = @intCast(total_len & 0xFF);
    frame[23] = 17;
    frame[26] = @intCast((src_ip >> 24) & 0xFF);
    frame[27] = @intCast((src_ip >> 16) & 0xFF);
    frame[28] = @intCast((src_ip >> 8) & 0xFF);
    frame[29] = @intCast(src_ip & 0xFF);
    frame[30] = @intCast((dst_ip >> 24) & 0xFF);
    frame[31] = @intCast((dst_ip >> 16) & 0xFF);
    frame[32] = @intCast((dst_ip >> 8) & 0xFF);
    frame[33] = @intCast(dst_ip & 0xFF);

    frame[34] = @intCast((src_port >> 8) & 0xFF);
    frame[35] = @intCast(src_port & 0xFF);
    frame[36] = @intCast((dst_port >> 8) & 0xFF);
    frame[37] = @intCast(dst_port & 0xFF);

    const udp_len = 8 + payload.len;
    frame[38] = @intCast((udp_len >> 8) & 0xFF);
    frame[39] = @intCast(udp_len & 0xFF);
    frame[40] = 0;
    frame[41] = 0;

    @memcpy(frame[42 .. 42 + payload.len], payload);

    return frame;
}
