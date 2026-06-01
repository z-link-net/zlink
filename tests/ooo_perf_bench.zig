/// TCP 乱序（Out-of-Order）性能基准测试
///
/// 比较三种乱序重组模式的性能：
/// - Linked List（链表模式，O(N) 复杂度）
/// - Fast Slots（快速槽位模式，O(1) 复杂度）
/// - Bitmap Segmented（位图分段模式，O(1) 复杂度）
///
/// 通过构造完全升序但乱序注入的 TCP 报文序列来测量各模式的插入耗时。
const std = @import("std");
const zlink = @import("zlink");

const PerfTimer = struct {
    start: u64,
    pub fn begin() PerfTimer {
        return .{ .start = nowNs() };
    }
    pub fn elapsedNs(self: PerfTimer) u64 {
        return nowNs() - self.start;
    }
    fn nowNs() u64 {
        var ts: std.os.linux.timespec = undefined;
        _ = std.os.linux.clock_gettime(.MONOTONIC, &ts);
        return @as(u64, @intCast(ts.sec)) * 1_000_000_000 + @as(u64, @intCast(ts.nsec));
    }
};

fn runOooBench(mode: zlink.config.OooMode, name: []const u8) !void {
    const allocator = std.testing.allocator;
    var cfg = zlink.defaultConfig();
    cfg.tcp.ooo_mode = mode;
    cfg.debug_mode = false;

    var server = try zlink.Engine.init(allocator, cfg);
    defer server.deinit();

    _ = try server.listen(8080);
    const conn = try server.createAcceptedTcp(8080);
    try server.setTcpRecvNext(conn, 1000);

    const iterations = 60;
    const pkts = try allocator.alloc(*zlink.buffer.PacketBuf, iterations);
    defer allocator.free(pkts);

    // 构造完全升序但乱序的报文 (除了第一个包，其余全部按 SEQ 递增注入)
    // 这种情况下，链表模式每次插入都需要遍历到末尾，产生 O(N) 复杂度
    for (pkts, 0..) |*pkt_ptr, i| {
        const pkt = try server.pool.alloc(0, 512);
        // 我们跳过 seq=1000 (rcv_nxt)，从 1000 + 1*1460 开始
        const seq = 1000 + @as(u32, @intCast(i + 1)) * 1460;

        var buf = zlink.buffer.Buffer.init(pkt.buf_addr);
        buf.data_off = pkt.buf_len;
        buf.data_len = 0;
        buf.buf_len = pkt.buf_len;
        buf.refcnt = 1;
        const payload = "X" ** 100;
        try zlink.buffer.copyFrom(&buf, payload);
        try zlink.tcp.write(&buf, .{
            .src_port = 12345,
            .dst_port = 8080,
            .seq_num = seq,
            .ack_num = 0,
            .data_offset_flags = zlink.tcp.buildOffsetFlags(5, zlink.tcp.TCP_FLAG_ACK),
            .window = 65535,
            .checksum = 0,
            .urgent_ptr = 0,
        });
        try zlink.ipv4.write(&buf, zlink.ipv4.buildHeader(0x0A000002, 0x0A000001, @intFromEnum(zlink.Proto.tcp), @intCast(buf.data_len)));
        try zlink.ethernet.buildFrame(&buf, [_]u8{0} ** 6, [_]u8{0} ** 6, zlink.ethernet.ETHER_TYPE_IPV4);

        pkt.data_off = buf.data_off;
        pkt.data_len = buf.data_len;
        pkt_ptr.* = pkt;
    }

    const timer = PerfTimer.begin();
    server.ingestBatch(pkts, 0);
    const total_ns = timer.elapsedNs();

    std.debug.print("  {s:<20}: {d:>10} ns/pkt | {d:>10} pkts/s\n", .{
        name,
        total_ns / iterations,
        (iterations * 1_000_000_000) / total_ns,
    });
}

// 比较三种 TCP OOO 重组模式的性能：链表（list）、快速槽位（fast_slots）、位图分段（bitmap_segmented）
test "bench: tcp ooo modes comparison" {
    std.debug.print("\n--- TCP OOO Performance Comparison ({d} pkts) ---\n", .{60});
    try runOooBench(.list, "Linked List (O(N))");
    try runOooBench(.fast_slots, "Fast Slots (O(1))");
    try runOooBench(.bitmap_segmented, "Bitmap (O(1))");
    std.debug.print("--------------------------------------------------\n", .{});
}
