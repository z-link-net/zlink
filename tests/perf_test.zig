/// ZLink性能测试
/// ZLink performance tests
///
/// 功能说明：
/// - 测试数据包处理吞吐量
/// - 测试内存分配性能
/// - 测试会话查找性能
/// - 测试批处理效率
const std = @import("std");
const zlink = @import("src/lib.zig");

/// 性能计时器
const PerfTimer = struct {
    start_ns: u64,

    pub fn start() PerfTimer {
        return PerfTimer{
            .start_ns = @intCast(std.time.nanoTimestamp()),
        };
    }

    pub fn elapsedNs(self: *const PerfTimer) u64 {
        const end_ns = @as(u64, @intCast(std.time.nanoTimestamp()));
        return end_ns - self.start_ns;
    }

    pub fn elapsedUs(self: *const PerfTimer) u64 {
        return self.elapsedNs() / 1000;
    }

    pub fn elapsedMs(self: *const PerfTimer) u64 {
        return self.elapsedNs() / 1_000_000;
    }
};

/// 性能测试结果
const PerfResult = struct {
    /// 操作名称
    name: []const u8,
    /// 迭代次数
    iterations: u64,
    /// 总耗时(纳秒)
    total_ns: u64,
    /// 平均耗时(纳秒)
    avg_ns: u64,
    /// 每秒操作数
    ops_per_sec: u64,

    pub fn print(self: *const PerfResult) void {
        std.debug.print("{s}:\n", .{self.name});
        std.debug.print("  迭代次数: {d}\n", .{self.iterations});
        std.debug.print("  总耗时: {d} ns ({d} ms)\n", .{ self.total_ns, self.total_ns / 1_000_000 });
        std.debug.print("  平均耗时: {d} ns\n", .{self.avg_ns});
        std.debug.print("  吞吐量: {d} ops/s\n", .{self.ops_per_sec});
    }
};

/// 运行性能测试
fn runPerfTest(name: []const u8, iterations: u64, comptime func: fn () void) PerfResult {
    const timer = PerfTimer.start();

    var i: u64 = 0;
    while (i < iterations) : (i += 1) {
        func();
    }

    const elapsed_ns = timer.elapsedNs();
    const avg_ns = elapsed_ns / iterations;
    const ops_per_sec = if (avg_ns > 0) 1_000_000_000 / avg_ns else 0;

    return PerfResult{
        .name = name,
        .iterations = iterations,
        .total_ns = elapsed_ns,
        .avg_ns = avg_ns,
        .ops_per_sec = ops_per_sec,
    };
}

test "perf: buffer allocation and free" {
    const iterations = 100_000;

    var pool = zlink.mem_pool.Pool.init(std.testing.allocator);
    defer pool.deinit();
    try pool.initBuffers(256, 2048);

    const result = runPerfTest("Buffer分配/释放", iterations, struct {
        var pool_ptr: *zlink.mem_pool.Pool = undefined;

        fn run() void {
            if (pool_ptr.alloc()) |buf| {
                pool_ptr.free(buf);
            }
        }
    }.run);

    @import("src/lib.zig").mem_pool.Pool = pool;
    result.print();
    try std.testing.expect(result.avg_ns < 1000);
}

test "perf: ethernet frame parsing" {
    const iterations = 1_000_000;

    var data: [128]u8 = undefined;
    @memset(&data, 0);

    const src_mac = [_]u8{ 0x00, 0x11, 0x22, 0x33, 0x44, 0x55 };
    const dst_mac = [_]u8{ 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB };

    var buf = zlink.buffer.Buffer{
        .data = &data,
        .head = 0,
        .len = 64,
        .capacity = 128,
        .owner_core = 0,
        .refcnt = 1,
        .flags = .{},
    };

    zlink.ethernet.write(&buf, dst_mac, src_mac, 0x0800) catch {};

    const result = runPerfTest("以太网帧解析", iterations, struct {
        var buf_ptr: *zlink.buffer.Buffer = undefined;

        fn run() void {
            _ = zlink.ethernet.parse(buf_ptr) catch {};
        }
    }.run);

    result.print();
    try std.testing.expect(result.avg_ns < 100);
}

test "perf: ipv4 header parsing" {
    const iterations = 1_000_000;

    var data: [256]u8 = undefined;
    @memset(&data, 0);

    var buf = zlink.buffer.Buffer{
        .data = &data,
        .head = 0,
        .len = 64,
        .capacity = 256,
        .owner_core = 0,
        .refcnt = 1,
        .flags = .{},
    };

    zlink.ipv4.build(&buf, 0xC0A80101, 0xC0A80102, 17) catch {};

    const result = runPerfTest("IPv4头解析", iterations, struct {
        var buf_ptr: *zlink.buffer.Buffer = undefined;

        fn run() void {
            _ = zlink.ipv4.parse(buf_ptr) catch {};
        }
    }.run);

    result.print();
    try std.testing.expect(result.avg_ns < 100);
}

test "perf: tcp state transition" {
    const iterations = 1_000_000;

    var tcb = zlink.tcp_state.initTcb(1, 12345, 1000);
    tcb.state = .listen;

    const result = runPerfTest("TCP状态转换", iterations, struct {
        var tcb_ptr: *zlink.tcp_state.Tcb = undefined;

        fn run() void {
            tcb_ptr.state = .listen;
            _ = zlink.tcp_state.transition(tcb_ptr, .syn);
        }
    }.run);

    result.print();
    try std.testing.expect(result.avg_ns < 50);
}

test "perf: batch processing" {
    const iterations = 100_000;
    const batch_size = 32;

    const ctx = zlink.batch.BatchCtx.init();
    _ = ctx;

    var data: [64]u8 = undefined;
    @memset(&data, 0);

    var buffers: [batch_size]zlink.buffer.Buffer = undefined;
    for (&buffers) |*buf| {
        buf.* = zlink.buffer.Buffer{
            .data = &data,
            .head = 64,
            .len = 0,
            .capacity = 64,
            .owner_core = 0,
            .refcnt = 1,
            .flags = .{},
        };
    }

    const result = runPerfTest("批处理(32包)", iterations, struct {
        var ctx_ptr: *zlink.batch.BatchCtx = undefined;
        var bufs_ptr: *[batch_size]zlink.buffer.Buffer = undefined;

        fn run() void {
            ctx_ptr.reset();
            for (bufs_ptr) |*buf| {
                ctx_ptr.rx_batch.add(buf, 64, 0) catch {};
            }
        }
    }.run);

    result.print();

    const packets_per_sec = result.ops_per_sec * batch_size;
    std.debug.print("  数据包吞吐量: {d} pps\n", .{packets_per_sec});
}

test "perf: neighbor cache lookup" {
    const iterations = 1_000_000;

    var cache = zlink.icmpv6.NeighborCache.init();

    var i: u32 = 0;
    while (i < 100) : (i += 1) {
        var ip: zlink.types.Ipv6Addr = [_]u8{0} ** 16;
        ip[15] = @truncate(i);
        const mac = [_]u8{ 0x00, 0x11, 0x22, 0x33, 0x44, @truncate(i) };
        cache.insert(ip, mac, false, 0);
    }

    const lookup_ip = [_]u8{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 50 };
    _ = lookup_ip;

    const result = runPerfTest("邻居缓存查找", iterations, struct {
        var cache_ptr: *zlink.icmpv6.NeighborCache = undefined;
        var ip: zlink.types.Ipv6Addr = undefined;

        fn run() void {
            _ = cache_ptr.lookup(ip, 0);
        }
    }.run);

    result.print();
    try std.testing.expect(result.avg_ns < 100);
}

test "perf: hash lookup (session table)" {
    const iterations = 1_000_000;

    var table = zlink.session_table.SessionTable.init(std.testing.allocator);
    defer table.deinit();

    var i: u32 = 0;
    while (i < 1000) : (i += 1) {
        const hash = zlink.session_table.SessionHash{
            .local_ip = 0xC0A80101,
            .local_port = @truncate(10000 + i),
            .remote_ip = 0xC0A80102,
            .remote_port = 80,
            .proto = 6,
        };
        try table.insert(hash, i);
    }

    const lookup_hash = zlink.session_table.SessionHash{
        .local_ip = 0xC0A80101,
        .local_port = 10500,
        .remote_ip = 0xC0A80102,
        .remote_port = 80,
        .proto = 6,
    };

    const timer = PerfTimer.start();

    var j: u64 = 0;
    while (j < iterations) : (j += 1) {
        _ = table.lookup(lookup_hash);
    }

    const elapsed_ns = timer.elapsedNs();
    const avg_ns = elapsed_ns / iterations;

    std.debug.print("会话表查找:\n", .{});
    std.debug.print("  迭代次数: {d}\n", .{iterations});
    std.debug.print("  平均耗时: {d} ns\n", .{avg_ns});
    std.debug.print("  吞吐量: {d} lookups/s\n", .{1_000_000_000 / avg_ns});

    try std.testing.expect(avg_ns < 200);
}

test "perf: memory copy operations" {
    const iterations = 1_000_000;
    const size = 64;

    var src: [size]u8 = undefined;
    var dst: [size]u8 = undefined;
    @memset(&src, 0xAB);
    @memset(&dst, 0);

    const result = runPerfTest("内存复制(64字节)", iterations, struct {
        var src_ptr: *[size]u8 = undefined;
        var dst_ptr: *[size]u8 = undefined;

        fn run() void {
            @memcpy(dst_ptr, src_ptr);
        }
    }.run);

    result.print();

    const bytes_per_sec = result.ops_per_sec * size;
    std.debug.print("  带宽: {d} MB/s\n", .{bytes_per_sec / 1_000_000});
}
