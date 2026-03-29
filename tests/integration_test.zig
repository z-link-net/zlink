/// ZLink集成测试
/// ZLink integration tests
///
/// 功能说明：
/// - 测试协议栈各层协同工作
/// - 验证数据包处理流程
/// - 测试会话管理功能

const std = @import("std");
const zlink = @import("src/lib.zig");

test "ethernet frame parsing and building" {
    const testing = std.testing;

    var data: [128]u8 = undefined;
    @memset(&data, 0);

    var buf = zlink.buffer.Buffer{
        .data = &data,
        .head = 128,
        .len = 0,
        .capacity = 128,
        .owner_core = 0,
        .refcnt = 1,
        .flags = .{},
    };

    const payload = [_]u8{ 0x01, 0x02, 0x03, 0x04 };
    try zlink.buffer.copyFrom(&buf, &payload);

    const src_mac = [_]u8{ 0x00, 0x11, 0x22, 0x33, 0x44, 0x55 };
    const dst_mac = [_]u8{ 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB };
    const eth_type: u16 = 0x0800;

    try zlink.ethernet.build(&buf, dst_mac, src_mac, eth_type);

    const view = try zlink.ethernet.parse(&buf);
    try testing.expectEqualSlices(u8, &dst_mac, &view.dst_mac);
    try testing.expectEqualSlices(u8, &src_mac, &view.src_mac);
    try testing.expectEqual(eth_type, view.eth_type);
}

test "ipv4 packet parsing and building" {
    const testing = std.testing;

    var data: [256]u8 = undefined;
    @memset(&data, 0);

    var buf = zlink.buffer.Buffer{
        .data = &data,
        .head = 256,
        .len = 0,
        .capacity = 256,
        .owner_core = 0,
        .refcnt = 1,
        .flags = .{},
    };

    const payload = [_]u8{ 0xDE, 0xAD, 0xBE, 0xEF };
    try zlink.buffer.copyFrom(&buf, &payload);

    const src_ip: u32 = 0xC0A80101;
    const dst_ip: u32 = 0xC0A80102;
    const proto: u8 = 17;

    try zlink.ipv4.build(&buf, src_ip, dst_ip, proto);

    const view = try zlink.ipv4.parse(&buf);
    try testing.expectEqual(src_ip, view.src_ip);
    try testing.expectEqual(dst_ip, view.dst_ip);
    try testing.expectEqual(proto, view.proto);
}

test "ipv6 packet parsing and building" {
    const testing = std.testing;

    var data: [256]u8 = undefined;
    @memset(&data, 0);

    var buf = zlink.buffer.Buffer{
        .data = &data,
        .head = 256,
        .len = 0,
        .capacity = 256,
        .owner_core = 0,
        .refcnt = 1,
        .flags = .{},
    };

    const payload = [_]u8{ 0xCA, 0xFE, 0xBA, 0xBE };
    try zlink.buffer.copyFrom(&buf, &payload);

    const src_ip = [_]u8{ 0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 };
    const dst_ip = [_]u8{ 0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2 };
    const next_header: u8 = 17;

    try zlink.ipv6.build(&buf, src_ip, dst_ip, next_header);

    const view = try zlink.ipv6.parse(&buf);
    try testing.expectEqualSlices(u8, &src_ip, &view.src_ip);
    try testing.expectEqualSlices(u8, &dst_ip, &view.dst_ip);
    try testing.expectEqual(next_header, view.next_header);
}

test "tcp state machine transitions" {
    const testing = std.testing;

    var tcb = zlink.tcp_state.initTcb(1, 12345, 1000);
    try testing.expectEqual(zlink.tcp_state.State.closed, tcb.state);

    const trans1 = zlink.tcp_state.transition(&tcb, .open);
    try testing.expectEqual(zlink.tcp_state.State.listen, trans1.new_state);
    try testing.expect(trans1.err == null);

    const trans2 = zlink.tcp_state.transition(&tcb, .syn);
    try testing.expectEqual(zlink.tcp_state.State.syn_received, trans2.new_state);
    try testing.expect(trans2.send_response);

    const trans3 = zlink.tcp_state.transition(&tcb, .ack);
    try testing.expectEqual(zlink.tcp_state.State.established, trans3.new_state);
}

test "udp packet parsing and building" {
    const testing = std.testing;

    var data: [256]u8 = undefined;
    @memset(&data, 0);

    var buf = zlink.buffer.Buffer{
        .data = &data,
        .head = 256,
        .len = 0,
        .capacity = 256,
        .owner_core = 0,
        .refcnt = 1,
        .flags = .{},
    };

    const payload = "Hello, UDP!";
    try zlink.buffer.copyFrom(&buf, payload);

    const src_port: u16 = 12345;
    const dst_port: u16 = 80;

    try zlink.udp.build(&buf, src_port, dst_port);

    const view = try zlink.udp.parse(&buf);
    try testing.expectEqual(src_port, view.src_port);
    try testing.expectEqual(dst_port, view.dst_port);
    try testing.expectEqual(payload.len, view.payload_len);
}

test "batch processing workflow" {
    const testing = std.testing;

    var ctx = zlink.batch.BatchCtx.init();

    var data: [64]u8 = undefined;
    @memset(&data, 0);

    var buf1 = zlink.buffer.Buffer{
        .data = &data,
        .head = 64,
        .len = 0,
        .capacity = 64,
        .owner_core = 0,
        .refcnt = 1,
        .flags = .{},
    };

    var buf2 = zlink.buffer.Buffer{
        .data = &data,
        .head = 64,
        .len = 0,
        .capacity = 64,
        .owner_core = 0,
        .refcnt = 1,
        .flags = .{},
    };

    try ctx.rx_batch.add(&buf1, 64, 0);
    try ctx.rx_batch.add(&buf2, 64, 1);

    try testing.expectEqual(@as(usize, 2), ctx.rx_batch.len());

    ctx.finish();
    try testing.expectEqual(@as(u64, 2), ctx.stats.total_packets);
    try testing.expectEqual(@as(u64, 1), ctx.stats.total_batches);
}

test "icmpv6 neighbor cache" {
    const testing = std.testing;

    var cache = zlink.icmpv6.NeighborCache.init();

    const ip = [_]u8{ 0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 };
    const mac = [_]u8{ 0x00, 0x11, 0x22, 0x33, 0x44, 0x55 };

    cache.insert(ip, mac, false, 0);
    try testing.expectEqual(@as(u32, 1), cache.count);

    const found = cache.lookup(ip, 0);
    try testing.expect(found != null);
    try testing.expectEqualSlices(u8, &mac, &found.?);

    cache.remove(ip);
    try testing.expectEqual(@as(u32, 0), cache.count);
}

test "memory pool allocation" {
    const testing = std.testing;

    var pool = zlink.mem_pool.Pool.init(std.testing.allocator);
    defer pool.deinit();

    try pool.initBuffers(16, 1024);

    const buf1 = try pool.alloc();
    try testing.expect(buf1 != null);

    const buf2 = try pool.alloc();
    try testing.expect(buf2 != null);

    pool.free(buf1.?);
    pool.free(buf2.?);
}

test "timer scheduling" {
    const testing = std.testing;

    var timer = zlink.timer.Timer.init();
    defer timer.deinit(std.testing.allocator);

    var called: bool = false;
    const callback = struct {
        fn call(ctx: *anyopaque) void {
            const c = @as(*bool, @ptrCast(@alignCast(ctx)));
            c.* = true;
        }
    }.call;

    try timer.schedule(std.testing.allocator, 100_000_000, callback, &called);

    const now_ns: u64 = 50_000_000;
    timer.process(now_ns);
    try testing.expect(!called);

    timer.process(150_000_000);
    try testing.expect(called);
}
