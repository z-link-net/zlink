const std = @import("std");
const zlink = @import("zlink");

var engine_instance: ?*zlink.Engine = null;
var fuzzer_allocator = std.heap.page_allocator;
var tick_counter: u64 = 0;

fn initFuzzEngine(allocator: std.mem.Allocator, engine: *zlink.Engine) !void {
    var cfg = zlink.defaultConfig();
    cfg.debug_mode = false;
    cfg.ipv6_addr = [_]u8{0} ** 16;
    try zlink.Engine.initInto(engine, allocator, cfg);
    _ = engine.listen(80) catch {};
    _ = engine.listen6(80) catch {};
    _ = engine.connect(0xC0A80102, 443) catch {};
    _ = engine.connect6([_]u8{ 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 }, 443) catch {};
    _ = engine.openUdp(53) catch {};
    _ = engine.openUdp6(53) catch {};
}

fn ingestOne(engine: *zlink.Engine, bytes: []const u8, now_ns: u64) void {
    if (bytes.len < 14 or bytes.len > 1514) return;
    if (engine.pool.alloc(0, 0)) |pkt| {
        zlink.buffer.copyFrom(pkt, bytes) catch {
            engine.pool.free(pkt);
            return;
        };
        pkt.data_off = 0;
        pkt.data_len = @intCast(bytes.len);
        var frames = [_]*zlink.buffer.PacketBuf{pkt};
        engine.ingestBatch(frames[0..1], now_ns);
    } else |_| {}
}

fn driveApiMutation(engine: *zlink.Engine, data: []const u8) void {
    if (data.len == 0) return;
    const selector = data[0] % 8;
    switch (selector) {
        0 => {
            _ = engine.pollEvent();
        },
        1 => {
            var out: [1500]u8 = undefined;
            _ = engine.writeNextTx(out[0..]) catch {};
        },
        2 => {
            const slot: u32 = if (data.len > 1) @as(u32, data[1]) % 1024 else 0;
            const conn = zlink.ConnHandle{ .slot = slot, .generation = 1 };
            engine.abort(conn) catch {};
        },
        3 => {
            const slot: u32 = if (data.len > 1) @as(u32, data[1]) % 1024 else 0;
            const conn = zlink.ConnHandle{ .slot = slot, .generation = 1 };
            const payload = if (data.len > 2) data[2..] else data;
            _ = engine.send(conn, payload) catch {};
        },
        4 => {
            const slot: u32 = if (data.len > 1) @as(u32, data[1]) % 1024 else 0;
            const conn = zlink.ConnHandle{ .slot = slot, .generation = 1 };
            _ = engine.sendTo(conn, 0xC0A80102, 9999, if (data.len > 2) data[2..] else data) catch {};
        },
        5 => {
            engine.advance(tick_counter) catch {};
        },
        6 => {
            const slot: u32 = if (data.len > 1) @as(u32, data[1]) % 1024 else 0;
            const conn = zlink.ConnHandle{ .slot = slot, .generation = 1 };
            const payload = if (data.len > 2) data[2..] else data;
            _ = engine.sendTo6(conn, [_]u8{ 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2 }, 9999, payload) catch {};
        },
        7 => {
            _ = engine.pollEvent();
        },
        else => {},
    }
}

fn fuzzOneSequence(engine: *zlink.Engine, data: []const u8) void {
    if (data.len == 0) return;

    var cursor: usize = 0;
    const sequence_count = @min(@as(usize, 4), @as(usize, data[0] % 4) + 1);
    cursor += 1;

    var i: usize = 0;
    while (i < sequence_count and cursor < data.len) : (i += 1) {
        tick_counter +|= 1_000_000;
        engine.advance(tick_counter) catch {};

        const remaining = data.len - cursor;
        const desired = if (remaining > 0) @as(usize, data[cursor] % 96) + 14 else 14;
        const frame_len = @min(remaining, desired);
        if (frame_len >= 14) {
            ingestOne(engine, data[cursor .. cursor + frame_len], tick_counter);
            cursor += frame_len;
        }

        if (cursor < data.len) {
            const api_end = @min(data.len, cursor + @as(usize, (data[cursor] % 16) + 1));
            driveApiMutation(engine, data[cursor..api_end]);
            cursor = api_end;
        }
    }
}

// libFuzzer 初始化回调
export fn LLVMFuzzerInitialize(argc: *c_int, argv: ***u8) c_int {
    _ = argc;
    _ = argv;

    engine_instance = fuzzer_allocator.create(zlink.Engine) catch return -1;
    initFuzzEngine(fuzzer_allocator, engine_instance.?) catch return -1;
    return 0;
}

// 核心 Fuzz 循环
export fn LLVMFuzzerTestOneInput(data: [*]const u8, size: usize) c_int {
    if (size == 0) return 0;
    if (engine_instance) |engine| {
        fuzzOneSequence(engine, data[0..size]);
    }
    return 0;
}

test "fuzz smoke: multi-packet and api sequence" {
    var engine: zlink.Engine = undefined;
    try initFuzzEngine(std.heap.page_allocator, &engine);
    defer engine.deinit();

    const corpus = [_][]const u8{
        &[_]u8{ 1, 14, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 2, 3, 4, 5 },
        &[_]u8{ 3, 60, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x08, 0x00, 0x45, 0, 0, 20, 0, 0, 0, 0, 64, 6, 0, 0, 192, 168, 1, 1, 192, 168, 1, 2, 0, 80, 0, 53, 0, 0, 0, 1, 0, 0, 0, 0, 80, 2, 0xff, 0xff, 0, 0, 0, 0, 2, 99, 1, 2, 3, 4, 5, 6, 7, 8, 9 },
        &[_]u8{ 4, 32, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 5, 99, 88, 77, 66, 55, 44, 33, 22, 11, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9 },
    };

    for (corpus) |sample| {
        fuzzOneSequence(&engine, sample);
    }

    try std.testing.expect(engine.getStats().rx_frames >= 0);
}
