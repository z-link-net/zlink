const std = @import("std");
const zlink = @import("zlink");

var engine_instance: ?*zlink.Engine = null;
var fuzzer_allocator_state: std.heap.GeneralPurposeAllocator(.{}) = undefined;
var tick_counter: u64 = 0;

// libFuzzer 初始化回调
export fn LLVMFuzzerInitialize(argc: *c_int, argv: ***u8) c_int {
    _ = argc;
    _ = argv;
    fuzzer_allocator_state = std.heap.GeneralPurposeAllocator(.{}){};
    const allocator = fuzzer_allocator_state.allocator();

    // 分配并初始化全局的 engine
    engine_instance = zlink.Engine.init(allocator, zlink.defaultConfig()) catch return -1;

    // 初始化一些基础状态以增加覆盖率
    if (engine_instance) |engine| {
        _ = engine.listen(80) catch {};
        _ = engine.connect(0xC0A80102, 443) catch {}; // SYN_SENT 状态
        _ = engine.openUdp(53) catch {};
    }

    return 0;
}

// 核心 Fuzz 循环
export fn LLVMFuzzerTestOneInput(data: [*]const u8, size: usize) c_int {
    if (size < 14 or size > 1514) return 0; // 限制在以太网帧大小范围内

    if (engine_instance) |engine| {
        // 推进时间 (模拟真实网络环境中的乱序和定时器触发)
        tick_counter +|= 1_000_000; // 1ms
        engine.advance(tick_counter) catch {};

        // 使用 engine_instance 自带的 pool 分配 packetBuf
        if (engine.pool.alloc(0, 0)) |pkt| {
            defer engine.pool.free(pkt);

            zlink.buffer.copyFrom(pkt, data[0..size]) catch return 0;
            pkt.data_off = 0;
            pkt.data_len = @intCast(size);

            var frames = [_]*zlink.buffer.PacketBuf{pkt};

            // 注入畸形数据
            engine.ingestBatch(frames[0..1], tick_counter);
        } else |err| {
            _ = err;
            // OOM
        }

        // 随机调用一些 API 序列以验证状态机鲁棒性
        if (size > 14) {
            const api_selector = data[14] % 4;
            switch (api_selector) {
                0 => {
                    _ = engine.pollEvent();
                },
                1 => {
                    var out: [1500]u8 = undefined;
                    _ = engine.writeNextTx(out[0..]) catch {};
                },
                2 => {
                    const conn = zlink.ConnHandle{ .slot = data[15] % 1024, .generation = 1 };
                    engine.abort(conn) catch {};
                },
                3 => {
                    const conn = zlink.ConnHandle{ .slot = data[15] % 1024, .generation = 1 };
                    _ = engine.send(conn, data[16..size]) catch {};
                },
                else => {},
            }
        }
    }

    return 0; // 如果代码有越界或 alignCast 错误，Fuzzer 会直接捕获 Panic
}
