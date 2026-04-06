const std = @import("std");
const zlink = @import("zlink");

var engine_instance: ?*zlink.Engine = null;
var fuzzer_allocator_state: std.heap.GeneralPurposeAllocator(.{}) = undefined;

// libFuzzer 初始化回调
export fn LLVMFuzzerInitialize(argc: *c_int, argv: ***u8) c_int {
    _ = argc;
    _ = argv;
    fuzzer_allocator_state = std.heap.GeneralPurposeAllocator(.{}){};
    const allocator = fuzzer_allocator_state.allocator();

    // 分配并初始化全局的 engine
    engine_instance = zlink.Engine.initWithCc(allocator, zlink.defaultConfig(), zlink.traits.noop()) catch return -1;
    return 0;
}

// 核心 Fuzz 循环
export fn LLVMFuzzerTestOneInput(data: [*]const u8, size: usize) c_int {
    if (size < 14 or size > 1514) return 0; // 限制在以太网帧大小范围内

    if (engine_instance) |engine| {
        // 使用 engine_instance 自带的 pool 分配 packetBuf
        if (engine.pool.alloc(0)) |pkt| {
            defer engine.pool.free(pkt);

            zlink.buffer.copyFrom(pkt, data[0..size]) catch return 0;
            pkt.data_off = 0;
            pkt.data_len = @intCast(size);

            var frames = [_]*zlink.buffer.PacketBuf{pkt};

            // 注入畸形数据
            engine.ingestBatch(frames[0..1], 0);
        } else |err| {
            _ = err;
            // OOM
        }
    }

    return 0; // 如果代码有越界或 alignCast 错误，Fuzzer 会直接捕获 Panic
}
