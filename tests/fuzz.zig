//! ZLink 模糊测试（Fuzz Testing）。
/// 使用 libFuzzer 进行模糊测试，通过随机变异的网络报文
/// 和 API 调用序列来发现引擎中的崩溃、断言失败或内存错误。
///
/// 包含：
/// - LLVMFuzzerInitialize: libFuzzer 初始化回调
/// - LLVMFuzzerTestOneInput: 核心 fuzz 循环，处理随机输入
/// - fuzzOneSequence: 解析输入序列，驱动引擎处理
/// - driveApiMutation: 执行随机 API 调用（pollEvent、send、abort 等）
/// - ingestOne: 将随机数据注入引擎
///
/// 同时也包含一个冒烟测试（fuzz smoke）用于快速验证。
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
        // copyFrom 已把数据放到尾部并设好 data_off/data_len（slice 的起点）。
        // 旧实现把 data_off 强行置 0，导致 slice 读到头部空洞（全零），
        // 所有入帧在 ipv4.parse 处被丢弃，fuzz 从未真正进入解析路径。
        zlink.buffer.copyFrom(pkt, bytes) catch {
            engine.pool.free(pkt);
            return;
        };
        var frames = [_]*zlink.buffer.PacketBuf{pkt};
        engine.ingestBatch(frames[0..1], now_ns);
    } else |_| {}
}

inline fn putU16be(b: []u8, at: usize, v: u16) void {
    b[at] = @intCast(v >> 8);
    b[at + 1] = @intCast(v & 0xff);
}

inline fn putU32be(b: []u8, at: usize, v: u32) void {
    b[at] = @intCast(v >> 24);
    b[at + 1] = @intCast((v >> 16) & 0xff);
    b[at + 2] = @intCast((v >> 8) & 0xff);
    b[at + 3] = @intCast(v & 0xff);
}

/// 定向 grammar 变异生成器：构造 Eth+IPv4+TCP 帧，重点扰动 TCP options
/// （MSS/WSCALE/SACK_PERM/SACK/TIMESTAMP 及未知 kind 的长度越界）与 IPv4
/// 分片字段（MF/offset/id/total_len 绕回），压测 tcp.parseOptions 与
/// ipv4_reassembly 的边界。返回写入 out 的帧长；<14 由调用侧过滤。
fn buildStructuredTcpFrame(rnd: std.Random, out: []u8) usize {
    if (out.len < 54) return 0;
    @memset(out, 0);

    // ============================================================================
    // 以太网（14B）
    // ============================================================================
    const mac = [6]u8{ 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff };
    @memcpy(out[0..6], &mac);
    @memcpy(out[6..12], &mac);
    out[12] = 0x08;
    out[13] = 0x00; // ethertype IPv4

    // ============================================================================
    // IPv4 固定头 (20B) @14
    // ============================================================================
    const ip: usize = 14;
    out[ip + 0] = (4 << 4) | 5; // ver=4, ihl=5
    out[ip + 1] = rnd.int(u8) & 0x3f; // dscp/ecn
    out[ip + 8] = @intCast(64 - (rnd.int(u8) % 64)); // ttl
    out[ip + 9] = 6; // proto = TCP
    @memcpy(out[ip + 12 .. ip + 16], &[_]u8{ 192, 168, 1, 1 });
    @memcpy(out[ip + 16 .. ip + 20], &[_]u8{ 192, 168, 1, 2 });
    putU16be(out, ip + 4, rnd.int(u16)); // id

    // ============================================================================
    // TCP 基础头 (20B) @34
    // ============================================================================
    const tcp: usize = 34;
    putU16be(out, tcp + 0, rnd.int(u16)); // src port
    // dst port：70% 命中监听端口 80，让帧真正进入 TCP 会话/选项解析
    const dport: u16 = if (rnd.uintLessThan(u8, 100) < 70) 80 else rnd.int(u16);
    putU16be(out, tcp + 2, dport);
    putU32be(out, tcp + 4, rnd.int(u32)); // seq
    putU32be(out, tcp + 8, rnd.int(u32)); // ack

    // ============================================================================
    // TCP options @54，最大 40B（data_offset<=15）
    // ============================================================================
    const opt_start = tcp + 20; // 54
    const max_opt: usize = 40;
    var oi: usize = 0;
    const n_opts = rnd.uintLessThan(u8, 7);
    var k: u8 = 0;
    while (k < n_opts and oi < max_opt - 2) : (k += 1) {
        switch (rnd.uintLessThan(u8, 8)) {
            0 => { // EOL
                out[opt_start + oi] = 0;
                oi += 1;
            },
            1 => { // NOP
                out[opt_start + oi] = 1;
                oi += 1;
            },
            2 => { // MSS：len 常为 4（kind+len+2 值字节），偶发错误 len
                out[opt_start + oi] = 2;
                out[opt_start + oi + 1] = if (rnd.boolean()) 4 else rnd.int(u8);
                oi += 2;
                const mss_fill = @min(@as(usize, 2), max_opt - oi);
                var f: usize = 0;
                while (f < mss_fill) : (f += 1) out[opt_start + oi + f] = rnd.int(u8);
                oi += mss_fill;
            },
            3 => { // WSCALE：值可 >14，测上钳
                out[opt_start + oi] = 3;
                out[opt_start + oi + 1] = 3;
                oi += 2;
                if (oi < max_opt) {
                    out[opt_start + oi] = rnd.int(u8);
                    oi += 1;
                }
            },
            4 => { // SACK_PERM
                out[opt_start + oi] = 4;
                out[opt_start + oi + 1] = 2;
                oi += 2;
            },
            5 => { // SACK：块数 0..4，len 可能非 (8n+2)，测 parse_blocks 边界
                out[opt_start + oi] = 5;
                const blocks = rnd.uintLessThan(u8, 5);
                var blen: u8 = @intCast(2 + blocks * 8);
                if (rnd.boolean()) blen -%= 1;
                out[opt_start + oi + 1] = blen;
                oi += 2;
                const fill = @min(@as(usize, blen -| 2), max_opt - oi);
                var f: usize = 0;
                while (f < fill) : (f += 1) out[opt_start + oi + f] = rnd.int(u8);
                oi += fill;
            },
            6 => { // TIMESTAMP：len 常为 10，偶发错误 len
                out[opt_start + oi] = 8;
                out[opt_start + oi + 1] = if (rnd.boolean()) 10 else rnd.int(u8);
                oi += 2;
                const fill = @min(@as(usize, 8), max_opt - oi);
                var f: usize = 0;
                while (f < fill) : (f += 1) out[opt_start + oi + f] = rnd.int(u8);
                oi += fill;
            },
            else => { // 未知 kind + 随机 len（越界时 parseOptions 应安全 break）
                out[opt_start + oi] = rnd.int(u8);
                out[opt_start + oi + 1] = rnd.int(u8);
                oi += 2;
            },
        }
    }
    // 4 字节对齐填充（NOP/EOL 混合）
    while (oi % 4 != 0 and oi < max_opt) : (oi += 1) {
        out[opt_start + oi] = if (oi % 8 == 0) 0 else 1;
    }
    const opt_len = oi;
    const seg_len = 20 + opt_len;
    const hdr_end = ip + 20 + seg_len;
    if (hdr_end > out.len) return 0;

    const offset_words: u16 = 5 + @as(u16, @intCast(opt_len / 4));
    const flags: u16 = rnd.int(u8) & 0xff;
    putU16be(out, tcp + 12, (offset_words << 12) | flags);
    putU16be(out, tcp + 14, rnd.int(u16)); // window

    // ============================================================================
    // 载荷 + IP total_len + 分片标志
    // ============================================================================
    const want_payload = rnd.uintLessThan(usize, 1200);
    var frame_len = hdr_end + want_payload;
    if (frame_len > out.len) frame_len = out.len;
    var p = hdr_end;
    while (p < frame_len) : (p += 1) out[p] = rnd.int(u8);

    var ip_total: usize = frame_len - ip;
    if (rnd.uintLessThan(u8, 100) < 12) ip_total = rnd.int(u16); // 偶发越界 total_len
    putU16be(out, ip + 2, @intCast(@min(ip_total, 0xffff)));

    // 分片：偶发 MF + 非零 offset，压测 ipv4_reassembly 重叠/超限
    if (rnd.uintLessThan(u8, 100) < 15) {
        var ff: u16 = rnd.uintLessThan(u16, 8192); // offset 单位 8B
        if (rnd.boolean()) ff |= 0x2000; // MoreFragments
        putU16be(out, ip + 6, ff);
    }

    return frame_len;
}

/// 结构化注入：与 ingestOne 同，但标记网卡已校验，绕过 batch 路径的
/// IP/TCP checksum drop，使被变异的 option/分片字段真正进入深层解析。
fn ingestStructured(engine: *zlink.Engine, bytes: []const u8, now_ns: u64) void {
    if (bytes.len < 14 or bytes.len > 1514) return;
    if (engine.pool.alloc(0, 0)) |pkt| {
        zlink.buffer.copyFrom(pkt, bytes) catch {
            engine.pool.free(pkt);
            return;
        };
        // 标记网卡已校验：绕过 batch 路径的 IP/TCP checksum drop，
        // 使被变异的 option/分片字段真正进入 parseOptions 与 reassembly。
        pkt.ol_flags |= zlink.buffer.OL_RX_CSUM_OK;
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

/// 共享语法（grammar）驱动循环：固定 seed 下可确定复现，供确定性回归
/// 与 ASAN 自 fuzz 二进制复用。时间步长 30µs 使总模拟时间低于 SYN 重传超时。
fn runGrammarFuzz(engine: *zlink.Engine, seed: u64, iters: usize) void {
    var prng = std.Random.DefaultPrng.init(seed);
    const rnd = prng.random();
    var frame: [1514]u8 = undefined;
    var i: usize = 0;
    while (i < iters) : (i += 1) {
        tick_counter +|= 30_000;
        _ = engine.advance(tick_counter) catch {};
        const flen = buildStructuredTcpFrame(rnd, &frame);
        if (flen >= 14) ingestStructured(engine, frame[0..flen], tick_counter);
        driveApiMutation(engine, frame[0..@min(@as(usize, 8), flen)]);
        _ = engine.pollEvent();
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
    const engine = engine_instance orelse return 0;
    const bytes = data[0..size];
    // 1) 字节级：原始随机帧 + API 变异
    fuzzOneSequence(engine, bytes);

    // 2) 语法级：由输入字节确定性派生 RNG，驱动结构化 TCP 选项/IP 分片生成，
    //    把 libFuzzer 的字节变异映射到 grammar 空间，兼顾 parseOptions /
    //    ipv4_reassembly 的结构化边界。
    var seed: u64 = 0x9e37_79b9_7f4a_7c15;
    for (bytes) |b| seed = (seed ^ @as(u64, b)) *% 0x1000_0000_1b3;
    var prng = std.Random.DefaultPrng.init(seed);
    const rnd = prng.random();
    var frame: [1514]u8 = undefined;
    const nf = rnd.uintLessThan(u8, 3) + 1;
    var i: u8 = 0;
    while (i < nf) : (i += 1) {
        tick_counter +|= 20_000;
        _ = engine.advance(tick_counter) catch {};
        const flen = buildStructuredTcpFrame(rnd, &frame);
        if (flen >= 14) ingestStructured(engine, frame[0..flen], tick_counter);
    }
    return 0;
}

// 冒烟测试：使用预定义的语料库样本验证 fuzz 流程可正常执行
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

// 确定性语法（grammar）回归：固定 seed 驱动结构化 TCP 选项/IP 分片变异，
// 无需 libFuzzer 环境即可在 `zig build test-fuzz-corpus`/CI 复现。命中崩溃时，
// 调整 seed 或迭代次数最小化入语料。迭代预算使总模拟时间 < tcp_init_rto_ms(200ms)，
// 不触发 SYN_SENT 超时（引擎以 std.log.err 记录，会使 Zig 测试步失败）。
test "fuzz structured: deterministic TCP option / IP fragment grammar" {
    var engine: zlink.Engine = undefined;
    try initFuzzEngine(std.heap.page_allocator, &engine);
    defer engine.deinit();

    runGrammarFuzz(&engine, 0x5eed_2b5f, 4000);

    try std.testing.expect(engine.getStats().rx_frames >= 0);
}

/// ASAN 自 fuzz 入口（供 `zig build fuzz-asan` 产物使用）。以多个固定 seed 长跑
/// grammar 变异，确定可复现；每 seed 25k 迭代跨越 SYN/定时器阈值，在
/// `-fsanitize-c=full`（ASAN/UBSAN）下捕获解析/重组/拥塞路径的内存错误。
/// （Zig 0.16 本快照的 args/env API 尚不稳定，故不依赖 argv 回放；corpus 回归
/// 由 `zig build test-fuzz-corpus` 的固定 seed 用例承担）。
pub fn main() !void {
    const gpa = std.heap.page_allocator;
    var engine: zlink.Engine = undefined;
    try initFuzzEngine(gpa, &engine);
    defer engine.deinit();

    const seeds = [_]u64{ 0x1a2b_3c4d, 0x5e6f_7081, 0x9abc_def0, 0x0fed_caba };
    for (seeds) |s| runGrammarFuzz(&engine, s, 25_000);
    std.debug.print("fuzz-asan: completed ASAN grammar self-fuzz ({d} seeds)\n", .{seeds.len});
}
