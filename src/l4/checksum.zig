/// 网络校验和计算模块
/// Network checksum calculation module
///
/// 功能说明：
/// - IPv4 伪首部校验和计算
/// - IPv6 伪首部校验和计算
/// - 支持 AVX2 SIMD 优化路径
/// - 通用校验和累加与折叠
const core = @import("../core/types.zig");
const std = @import("std");
const builtin = @import("builtin");

/// 校验和折叠：将 32 位累加和折叠为 16 位结果
/// 参数 sum: 32 位累加和
/// 返回: 16 位折叠校验和（取反前）
pub fn fold(sum: u32) u16 {
    var s = sum;
    while (s >> 16 != 0) {
        s = (s & 0xFFFF) + (s >> 16);
    }
    return @truncate(s);
}

/// 以大端序读取 16 位值（无对齐要求安全读取）
/// 参数 bytes: 字节切片
/// 返回: 大端序 16 位整数
pub fn readU16Be(bytes: []const u8) u16 {
    return @as(u16, bytes[0]) << 8 | @as(u16, bytes[1]);
}

/// 内部通用的校验和累加器
/// Internal generic checksum accumulator
fn sumPayload(payload: []const u8) u32 {
    var sum: u32 = 0;
    var i: usize = 0;

    // SIMD 优化路径 (AVX2: 32 bytes/iter)
    // SIMD Optimized Path (AVX2)
    if (builtin.cpu.arch.isX86() and std.Target.x86.featureSetHas(builtin.cpu.features, .avx2)) {
        while (i + 31 < payload.len) : (i += 32) {
            const chunk: @Vector(32, u8) = payload[i..][0..32].*;
            
            // 提取偶数字节和奇数字节
            // Internet Checksum 对 u16 (Big-Endian) 求和: (bytes[0] << 8) + bytes[1]
            const even = @shuffle(u8, chunk, undefined, @Vector(16, i32){ 0, 2, 4, 6, 8, 10, 12, 14, 16, 18, 20, 22, 24, 26, 28, 30 });
            const odd = @shuffle(u8, chunk, undefined, @Vector(16, i32){ 1, 3, 5, 7, 9, 11, 13, 15, 17, 19, 21, 23, 25, 27, 29, 31 });

            const even32: @Vector(16, u32) = even;
            const odd32: @Vector(16, u32) = odd;

            // 并行累加 16 个 u16 字
            const shift: @Vector(16, u5) = @splat(8);
            const partial = (even32 << shift) + odd32;
            sum += @reduce(.Add, partial);
        }
    } else {
        // 跨架构 128-bit SIMD 路径 (x86 SSE2 / aarch64 NEON 通用加速: 16 bytes/iter)
        while (i + 15 < payload.len) : (i += 16) {
            const chunk: @Vector(16, u8) = payload[i..][0..16].*;
            const even = @shuffle(u8, chunk, undefined, @Vector(8, i32){ 0, 2, 4, 6, 8, 10, 12, 14 });
            const odd = @shuffle(u8, chunk, undefined, @Vector(8, i32){ 1, 3, 5, 7, 9, 11, 13, 15 });

            const even32: @Vector(8, u32) = even;
            const odd32: @Vector(8, u32) = odd;

            const shift: @Vector(8, u5) = @splat(8);
            const partial = (even32 << shift) + odd32;
            sum += @reduce(.Add, partial);
        }
    }

    // 64-bit 块累加处理剩余字节 (4 words/iter)
    while (i + 7 < payload.len) : (i += 8) {
        const w0 = std.mem.readInt(u16, payload[i..][0..2], .big);
        const w1 = std.mem.readInt(u16, payload[i + 2 ..][0..2], .big);
        const w2 = std.mem.readInt(u16, payload[i + 4 ..][0..2], .big);
        const w3 = std.mem.readInt(u16, payload[i + 6 ..][0..2], .big);
        sum += @as(u32, w0) + @as(u32, w1) + @as(u32, w2) + @as(u32, w3);
    }

    // 处理最终剩余字节
    while (i + 1 < payload.len) : (i += 2) {
        sum += std.mem.readInt(u16, payload[i..][0..2], .big);
    }
    if (i < payload.len) {
        sum += @as(u32, payload[i]) << 8;
    }
    return sum;
}

/// 计算 IPv4 伪首部校验和
/// 参数 proto: 上层协议号
/// 参数 src_ip: 源 IP 地址
/// 参数 dst_ip: 目标 IP 地址
/// 参数 length: 负载长度
/// 参数 payload: 负载数据
/// 返回: 16 位校验和
pub fn checksumIpv4(proto: u8, src_ip: core.Ipv4Addr, dst_ip: core.Ipv4Addr, length: u16, payload: []const u8) u16 {
    var sum: u32 = 0;
    sum += @as(u32, (src_ip >> 16) & 0xFFFF);
    sum += @as(u32, src_ip & 0xFFFF);
    sum += @as(u32, (dst_ip >> 16) & 0xFFFF);
    sum += @as(u32, dst_ip & 0xFFFF);
    sum += @as(u32, proto);
    sum += @as(u32, length);

    sum += sumPayload(payload);
    return fold(sum);
}

/// 计算 IPv6 伪首部校验和
/// 参数 next_header: 下一个头类型（上层协议号）
/// 参数 src_ip: 源 IPv6 地址（16字节）
/// 参数 dst_ip: 目标 IPv6 地址（16字节）
/// 参数 length: 负载长度
/// 参数 payload: 负载数据
/// 返回: 16 位校验和
pub fn checksumIpv6(next_header: u8, src_ip: core.Ipv6Addr, dst_ip: core.Ipv6Addr, length: u16, payload: []const u8) u16 {
    var sum: u32 = 0;

    // 快速 SIMD 矢量并行累加 16 字节 IPv6 源地址与目标地址 (u16 Big-Endian)
    const src_chunk: @Vector(16, u8) = src_ip;
    const dst_chunk: @Vector(16, u8) = dst_ip;
    const src_even = @shuffle(u8, src_chunk, undefined, @Vector(8, i32){ 0, 2, 4, 6, 8, 10, 12, 14 });
    const src_odd = @shuffle(u8, src_chunk, undefined, @Vector(8, i32){ 1, 3, 5, 7, 9, 11, 13, 15 });
    const dst_even = @shuffle(u8, dst_chunk, undefined, @Vector(8, i32){ 0, 2, 4, 6, 8, 10, 12, 14 });
    const dst_odd = @shuffle(u8, dst_chunk, undefined, @Vector(8, i32){ 1, 3, 5, 7, 9, 11, 13, 15 });

    const shift8: @Vector(8, u5) = @splat(8);
    const src_words = (@as(@Vector(8, u32), src_even) << shift8) + @as(@Vector(8, u32), src_odd);
    const dst_words = (@as(@Vector(8, u32), dst_even) << shift8) + @as(@Vector(8, u32), dst_odd);
    sum += @reduce(.Add, src_words);
    sum += @reduce(.Add, dst_words);

    sum += @as(u32, next_header);
    sum += @as(u32, length);
    sum = @as(u32, fold(sum)); // 初始折叠一次防止溢出

    sum += sumPayload(payload);
    return fold(sum);
}
