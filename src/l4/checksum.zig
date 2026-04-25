const core = @import("../core/types.zig");
const std = @import("std");
const builtin = @import("builtin");

pub fn fold(sum: u32) u16 {
    var s = sum;
    while (s >> 16 != 0) {
        s = (s & 0xFFFF) + (s >> 16);
    }
    return @truncate(s);
}

pub fn readU16Be(bytes: []const u8) u16 {
    return @as(u16, bytes[0]) << 8 | @as(u16, bytes[1]);
}

/// 内部通用的校验和累加器
/// Internal generic checksum accumulator
fn sumPayload(payload: []const u8) u32 {
    var sum: u32 = 0;
    var i: usize = 0;

    // SIMD 优化路径 (AVX2)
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
    }

    // 处理剩余字节 (或非 SIMD 路径)
    while (i + 1 < payload.len) : (i += 2) {
        sum += @as(u32, payload[i]) << 8 | @as(u32, payload[i + 1]);
    }
    if (i < payload.len) {
        sum += @as(u32, payload[i]) << 8;
    }
    return sum;
}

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

pub fn checksumIpv6(next_header: u8, src_ip: core.Ipv6Addr, dst_ip: core.Ipv6Addr, length: u16, payload: []const u8) u16 {
    var sum: u32 = 0;

    var i: usize = 0;
    while (i + 3 < src_ip.len) : (i += 4) {
        sum += @as(u32, readU16Be(src_ip[i .. i + 2]));
        sum += @as(u32, readU16Be(src_ip[i + 2 .. i + 4]));
    }

    i = 0;
    while (i + 3 < dst_ip.len) : (i += 4) {
        sum += @as(u32, readU16Be(dst_ip[i .. i + 2]));
        sum += @as(u32, readU16Be(dst_ip[i + 2 .. i + 4]));
    }

    sum += @as(u32, next_header);
    sum += @as(u32, length);
    sum = @as(u32, fold(sum)); // 初始折叠一次防止溢出

    sum += sumPayload(payload);
    return fold(sum);
}
