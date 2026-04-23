const core = @import("../core/types.zig");
const std = @import("std");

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

pub fn checksumIpv4(proto: u8, src_ip: core.Ipv4Addr, dst_ip: core.Ipv4Addr, length: u16, payload: []const u8) u16 {
    var sum: u32 = 0;
    sum += @as(u32, (src_ip >> 16) & 0xFFFF);
    sum += @as(u32, src_ip & 0xFFFF);
    sum += @as(u32, (dst_ip >> 16) & 0xFFFF);
    sum += @as(u32, dst_ip & 0xFFFF);
    sum += @as(u32, proto);
    sum += @as(u32, length);

    var i: usize = 0;
    while (i + 3 < payload.len) : (i += 4) {
        sum += @as(u32, readU16Be(payload[i .. i + 2]));
        sum += @as(u32, readU16Be(payload[i + 2 .. i + 4]));
    }

    while (i + 1 < payload.len) : (i += 2) {
        sum += @as(u32, payload[i]) << 8 | @as(u32, payload[i + 1]);
    }
    if (payload.len % 2 == 1) {
        sum += @as(u32, payload[payload.len - 1]) << 8;
    }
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
    sum = fold(sum);

    i = 0;
    while (i + 3 < payload.len) : (i += 4) {
        sum += @as(u32, readU16Be(payload[i .. i + 2]));
        sum += @as(u32, readU16Be(payload[i + 2 .. i + 4]));
    }

    while (i + 1 < payload.len) : (i += 2) {
        sum += @as(u32, payload[i]) << 8 | @as(u32, payload[i + 1]);
    }
    if (payload.len % 2 == 1) {
        sum += @as(u32, payload[payload.len - 1]) << 8;
    }
    return fold(sum);
}
