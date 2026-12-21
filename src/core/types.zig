//! 基础类型定义。
const std = @import("std");
const builtin = @import("builtin");

/// 基础类型定义
/// 基础类型定义
pub const Port = u16;
pub const Ipv4Addr = u32;
pub const Ipv6Addr = [16]u8;
pub const MacAddr = [6]u8;
pub const CoreId = u16;
pub const SockAddr = struct {
    ip: Ipv4Addr,
    port: Port,
};

/// 双栈对端地址（getPeerAddr：供 zlstack peer passthrough IPv4/IPv6）。
pub const PeerAddr = struct {
    family: u16 = 0, // 2=AF_INET, 10=AF_INET6
    ip4: Ipv4Addr = 0, // IPv4 主机序数值（与 SockAddr.ip 一致）
    ip6: Ipv6Addr = [_]u8{0} ** 16,
    port: Port = 0, // 主机序端口
};

/// 协议类型
/// 协议类型
pub const Proto = enum(u8) {
    arp = 0x00,
    ipv4 = 0x08,
    ipv6 = 0x86,
    icmp = 0x01,
    tcp = 0x06,
    udp = 0x11,
};

/// ECN 显式拥塞通知字段 (RFC 3168 §5)
pub const EcnField = enum(u2) {
    not_ect = 0b00,
    ect_1 = 0b01,
    ect_0 = 0b10,
    ce = 0b11,

    pub inline fn isCongestionExperienced(self: EcnField) bool {
        return self == .ce;
    }

    pub inline fn isEcnCapable(self: EcnField) bool {
        return self == .ect_0 or self == .ect_1;
    }
};

/// 错误码定义
/// 错误码定义
pub const Error = error{
    Invalid,
    NoMem,
    NotFound,
    AlreadyExists,
    Timeout,
    Closed,
    Reset,
    NotSupported,
    ArpIncomplete,
    QueueFull,
    WouldBlock,
};

/// 解析 IPv4 字符串
/// 解析 IPv4 字符串为 u32（网络字节序）
pub fn ipv4FromString(s: []const u8) ?Ipv4Addr {
    var addr: u32 = 0;
    var octet: u32 = 0;
    var count: usize = 0;
    var has_val = false;

    for (s) |c| {
        if (c >= '0' and c <= '9') {
            octet = octet * 10 + (c - '0');
            if (octet > 255) return null;
            has_val = true;
        } else if (c == '.') {
            if (!has_val or count >= 3) return null;
            addr = (addr << 8) | octet;
            octet = 0;
            count += 1;
            has_val = false;
        } else return null;
    }

    if (!has_val or count != 3) return null;
    return (addr << 8) | octet;
}

/// 解析 IPv6 字符串
/// 解析 IPv6 字符串为 [16]u8
pub fn ipv6FromString(s: []const u8) ?Ipv6Addr {
    var addr: [16]u8 = [_]u8{0} ** 16;
    var group: u16 = 0;
    var group_idx: usize = 0;
    var double_colon_idx: ?usize = null;
    var group_count: usize = 0;
    var has_val = false;
    var hex_count: usize = 0;

    var i: usize = 0;
    while (i < s.len) : (i += 1) {
        const c = s[i];
        if (std.fmt.charToDigit(c, 16) catch null) |digit| {
            group = (group << 4) | @as(u16, @intCast(digit));
            hex_count += 1;
            if (hex_count > 4) return null;
            has_val = true;
        } else if (c == ':') {
            if (i + 1 < s.len and s[i + 1] == ':') {
                if (double_colon_idx != null) return null;
                if (has_val) {
                    std.mem.writeInt(u16, addr[group_idx .. group_idx + 2][0..2], group, .big);
                    group_idx += 2;
                    group_count += 1;
                }
                double_colon_idx = group_idx;
                i += 1;
                has_val = false;
                group = 0;
                hex_count = 0;
            } else {
                if (!has_val and i != 0) return null;
                if (has_val) {
                    if (group_idx >= 16) return null;
                    std.mem.writeInt(u16, addr[group_idx .. group_idx + 2][0..2], group, .big);
                    group_idx += 2;
                    group_count += 1;
                }
                has_val = false;
                group = 0;
                hex_count = 0;
            }
        } else return null;
    }

    if (has_val) {
        if (group_idx >= 16) return null;
        std.mem.writeInt(u16, addr[group_idx .. group_idx + 2][0..2], group, .big);
        group_idx += 2;
        group_count += 1;
    }

    if (double_colon_idx) |dc_idx| {
        const move_len = group_idx - dc_idx;
        const target_idx = 16 - move_len;
        if (target_idx < dc_idx) return null;

        // 使用 @memcpy 移动后续部分
        var temp: [16]u8 = undefined;
        @memcpy(temp[0..move_len], addr[dc_idx..group_idx]);
        @memset(addr[dc_idx..16], 0);
        @memcpy(addr[target_idx..16], temp[0..move_len]);
    } else if (group_count != 8) return null;

    return addr;
}

test "types: ipv4FromString basic" {
    const testing = @import("std").testing;

    const addr = ipv4FromString("192.168.1.1");
    try testing.expect(addr != null);
    try testing.expectEqual(@as(u32, 0xC0A80101), addr.?);

    // 格式错误
    try testing.expect(ipv4FromString("192.168.1") == null);
    try testing.expect(ipv4FromString("192.168.1.1.1") == null);
    try testing.expect(ipv4FromString("256.0.0.1") == null);

    // 非法字符
    try testing.expect(ipv4FromString("192.168.1.a") == null);
    try testing.expect(ipv4FromString("192.168.1.1 ") == null);
    try testing.expect(ipv4FromString(" 192.168.1.1") == null);

    // 边界值
    const addr0 = ipv4FromString("0.0.0.0");
    try testing.expect(addr0 != null);
    try testing.expectEqual(@as(u32, 0), addr0.?);

    const addr255 = ipv4FromString("255.255.255.255");
    try testing.expect(addr255 != null);
    try testing.expectEqual(@as(u32, 0xFFFFFFFF), addr255.?);
}

test "types: ipv6FromString edge cases" {
    const testing = @import("std").testing;

    // 空字符串
    try testing.expect(ipv6FromString("") == null);

    // 过多双冒号
    try testing.expect(ipv6FromString("2001::db8::1") == null);

    // 过多组
    try testing.expect(ipv6FromString("2001:db8:1:2:3:4:5:6:7") == null);

    // 非法字符
    try testing.expect(ipv6FromString("2001:db8::g") == null);
    try testing.expect(ipv6FromString("2001:db8::1::") == null);

    // 组超过4位十六进制
    try testing.expect(ipv6FromString("20011:db8::1") == null);

    // 全零地址
    const addr0 = ipv6FromString("::");
    try testing.expect(addr0 != null);
    for (addr0.?) |byte| {
        try testing.expectEqual(@as(u8, 0), byte);
    }

    // 回环地址
    const loopback = ipv6FromString("::1");
    try testing.expect(loopback != null);
    try testing.expectEqual(@as(u8, 0), loopback.?[0]);
    try testing.expectEqual(@as(u8, 1), loopback.?[15]);
}
