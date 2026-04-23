/// ZLink 核心类型定义
/// Core type definitions for ZLink network stack
///
/// 功能说明：
/// - 定义网络协议栈所需的基础数据类型
/// - 定义错误类型枚举
/// - 定义协议常量
/// CPU核心ID类型
/// Core ID type for multi-core processing
pub const CoreId = u16;

/// MAC地址类型 (6字节)
/// MAC address type (6 bytes)
pub const MacAddr = [6]u8;

/// IPv4地址类型 (网络字节序)
/// IPv4 address type (network byte order)
pub const Ipv4Addr = u32;

/// IPv6地址类型 (128位，16字节)
/// IPv6 address type (128-bit, 16 bytes)
pub const Ipv6Addr = [16]u8;

/// 端口号类型 (网络字节序)
/// Port number type (network byte order)
pub const Port = u16;

/// 协议类型枚举
/// Protocol type enumeration
pub const Proto = enum(u8) {
    /// TCP协议 (协议号6)
    tcp = 6,
    /// UDP协议 (协议号17)
    udp = 17,
};

/// ZLink错误类型集合
/// ZLink error type collection
pub const Error = error{
    /// Structural failure (e.g. malformed layer, bad checksum, insufficient bytes)
    Invalid,
    NoMem,
    NotFound,
    WouldBlock,
    /// Successfully parsed mechanically, but variant/code is unimplemented securely
    NotSupported,
    Closed,
    /// Operation timed out
    Timeout,
};

/// 将IPv4地址从点分十进制字符串转换为u32
/// Convert IPv4 address from dotted decimal string to u32
/// 参数 str: 点分十进制字符串，如 "192.168.1.1"
/// 返回: 网络字节序的IPv4地址
pub fn ipv4FromString(str: []const u8) ?Ipv4Addr {
    var result: u32 = 0;
    var part: u32 = 0;
    var dot_count: u8 = 0;

    for (str) |c| {
        if (c >= '0' and c <= '9') {
            part = part * 10 + @as(u32, c - '0');
            if (part > 255) return null;
        } else if (c == '.') {
            if (dot_count >= 3) return null;
            result = (result << 8) | part;
            part = 0;
            dot_count += 1;
        } else {
            return null;
        }
    }

    if (dot_count != 3) return null;
    result = (result << 8) | part;

    return result;
}

/// 将IPv4地址从u32转换为点分十进制字符串
/// Convert IPv4 address from u32 to dotted decimal string
/// 参数 addr: 网络字节序的IPv4地址
/// 参数 buf: 输出缓冲区，至少需要15字节
/// 返回: 格式化后的字符串切片
pub fn ipv4ToString(addr: Ipv4Addr, buf: []u8) []u8 {
    const a = @as(u8, @truncate(addr >> 24));
    const b = @as(u8, @truncate(addr >> 16));
    const c = @as(u8, @truncate(addr >> 8));
    const d = @as(u8, @truncate(addr));

    var pos: usize = 0;
    pos = writeDecByte(a, buf, pos);
    buf[pos] = '.';
    pos += 1;
    pos = writeDecByte(b, buf, pos);
    buf[pos] = '.';
    pos += 1;
    pos = writeDecByte(c, buf, pos);
    buf[pos] = '.';
    pos += 1;
    pos = writeDecByte(d, buf, pos);

    return buf[0..pos];
}

/// 写入十进制字节到缓冲区
/// Write decimal byte to buffer
fn writeDecByte(val: u8, buf: []u8, start: usize) usize {
    if (val >= 100) {
        buf[start] = '0' + @as(u8, @intCast(val / 100));
        buf[start + 1] = '0' + @as(u8, @intCast((val / 10) % 10));
        buf[start + 2] = '0' + @as(u8, @intCast(val % 10));
        return start + 3;
    } else if (val >= 10) {
        buf[start] = '0' + @as(u8, @intCast(val / 10));
        buf[start + 1] = '0' + @as(u8, @intCast(val % 10));
        return start + 2;
    } else {
        buf[start] = '0' + val;
        return start + 1;
    }
}

/// 将MAC地址格式化为字符串
/// Format MAC address to string
/// 参数 mac: MAC地址
/// 参数 buf: 输出缓冲区，至少需要17字节
/// 返回: 格式化后的字符串切片 (格式: xx:xx:xx:xx:xx:xx)
pub fn macToString(mac: MacAddr, buf: []u8) []u8 {
    var pos: usize = 0;
    for (mac, 0..) |byte, i| {
        if (i > 0) {
            buf[pos] = ':';
            pos += 1;
        }
        buf[pos] = hexChar(byte >> 4);
        buf[pos + 1] = hexChar(byte & 0x0F);
        pos += 2;
    }
    return buf[0..pos];
}

/// 将十六进制值转换为字符
/// Convert hex value to character
fn hexChar(val: u8) u8 {
    return if (val < 10) '0' + val else 'a' + val - 10;
}

/// 将IPv6地址从字符串转换为128位数组
/// Convert IPv6 address from string to 128-bit array
/// 参数 str: IPv6地址字符串，如 "2001:db8::1"
/// 返回: IPv6地址或null
pub fn ipv6FromString(str: []const u8) ?Ipv6Addr {
    var result: Ipv6Addr = [_]u8{0} ** 16;
    var groups: [8]u16 = [_]u16{0} ** 8;
    var group_idx: usize = 0;
    var group_val: u16 = 0;
    var group_digits: u8 = 0;
    var double_colon_pos: ?usize = null;
    var i: usize = 0;

    while (i < str.len) : (i += 1) {
        const c = str[i];

        if (c == ':') {
            if (group_idx >= 8) return null;

            groups[group_idx] = group_val;
            group_idx += 1;
            group_val = 0;
            group_digits = 0;

            if (i + 1 < str.len and str[i + 1] == ':') {
                if (double_colon_pos != null) return null;
                double_colon_pos = group_idx;
                i += 1;
            }
        } else if ((c >= '0' and c <= '9') or (c >= 'a' and c <= 'f') or (c >= 'A' and c <= 'F')) {
            group_val <<= 4;
            if (c >= '0' and c <= '9') {
                group_val |= @as(u16, c - '0');
            } else if (c >= 'a' and c <= 'f') {
                group_val |= @as(u16, c - 'a' + 10);
            } else {
                group_val |= @as(u16, c - 'A' + 10);
            }
            group_digits += 1;
            if (group_digits > 4) return null;
        } else {
            return null;
        }
    }

    if (group_digits > 0) {
        if (group_idx >= 8) return null;
        groups[group_idx] = group_val;
        group_idx += 1;
    }

    if (double_colon_pos) |pos| {
        const missing = 8 - group_idx;
        var j: usize = 7;
        var k: usize = group_idx - 1;
        while (j >= pos + missing) : (j -= 1) {
            groups[j] = groups[k];
            if (k > pos) k -= 1;
        }
        while (j >= pos) : (j -= 1) {
            groups[j] = 0;
        }
    } else if (group_idx != 8) {
        return null;
    }

    for (groups, 0..) |g, idx| {
        const offset = idx * 2;
        result[offset] = @as(u8, @truncate(g >> 8));
        result[offset + 1] = @as(u8, @truncate(g));
    }

    return result;
}

/// 将IPv6地址转换为字符串
/// Convert IPv6 address to string
/// 参数 addr: IPv6地址
/// 参数 buf: 输出缓冲区，至少需要40字节
/// 返回: 格式化后的字符串切片
pub fn ipv6ToString(addr: Ipv6Addr, buf: []u8) []u8 {
    const groups: [8]u16 = blk: {
        var tmp: [8]u16 = undefined;
        for (&tmp, 0..) |*g, i| {
            const offset = i * 2;
            g.* = (@as(u16, addr[offset]) << 8) | @as(u16, addr[offset + 1]);
        }
        break :blk tmp;
    };

    var best_start: usize = 0;
    var best_len: usize = 0;
    var current_start: usize = 0;
    var current_len: usize = 0;

    for (groups, 0..) |g, i| {
        if (g == 0) {
            if (current_len == 0) current_start = i;
            current_len += 1;
        } else {
            if (current_len > best_len) {
                best_start = current_start;
                best_len = current_len;
            }
            current_len = 0;
        }
    }
    if (current_len > best_len) {
        best_start = current_start;
        best_len = current_len;
    }

    var pos: usize = 0;
    var i: usize = 0;
    while (i < 8) : (i += 1) {
        if (best_len >= 2 and i == best_start) {
            if (pos == 0) {
                buf[pos] = ':';
                pos += 1;
            }
            buf[pos] = ':';
            pos += 1;
            i += best_len - 1;
        } else {
            if (i > 0) {
                buf[pos] = ':';
                pos += 1;
            }
            pos = writeHexGroup(groups[i], buf, pos);
        }
    }

    return buf[0..pos];
}

/// 写入十六进制组到缓冲区
/// Write hex group to buffer
fn writeHexGroup(val: u16, buf: []u8, start: usize) usize {
    if (val == 0) {
        buf[start] = '0';
        return start + 1;
    }

    var digits: [4]u8 = undefined;
    var len: usize = 0;
    var v = val;

    while (v > 0) : (v >>= 4) {
        digits[len] = hexChar(@as(u8, @intCast(v & 0xF)));
        len += 1;
    }

    var pos = start;
    while (len > 0) : (len -= 1) {
        buf[pos] = digits[len - 1];
        pos += 1;
    }

    return pos;
}

test "ipv4 string conversion" {
    const testing = @import("std").testing;

    const addr = ipv4FromString("192.168.1.1");
    try testing.expect(addr != null);
    try testing.expectEqual(@as(u32, 0xC0A80101), addr.?);

    var buf: [16]u8 = undefined;
    const str = ipv4ToString(addr.?, &buf);
    try testing.expectEqualSlices(u8, "192.168.1.1", str);
}

test "mac string conversion" {
    const testing = @import("std").testing;

    const mac = MacAddr{ 0x00, 0x11, 0x22, 0x33, 0x44, 0x55 };
    var buf: [18]u8 = undefined;
    const str = macToString(mac, &buf);
    try testing.expectEqualSlices(u8, "00:11:22:33:44:55", str);
}

test "ipv6 string conversion" {
    const testing = @import("std").testing;

    const addr1 = ipv6FromString("2001:db8::1");
    try testing.expect(addr1 != null);
    try testing.expectEqual(@as(u8, 0x20), addr1.?[0]);
    try testing.expectEqual(@as(u8, 0x01), addr1.?[1]);

    var buf: [40]u8 = undefined;
    const str1 = ipv6ToString(addr1.?, &buf);
    try testing.expect(str1.len > 0);

    const addr2 = ipv6FromString("::1");
    try testing.expect(addr2 != null);
    try testing.expectEqual(@as(u8, 0), addr2.?[0]);
    try testing.expectEqual(@as(u8, 1), addr2.?[15]);

    const addr3 = ipv6FromString("fe80::1");
    try testing.expect(addr3 != null);
    try testing.expectEqual(@as(u8, 0xfe), addr3.?[0]);
}

test "ipv4FromString edge cases" {
    const testing = @import("std").testing;

    // 空字符串
    try testing.expect(ipv4FromString("") == null);

    // 缺少部分
    try testing.expect(ipv4FromString("192.168.1") == null);
    try testing.expect(ipv4FromString("192.168") == null);
    try testing.expect(ipv4FromString("192") == null);

    // 超过范围
    try testing.expect(ipv4FromString("256.1.1.1") == null);
    try testing.expect(ipv4FromString("1.256.1.1") == null);
    try testing.expect(ipv4FromString("1.1.256.1") == null);
    try testing.expect(ipv4FromString("1.1.1.256") == null);

    // 负数
    try testing.expect(ipv4FromString("-1.1.1.1") == null);

    // 多余点号
    try testing.expect(ipv4FromString("192.168.1.1.") == null);
    try testing.expect(ipv4FromString(".192.168.1.1") == null);
    try testing.expect(ipv4FromString("192..168.1.1") == null);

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

test "ipv6FromString edge cases" {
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
    try testing.expectEqual(@as(u8, 0), loopback.?[15]);
    try testing.expectEqual(@as(u8, 1), loopback.?[15]);
}
