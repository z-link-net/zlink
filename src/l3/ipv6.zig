/// IPv6网络层模块
/// IPv6 network layer module
///
/// 功能说明：
/// - 解析和构建IPv6数据包头
/// - 支持扩展头处理
/// - 支持IPv6地址处理
///
/// 头格式 (40字节基本头):
/// +------+------+------+------+
/// | Version | Traffic Class   |  0-3
/// +------+------+------+------+
/// | Flow Label            |  4-7
/// +------+------+------+------+
/// | Payload Length | Next |  8-11
/// +------+------+------+------+
/// | Hop Limit | Source Addr   |  12-15
/// +------+------+------+------+
/// | Source Address (cont)    |  16-23
/// +------+------+------+------+
/// | Destination Address      |  24-39
/// +------+------+------+------+
const std = @import("std");
const core = @import("../core/types.zig");
const mem = @import("../mem/buffer.zig");

/// IPv6头长度
/// IPv6 header length
pub const IPV6_HDR_SIZE: u16 = 40;

/// IPv6扩展头类型
/// IPv6 extension header types
pub const IPV6_NEXT_HOPBYHOP: u8 = 0;
pub const IPV6_NEXT_TCP: u8 = 6;
pub const IPV6_NEXT_UDP: u8 = 17;
pub const IPV6_NEXT_ROUTING: u8 = 43;
pub const IPV6_NEXT_FRAGMENT: u8 = 44;
pub const IPV6_NEXT_ENCAPSEC: u8 = 50;
pub const IPV6_NEXT_AUTH: u8 = 51;
pub const IPV6_NEXT_ICMPV6: u8 = 58;
pub const IPV6_NEXT_NONE: u8 = 59;
pub const IPV6_NEXT_DSTOPTS: u8 = 60;

/// IPv6头结构
/// IPv6 header structure
pub const Ipv6Hdr = packed struct {
    /// 版本(4bit) + 流量类别(8bit) + 流标签前4位
    ver_tc_flow0: u16,
    /// 流标签后16位
    flow_label: u16,
    /// 负载长度
    payload_len: u16,
    /// 下一个头类型
    next_header: u8,
    /// 跳数限制
    hop_limit: u8,
    /// 源地址
    src: core.Ipv6Addr,
    /// 目标地址
    dst: core.Ipv6Addr,
};

/// IPv6解析结果
/// IPv6 parse result
pub const Ipv6View = struct {
    /// IPv6头
    hdr: Ipv6Hdr,
    /// 负载偏移量
    payload_offset: u16,
    /// 负载长度
    payload_len: u16,
};

/// 获取IPv6版本
/// Get IPv6 version
pub fn version(hdr: *const Ipv6Hdr) u8 {
    return @as(u8, @truncate(std.mem.bigToNative(u16, hdr.ver_tc_flow0) >> 12));
}

/// 获取流量类别
/// Get traffic class
pub fn trafficClass(hdr: *const Ipv6Hdr) u8 {
    const v = std.mem.bigToNative(u16, hdr.ver_tc_flow0);
    return @as(u8, @truncate((v >> 4) & 0xFF));
}

/// 获取流标签
/// Get flow label
pub fn flowLabel(hdr: *const Ipv6Hdr) u32 {
    const v0 = std.mem.bigToNative(u16, hdr.ver_tc_flow0);
    const v1 = std.mem.bigToNative(u16, hdr.flow_label);
    return (@as(u32, v0 & 0x0FFF) << 16) | @as(u32, v1);
}

/// 解析IPv6头
/// Parse IPv6 header from buffer
pub fn parse(buf: *mem.Buffer) core.Error!Ipv6View {
    if (buf.len < IPV6_HDR_SIZE) return core.Error.Invalid;

    const data = mem.slice(buf);
    const hdr_ptr: *const Ipv6Hdr = @ptrCast(@alignCast(data[0..IPV6_HDR_SIZE]));
    const hdr = hdr_ptr.*;

    if (version(&hdr) != 6) return core.Error.Invalid;

    const payload_len = std.mem.bigToNative(u16, hdr.payload_len);

    return Ipv6View{
        .hdr = hdr,
        .payload_offset = IPV6_HDR_SIZE,
        .payload_len = payload_len,
    };
}

/// 写入IPv6头
/// Write IPv6 header to buffer
pub fn write(buf: *mem.Buffer, hdr: Ipv6Hdr) core.Error!void {
    const hdr_space = try mem.prepend(buf, IPV6_HDR_SIZE);

    var native_hdr = Ipv6Hdr{
        .ver_tc_flow0 = std.mem.nativeToBig(u16, hdr.ver_tc_flow0),
        .flow_label = std.mem.nativeToBig(u16, hdr.flow_label),
        .payload_len = std.mem.nativeToBig(u16, hdr.payload_len),
        .next_header = hdr.next_header,
        .hop_limit = hdr.hop_limit,
        .src = hdr.src,
        .dst = hdr.dst,
    };

    @memcpy(hdr_space, std.mem.asBytes(&native_hdr));
}

/// 构建基本IPv6头
/// Build basic IPv6 header
pub fn buildHeader(src: core.Ipv6Addr, dst: core.Ipv6Addr, next_header: u8, payload_len: u16) Ipv6Hdr {
    return Ipv6Hdr{
        .ver_tc_flow0 = std.mem.nativeToBig(u16, 0x6000),
        .flow_label = 0,
        .payload_len = std.mem.nativeToBig(u16, payload_len),
        .next_header = next_header,
        .hop_limit = 64,
        .src = src,
        .dst = dst,
    };
}

/// 检查是否为链路本地地址
/// Check if address is link-local
pub fn isLinkLocal(addr: core.Ipv6Addr) bool {
    return addr[0] == 0xFE and (addr[1] & 0xC0) == 0x80;
}

/// 检查是否为唯一本地地址
/// Check if address is unique local
pub fn isUniqueLocal(addr: core.Ipv6Addr) bool {
    return addr[0] == 0xFC or addr[0] == 0xFD;
}

/// 检查是否为多播地址
/// Check if address is multicast
pub fn isMulticast(addr: core.Ipv6Addr) bool {
    return addr[0] == 0xFF;
}

/// 检查是否为回环地址
/// Check if address is loopback
pub fn isLoopback(addr: core.Ipv6Addr) bool {
    var i: usize = 0;
    while (i < 15) : (i += 1) {
        if (addr[i] != 0) return false;
    }
    return addr[15] == 1;
}

/// 检查是否为未指定地址
/// Check if address is unspecified
pub fn isUnspecified(addr: core.Ipv6Addr) bool {
    for (addr) |byte| {
        if (byte != 0) return false;
    }
    return true;
}

/// 获取IPv6地址类型字符串
/// Get IPv6 address type string
pub fn addrType(addr: core.Ipv6Addr) []const u8 {
    if (isUnspecified(addr)) return "unspecified";
    if (isLoopback(addr)) return "loopback";
    if (isMulticast(addr)) return "multicast";
    if (isLinkLocal(addr)) return "link-local";
    if (isUniqueLocal(addr)) return "unique-local";
    return "global";
}

test "ipv6 header version" {
    const testing = std.testing;

    var hdr = Ipv6Hdr{
        .ver_tc_flow0 = std.mem.nativeToBig(u16, 0x6000),
        .flow_label = 0,
        .payload_len = 0,
        .next_header = IPV6_NEXT_TCP,
        .hop_limit = 64,
        .src = [_]u8{0} ** 16,
        .dst = [_]u8{0} ** 16,
    };

    try testing.expectEqual(@as(u8, 6), version(&hdr));
    try testing.expectEqual(@as(u8, 0), trafficClass(&hdr));
    try testing.expectEqual(@as(u32, 0), flowLabel(&hdr));
}

test "ipv6 address types" {
    const testing = std.testing;

    const unspecified = [_]u8{0} ** 16;
    try testing.expect(isUnspecified(unspecified));
    try testing.expectEqualSlices(u8, "unspecified", addrType(unspecified));

    var loopback = [_]u8{0} ** 16;
    loopback[15] = 1;
    try testing.expect(isLoopback(loopback));
    try testing.expectEqualSlices(u8, "loopback", addrType(loopback));

    var link_local: core.Ipv6Addr = [_]u8{0} ** 16;
    link_local[0] = 0xFE;
    link_local[1] = 0x80;
    try testing.expect(isLinkLocal(link_local));

    var multicast: core.Ipv6Addr = [_]u8{0} ** 16;
    multicast[0] = 0xFF;
    try testing.expect(isMulticast(multicast));
}

test "ipv6 parse and write" {
    const testing = std.testing;

    var data: [128]u8 = undefined;
    var buf = mem.Buffer{
        .data = &data,
        .head = 128,
        .len = 0,
        .capacity = 128,
        .owner_core = 0,
        .refcnt = 1,
        .flags = .{},
    };

    const test_payload = "hello";
    try mem.copyFrom(&buf, test_payload);

    const src = [_]u8{0} ** 16;
    var dst: core.Ipv6Addr = [_]u8{0} ** 16;
    dst[15] = 1;

    const hdr = buildHeader(src, dst, IPV6_NEXT_TCP, @intCast(test_payload.len));
    try write(&buf, hdr);

    try testing.expectEqual(IPV6_HDR_SIZE + test_payload.len, buf.len);

    const view = try parse(&buf);
    try testing.expectEqual(@as(u8, 6), version(&view.hdr));
    try testing.expectEqual(IPV6_NEXT_TCP, view.hdr.next_header);
    try testing.expectEqual(@as(u16, @intCast(test_payload.len)), view.payload_len);
}
