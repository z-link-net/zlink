/// IPv4网络层模块
/// IPv4 network layer module
/// 
/// 功能说明：
/// - 解析和构建IPv4数据包头
/// - 支持IP头校验和计算
/// - 支持IP分片处理
///
/// 头格式 (20字节基本头):
/// +------+------+------+------+
/// | Ver  | IHL  | DSCP | ECN  |  0-3
/// +------+------+------+------+
/// | Total Length         |  4-5
/// +------+------+------+------+
/// | Identification       |  6-7
/// +------+------+------+------+
/// | Flags | Fragment Offset|  8-11
/// +------+------+------+------+
/// | TTL  | Proto| Checksum   |  12-15
/// +------+------+------+------+
/// | Source IP            |  16-19
/// +------+------+------+------+
/// | Dest IP              |  20-23
/// +------+------+------+------+

const std = @import("std");
const core = @import("../core/types.zig");
const mem = @import("../mem/buffer.zig");

/// IPv4头最小长度
/// Minimum IPv4 header length
pub const IPV4_HDR_MIN_SIZE: u16 = 20;

/// IPv4头最大长度
/// Maximum IPv4 header length
pub const IPV4_HDR_MAX_SIZE: u16 = 60;

/// IPv4头结构
/// IPv4 header structure
pub const Ipv4Hdr = packed struct {
    /// 版本(4bit) + 头长度(4bit)
    ver_ihl: u8,
    /// DSCP(6bit) + ECN(2bit)
    dscp_ecn: u8,
    /// 总长度 (包括头和数据)
    total_len: u16,
    /// 标识符
    id: u16,
    /// 标志(3bit) + 分片偏移(13bit)
    flags_frag: u16,
    /// 生存时间
    ttl: u8,
    /// 协议号
    proto: u8,
    /// 头校验和
    hdr_checksum: u16,
    /// 源IP地址
    src: core.Ipv4Addr,
    /// 目标IP地址
    dst: core.Ipv4Addr,
};

/// IPv4解析结果
/// IPv4 parse result
pub const Ipv4View = struct {
    /// IP头
    hdr: Ipv4Hdr,
    /// 负载偏移量
    payload_offset: u16,
    /// 负载长度
    payload_len: u16,
};

/// 获取IP头长度
/// Get IP header length
/// 参数 hdr: IP头指针
/// 返回: 头长度(字节)
pub fn headerLen(hdr: *const Ipv4Hdr) u16 {
    return @as(u16, hdr.ver_ihl & 0x0F) * 4;
}

/// 获取IP版本
/// Get IP version
/// 参数 hdr: IP头指针
/// 返回: 版本号(应为4)
pub fn version(hdr: *const Ipv4Hdr) u8 {
    return (hdr.ver_ihl >> 4) & 0x0F;
}

/// 获取DSCP值
/// Get DSCP value
/// 参数 hdr: IP头指针
/// 返回: DSCP值
pub fn dscp(hdr: *const Ipv4Hdr) u8 {
    return (hdr.dscp_ecn >> 2) & 0x3F;
}

/// 获取ECN值
/// Get ECN value
/// 参数 hdr: IP头指针
/// 返回: ECN值
pub fn ecn(hdr: *const Ipv4Hdr) u8 {
    return hdr.dscp_ecn & 0x03;
}

/// 检查是否为分片
/// Check if packet is fragmented
/// 参数 hdr: IP头指针
/// 返回: 是否为分片
pub fn isFragmented(hdr: *const Ipv4Hdr) bool {
    const flags = std.mem.bigToNative(u16, hdr.flags_frag);
    const more_fragments = (flags & 0x2000) != 0;
    const fragment_offset = (flags & 0x1FFF) * 8;
    return more_fragments or fragment_offset != 0;
}

/// 解析IPv4头
/// Parse IPv4 header from buffer
/// 参数 buf: 缓冲区指针
/// 返回: 解析结果或错误
pub fn parse(buf: *mem.Buffer) core.Error!Ipv4View {
    if (buf.len < IPV4_HDR_MIN_SIZE) return core.Error.Invalid;

    const data = mem.slice(buf);
    const hdr_ptr: *const Ipv4Hdr = @ptrCast(@alignCast(data[0..IPV4_HDR_MIN_SIZE]));
    const hdr = hdr_ptr.*;

    if (version(&hdr) != 4) return core.Error.Invalid;

    const hlen = headerLen(&hdr);
    if (hlen < IPV4_HDR_MIN_SIZE or hlen > buf.len) return core.Error.Invalid;

    const total_len = std.mem.bigToNative(u16, hdr.total_len);
    if (total_len < hlen or total_len > buf.len) return core.Error.Invalid;

    return Ipv4View{
        .hdr = .{
            .ver_ihl = hdr.ver_ihl,
            .dscp_ecn = hdr.dscp_ecn,
            .total_len = total_len,
            .id = std.mem.bigToNative(u16, hdr.id),
            .flags_frag = std.mem.bigToNative(u16, hdr.flags_frag),
            .ttl = hdr.ttl,
            .proto = hdr.proto,
            .hdr_checksum = std.mem.bigToNative(u16, hdr.hdr_checksum),
            .src = hdr.src,
            .dst = hdr.dst,
        },
        .payload_offset = hlen,
        .payload_len = total_len - hlen,
    };
}

/// 写入IPv4头
/// Write IPv4 header to buffer
/// 参数 buf: 缓冲区指针
/// 参数 hdr: IPv4头结构
/// 错误: 如果空间不足返回Invalid
pub fn write(buf: *mem.Buffer, hdr: Ipv4Hdr) core.Error!void {
    const hlen = headerLen(&hdr);
    const hdr_space = try mem.prepend(buf, hlen);
    
    var native_hdr = Ipv4Hdr{
        .ver_ihl = hdr.ver_ihl,
        .dscp_ecn = hdr.dscp_ecn,
        .total_len = std.mem.nativeToBig(u16, hdr.total_len),
        .id = std.mem.nativeToBig(u16, hdr.id),
        .flags_frag = std.mem.nativeToBig(u16, hdr.flags_frag),
        .ttl = hdr.ttl,
        .proto = hdr.proto,
        .hdr_checksum = 0,
        .src = hdr.src,
        .dst = hdr.dst,
    };

    native_hdr.hdr_checksum = std.mem.nativeToBig(u16, computeChecksum(&native_hdr));
    @memcpy(hdr_space, std.mem.asBytes(&native_hdr)[0..hlen]);
}

/// 计算IP头校验和
/// Compute IP header checksum
/// 参数 hdr: IP头指针
/// 返回: 校验和值
pub fn computeChecksum(hdr: *const Ipv4Hdr) u16 {
    const bytes = std.mem.asBytes(hdr);
    var sum: u32 = 0;

    var i: usize = 0;
    while (i < IPV4_HDR_MIN_SIZE) : (i += 2) {
        sum += @as(u32, std.mem.bigToNative(u16, @bitCast([2]u8{ bytes[i], bytes[i + 1] })));
    }

    while (sum >> 16 != 0) {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }

    return ~@as(u16, @truncate(sum));
}

/// 验证IP头校验和
/// Verify IP header checksum
/// 参数 buf: 缓冲区指针
/// 返回: 校验和是否正确
pub fn verifyChecksum(buf: *mem.Buffer) bool {
    if (buf.len < IPV4_HDR_MIN_SIZE) return false;

    const data = mem.slice(buf);
    const hdr_ptr: *const Ipv4Hdr = @ptrCast(@alignCast(data[0..IPV4_HDR_MIN_SIZE]));

    const computed = computeChecksum(hdr_ptr);
    const actual = std.mem.bigToNative(u16, hdr_ptr.hdr_checksum);

    return computed == actual;
}

/// 构建基本IPv4头
/// Build basic IPv4 header
/// 参数 src: 源IP地址
/// 参数 dst: 目标IP地址
/// 参数 proto: 协议号
/// 参数 payload_len: 负载长度
/// 返回: IPv4头结构
pub fn buildHeader(src: core.Ipv4Addr, dst: core.Ipv4Addr, proto: u8, payload_len: u16) Ipv4Hdr {
    return Ipv4Hdr{
        .ver_ihl = 0x45,
        .dscp_ecn = 0,
        .total_len = IPV4_HDR_MIN_SIZE + payload_len,
        .id = 0,
        .flags_frag = 0,
        .ttl = 64,
        .proto = proto,
        .hdr_checksum = 0,
        .src = src,
        .dst = dst,
    };
}

test "ipv4 header length" {
    const testing = std.testing;

    var hdr = Ipv4Hdr{
        .ver_ihl = 0x45,
        .dscp_ecn = 0,
        .total_len = 0,
        .id = 0,
        .flags_frag = 0,
        .ttl = 64,
        .proto = 6,
        .hdr_checksum = 0,
        .src = 0,
        .dst = 0,
    };

    try testing.expectEqual(@as(u16, 20), headerLen(&hdr));

    hdr.ver_ihl = 0x46;
    try testing.expectEqual(@as(u16, 24), headerLen(&hdr));
}

test "ipv4 checksum" {
    const testing = std.testing;

    var hdr = Ipv4Hdr{
        .ver_ihl = 0x45,
        .dscp_ecn = 0,
        .total_len = std.mem.nativeToBig(u16, 40),
        .id = std.mem.nativeToBig(u16, 0x1234),
        .flags_frag = 0,
        .ttl = 64,
        .proto = 6,
        .hdr_checksum = 0,
        .src = 0xC0A80101,
        .dst = 0xC0A80102,
    };

    const checksum = computeChecksum(&hdr);
    try testing.expect(checksum != 0);
}
