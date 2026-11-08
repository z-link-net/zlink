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
    /// 负载偏移量（从头开始）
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

/// 获取标准 ECN 字段枚举 (RFC 3168 §5)
pub fn ecnField(hdr: *const Ipv4Hdr) core.EcnField {
    return @enumFromInt(@as(u2, @truncate(hdr.dscp_ecn & 0x03)));
}

/// 检查是否为分片
/// Check if packet is fragmented
/// 参数 hdr: IP头指针
/// 返回: 是否为分片
pub fn isFragmented(hdr: *const Ipv4Hdr) bool {
    // parse() already stores fields in native endianness.
    const flags = hdr.flags_frag;
    const more_fragments = (flags & 0x2000) != 0;
    const fragment_offset = (flags & 0x1FFF) * 8;
    return more_fragments or fragment_offset != 0;
}

/// 获取分片偏移量
/// 参数 hdr: IP 头指针
/// 返回: 分片偏移量（字节）
pub fn fragmentOffset(hdr: *const Ipv4Hdr) u16 {
    const flags = hdr.flags_frag;
    return (flags & 0x1FFF) * 8;
}

/// 获取更多分片标志
/// 参数 hdr: IP 头指针
/// 返回: 是否还有后续分片
pub fn moreFragments(hdr: *const Ipv4Hdr) bool {
    const flags = hdr.flags_frag;
    return (flags & 0x2000) != 0;
}

/// 检查是否为未指定地址（0.0.0.0）
/// 地址字段与 `parse()` 一致：按大端从线路读出后的本地整数
pub fn isUnspecified(addr: core.Ipv4Addr) bool {
    return addr == 0;
}

/// 检查是否为回环地址（127.0.0.0/8）
pub fn isLoopback(addr: core.Ipv4Addr) bool {
    return (addr >> 24) == 127;
}

/// 检查是否为多播地址（224.0.0.0/4）
pub fn isMulticast(addr: core.Ipv4Addr) bool {
    return (addr >> 28) == 0xE;
}

/// 检查是否为受限广播地址（255.255.255.255）
pub fn isLimitedBroadcast(addr: core.Ipv4Addr) bool {
    return addr == 0xFFFF_FFFF;
}

/// 解析IPv4头
/// Parse IPv4 header from buffer
///
/// 逐字节读取，避免 @alignCast 对未对齐输入缓冲区的 panic。
/// 返回的 Ipv4View.hdr 中所有多字节字段均为本地字节序。
pub fn parse(buf: *mem.Buffer) core.Error!Ipv4View {
    if (buf.data_len < IPV4_HDR_MIN_SIZE) return core.Error.Invalid;

    const data = mem.slice(buf);
    const ver_ihl = data[0];
    const dscp_ecn = data[1];
    const total_len = std.mem.readInt(u16, data[2..4], .big);
    const id = std.mem.readInt(u16, data[4..6], .big);
    const flags_frag = std.mem.readInt(u16, data[6..8], .big);
    const ttl = data[8];
    const proto = data[9];
    const hdr_checksum = std.mem.readInt(u16, data[10..12], .big);
    const src = std.mem.readInt(u32, data[12..16], .big);
    const dst = std.mem.readInt(u32, data[16..20], .big);

    const hdr = Ipv4Hdr{
        .ver_ihl = ver_ihl,
        .dscp_ecn = dscp_ecn,
        .total_len = total_len,
        .id = id,
        .flags_frag = flags_frag,
        .ttl = ttl,
        .proto = proto,
        .hdr_checksum = hdr_checksum,
        .src = src,
        .dst = dst,
    };

    if (version(&hdr) != 4) return core.Error.Invalid;

    const hlen = headerLen(&hdr);
    if (hlen < IPV4_HDR_MIN_SIZE or hlen > buf.data_len) return core.Error.Invalid;
    if (total_len < hlen or total_len > buf.data_len) return core.Error.Invalid;

    return Ipv4View{
        .hdr = hdr,
        .payload_offset = hlen,
        .payload_len = total_len - hlen,
    };
}

/// 写入IPv4头
/// Write IPv4 header to buffer
///
/// 参数 hdr: 所有多字节字段为本地字节序（由 buildHeader 或 parse 返回）。
/// 逐字段写入，避免 packed struct 内存布局假设。
pub fn write(buf: *mem.Buffer, hdr: Ipv4Hdr) core.Error!void {
    const hlen = headerLen(&hdr);
    const hdr_space = try mem.prepend(buf, hlen);

    hdr_space[0] = hdr.ver_ihl;
    hdr_space[1] = hdr.dscp_ecn;
    std.mem.writeInt(u16, hdr_space[2..4], hdr.total_len, .big);
    std.mem.writeInt(u16, hdr_space[4..6], hdr.id, .big);
    std.mem.writeInt(u16, hdr_space[6..8], hdr.flags_frag, .big);
    hdr_space[8] = hdr.ttl;
    hdr_space[9] = hdr.proto;
    // 先置零校验和字段
    hdr_space[10] = 0;
    hdr_space[11] = 0;
    std.mem.writeInt(u32, hdr_space[12..16], hdr.src, .big);
    std.mem.writeInt(u32, hdr_space[16..20], hdr.dst, .big);

    // 计算校验和（直接在输出缓冲区上计算），除非开启了硬件卸载
    if ((buf.ol_flags & mem.OL_TX_IP_CSUM) == 0) {
        const cs = computeChecksumBytes(hdr_space[0..hlen]);
        std.mem.writeInt(u16, hdr_space[10..12], cs, .big);
    }
}

/// 直接写入 IPv4 头到字节切片（前向写入，无 Buffer 依赖）
/// Write IPv4 header directly to a raw byte slice for forward-write pattern.
/// out 必须至少 IPV4_HDR_MIN_SIZE 字节。
pub fn writeRaw(out: *[IPV4_HDR_MIN_SIZE]u8, hdr: Ipv4Hdr, use_offload: bool) void {
    out[0] = hdr.ver_ihl;
    out[1] = hdr.dscp_ecn;
    std.mem.writeInt(u16, out[2..4], hdr.total_len, .big);
    std.mem.writeInt(u16, out[4..6], hdr.id, .big);
    std.mem.writeInt(u16, out[6..8], hdr.flags_frag, .big);
    out[8] = hdr.ttl;
    out[9] = hdr.proto;
    out[10] = 0; // checksum high byte (zero first)
    out[11] = 0; // checksum low byte
    std.mem.writeInt(u32, out[12..16], hdr.src, .big);
    std.mem.writeInt(u32, out[16..20], hdr.dst, .big);

    if (!use_offload) {
        const cs = computeChecksumBytes(out[0..IPV4_HDR_MIN_SIZE]);
        std.mem.writeInt(u16, out[10..12], cs, .big);
    }
}

/// 计算IP头校验和（从网络字节序字节切片）
/// Compute IP header checksum from a raw network-byte-order byte slice
/// 传入时校验和字段应已置零
pub fn computeChecksumBytes(bytes: []const u8) u16 {
    if (bytes.len == 20) {
        // FAST-PATH: Standard 20-byte IPv4 header (no loop, unrolled 32-bit reads)
        const w0 = std.mem.readInt(u32, bytes[0..4], .big);
        const w1 = std.mem.readInt(u32, bytes[4..8], .big);
        const w2 = std.mem.readInt(u32, bytes[8..12], .big);
        const w3 = std.mem.readInt(u32, bytes[12..16], .big);
        const w4 = std.mem.readInt(u32, bytes[16..20], .big);
        var sum: u64 = @as(u64, (w0 >> 16) + (w0 & 0xFFFF)) +
            @as(u64, (w1 >> 16) + (w1 & 0xFFFF)) +
            @as(u64, (w2 >> 16) + (w2 & 0xFFFF)) +
            @as(u64, (w3 >> 16) + (w3 & 0xFFFF)) +
            @as(u64, (w4 >> 16) + (w4 & 0xFFFF));
        while (sum >> 16 != 0) {
            sum = (sum & 0xFFFF) + (sum >> 16);
        }
        return ~@as(u16, @truncate(sum));
    }
    var sum: u32 = 0;
    var i: usize = 0;
    while (i + 1 < bytes.len) : (i += 2) {
        sum += std.mem.readInt(u16, bytes[i..][0..2], .big);
    }
    if (bytes.len % 2 == 1) {
        sum += @as(u32, bytes[bytes.len - 1]) << 8;
    }
    while (sum >> 16 != 0) {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    return ~@as(u16, @truncate(sum));
}

/// 计算IP头校验和（通过结构体指针，已弃用）
/// Compute IP header checksum via struct pointer
pub fn computeChecksum(hdr: *const Ipv4Hdr) u16 {
    const bytes = std.mem.asBytes(hdr);
    return computeChecksumBytes(bytes[0..IPV4_HDR_MIN_SIZE]);
}

/// 验证IP头校验和
/// Verify IP header checksum
/// 参数 buf: 缓冲区指针
/// 返回: 校验和是否正确
pub fn verifyChecksum(buf: *mem.Buffer) bool {
    if ((buf.ol_flags & mem.OL_RX_CSUM_OK) != 0) return true;

    if (buf.data_len < IPV4_HDR_MIN_SIZE) return false;

    const data = mem.slice(buf);
    if (data.len < IPV4_HDR_MIN_SIZE) return false;

    const ihl = (@as(u16, data[0] & 0x0F)) * 4;
    if (ihl < IPV4_HDR_MIN_SIZE or ihl > data.len) return false;

    const computed = computeChecksumBytes(data[0..ihl]);
    return computed == 0;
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

/// 构建带有指定 DSCP 与 ECN 字段的 IPv4 头
pub fn buildHeaderWithDscpEcn(
    src: core.Ipv4Addr,
    dst: core.Ipv4Addr,
    proto: u8,
    payload_len: u16,
    dscp_ecn: u8,
) Ipv4Hdr {
    var hdr = buildHeader(src, dst, proto, payload_len);
    hdr.dscp_ecn = dscp_ecn;
    return hdr;
}

test "ipv4: ipv4 address classification" {
    const testing = std.testing;

    try testing.expect(isUnspecified(0));
    try testing.expect(!isUnspecified(0x01000000));

    try testing.expect(isLoopback(0x7F000001)); // 127.0.0.1
    try testing.expect(!isLoopback(0x80000001));

    try testing.expect(isMulticast(0xE0000001)); // 224.0.0.1
    try testing.expect(isMulticast(0xEFFFFFFE)); // 239.255.255.254
    try testing.expect(!isMulticast(0xDFFFFFFF));

    try testing.expect(isLimitedBroadcast(0xFFFFFFFF));
    try testing.expect(!isLimitedBroadcast(0xC0A801FF));
}

test "ipv4: ipv4 header length" {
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

test "ipv4: ipv4 checksum" {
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
