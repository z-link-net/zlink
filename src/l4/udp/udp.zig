//! UDP 传输层模块。
///
/// 功能说明：
/// - 解析和构建UDP数据报
/// - 支持IPv4和IPv6
/// - 无连接数据报服务
///
/// UDP头格式 (8字节):
/// +------+------+------+------+
/// | Source Port   | Dest Port  |  0-3
/// +------+------+------+------+
/// | Length        | Checksum   |  4-7
/// +------+------+------+------+
const std = @import("std");
const core = @import("../../core/types.zig");
const mem = @import("../../mem/buffer.zig");
const ipv6 = @import("../../l3/ipv6.zig");
const checksum_mod = @import("../checksum.zig");

/// UDP头长度
/// UDP 头长度
pub const UDP_HDR_SIZE: u16 = 8;

/// UDP头结构
/// UDP 头结构
pub const UdpHdr = packed struct {
    /// 源端口
    src_port: u16,
    /// 目标端口
    dst_port: u16,
    /// UDP 数据报长度（含头）
    length: u16,
    /// 校验和
    checksum: u16,
};

/// UDP解析结果
/// UDP 解析结果
pub const UdpView = struct {
    /// UDP 头
    hdr: UdpHdr,
    /// 负载偏移量
    payload_offset: u16,
    /// 负载长度
    payload_len: u16,
};

/// 解析UDP头
/// 从缓冲区解析 UDP 头
///
/// 逐字节读取，避免 @alignCast 对未对齐缓冲区的 panic。
/// 返回的 UdpView.hdr 中所有字段均为本地字节序。
pub fn parse(buf: *mem.Buffer) core.Error!UdpView {
    if (buf.data_len < UDP_HDR_SIZE) return core.Error.Invalid;
    if (buf.data_off > buf.buf_len or buf.data_len > buf.buf_len - buf.data_off) return core.Error.Invalid;

    const data = mem.slice(buf);
    if (data.len < UDP_HDR_SIZE) return core.Error.Invalid;

    const src_port = std.mem.readInt(u16, data[0..2], .big);
    const dst_port = std.mem.readInt(u16, data[2..4], .big);
    const length = std.mem.readInt(u16, data[4..6], .big);
    const checksum = std.mem.readInt(u16, data[6..8], .big);

    if (length < UDP_HDR_SIZE or length > data.len) return core.Error.Invalid;

    const payload_len = length - UDP_HDR_SIZE;

    return UdpView{
        .hdr = .{
            .src_port = src_port,
            .dst_port = dst_port,
            .length = length,
            .checksum = checksum,
        },
        .payload_offset = UDP_HDR_SIZE,
        .payload_len = payload_len,
    };
}

/// 写入UDP头
/// 将 UDP 头写入缓冲区
///
/// 参数 hdr: 所有字段为本地字节序。
/// 逐字段写入，避免 packed struct 对齐问题。
pub fn write(buf: *mem.Buffer, hdr: UdpHdr) core.Error!void {
    const hdr_space = try mem.prepend(buf, UDP_HDR_SIZE);

    std.mem.writeInt(u16, hdr_space[0..2], hdr.src_port, .big);
    std.mem.writeInt(u16, hdr_space[2..4], hdr.dst_port, .big);
    std.mem.writeInt(u16, hdr_space[4..6], hdr.length, .big);
    std.mem.writeInt(u16, hdr_space[6..8], hdr.checksum, .big);
}

/// 折叠校验和
/// 折叠校验和至 16 位
fn foldChecksum(sum: u32) u16 {
    return checksum_mod.fold(sum);
}

/// 计算IPv4伪首部校验和
/// 计算 IPv4 伪头校验和
/// 参数 src_ip: 源 IPv4 地址
/// 参数 dst_ip: 目标 IPv4 地址
/// 参数 length: UDP 数据报长度（含头）
/// 参数 payload: UDP 数据报数据
/// 返回: 16 位校验和
pub fn checksumIpv4(src_ip: core.Ipv4Addr, dst_ip: core.Ipv4Addr, length: u16, payload: []const u8) u16 {
    return checksum_mod.checksumIpv4(@intFromEnum(core.Proto.udp), src_ip, dst_ip, length, payload);
}

/// 计算IPv6伪首部校验和
/// 计算 IPv6 伪头校验和
/// 参数 src_ip: 源 IPv6 地址
/// 参数 dst_ip: 目标 IPv6 地址
/// 参数 length: UDP 数据报长度（含头）
/// 参数 payload: UDP 数据报数据
/// 返回: 16 位校验和
pub fn checksumIpv6(src_ip: core.Ipv6Addr, dst_ip: core.Ipv6Addr, length: u16, payload: []const u8) u16 {
    return checksum_mod.checksumIpv6(ipv6.IPV6_NEXT_UDP, src_ip, dst_ip, length, payload);
}

/// 验证 UDP 校验和 (IPv4)
/// 参数 buf: 缓冲区指针
/// 参数 src_ip: 源 IPv4 地址
/// 参数 dst_ip: 目标 IPv4 地址
/// 返回: 校验和是否有效
pub fn verifyChecksumIpv4(buf: *mem.Buffer, src_ip: core.Ipv4Addr, dst_ip: core.Ipv4Addr) bool {
    // 如果硬件已校验成功，直接返回 true
    if ((buf.ol_flags & mem.OL_RX_CSUM_OK) != 0) return true;

    const udp = parse(buf) catch return false;
    if (udp.hdr.checksum == 0) return true; // UDP 校验和可选 (0 表示未计算)

    const payload = mem.slice(buf);
    const computed = checksumIpv4(src_ip, dst_ip, udp.hdr.length, payload[0..udp.hdr.length]);
    return computed == 0xFFFF;
}

test "udp: udp parse and write" {
    const testing = std.testing;

    var data: [128]u8 = undefined;
    var buf = mem.Buffer{
        .buf_addr = &data,
        .data_off = 128,
        .data_len = 0,
        .buf_len = 128,
        .owner_core = 0,
        .refcnt = 1,
        .ol_flags = 0,
        .next = null,
        .l2_len = 0,
        .l3_len = 0,
        .l4_len = 0,
        .seq = 0,
        .tx_time_ns = 0,
    };

    const test_payload = "hello";
    try mem.copyFrom(&buf, test_payload);

    const hdr = UdpHdr{
        .src_port = 12345,
        .dst_port = 80,
        .length = @intCast(UDP_HDR_SIZE + test_payload.len),
        .checksum = 0,
    };
    try write(&buf, hdr);

    try testing.expectEqual(UDP_HDR_SIZE + test_payload.len, buf.data_len);

    const view = try parse(&buf);
    try testing.expectEqual(@as(u16, 12345), view.hdr.src_port);
    try testing.expectEqual(@as(u16, 80), view.hdr.dst_port);
    try testing.expectEqual(@as(u16, UDP_HDR_SIZE + test_payload.len), view.hdr.length);
}

test "udp: parse rejects length beyond buffer" {
    const testing = std.testing;

    var data = [_]u8{0} ** 16;
    std.mem.writeInt(u16, data[0..2], 12345, .big);
    std.mem.writeInt(u16, data[2..4], 53, .big);
    std.mem.writeInt(u16, data[4..6], 16, .big);
    var buf = mem.Buffer{
        .buf_addr = &data,
        .data_off = 0,
        .data_len = 8,
        .buf_len = 16,
        .owner_core = 0,
        .refcnt = 1,
        .ol_flags = 0,
        .next = null,
        .l2_len = 0,
        .l3_len = 0,
        .l4_len = 0,
        .seq = 0,
        .tx_time_ns = 0,
    };
    try testing.expectError(core.Error.Invalid, parse(&buf));

    std.mem.writeInt(u16, data[4..6], 7, .big);
    try testing.expectError(core.Error.Invalid, parse(&buf));
}
