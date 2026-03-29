/// 以太网层模块
/// Ethernet layer module
/// 
/// 功能说明：
/// - 解析和构建以太网帧头
/// - 支持常见的以太网类型 (IPv4, ARP, VLAN等)
///
/// 帧格式:
/// +----------------+----------------+----------+---------+
/// |  目标MAC (6B)  |  源MAC (6B)    | 类型(2B) | Payload |
/// +----------------+----------------+----------+---------+

const std = @import("std");
const core = @import("../core/types.zig");
const mem = @import("../mem/buffer.zig");

/// 以太网类型常量
/// Ethernet type constants
pub const ETHER_TYPE_IPV4: u16 = 0x0800;
pub const ETHER_TYPE_ARP: u16 = 0x0806;
pub const ETHER_TYPE_VLAN: u16 = 0x8100;
pub const ETHER_TYPE_IPV6: u16 = 0x86DD;

/// 以太网帧头大小
/// Ethernet header size
pub const ETH_HDR_SIZE: u16 = 14;

/// 以太网帧头结构
/// Ethernet header structure
pub const EthHdr = packed struct {
    /// 目标MAC地址
    dst: core.MacAddr,
    /// 源MAC地址
    src: core.MacAddr,
    /// 以太网类型/长度
    ether_type: u16,
};

/// 以太网帧解析结果
/// Ethernet frame parse result
pub const EthView = struct {
    /// 以太网头
    hdr: EthHdr,
    /// 负载偏移量
    payload_offset: u16,
    /// 负载长度
    payload_len: u16,
};

/// 解析以太网帧头
/// Parse ethernet header from buffer
/// 参数 buf: 缓冲区指针
/// 返回: 解析结果或错误
pub fn parse(buf: *mem.Buffer) core.Error!EthView {
    if (buf.len < ETH_HDR_SIZE) return core.Error.Invalid;

    const data = mem.slice(buf);
    const hdr_ptr: *const EthHdr = @ptrCast(@alignCast(data[0..ETH_HDR_SIZE]));
    const hdr = hdr_ptr.*;

    const ether_type = std.mem.bigToNative(u16, hdr.ether_type);
    const payload_offset = ETH_HDR_SIZE;
    const payload_len = buf.len - ETH_HDR_SIZE;

    return EthView{
        .hdr = .{
            .dst = hdr.dst,
            .src = hdr.src,
            .ether_type = ether_type,
        },
        .payload_offset = payload_offset,
        .payload_len = payload_len,
    };
}

/// 写入以太网帧头
/// Write ethernet header to buffer
/// 参数 buf: 缓冲区指针
/// 参数 hdr: 以太网头结构
/// 错误: 如果空间不足返回Invalid
pub fn write(buf: *mem.Buffer, hdr: EthHdr) core.Error!void {
    const hdr_space = try mem.prepend(buf, ETH_HDR_SIZE);
    const native_hdr = EthHdr{
        .dst = hdr.dst,
        .src = hdr.src,
        .ether_type = std.mem.nativeToBig(u16, hdr.ether_type),
    };
    @memcpy(hdr_space, std.mem.asBytes(&native_hdr));
}

/// 构建以太网帧
/// Build ethernet frame
/// 参数 buf: 缓冲区指针
/// 参数 dst: 目标MAC地址
/// 参数 src: 源MAC地址
/// 参数 ether_type: 以太网类型
/// 错误: 如果空间不足返回Invalid
pub fn buildFrame(buf: *mem.Buffer, dst: core.MacAddr, src: core.MacAddr, ether_type: u16) core.Error!void {
    try write(buf, .{
        .dst = dst,
        .src = src,
        .ether_type = ether_type,
    });
}

/// 检查是否为广播MAC地址
/// Check if MAC address is broadcast
/// 参数 mac: MAC地址
/// 返回: 是否为广播地址
pub fn isBroadcast(mac: core.MacAddr) bool {
    return mac[0] == 0xFF and mac[1] == 0xFF and mac[2] == 0xFF and
           mac[3] == 0xFF and mac[4] == 0xFF and mac[5] == 0xFF;
}

/// 检查是否为多播MAC地址
/// Check if MAC address is multicast
/// 参数 mac: MAC地址
/// 返回: 是否为多播地址
pub fn isMulticast(mac: core.MacAddr) bool {
    return (mac[0] & 0x01) != 0;
}

/// 检查是否为单播MAC地址
/// Check if MAC address is unicast
/// 参数 mac: MAC地址
/// 返回: 是否为单播地址
pub fn isUnicast(mac: core.MacAddr) bool {
    return !isBroadcast(mac) and !isMulticast(mac);
}

test "ethernet parse and write" {
    const testing = std.testing;

    var data: [64]u8 = undefined;
    var buf = mem.Buffer{
        .data = &data,
        .head = 64,
        .len = 0,
        .capacity = 64,
        .owner_core = 0,
        .refcnt = 1,
        .flags = .{},
    };

    const test_payload = "hello";
    try mem.copyFrom(&buf, test_payload);

    const dst = core.MacAddr{ 0x00, 0x11, 0x22, 0x33, 0x44, 0x55 };
    const src = core.MacAddr{ 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB };

    try buildFrame(&buf, dst, src, ETHER_TYPE_IPV4);
    try testing.expectEqual(mem.ETH_HDR_SIZE + test_payload.len, buf.len);

    const view = try parse(&buf);
    try testing.expectEqualSlices(u8, &dst, &view.hdr.dst);
    try testing.expectEqualSlices(u8, &src, &view.hdr.src);
    try testing.expectEqual(ETHER_TYPE_IPV4, view.hdr.ether_type);
}

test "ethernet mac type check" {
    const testing = std.testing;

    const broadcast = core.MacAddr{ 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF };
    try testing.expect(isBroadcast(broadcast));
    try testing.expect(!isUnicast(broadcast));

    const multicast = core.MacAddr{ 0x01, 0x00, 0x5E, 0x00, 0x00, 0x01 };
    try testing.expect(isMulticast(multicast));
    try testing.expect(!isUnicast(multicast));

    const unicast = core.MacAddr{ 0x00, 0x11, 0x22, 0x33, 0x44, 0x55 };
    try testing.expect(isUnicast(unicast));
    try testing.expect(!isBroadcast(unicast));
    try testing.expect(!isMulticast(unicast));
}
