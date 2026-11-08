/// 以太网层模块
/// Ethernet layer module
///
/// 功能说明：
/// - 解析和构建以太网帧头
/// - 支持常见的以太网类型 (IPv4, ARP, VLAN 等)
///
/// 当前实现状态：
/// - 仅处理基础 14 字节以太网头
/// - 不处理 VLAN 扩展头链
/// - parse / write 均为零拷贝/无分配边界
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
///
/// 注意：不使用 packed struct + [6]u8，
/// Zig 不允许对无 bit-packed 表示的数组类型做 packed 布局。
pub const EthHdr = struct {
    /// 目标 MAC 地址
    dst: core.MacAddr,
    /// 源 MAC 地址
    src: core.MacAddr,
    /// 以太网类型/长度（本地字节序）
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
/// 返回: 解析结果 EthView，包含帧头、负载偏移和长度
pub fn parse(buf: *mem.Buffer) core.Error!EthView {
    if (buf.data_len < ETH_HDR_SIZE) return core.Error.Invalid;

    const data = mem.sliceConst(buf);

    var dst: core.MacAddr = undefined;
    var src: core.MacAddr = undefined;
    @memcpy(&dst, data[0..6]);
    @memcpy(&src, data[6..12]);

    const ether_type = std.mem.readInt(u16, data[12..14], .big);

    return EthView{
        .hdr = .{
            .dst = dst,
            .src = src,
            .ether_type = ether_type,
        },
        .payload_offset = ETH_HDR_SIZE,
        .payload_len = buf.data_len - ETH_HDR_SIZE,
    };
}

/// 写入以太网帧头
/// Write ethernet header to buffer
/// 参数 buf: 缓冲区指针
/// 参数 hdr: 以太网帧头结构
pub fn write(buf: *mem.Buffer, hdr: EthHdr) core.Error!void {
    const hdr_space = try mem.prepend(buf, ETH_HDR_SIZE);

    @memcpy(hdr_space[0..6], &hdr.dst);
    @memcpy(hdr_space[6..12], &hdr.src);
    std.mem.writeInt(u16, hdr_space[12..14], hdr.ether_type, .big);
}

/// 构建以太网帧
/// Build ethernet frame
/// 参数 buf: 缓冲区指针
/// 参数 dst: 目标 MAC 地址
/// 参数 src: 源 MAC 地址
/// 参数 ether_type: 以太网类型（如 0x0800=IPv4）
pub fn buildFrame(buf: *mem.Buffer, dst: core.MacAddr, src: core.MacAddr, ether_type: u16) core.Error!void {
    try write(buf, .{
        .dst = dst,
        .src = src,
        .ether_type = ether_type,
    });
}

/// 兼容旧测试/调用点（buildFrame 的别名）
pub fn build(buf: *mem.Buffer, dst: core.MacAddr, src: core.MacAddr, ether_type: u16) core.Error!void {
    try buildFrame(buf, dst, src, ether_type);
}

/// 检查是否为广播 MAC 地址
/// Check if MAC address is broadcast
pub fn isBroadcast(mac: core.MacAddr) bool {
    return mac[0] == 0xFF and
        mac[1] == 0xFF and
        mac[2] == 0xFF and
        mac[3] == 0xFF and
        mac[4] == 0xFF and
        mac[5] == 0xFF;
}

/// 检查是否为多播 MAC 地址
/// Check if MAC address is multicast
pub fn isMulticast(mac: core.MacAddr) bool {
    return (mac[0] & 0x01) != 0;
}

/// 检查是否为单播 MAC 地址
/// Check if MAC address is unicast
pub fn isUnicast(mac: core.MacAddr) bool {
    return !isBroadcast(mac) and !isMulticast(mac);
}

test "ethernet: ethernet parse and write" {
    const testing = std.testing;

    var data: [64]u8 = undefined;
    var buf = mem.Buffer{
        .buf_addr = &data,
        .data_off = 64,
        .data_len = 0,
        .buf_len = 64,
        .owner_core = 0,
        .refcnt = 1,
        .ol_flags = 0,
        .next = null,
        .l2_len = 0,
        .l3_len = 0,
        .l4_len = 0,
        .seq = 0,
    };

    const test_payload = "hello";
    try mem.copyFrom(&buf, test_payload);

    const dst = core.MacAddr{ 0x00, 0x11, 0x22, 0x33, 0x44, 0x55 };
    const src = core.MacAddr{ 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB };

    try buildFrame(&buf, dst, src, ETHER_TYPE_IPV4);
    try testing.expectEqual(@as(u16, ETH_HDR_SIZE + test_payload.len), buf.data_len);

    const view = try parse(&buf);
    try testing.expectEqualSlices(u8, &dst, &view.hdr.dst);
    try testing.expectEqualSlices(u8, &src, &view.hdr.src);
    try testing.expectEqual(ETHER_TYPE_IPV4, view.hdr.ether_type);
    try testing.expectEqual(@as(u16, ETH_HDR_SIZE), view.payload_offset);
    try testing.expectEqual(@as(u16, test_payload.len), view.payload_len);
}

test "ethernet: ethernet mac type check" {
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
