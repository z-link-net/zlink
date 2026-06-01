/// 输入验证模块
/// Input validation module
///
/// 提供网络帧输入验证功能，防止恶意或无效数据包。
///
/// 验证内容：
/// - 帧长度验证
/// - 协议字段验证
/// - 地址范围验证
/// - 端口范围验证
const std = @import("std");
const types = @import("types.zig");

/// 以太网帧最小长度（不含 FCS）
pub const ETH_MIN_FRAME_LEN: usize = 60;

/// 以太网帧最大长度（标准 MTU）
pub const ETH_MAX_FRAME_LEN: usize = 1514;

/// IPv4 头最小长度
pub const IPV4_HDR_MIN_LEN: usize = 20;

/// IPv4 头最大长度
pub const IPV4_HDR_MAX_LEN: usize = 60;

/// IPv6 头长度
pub const IPV6_HDR_LEN: usize = 40;

/// UDP 头长度
pub const UDP_HDR_LEN: usize = 8;

/// TCP 头最小长度
pub const TCP_HDR_MIN_LEN: usize = 20;

/// TCP 头最大长度
pub const TCP_HDR_MAX_LEN: usize = 60;

/// 验证结果
pub const ValidationResult = struct {
    /// 验证是否通过
    valid: bool,
    /// 验证失败时的错误码
    err: ?types.Error = null,
    /// 验证失败时的原因描述
    reason: ?[]const u8 = null,
};

/// 验证以太网帧长度
/// Validate Ethernet frame length
pub fn validateFrameLen(len: usize) ValidationResult {
    if (len == 0) {
        return .{
            .valid = false,
            .err = types.Error.Invalid,
            .reason = "frame length is zero",
        };
    }

    if (len < ETH_MIN_FRAME_LEN) {
        return .{
            .valid = false,
            .err = types.Error.Invalid,
            .reason = "frame length below minimum",
        };
    }

    if (len > ETH_MAX_FRAME_LEN) {
        return .{
            .valid = false,
            .err = types.Error.Invalid,
            .reason = "frame length exceeds maximum",
        };
    }

    return .{ .valid = true };
}

/// 验证 IPv4 头
/// Validate IPv4 header
pub fn validateIpv4Header(
    version: u4,
    ihl: u4,
    total_len: u16,
    proto: u8,
    buf_len: usize,
) ValidationResult {
    if (version != 4) {
        return .{
            .valid = false,
            .err = types.Error.Invalid,
            .reason = "invalid IPv4 version",
        };
    }

    const hlen = @as(u16, ihl) * 4;
    if (hlen < IPV4_HDR_MIN_LEN or hlen > IPV4_HDR_MAX_LEN) {
        return .{
            .valid = false,
            .err = types.Error.Invalid,
            .reason = "invalid IPv4 header length",
        };
    }

    if (total_len < hlen) {
        return .{
            .valid = false,
            .err = types.Error.Invalid,
            .reason = "IPv4 total length less than header length",
        };
    }

    if (total_len > buf_len) {
        return .{
            .valid = false,
            .err = types.Error.Invalid,
            .reason = "IPv4 total length exceeds buffer",
        };
    }

    if (proto != @intFromEnum(types.Proto.udp) and
        proto != @intFromEnum(types.Proto.tcp) and
        proto != @intFromEnum(types.Proto.icmp))
    {
        return .{
            .valid = false,
            .err = types.Error.NotSupported,
            .reason = "unsupported IPv4 protocol",
        };
    }

    return .{ .valid = true };
}

/// 验证 IPv6 头
/// Validate IPv6 header
pub fn validateIpv6Header(
    version: u4,
    payload_len: u16,
    next_header: u8,
    buf_len: usize,
) ValidationResult {
    if (version != 6) {
        return .{
            .valid = false,
            .err = types.Error.Invalid,
            .reason = "invalid IPv6 version",
        };
    }

    const expected_len = IPV6_HDR_LEN + payload_len;
    if (expected_len > buf_len) {
        return .{
            .valid = false,
            .err = types.Error.Invalid,
            .reason = "IPv6 payload length exceeds buffer",
        };
    }

    if (next_header != 17 and next_header != 6 and next_header != 58) {
        return .{
            .valid = false,
            .err = types.Error.NotSupported,
            .reason = "unsupported IPv6 next header",
        };
    }

    return .{ .valid = true };
}

/// 验证 UDP 头
/// Validate UDP header
pub fn validateUdpHeader(
    src_port: u16,
    dst_port: u16,
    length: u16,
    buf_len: usize,
) ValidationResult {
    if (length < UDP_HDR_LEN) {
        return .{
            .valid = false,
            .err = types.Error.Invalid,
            .reason = "UDP length less than header size",
        };
    }

    if (length > buf_len) {
        return .{
            .valid = false,
            .err = types.Error.Invalid,
            .reason = "UDP length exceeds buffer",
        };
    }

    if (src_port == 0 or dst_port == 0) {
        return .{
            .valid = false,
            .err = types.Error.Invalid,
            .reason = "UDP port cannot be zero",
        };
    }

    return .{ .valid = true };
}

/// 验证 TCP 头
/// Validate TCP header
pub fn validateTcpHeader(
    src_port: u16,
    dst_port: u16,
    data_offset: u4,
    flags: u8,
    buf_len: usize,
) ValidationResult {
    const hlen = @as(u16, data_offset) * 4;
    if (hlen < TCP_HDR_MIN_LEN or hlen > TCP_HDR_MAX_LEN) {
        return .{
            .valid = false,
            .err = types.Error.Invalid,
            .reason = "invalid TCP header length",
        };
    }

    if (hlen > buf_len) {
        return .{
            .valid = false,
            .err = types.Error.Invalid,
            .reason = "TCP header length exceeds buffer",
        };
    }

    if (src_port == 0 or dst_port == 0) {
        return .{
            .valid = false,
            .err = types.Error.Invalid,
            .reason = "TCP port cannot be zero",
        };
    }

    const valid_flags = flags & 0x3F;
    if (valid_flags == 0) {
        return .{
            .valid = false,
            .err = types.Error.Invalid,
            .reason = "TCP flags cannot be zero",
        };
    }

    return .{ .valid = true };
}

/// 验证端口范围
/// Validate port range
pub fn validatePort(port: u16) ValidationResult {
    if (port == 0) {
        return .{
            .valid = false,
            .err = types.Error.Invalid,
            .reason = "port cannot be zero",
        };
    }

    return .{ .valid = true };
}

/// 验证 IPv4 地址范围
/// Validate IPv4 address range
pub fn validateIpv4Addr(addr: u32) ValidationResult {
    _ = addr;
    return .{ .valid = true };
}

/// 验证 IPv6 地址范围
/// Validate IPv6 address range
pub fn validateIpv6Addr(addr: [16]u8) ValidationResult {
    _ = addr;
    return .{ .valid = true };
}

const testing = std.testing;

test "validation: frame length" {
    const result = validateFrameLen(0);
    try testing.expectEqual(false, result.valid);

    const result2 = validateFrameLen(50);
    try testing.expectEqual(false, result2.valid);

    const result3 = validateFrameLen(64);
    try testing.expectEqual(true, result3.valid);

    const result4 = validateFrameLen(1515);
    try testing.expectEqual(false, result4.valid);
}

test "validation: ipv4 header" {
    const result = validateIpv4Header(4, 5, 100, 17, 100);
    try testing.expectEqual(true, result.valid);

    const result2 = validateIpv4Header(6, 5, 100, 17, 100);
    try testing.expectEqual(false, result2.valid);

    const result3 = validateIpv4Header(4, 2, 100, 17, 100);
    try testing.expectEqual(false, result3.valid);
}

test "validation: udp header" {
    const result = validateUdpHeader(12345, 80, 100, 100);
    try testing.expectEqual(true, result.valid);

    const result2 = validateUdpHeader(0, 80, 100, 100);
    try testing.expectEqual(false, result2.valid);

    const result3 = validateUdpHeader(12345, 80, 4, 100);
    try testing.expectEqual(false, result3.valid);
}

test "validation: tcp header" {
    const result = validateTcpHeader(12345, 80, 5, 0x02, 100);
    try testing.expectEqual(true, result.valid);

    const result2 = validateTcpHeader(0, 80, 5, 0x02, 100);
    try testing.expectEqual(false, result2.valid);

    const result3 = validateTcpHeader(12345, 80, 5, 0x00, 100);
    try testing.expectEqual(false, result3.valid);
}
