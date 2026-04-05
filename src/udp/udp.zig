/// UDP传输层模块
/// UDP transport layer module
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
const core = @import("../core/types.zig");
const worker_ctx = @import("../core/worker_ctx.zig");
const mem = @import("../mem/buffer.zig");
const ipv4 = @import("../l3/ipv4.zig");
const ipv6 = @import("../l3/ipv6.zig");
const session = @import("../session/types.zig");
const deliver = @import("../session/deliver.zig");

/// UDP头长度
/// UDP header length
pub const UDP_HDR_SIZE: u16 = 8;

/// UDP头结构
/// UDP header structure
pub const UdpHdr = packed struct {
    src_port: u16,
    dst_port: u16,
    length: u16,
    checksum: u16,
};

/// UDP解析结果
/// UDP parse result
pub const UdpView = struct {
    hdr: UdpHdr,
    payload_offset: u16,
    payload_len: u16,
};

/// 解析UDP头
/// Parse UDP header from buffer
///
/// 逐字节读取，避免 @alignCast 对未对齐缓冲区的 panic。
/// 返回的 UdpView.hdr 中所有字段均为本地字节序。
pub fn parse(buf: *mem.Buffer) core.Error!UdpView {
    if (buf.len < UDP_HDR_SIZE) return core.Error.Invalid;

    const data = mem.slice(buf);
    if (data.len < UDP_HDR_SIZE) return core.Error.Invalid;

    const src_port = std.mem.readInt(u16, data[0..2], .big);
    const dst_port = std.mem.readInt(u16, data[2..4], .big);
    const length = std.mem.readInt(u16, data[4..6], .big);
    const checksum = std.mem.readInt(u16, data[6..8], .big);

    if (length < UDP_HDR_SIZE) return core.Error.Invalid;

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
/// Write UDP header to buffer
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
/// Fold checksum to 16 bits
fn foldChecksum(sum: u32) u16 {
    var s = sum;
    while (s >> 16 != 0) {
        s = (s & 0xFFFF) + (s >> 16);
    }
    return @truncate(s);
}

/// 计算IPv4伪首部校验和
/// Calculate IPv4 pseudo header checksum
pub fn checksumIpv4(src_ip: core.Ipv4Addr, dst_ip: core.Ipv4Addr, length: u16, payload: []const u8) u16 {
    var sum: u32 = 0;

    sum += @as(u32, (src_ip >> 16) & 0xFFFF);
    sum += @as(u32, src_ip & 0xFFFF);
    sum += @as(u32, (dst_ip >> 16) & 0xFFFF);
    sum += @as(u32, dst_ip & 0xFFFF);
    sum += @as(u32, @intFromEnum(core.Proto.udp));
    sum += @as(u32, length);

    sum = foldChecksum(sum);

    var i: usize = 0;
    while (i + 1 < payload.len) : (i += 2) {
        sum += @as(u32, payload[i]) << 8 | @as(u32, payload[i + 1]);
    }
    if (payload.len % 2 == 1) {
        sum += @as(u32, payload[payload.len - 1]) << 8;
    }

    return foldChecksum(sum);
}

/// 计算IPv6伪首部校验和
/// Calculate IPv6 pseudo header checksum
pub fn checksumIpv6(src_ip: core.Ipv6Addr, dst_ip: core.Ipv6Addr, length: u16, payload: []const u8) u16 {
    var sum: u32 = 0;

    var i: usize = 0;
    while (i + 1 < src_ip.len) : (i += 2) {
        sum += @as(u32, src_ip[i]) << 8 | @as(u32, src_ip[i + 1]);
    }

    i = 0;
    while (i + 1 < dst_ip.len) : (i += 2) {
        sum += @as(u32, dst_ip[i]) << 8 | @as(u32, dst_ip[i + 1]);
    }

    sum += @as(u32, ipv6.IPV6_NEXT_UDP);
    sum += @as(u32, length);

    sum = foldChecksum(sum);

    i = 0;
    while (i + 1 < payload.len) : (i += 2) {
        sum += @as(u32, payload[i]) << 8 | @as(u32, payload[i + 1]);
    }
    if (payload.len % 2 == 1) {
        sum += @as(u32, payload[payload.len - 1]) << 8;
    }

    return foldChecksum(sum);
}

/// 处理IPv4上的UDP接收
/// Handle UDP receive on IPv4
pub fn handleRx(ctx: *worker_ctx.WorkerCtx, buf: *mem.Buffer, ip: ipv4.Ipv4View) core.Error!void {
    const udp_view = try parse(buf);

    const key = session.PcbKey{
        .proto = .udp,
        .local_ip = ip.hdr.dst,
        .local_port = udp_view.hdr.dst_port,
        .remote_ip = ip.hdr.src,
        .remote_port = udp_view.hdr.src_port,
    };

    if (ctx.sessions.lookup(key)) |sock| {
        deliver.udp(sock.id, buf);
    }
}

/// 处理IPv6上的UDP接收
/// Handle UDP receive on IPv6
pub fn handleRxIpv6(ctx: *worker_ctx.WorkerCtx, buf: *mem.Buffer, ip6: ipv6.Ipv6View) core.Error!void {
    _ = ip6;
    const udp_view = try parse(buf);

    const key = session.PcbKey{
        .proto = .udp,
        .local_ip = 0,
        .local_port = udp_view.hdr.dst_port,
        .remote_ip = 0,
        .remote_port = udp_view.hdr.src_port,
    };

    if (ctx.sessions.lookup(key)) |sock| {
        deliver.udp(sock.id, buf);
    }
}

/// 发送UDP数据报
/// Send UDP datagram
pub fn sendTo(
    ctx: *worker_ctx.WorkerCtx,
    sock: session.SocketId,
    dst_ip: core.Ipv4Addr,
    dst_port: core.Port,
    payload: []const u8,
) core.Error!void {
    _ = ctx;
    _ = sock;
    _ = dst_ip;
    _ = dst_port;
    _ = payload;
    return core.Error.NotSupported;
}

test "udp parse and write" {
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

    const hdr = UdpHdr{
        .src_port = 12345,
        .dst_port = 80,
        .length = @intCast(UDP_HDR_SIZE + test_payload.len),
        .checksum = 0,
    };
    try write(&buf, hdr);

    try testing.expectEqual(UDP_HDR_SIZE + test_payload.len, buf.len);

    const view = try parse(&buf);
    try testing.expectEqual(@as(u16, 12345), view.hdr.src_port);
    try testing.expectEqual(@as(u16, 80), view.hdr.dst_port);
    try testing.expectEqual(@as(u16, UDP_HDR_SIZE + test_payload.len), view.hdr.length);
}
