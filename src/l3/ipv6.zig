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

/// IPv6头结构（所有字段保存为本地字节序）
/// IPv6 header structure (all fields stored in native byte order)
///
/// 注意：不能使用 packed struct，因为 [16]u8 数组没有 bit-packed 表示。
/// 序列化（write）和反序列化（parse）时进行显式字节序转换。
pub const Ipv6Hdr = struct {
    /// 版本(4bit) + 流量类别(8bit) + 流标签前4位（本地字节序）
    ver_tc_flow0: u16,
    /// 流标签后16位（本地字节序）
    flow_label: u16,
    /// 负载长度（本地字节序）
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
    /// IPv6 头
    hdr: Ipv6Hdr,
    /// 负载偏移量
    payload_offset: u16,
    /// 负载长度
    payload_len: u16,
};

/// IPv6 分片扩展头结构
pub const Ipv6FragHdr = struct {
    /// 下一个头类型
    next_header: u8,
    /// 保留字节
    reserved: u8,
    /// 分片偏移量（8 字节单位）
    frag_offset: u16,
    /// 是否还有更多分片
    more: bool,
    /// 分片标识符
    id: u32,
};

/// IPv6 分片扩展头长度（8 字节）
pub const IPV6_FRAG_HDR_SIZE: u16 = 8;

/// 解析 IPv6 分片扩展头
/// 参数 data: 包数据
/// 参数 offset: 分片扩展头偏移量
/// 返回: 解析后的分片头结构
pub fn parseFragHdr(data: []const u8, offset: u16) core.Error!Ipv6FragHdr {
    if (offset + IPV6_FRAG_HDR_SIZE > data.len) return core.Error.Invalid;

    const base = data[offset..];
    const frag_off_raw = std.mem.readInt(u16, base[2..4], .big);
    return Ipv6FragHdr{
        .next_header = base[0],
        .reserved = base[1],
        .frag_offset = (frag_off_raw >> 3) & 0x1FFF,
        .more = (frag_off_raw & 0x0001) != 0,
        .id = std.mem.readInt(u32, base[4..8], .big),
    };
}

/// 判断下一个头是否为分片扩展头
/// 参数 next_header: 下一个头类型
/// 返回: 是否为分片扩展头
pub fn isFragmented(next_header: u8) bool {
    return next_header == IPV6_NEXT_FRAGMENT;
}

/// 扩展头解析结果
pub const ExtHdrResult = struct {
    /// 最终的上层协议号
    final_next: u8,
    /// 负载偏移量（跳过所有扩展头后的位置）
    payload_offset: u16,
    /// 链上第一个分片头的偏移（无分片头时为 null）
    frag_pos: ?u16 = null,
};

/// 扩展头最大遍历深度（防止恶意深度嵌套）
pub const IPV6_MAX_EXT_HOPS: u8 = 8;

/// 获取IPv6版本
/// Get IPv6 version (hdr fields in native byte order)
pub fn version(hdr: *const Ipv6Hdr) u8 {
    return @as(u8, @truncate(hdr.ver_tc_flow0 >> 12));
}

/// 获取流量类别
/// Get traffic class
pub fn trafficClass(hdr: *const Ipv6Hdr) u8 {
    return @as(u8, @truncate((hdr.ver_tc_flow0 >> 4) & 0xFF));
}

/// 获取DSCP值 (RFC 2474: 前 6 位)
pub fn dscp(hdr: *const Ipv6Hdr) u8 {
    return (trafficClass(hdr) >> 2) & 0x3F;
}

/// 获取ECN值 (RFC 3168: 后 2 位)
pub fn ecn(hdr: *const Ipv6Hdr) u8 {
    return trafficClass(hdr) & 0x03;
}

/// 获取标准 ECN 字段枚举
pub fn ecnField(hdr: *const Ipv6Hdr) core.EcnField {
    return @enumFromInt(@as(u2, @truncate(trafficClass(hdr) & 0x03)));
}

/// 获取流标签
/// Get flow label
pub fn flowLabel(hdr: *const Ipv6Hdr) u32 {
    return (@as(u32, hdr.ver_tc_flow0 & 0x0FFF) << 16) | @as(u32, hdr.flow_label);
}

/// 解析IPv6头
/// Parse IPv6 header from buffer
/// 返回 Ipv6Hdr 中所有多字节字段均为本地字节序
pub fn parse(buf: *mem.Buffer) core.Error!Ipv6View {
    if (buf.data_len < IPV6_HDR_SIZE) return core.Error.Invalid;

    const data = mem.slice(buf);
    if (data.len < IPV6_HDR_SIZE) return core.Error.Invalid;

    // 手动从网络序字节流中读取各字段
    const ver_tc_flow0 = std.mem.readInt(u16, data[0..2][0..2], .big);
    const flow_label = std.mem.readInt(u16, data[2..4][0..2], .big);
    const payload_len = std.mem.readInt(u16, data[4..6][0..2], .big);
    const next_header = data[6];
    const hop_limit = data[7];

    var src: core.Ipv6Addr = undefined;
    var dst: core.Ipv6Addr = undefined;
    @memcpy(&src, data[8..24]);
    @memcpy(&dst, data[24..40]);

    const hdr = Ipv6Hdr{
        .ver_tc_flow0 = ver_tc_flow0,
        .flow_label = flow_label,
        .payload_len = payload_len,
        .next_header = next_header,
        .hop_limit = hop_limit,
        .src = src,
        .dst = dst,
    };

    if (version(&hdr) != 6) return core.Error.Invalid;

    return Ipv6View{
        .hdr = hdr,
        .payload_offset = IPV6_HDR_SIZE,
        .payload_len = payload_len,
    };
}

/// 解析 IPv6 扩展头链
/// 遍历并跳过所有已知的扩展头，返回最终上层协议和负载偏移
/// 参数 data: 包数据
/// 参数 base_offset: 起始偏移（通常为 IPv6 头长度 40）
/// 参数 first_next: 第一个扩展头类型
/// 返回: 扩展头解析结果
pub fn parseExtHeaders(data: []const u8, base_offset: u16, first_next: u8) core.Error!ExtHdrResult {
    var next_hdr = first_next;
    var offset: u16 = base_offset;
    var hops: u8 = 0;
    var frag_pos: ?u16 = null;

    while (isExtensionHeader(next_hdr)) {
        if (hops >= IPV6_MAX_EXT_HOPS) return core.Error.Invalid;
        hops += 1;

        if (offset + 2 > data.len) return core.Error.Invalid;

        const new_next = data[offset];
        const hdr_len_raw = data[offset + 1];

        switch (next_hdr) {
            IPV6_NEXT_FRAGMENT => {
                if (offset + IPV6_FRAG_HDR_SIZE > data.len) return core.Error.Invalid;
                if (frag_pos == null) frag_pos = offset;
                offset += IPV6_FRAG_HDR_SIZE;
            },
            IPV6_NEXT_AUTH => {
                const total_len = (@as(u16, hdr_len_raw) + 2) * 4;
                if (offset + total_len > data.len) return core.Error.Invalid;
                offset += total_len;
            },
            else => {
                const total_len = (@as(u16, hdr_len_raw) + 1) * 8;
                if (offset + total_len > data.len) return core.Error.Invalid;
                offset += total_len;
            },
        }

        next_hdr = new_next;
    }

    return ExtHdrResult{
        .final_next = next_hdr,
        .payload_offset = offset,
        .frag_pos = frag_pos,
    };
}

/// 判断是否为需要逐层跳过的扩展头
pub fn isExtensionHeader(next_header: u8) bool {
    return switch (next_header) {
        IPV6_NEXT_HOPBYHOP, IPV6_NEXT_ROUTING, IPV6_NEXT_DSTOPTS, IPV6_NEXT_FRAGMENT, IPV6_NEXT_AUTH => true,
        else => false,
    };
}

/// 带扩展头链的解析结果
pub const Ipv6ExtView = struct {
    /// 基本头视图
    view: Ipv6View,
    /// 跳过扩展头后的上层协议号
    final_next: u8,
    /// 上层负载偏移（从 IPv6 头起点计，已跳过扩展头）
    payload_offset: u16,
    /// 上层负载长度（本片）
    payload_len: u16,
    /// 链上第一个分片头（若存在）
    frag: ?Ipv6FragHdr,
};

/// 解析 IPv6 头并逐层跳过扩展头
/// 无扩展头时行为与 parse() 一致；分片头只记录不展开，由重组层处理
pub fn parseWithExtensions(buf: *mem.Buffer) core.Error!Ipv6ExtView {
    const view = try parse(buf);
    const data = mem.slice(buf);

    // 复用 parseExtHeaders 的唯一一份扩展头遍历逻辑，避免两处实现各自漂移。
    const ext = try parseExtHeaders(data, IPV6_HDR_SIZE, view.hdr.next_header);
    const ext_len = ext.payload_offset - IPV6_HDR_SIZE;
    if (view.payload_len < ext_len) return core.Error.Invalid;

    const frag: ?Ipv6FragHdr = if (ext.frag_pos) |pos| try parseFragHdr(data, pos) else null;

    return Ipv6ExtView{
        .view = view,
        .final_next = ext.final_next,
        .payload_offset = ext.payload_offset,
        .payload_len = view.payload_len - ext_len,
        .frag = frag,
    };
}

/// 写入IPv6头
/// Write IPv6 header to buffer
/// 参数 hdr: 所有多字节字段为本地字节序
pub fn write(buf: *mem.Buffer, hdr: Ipv6Hdr) core.Error!void {
    const hdr_space = try mem.prepend(buf, IPV6_HDR_SIZE);

    // 手动将本地字节序字段写入网络序缓冲区
    std.mem.writeInt(u16, hdr_space[0..2][0..2], hdr.ver_tc_flow0, .big);
    std.mem.writeInt(u16, hdr_space[2..4][0..2], hdr.flow_label, .big);
    std.mem.writeInt(u16, hdr_space[4..6][0..2], hdr.payload_len, .big);
    hdr_space[6] = hdr.next_header;
    hdr_space[7] = hdr.hop_limit;
    @memcpy(hdr_space[8..24], &hdr.src);
    @memcpy(hdr_space[24..40], &hdr.dst);
}

/// 直接写入 IPv6 头到字节切片（前向写入，无 Buffer 依赖）
/// Write IPv6 header directly to a raw byte slice for forward-write pattern.
pub fn writeRaw(out: *[IPV6_HDR_SIZE]u8, hdr: Ipv6Hdr) void {
    std.mem.writeInt(u16, out[0..2], hdr.ver_tc_flow0, .big);
    std.mem.writeInt(u16, out[2..4], hdr.flow_label, .big);
    std.mem.writeInt(u16, out[4..6], hdr.payload_len, .big);
    out[6] = hdr.next_header;
    out[7] = hdr.hop_limit;
    @memcpy(out[8..24], &hdr.src);
    @memcpy(out[24..40], &hdr.dst);
}

/// 构建基本IPv6头（返回本地字节序）
/// Build basic IPv6 header (returns native byte order)
pub fn buildHeader(src: core.Ipv6Addr, dst: core.Ipv6Addr, next_header: u8, payload_len: u16) Ipv6Hdr {
    return Ipv6Hdr{
        .ver_tc_flow0 = 0x6000, // version=6, tc=0, flow0=0 (native)
        .flow_label = 0,
        .payload_len = payload_len,
        .next_header = next_header,
        .hop_limit = 64,
        .src = src,
        .dst = dst,
    };
}

/// 构建带有指定 Traffic Class（含 DSCP 与 ECN）的 IPv6 头
pub fn buildHeaderWithTc(src: core.Ipv6Addr, dst: core.Ipv6Addr, next_header: u8, payload_len: u16, tc: u8) Ipv6Hdr {
    const ver_tc_flow0 = @as(u16, 0x6000) | (@as(u16, tc) << 4);
    return Ipv6Hdr{
        .ver_tc_flow0 = ver_tc_flow0,
        .flow_label = 0,
        .payload_len = payload_len,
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

test "ipv6: ipv6 header version" {
    const testing = std.testing;

    // buildHeader returns native byte order
    const hdr = buildHeader([_]u8{0} ** 16, [_]u8{0} ** 16, IPV6_NEXT_TCP, 0);

    try testing.expectEqual(@as(u8, 6), version(&hdr));
    try testing.expectEqual(@as(u8, 0), trafficClass(&hdr));
    try testing.expectEqual(@as(u32, 0), flowLabel(&hdr));
}

test "ipv6: ipv6 address types" {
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

test "ipv6: ipv6 parse and write" {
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
    };

    const test_payload = "hello";
    try mem.copyFrom(&buf, test_payload);

    const src = [_]u8{0} ** 16;
    var dst: core.Ipv6Addr = [_]u8{0} ** 16;
    dst[15] = 1;

    const hdr = buildHeader(src, dst, IPV6_NEXT_TCP, @intCast(test_payload.len));
    try write(&buf, hdr);

    try testing.expectEqual(IPV6_HDR_SIZE + test_payload.len, buf.data_len);

    const view = try parse(&buf);
    try testing.expectEqual(@as(u8, 6), version(&view.hdr));
    try testing.expectEqual(IPV6_NEXT_TCP, view.hdr.next_header);
    try testing.expectEqual(@as(u16, @intCast(test_payload.len)), view.payload_len);
}

test "ipv6: ipv6 build -> write -> parse roundtrip" {
    const testing = std.testing;

    // 构造测试地址
    var src: core.Ipv6Addr = [_]u8{0} ** 16;
    src[0] = 0xfe;
    src[1] = 0x80;
    src[15] = 0x01;

    var dst: core.Ipv6Addr = [_]u8{0} ** 16;
    dst[0] = 0xfd;
    dst[1] = 0x00;
    dst[15] = 0x02;

    const payload_len: u16 = 100;

    // 构建头部
    const hdr = buildHeader(src, dst, IPV6_NEXT_UDP, payload_len);

    // 验证 buildHeader 返回的字段
    try testing.expectEqual(@as(u8, 6), version(&hdr));
    try testing.expectEqual(@as(u8, 0), trafficClass(&hdr));
    try testing.expectEqual(@as(u32, 0), flowLabel(&hdr));
    try testing.expectEqual(payload_len, hdr.payload_len);
    try testing.expectEqual(IPV6_NEXT_UDP, hdr.next_header);
    try testing.expectEqual(@as(u8, 64), hdr.hop_limit);

    // 写入缓冲区
    var storage: [128]u8 = undefined;
    var buf = mem.Buffer{
        .buf_addr = &storage,
        .data_off = storage.len,
        .data_len = 0,
        .buf_len = storage.len,
        .owner_core = 0,
        .refcnt = 1,
        .ol_flags = 0,
        .next = null,
        .l2_len = 0,
        .l3_len = 0,
        .l4_len = 0,
        .seq = 0,
    };

    try write(&buf, hdr);

    // 验证写入长度
    try testing.expectEqual(IPV6_HDR_SIZE, buf.data_len);

    // 解析回来
    const parsed = try parse(&buf);

    // 验证所有字段一致
    try testing.expectEqual(@as(u8, 6), version(&parsed.hdr));
    try testing.expectEqual(@as(u8, 0), trafficClass(&parsed.hdr));
    try testing.expectEqual(@as(u32, 0), flowLabel(&parsed.hdr));
    try testing.expectEqual(payload_len, parsed.hdr.payload_len);
    try testing.expectEqual(IPV6_NEXT_UDP, parsed.hdr.next_header);
    try testing.expectEqual(@as(u8, 64), parsed.hdr.hop_limit);
    try testing.expectEqualSlices(u8, &src, &parsed.hdr.src);
    try testing.expectEqualSlices(u8, &dst, &parsed.hdr.dst);

    // 验证 payload 偏移和长度
    try testing.expectEqual(IPV6_HDR_SIZE, parsed.payload_offset);
    try testing.expectEqual(payload_len, parsed.payload_len);
}

test "ipv6: ipv6 parse checks minimal limits and structural faults" {
    const testing = std.testing;

    var storage: [1500]u8 = undefined;
    var buf = mem.Buffer{
        .buf_addr = &storage,
        .data_off = storage.len,
        .data_len = 0,
        .buf_len = storage.len,
        .owner_core = 0,
        .refcnt = 1,
        .ol_flags = 0,
        .next = null,
        .l2_len = 0,
        .l3_len = 0,
        .l4_len = 0,
        .seq = 0,
    };

    // EdgeCase 1: Insufficient buffer len
    _ = try mem.prepend(&buf, IPV6_HDR_SIZE - 1);
    try testing.expectError(core.Error.Invalid, parse(&buf));

    // Reset buffer
    buf.data_off = storage.len;
    buf.data_len = 0;

    // EdgeCase 2: Validate payload_len overflow (requires > buf.data_len bound)
    const src: core.Ipv6Addr = [_]u8{0} ** 16;
    const dst: core.Ipv6Addr = [_]u8{0} ** 16;
    const hdr = buildHeader(src, dst, IPV6_NEXT_UDP, 5000); // 5000 is way bigger than storage
    try write(&buf, hdr);

    // Parsing successfully extracts the header, payload_len validation is deferred to upper layers
    const view = try parse(&buf);
    try testing.expectEqual(@as(u16, 5000), view.payload_len);

    // Reset buffer
    buf.data_off = storage.len;
    buf.data_len = 0;

    // EdgeCase 3: Ensure 0 payload_len cleanly passes and correctly interprets an empty packet payload slice
    const hdr_zero = buildHeader(src, dst, IPV6_NEXT_UDP, 0);
    try write(&buf, hdr_zero);
    const parsed_zero = try parse(&buf);
    try testing.expectEqual(@as(u16, 0), parsed_zero.payload_len);
}

test "ipv6: ipv6 parseExtHeaders skips hop-by-hop then finds TCP" {
    const testing = std.testing;

    var pkt: [128]u8 = undefined;
    @memset(&pkt, 0);

    const base: u16 = 40;
    pkt[base + 0] = IPV6_NEXT_TCP;
    pkt[base + 1] = 0;
    const result = try parseExtHeaders(&pkt, base, IPV6_NEXT_HOPBYHOP);
    try testing.expectEqual(IPV6_NEXT_TCP, result.final_next);
    try testing.expectEqual(@as(u16, 48), result.payload_offset);
}

test "ipv6: ipv6 parseExtHeaders traverses routing then destination options" {
    const testing = std.testing;

    var pkt: [256]u8 = undefined;
    @memset(&pkt, 0);

    var off: u16 = 40;
    pkt[off + 0] = IPV6_NEXT_DSTOPTS;
    pkt[off + 1] = 1;
    off += 16;

    pkt[off + 0] = IPV6_NEXT_UDP;
    pkt[off + 1] = 0;
    off += 8;

    const result = try parseExtHeaders(&pkt, 40, IPV6_NEXT_ROUTING);
    try testing.expectEqual(IPV6_NEXT_UDP, result.final_next);
    try testing.expectEqual(off, result.payload_offset);
}

test "ipv6: ipv6 parseExtHeaders handles fragment header" {
    const testing = std.testing;

    var pkt: [128]u8 = undefined;
    @memset(&pkt, 0);

    const base: u16 = 40;
    pkt[base + 0] = IPV6_NEXT_ICMPV6;
    pkt[base + 1] = 0;
    pkt[base + 2] = 0;
    pkt[base + 3] = 0;
    pkt[base + 4] = 0;
    pkt[base + 5] = 0;
    pkt[base + 6] = 0;
    pkt[base + 7] = 0;

    const result = try parseExtHeaders(&pkt, base, IPV6_NEXT_FRAGMENT);
    try testing.expectEqual(IPV6_NEXT_ICMPV6, result.final_next);
    try testing.expectEqual(@as(u16, 48), result.payload_offset);
    try testing.expectEqual(@as(?u16, base), result.frag_pos);
}

test "ipv6: ipv6 parseExtHeaders rejects too many hops" {
    const testing = std.testing;

    var pkt: [512]u8 = undefined;
    @memset(&pkt, 0);

    var off: u16 = 40;
    var i: u8 = 0;
    while (i < IPV6_MAX_EXT_HOPS + 1) : (i += 1) {
        pkt[off + 0] = IPV6_NEXT_DSTOPTS;
        pkt[off + 1] = 0;
        off += 8;
    }
    pkt[off - 8 + 0] = IPV6_NEXT_TCP;

    try testing.expectError(core.Error.Invalid, parseExtHeaders(&pkt, 40, IPV6_NEXT_DSTOPTS));
}

test "ipv6: ipv6 parseExtHeaders stops at ESP" {
    const testing = std.testing;

    var pkt: [128]u8 = undefined;
    @memset(&pkt, 0);

    const result = try parseExtHeaders(&pkt, 40, IPV6_NEXT_ENCAPSEC);
    try testing.expectEqual(IPV6_NEXT_ENCAPSEC, result.final_next);
    try testing.expectEqual(@as(u16, 40), result.payload_offset);
}

test "ipv6: ipv6 parseExtHeaders no extension headers" {
    const testing = std.testing;

    var pkt: [128]u8 = undefined;
    @memset(&pkt, 0);

    const result = try parseExtHeaders(&pkt, 40, IPV6_NEXT_TCP);
    try testing.expectEqual(IPV6_NEXT_TCP, result.final_next);
    try testing.expectEqual(@as(u16, 40), result.payload_offset);
    try testing.expectEqual(@as(?u16, null), result.frag_pos);
}

/// 构造一个以 IPv6 基本头开头的测试包（src=2001::1, dst=2001::2），返回可直接解析的 Buffer
fn testIpv6Buffer(raw: []u8, payload_len: u16, first_next: u8) mem.Buffer {
    @memset(raw, 0);
    raw[0] = 0x60;
    std.mem.writeInt(u16, raw[4..6], payload_len, .big);
    raw[6] = first_next;
    raw[7] = 64;
    raw[8] = 0x20;
    raw[9] = 0x01;
    raw[23] = 0x01;
    raw[24] = 0x20;
    raw[25] = 0x01;
    raw[39] = 0x02;

    var buf = mem.Buffer.init(raw.ptr);
    buf.data_off = 0;
    buf.data_len = @intCast(raw.len);
    buf.buf_len = @intCast(raw.len);
    return buf;
}

test "ipv6: ipv6 parseWithExtensions skips hop-by-hop to udp" {
    const testing = std.testing;

    var raw: [40 + 8 + 8]u8 = undefined;
    var buf = testIpv6Buffer(&raw, 8 + 8, IPV6_NEXT_HOPBYHOP);
    raw[40] = IPV6_NEXT_UDP; // HBH 的 next
    raw[41] = 0; // hdr_ext_len=0 → 8 字节

    const ip6 = try parseWithExtensions(&buf);
    try testing.expectEqual(IPV6_NEXT_UDP, ip6.final_next);
    try testing.expectEqual(@as(u16, 48), ip6.payload_offset);
    try testing.expectEqual(@as(u16, 8), ip6.payload_len);
    try testing.expectEqual(@as(?Ipv6FragHdr, null), ip6.frag);
}

test "ipv6: ipv6 parseWithExtensions skips dest-opts then auth header" {
    const testing = std.testing;

    const auth_len: u16 = 12; // (hdr_ext_len=1 + 2) * 4
    var raw: [40 + 8 + 12 + 20]u8 = undefined;
    var buf = testIpv6Buffer(&raw, 8 + auth_len + 20, IPV6_NEXT_DSTOPTS);
    raw[40] = IPV6_NEXT_AUTH;
    raw[41] = 0; // Dest-Opts 8 字节
    raw[48] = IPV6_NEXT_TCP;
    raw[49] = 1; // AH = (1 + 2) * 4 = 12 字节

    const ip6 = try parseWithExtensions(&buf);
    try testing.expectEqual(IPV6_NEXT_TCP, ip6.final_next);
    try testing.expectEqual(@as(u16, 60), ip6.payload_offset);
    try testing.expectEqual(@as(u16, 20), ip6.payload_len);
}

test "ipv6: ipv6 parseWithExtensions rejects extension header beyond buffer" {
    const testing = std.testing;

    var raw: [40 + 8 + 8]u8 = undefined;
    var buf = testIpv6Buffer(&raw, 8, IPV6_NEXT_HOPBYHOP);
    raw[40] = IPV6_NEXT_UDP;
    raw[41] = 255; // hdr_ext_len=255 → 2048 字节，远超缓冲

    try testing.expectError(core.Error.Invalid, parseWithExtensions(&buf));
}

test "ipv6: ipv6 parseWithExtensions rejects extension chain longer than payload_len" {
    const testing = std.testing;

    var raw: [40 + 8 + 8]u8 = undefined;
    var buf = testIpv6Buffer(&raw, 8, IPV6_NEXT_HOPBYHOP); // payload_len 只声明 8 字节
    raw[40] = IPV6_NEXT_HOPBYHOP; // 第二层仍是扩展头 → 总计 16 字节
    raw[41] = 0;
    raw[48] = IPV6_NEXT_UDP;
    raw[49] = 0;

    try testing.expectError(core.Error.Invalid, parseWithExtensions(&buf));
}

test "ipv6: ipv6 parseWithExtensions exposes fragment header and excludes it from payload" {
    const testing = std.testing;

    var raw: [40 + 8 + 16]u8 = undefined;
    var buf = testIpv6Buffer(&raw, 8 + 16, IPV6_NEXT_FRAGMENT);
    raw[40] = IPV6_NEXT_UDP;
    raw[41] = 0;
    // offset/M：raw = (2 << 3) | 1 → offset=2 单位(16B)、M=1
    std.mem.writeInt(u16, raw[42..44], (2 << 3) | 1, .big);
    std.mem.writeInt(u32, raw[44..48], 0xAABBCCDD, .big);

    const ip6 = try parseWithExtensions(&buf);
    try testing.expectEqual(IPV6_NEXT_UDP, ip6.final_next);
    try testing.expectEqual(@as(u16, 48), ip6.payload_offset);
    try testing.expectEqual(@as(u16, 16), ip6.payload_len);
    const frag = ip6.frag orelse return error.TestUnexpectedResult;
    try testing.expectEqual(@as(u16, 2), frag.frag_offset);
    try testing.expect(frag.more);
    try testing.expectEqual(@as(u32, 0xAABBCCDD), frag.id);
}
