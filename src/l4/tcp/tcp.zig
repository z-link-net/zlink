/// TCP传输层模块
/// TCP transport layer module
///
/// 功能说明：
/// - 解析和构建TCP段
/// - 支持IPv4和IPv6
/// - 面向连接的可靠传输
///
/// TCP头格式 (20字节基本头):
/// +------+------+------+------+
/// | Source Port   | Dest Port  |  0-3
/// +------+------+------+------+
/// | Sequence Number           |  4-7
/// +------+------+------+------+
/// | Acknowledgment Number     |  8-11
/// +------+------+------+------+
/// | Data |Reserved|U|A|P|R|S|F|  12-15
/// |Offset|      |R|C|S|S|Y|I|
/// |      |      |G|K|H|T|N|N|
/// +------+------+------+------+
/// | Window        | Checksum   |  16-19
/// +------+------+------+------+
/// | Urgent Pointer            |  20-23
/// +------+------+------+------+
const std = @import("std");
const core = @import("../../core/types.zig");
const mem = @import("../../mem/buffer.zig");
const ipv4 = @import("../../l3/ipv4.zig");
const ipv6 = @import("../../l3/ipv6.zig");
const checksum_mod = @import("../checksum.zig");

/// TCP头最小长度
/// TCP header minimum length
pub const TCP_HDR_MIN_SIZE: u16 = 20;

/// TCP头最大长度
/// TCP header maximum length
pub const TCP_HDR_MAX_SIZE: u16 = 60;

/// TCP标志位
/// TCP flags
pub const TCP_FLAG_FIN: u8 = 0x01;
pub const TCP_FLAG_SYN: u8 = 0x02;
pub const TCP_FLAG_RST: u8 = 0x04;
pub const TCP_FLAG_PSH: u8 = 0x08;
pub const TCP_FLAG_ACK: u8 = 0x10;
pub const TCP_FLAG_URG: u8 = 0x20;
pub const TCP_FLAG_ECE: u8 = 0x40;
pub const TCP_FLAG_CWR: u8 = 0x80;

/// TCP头结构
/// TCP header structure
pub const TcpHdr = packed struct {
    src_port: u16,
    dst_port: u16,
    seq_num: u32,
    ack_num: u32,
    data_offset_flags: u16,
    window: u16,
    checksum: u16,
    urgent_ptr: u16,
};

/// TCP解析结果
/// TCP parse result
pub const SackBlock = struct {
    left: u32,
    right: u32,
};

pub const TcpView = struct {
    hdr: TcpHdr,
    seq_num: u32,
    ack_num: u32,
    data_offset: u8,
    flags: u8,
    window: u16,
    payload_offset: u16,
    payload_len: u16,
    options: []const u8,

    // TCP Options 解析结果
    mss: ?u16 = null,
    wscale: ?u8 = null,
    sack_permitted: bool = false,
    sack_blocks: [4]SackBlock = [_]SackBlock{.{ .left = 0, .right = 0 }} ** 4,
    sack_blocks_len: u8 = 0,
    tsval: ?u32 = null,
    tsecr: ?u32 = null,
};

/// 选项类型常量
pub const OPT_EOL: u8 = 0;
pub const OPT_NOP: u8 = 1;
pub const OPT_MSS: u8 = 2;
pub const OPT_WSCALE: u8 = 3;
pub const OPT_SACK_PERM: u8 = 4;
pub const OPT_SACK: u8 = 5;
pub const OPT_TIMESTAMP: u8 = 8;

/// 判断序列号 a 是否在序列号 b 之前 (考虑到 32 位绕回)
pub inline fn seqLt(a: u32, b: u32) bool {
    return (a -% b) & 0x8000_0000 != 0;
}

pub inline fn seqLe(a: u32, b: u32) bool {
    return a == b or seqLt(a, b);
}

pub inline fn seqGt(a: u32, b: u32) bool {
    return seqLt(b, a);
}

pub inline fn seqGe(a: u32, b: u32) bool {
    return a == b or seqGt(a, b);
}

/// 解析TCP选项
fn parseOptions(view: *TcpView) void {
    const opts = view.options;
    var i: usize = 0;
    while (i < opts.len) {
        const kind = opts[i];
        if (kind == OPT_EOL) break;
        if (kind == OPT_NOP) {
            i += 1;
            continue;
        }

        if (i + 1 >= opts.len) break;
        const len = opts[i + 1];
        if (len < 2 or i + len > opts.len) break;

        switch (kind) {
            OPT_MSS => {
                if (len == 4) view.mss = (@as(u16, opts[i + 2]) << 8) | @as(u16, opts[i + 3]);
            },
            OPT_WSCALE => {
                if (len == 3) {
                    const raw = opts[i + 2];
                    view.wscale = if (raw > 14) 14 else raw;
                }
            },
            OPT_SACK_PERM => {
                if (len == 2) view.sack_permitted = true;
            },
            OPT_SACK => {
                const num_blocks = (len - 2) / 8;
                const parse_blocks = @min(num_blocks, 4);
                var b: u8 = 0;
                while (b < parse_blocks) : (b += 1) {
                    const offset = i + 2 + (b * 8);
                    view.sack_blocks[b].left = (@as(u32, opts[offset]) << 24) | (@as(u32, opts[offset + 1]) << 16) | (@as(u32, opts[offset + 2]) << 8) | @as(u32, opts[offset + 3]);
                    view.sack_blocks[b].right = (@as(u32, opts[offset + 4]) << 24) | (@as(u32, opts[offset + 5]) << 16) | (@as(u32, opts[offset + 6]) << 8) | @as(u32, opts[offset + 7]);
                }
                view.sack_blocks_len = parse_blocks;
            },
            OPT_TIMESTAMP => {
                if (len == 10) {
                    view.tsval = (@as(u32, opts[i + 2]) << 24) | (@as(u32, opts[i + 3]) << 16) | (@as(u32, opts[i + 4]) << 8) | @as(u32, opts[i + 5]);
                    view.tsecr = (@as(u32, opts[i + 6]) << 24) | (@as(u32, opts[i + 7]) << 16) | (@as(u32, opts[i + 8]) << 8) | @as(u32, opts[i + 9]);
                }
            },
            else => {}, // ignore
        }
        i += len;
    }
}

/// 构造 RFC 2018 SACK 选项（至多 4 个块）
/// Build RFC 2018 SACK option
pub fn buildSackOption(blocks: []const SackBlock, out: []u8) usize {
    if (blocks.len == 0) return 0;
    const num_blocks: usize = @min(blocks.len, 4);
    const opt_len = 2 + num_blocks * 8;
    if (out.len < opt_len) return 0;
    out[0] = OPT_SACK;
    out[1] = @intCast(opt_len);
    for (blocks[0..num_blocks], 0..) |block, idx| {
        const off = 2 + idx * 8;
        std.mem.writeInt(u32, out[off..][0..4], block.left, .big);
        std.mem.writeInt(u32, out[off + 4 ..][0..4], block.right, .big);
    }
    return opt_len;
}

/// 构造 4 字节对齐的 RFC 2018 SACK 选项（前置 2 个 NOP 保证 4 字节边界）
/// 1 块 = 12B (2 NOP + 10B SACK), 2 块 = 20B (2 NOP + 18B SACK), 3 块 = 28B, 4 块 = 36B
pub fn buildSackOptionAligned(blocks: []const SackBlock, out: []u8) usize {
    if (blocks.len == 0) return 0;
    const num_blocks: usize = @min(blocks.len, 4);
    const opt_len = 2 + 2 + num_blocks * 8; // 2 NOPs + Kind + Len + 8*N
    if (out.len < opt_len) return 0;
    out[0] = OPT_NOP;
    out[1] = OPT_NOP;
    out[2] = OPT_SACK;
    out[3] = @intCast(2 + num_blocks * 8);
    for (blocks[0..num_blocks], 0..) |block, idx| {
        const off = 4 + idx * 8;
        std.mem.writeInt(u32, out[off..][0..4], block.left, .big);
        std.mem.writeInt(u32, out[off + 4 ..][0..4], block.right, .big);
    }
    return opt_len;
}

/// 获取数据偏移(字节)，输入字段为网络字节序
/// Get data offset in bytes from a wire-order data_offset_flags value
pub fn dataOffsetBytesWire(data_offset_flags_wire: u16) u8 {
    const offset_words = @as(u8, @truncate(std.mem.bigToNative(u16, data_offset_flags_wire) >> 12)) & 0x0F;
    return offset_words * 4;
}

/// 获取数据偏移(字节)，输入字段为本地字节序
/// Get data offset in bytes from a native-order data_offset_flags value
pub fn dataOffsetBytesNative(data_offset_flags_native: u16) u8 {
    const offset_words = @as(u8, @truncate(data_offset_flags_native >> 12)) & 0x0F;
    return offset_words * 4;
}

/// 获取标志位（网络字节序输入）
/// Get flags from wire-order data_offset_flags
pub fn flagsFromWire(data_offset_flags_wire: u16) u8 {
    return @as(u8, @truncate(std.mem.bigToNative(u16, data_offset_flags_wire))) & 0xFF;
}

/// 获取标志位（字段为网络字节序）
/// Get flags (hdr.data_offset_flags in network byte order)
pub fn flags(hdr: *const TcpHdr) u8 {
    return flagsFromWire(hdr.data_offset_flags);
}

/// 解析TCP头
/// Parse TCP header from buffer
///
/// 逐字节读取，避免 @alignCast 对未对齐输入的 panic
/// TcpView 中不包含 hdr 字段（没有安全引用）；所有信息通过 TcpView 的显式字段访问
pub fn parse(buf: *mem.Buffer) core.Error!TcpView {
    if (buf.data_len < TCP_HDR_MIN_SIZE) return core.Error.Invalid;

    const data = mem.slice(buf);
    if (data.len < TCP_HDR_MIN_SIZE) return core.Error.Invalid;

    const src_port = std.mem.readInt(u16, data[0..2], .big);
    const dst_port = std.mem.readInt(u16, data[2..4], .big);
    const seq_num = std.mem.readInt(u32, data[4..8], .big);
    const ack_num = std.mem.readInt(u32, data[8..12], .big);
    const data_offset_flags_wire = std.mem.readInt(u16, data[12..14], .big);
    const window = std.mem.readInt(u16, data[14..16], .big);
    const checksum = std.mem.readInt(u16, data[16..18], .big);
    const urgent_ptr = std.mem.readInt(u16, data[18..20], .big);

    const offset_bytes = dataOffsetBytesNative(data_offset_flags_wire);
    if (offset_bytes < TCP_HDR_MIN_SIZE or offset_bytes > TCP_HDR_MAX_SIZE) return core.Error.Invalid;
    if (buf.data_len < offset_bytes) return core.Error.Invalid;

    const tcp_flags = @as(u8, @truncate(data_offset_flags_wire)) & 0xFF;
    const payload_len: u16 = if (buf.data_len > offset_bytes) buf.data_len - offset_bytes else 0;

    // hdr 存储本地字节序字段（parse 后突出的字段均为本地字节序）
    const hdr = TcpHdr{
        .src_port = src_port,
        .dst_port = dst_port,
        .seq_num = seq_num,
        .ack_num = ack_num,
        .data_offset_flags = data_offset_flags_wire,
        .window = window,
        .checksum = checksum,
        .urgent_ptr = urgent_ptr,
    };

    var view = TcpView{
        .hdr = hdr,
        .seq_num = seq_num,
        .ack_num = ack_num,
        .data_offset = offset_bytes,
        .flags = tcp_flags,
        .window = window,
        .payload_offset = offset_bytes,
        .payload_len = payload_len,
        .options = if (offset_bytes > TCP_HDR_MIN_SIZE) data[TCP_HDR_MIN_SIZE..offset_bytes] else &[_]u8{},
    };

    if (view.options.len > 0) {
        parseOptions(&view);
    }

    return view;
}

/// 写入TCP头
/// Write TCP header to buffer
///
/// 参数 hdr: 所有多字节字段均为本地字节序。
/// 逐字段写入以避免 packed 结构体对齐问题。
pub fn write(buf: *mem.Buffer, hdr: TcpHdr) core.Error!void {
    // 输入字段为本地字节序——不进行 bigToNative 转换
    const offset_bytes = dataOffsetBytesNative(hdr.data_offset_flags);
    const hdr_space = try mem.prepend(buf, offset_bytes);

    std.mem.writeInt(u16, hdr_space[0..2], hdr.src_port, .big);
    std.mem.writeInt(u16, hdr_space[2..4], hdr.dst_port, .big);
    std.mem.writeInt(u32, hdr_space[4..8], hdr.seq_num, .big);
    std.mem.writeInt(u32, hdr_space[8..12], hdr.ack_num, .big);
    std.mem.writeInt(u16, hdr_space[12..14], hdr.data_offset_flags, .big);
    std.mem.writeInt(u16, hdr_space[14..16], hdr.window, .big);
    std.mem.writeInt(u16, hdr_space[16..18], hdr.checksum, .big);
    std.mem.writeInt(u16, hdr_space[18..20], hdr.urgent_ptr, .big);
    // options 区域(bytes 20..offset_bytes) 由 prepend 零初始化
}

/// 写入带选项的 TCP 头
/// Write TCP header with options to buffer
pub fn writeWithOptions(buf: *mem.Buffer, hdr: TcpHdr, options: []const u8) core.Error!void {
    const offset_bytes = dataOffsetBytesNative(hdr.data_offset_flags);
    if (offset_bytes < TCP_HDR_MIN_SIZE or 20 + options.len > offset_bytes) return core.Error.Invalid;
    const hdr_space = try mem.prepend(buf, offset_bytes);

    std.mem.writeInt(u16, hdr_space[0..2], hdr.src_port, .big);
    std.mem.writeInt(u16, hdr_space[2..4], hdr.dst_port, .big);
    std.mem.writeInt(u32, hdr_space[4..8], hdr.seq_num, .big);
    std.mem.writeInt(u32, hdr_space[8..12], hdr.ack_num, .big);
    std.mem.writeInt(u16, hdr_space[12..14], hdr.data_offset_flags, .big);
    std.mem.writeInt(u16, hdr_space[14..16], hdr.window, .big);
    std.mem.writeInt(u16, hdr_space[16..18], hdr.checksum, .big);
    std.mem.writeInt(u16, hdr_space[18..20], hdr.urgent_ptr, .big);
    if (options.len > 0) {
        @memcpy(hdr_space[20 .. 20 + options.len], options);
    }
    if (20 + options.len < offset_bytes) {
        @memset(hdr_space[20 + options.len .. offset_bytes], 0);
    }
}

/// 构建TCP头数据偏移和标志字段
/// Build TCP header data offset and flags field
pub fn buildOffsetFlags(data_offset_words: u8, tcp_flags: u8) u16 {
    return (@as(u16, data_offset_words & 0x0F) << 12) | @as(u16, tcp_flags);
}

/// 折叠校验和
/// Fold checksum to 16 bits
fn foldChecksum(sum: u32) u16 {
    return checksum_mod.fold(sum);
}

/// 计算IPv4伪首部校验和
/// Calculate IPv4 pseudo header checksum
pub fn checksumIpv4(src_ip: core.Ipv4Addr, dst_ip: core.Ipv4Addr, length: u16, payload: []const u8) u16 {
    return checksum_mod.checksumIpv4(@intFromEnum(core.Proto.tcp), src_ip, dst_ip, length, payload);
}

/// 计算IPv6伪首部校验和
/// Calculate IPv6 pseudo header checksum
pub fn checksumIpv6(src_ip: core.Ipv6Addr, dst_ip: core.Ipv6Addr, length: u16, payload: []const u8) u16 {
    return checksum_mod.checksumIpv6(ipv6.IPV6_NEXT_TCP, src_ip, dst_ip, length, payload);
}

/// 验证 TCP 校验和 (IPv4)
pub fn verifyChecksumIpv4(buf: *mem.Buffer, src_ip: core.Ipv4Addr, dst_ip: core.Ipv4Addr) bool {
    // 如果硬件已校验成功，直接返回 true
    if ((buf.ol_flags & mem.OL_RX_CSUM_OK) != 0) return true;

    _ = parse(buf) catch return false;
    const payload = mem.slice(buf);
    const computed = checksumIpv4(src_ip, dst_ip, @intCast(payload.len), payload);
    return computed == 0xFFFF;
}

test "tcp: tcp parse and write" {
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

    const offset_flags = buildOffsetFlags(5, TCP_FLAG_ACK);
    const hdr = TcpHdr{
        .src_port = 12345,
        .dst_port = 80,
        .seq_num = 1000,
        .ack_num = 2000,
        .data_offset_flags = offset_flags,
        .window = 65535,
        .checksum = 0,
        .urgent_ptr = 0,
    };
    try write(&buf, hdr);

    try testing.expectEqual(TCP_HDR_MIN_SIZE + test_payload.len, buf.data_len);

    const view = try parse(&buf);
    try testing.expectEqual(@as(u16, 12345), view.hdr.src_port);
    try testing.expectEqual(@as(u16, 80), view.hdr.dst_port);
    try testing.expectEqual(@as(u32, 1000), view.seq_num);
    try testing.expectEqual(@as(u32, 2000), view.ack_num);
    try testing.expectEqual(TCP_FLAG_ACK, view.flags);
}

test "tcp: SACK option build and parse round-trip" {
    const testing = std.testing;

    const blocks = [_]SackBlock{
        .{ .left = 1000, .right = 2000 },
        .{ .left = 3000, .right = 4000 },
    };

    var opt_buf: [32]u8 = undefined;
    const len = buildSackOptionAligned(&blocks, &opt_buf);
    try testing.expectEqual(@as(usize, 20), len); // 2 NOP + 2 (kind+len) + 16 (2 blocks) = 20
    try testing.expectEqual(@as(u8, OPT_NOP), opt_buf[0]);
    try testing.expectEqual(@as(u8, OPT_NOP), opt_buf[1]);
    try testing.expectEqual(@as(u8, OPT_SACK), opt_buf[2]);
    try testing.expectEqual(@as(u8, 18), opt_buf[3]); // SACK opt len = 2 + 16 = 18

    // 测试 writeWithOptions 与 parse
    var data: [128]u8 = undefined;
    var buf = mem.Buffer{
        .buf_addr = &data,
        .data_off = 64,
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

    const offset_flags = buildOffsetFlags(10, TCP_FLAG_ACK);
    const hdr = TcpHdr{
        .src_port = 80,
        .dst_port = 12345,
        .seq_num = 5000,
        .ack_num = 1000,
        .data_offset_flags = offset_flags,
        .window = 65535,
        .checksum = 0,
        .urgent_ptr = 0,
    };
    try writeWithOptions(&buf, hdr, opt_buf[0..len]);

    const view = try parse(&buf);
    try testing.expectEqual(@as(u8, 2), view.sack_blocks_len);
    try testing.expectEqual(@as(u32, 1000), view.sack_blocks[0].left);
    try testing.expectEqual(@as(u32, 2000), view.sack_blocks[0].right);
    try testing.expectEqual(@as(u32, 3000), view.sack_blocks[1].left);
    try testing.expectEqual(@as(u32, 4000), view.sack_blocks[1].right);
}
