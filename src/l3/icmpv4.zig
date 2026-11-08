/// ICMPv4 协议模块
/// ICMPv4 protocol module
///
/// 功能说明：
/// - 解析和构建 ICMPv4 消息
/// - 支持 Echo Request/Reply（Ping）
/// - 支持 Destination Unreachable（如 UDP 端口不可达）
/// - 支持 ICMPv4 校验和计算
///
/// ICMPv4 消息类型:
/// - 0: Echo Reply（Ping 响应）
/// - 3: Destination Unreachable（目的不可达）
/// - 8: Echo Request（Ping 请求）
/// - 11: Time Exceeded（超时）
const std = @import("std");
const core = @import("../core/types.zig");
const mem = @import("../mem/buffer.zig");

/// ICMPv4 Echo Reply 类型
pub const ICMPV4_ECHO_REPLY: u8 = 0;
/// ICMPv4 Destination Unreachable 类型 (RFC 792)
pub const ICMPV4_DEST_UNREACH: u8 = 3;
/// ICMPv4 Echo Request 类型
pub const ICMPV4_ECHO_REQUEST: u8 = 8;
/// ICMPv4 Time Exceeded 类型 (RFC 792)
pub const ICMPV4_TIME_EXCEEDED: u8 = 11;

/// Destination Unreachable 代码：目的端口不可达 (RFC 792)
pub const ICMPV4_CODE_PORT_UNREACH: u8 = 3;
/// Destination Unreachable 代码：需要分片但 DF 置位 (RFC 1191)
pub const ICMPV4_CODE_FRAG_NEEDED: u8 = 4;
/// Time Exceeded 代码：TTL 耗尽 (RFC 792)
pub const ICMPV4_CODE_TTL_EXCEEDED: u8 = 0;

/// 差错报文回填原始包的字节上限（不含 IP 与 ICMP 头）
/// RFC 1812 §4.3.2.3：ICMP 报文总长不应超过 576 字节，即 20(IP) + 8(ICMP) + 548
pub const ICMPV4_MAX_INVOKING: u16 = 548;

/// ICMPv4 头结构（4 字节）
pub const Icmpv4Hdr = packed struct {
    /// 消息类型
    msg_type: u8,
    /// 代码
    code: u8,
    /// 校验和
    checksum: u16,
};

/// Echo 消息结构（含标识符和序列号）
pub const EchoMsg = struct {
    /// ICMPv4 头
    hdr: Icmpv4Hdr,
    /// 标识符
    identifier: u16,
    /// 序列号
    sequence: u16,
};

/// Destination Unreachable / Time Exceeded 消息结构 (RFC 792)
/// 两者格式相同：4 字节 ICMP 头 + 4 字节未使用字段 + 原始 IP 包
pub const DestUnreachMsg = struct {
    /// ICMPv4 头
    hdr: Icmpv4Hdr,
    /// 未使用字段（IPv4 中恒为 0）
    unused: u32,
};

/// 解析 ICMPv4 Echo 消息
/// 参数 buf: 缓冲区指针
/// 返回: 解析后的 Echo 消息
pub fn parseEcho(buf: *mem.Buffer) core.Error!EchoMsg {
    const data = mem.slice(buf);
    if (data.len < 8) return core.Error.Invalid;

    const hdr = Icmpv4Hdr{
        .msg_type = data[0],
        .code = data[1],
        .checksum = std.mem.readInt(u16, data[2..4], .big),
    };

    const identifier = std.mem.readInt(u16, data[4..6], .big);
    const sequence = std.mem.readInt(u16, data[6..8], .big);

    return EchoMsg{
        .hdr = hdr,
        .identifier = identifier,
        .sequence = sequence,
    };
}

/// 解析 Destination Unreachable 消息
/// 参数 buf: 缓冲区指针（以 ICMP 头开始）
pub fn parseDestUnreach(buf: *mem.Buffer) core.Error!DestUnreachMsg {
    const data = mem.sliceConst(buf);
    if (data.len < 8) return core.Error.Invalid;

    return DestUnreachMsg{
        .hdr = Icmpv4Hdr{
            .msg_type = data[0],
            .code = data[1],
            .checksum = std.mem.readInt(u16, data[2..4], .big),
        },
        .unused = std.mem.readInt(u32, data[4..8], .big),
    };
}

/// 构建 Destination Unreachable 消息（自动计算校验和）
/// 参数 code: 代码（如 ICMPV4_CODE_PORT_UNREACH）
/// 参数 invoking_pkt: 触发差错的原始 IP 包（以 IP 头开始），最多回填 ICMPV4_MAX_INVOKING 字节
/// 参数 buf: 缓冲区指针，内容被替换为「ICMP 头 + 未使用字段 + 原始包」
/// 说明：ICMPv4 校验和只覆盖 ICMP 报文本体，不需要 IP 伪首部（RFC 792）
pub fn buildDestUnreach(code: u8, invoking_pkt: []const u8, buf: *mem.Buffer) core.Error!void {
    const copy_len = @min(invoking_pkt.len, @as(usize, ICMPV4_MAX_INVOKING));
    try mem.copyFrom(buf, invoking_pkt[0..copy_len]);

    const hdr_space = try mem.prepend(buf, 8);
    hdr_space[0] = ICMPV4_DEST_UNREACH;
    hdr_space[1] = code;
    std.mem.writeInt(u16, hdr_space[2..4], 0, .big);
    std.mem.writeInt(u32, hdr_space[4..8], 0, .big);

    std.mem.writeInt(u16, hdr_space[2..4], ~checksum(mem.sliceConst(buf)), .big);
}

/// 计算 ICMPv4 校验和（16 位反码和，只覆盖 ICMP 报文本体）
/// 返回的是未取反的折叠和：合法报文（含已写入的校验和字段）重算结果为 0xFFFF。
/// 写入校验和字段时应取反，与 `icmpv6.checksumIpv6` 的约定一致。
pub fn checksum(payload: []const u8) u16 {
    var sum: u32 = 0;
    var i: usize = 0;
    while (i + 1 < payload.len) : (i += 2) {
        sum += @as(u32, payload[i]) << 8 | @as(u32, payload[i + 1]);
    }
    if (payload.len % 2 == 1) {
        sum += @as(u32, payload[payload.len - 1]) << 8;
    }
    sum = (sum >> 16) + (sum & 0xFFFF);
    sum += (sum >> 16);
    return @truncate(sum);
}

/// 写入 ICMPv4 Echo 消息（自动计算校验和）
/// 参数 buf: 缓冲区指针
/// 参数 msg: Echo 消息结构
/// 参数 payload: 负载数据
pub fn writeEcho(buf: *mem.Buffer, msg: EchoMsg, payload: []const u8) core.Error!void {
    const len = 8 + payload.len;
    const out = try mem.prepend(buf, @intCast(len));

    out[0] = msg.hdr.msg_type;
    out[1] = msg.hdr.code;
    out[2] = 0; // checksum initially 0
    out[3] = 0;
    std.mem.writeInt(u16, out[4..6], msg.identifier, .big);
    std.mem.writeInt(u16, out[6..8], msg.sequence, .big);

    @memcpy(out[8..], payload);

    std.mem.writeInt(u16, out[2..4], ~checksum(out[0..len]), .big);
}

test "icmpv4: icmpv4 dest unreachable build and parse" {
    const testing = std.testing;

    var data: [1024]u8 = undefined;
    var buf = mem.Buffer{
        .buf_addr = &data,
        .data_off = data.len,
        .data_len = 0,
        .buf_len = data.len,
        .owner_core = 0,
        .refcnt = 1,
        .ol_flags = 0,
        .next = null,
        .l2_len = 0,
        .l3_len = 0,
        .l4_len = 0,
        .seq = 0,
    };

    // 触发差错的原始包：20 字节 IPv4 头 + 8 字节 UDP 头
    var invoking: [28]u8 = [_]u8{0} ** 28;
    invoking[0] = 0x45;
    invoking[8] = 64;
    invoking[9] = 17;
    invoking[12] = 0xC0;
    invoking[13] = 0xA8;
    invoking[14] = 0x01;
    invoking[15] = 0x01;
    invoking[20] = 0x13;
    invoking[21] = 0x88;
    invoking[22] = 0xAB;
    invoking[23] = 0xCD;

    try buildDestUnreach(ICMPV4_CODE_PORT_UNREACH, invoking[0..], &buf);

    // 8(ICMP) + 28(原始包)
    try testing.expectEqual(@as(u16, 36), buf.data_len);
    // 校验和自校验：整段和为 0xFFFF
    try testing.expectEqual(@as(u16, 0xFFFF), checksum(mem.sliceConst(&buf)));

    const msg = try parseDestUnreach(&buf);
    try testing.expectEqual(ICMPV4_DEST_UNREACH, msg.hdr.msg_type);
    try testing.expectEqual(ICMPV4_CODE_PORT_UNREACH, msg.hdr.code);
    try testing.expectEqual(@as(u32, 0), msg.unused);
    // 回填内容就是原始包（含 IP 头与 UDP 头）
    try testing.expectEqualSlices(u8, invoking[0..], mem.sliceConst(&buf)[8..]);
}

test "icmpv4: icmpv4 dest unreachable caps invoking copy" {
    const testing = std.testing;

    var data: [2048]u8 = undefined;
    var buf = mem.Buffer{
        .buf_addr = &data,
        .data_off = data.len,
        .data_len = 0,
        .buf_len = data.len,
        .owner_core = 0,
        .refcnt = 1,
        .ol_flags = 0,
        .next = null,
        .l2_len = 0,
        .l3_len = 0,
        .l4_len = 0,
        .seq = 0,
    };

    const invoking = [_]u8{0xAA} ** 1000;
    try buildDestUnreach(ICMPV4_CODE_PORT_UNREACH, invoking[0..], &buf);

    // 回填被截断到 ICMPV4_MAX_INVOKING，保证总长 20 + 8 + 548 = 576
    try testing.expectEqual(@as(u16, 8 + ICMPV4_MAX_INVOKING), buf.data_len);
    try testing.expectEqual(@as(u16, 0xFFFF), checksum(mem.sliceConst(&buf)));
}
