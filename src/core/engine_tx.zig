/// Engine TX 路径实现
/// Engine TX path implementation
///
/// 该模块封装 writeNextTx 的内部帧序列化逻辑。
///
/// 依赖边界：
/// - 只依赖协议模块与 buffer 模块
/// - 不直接引用 Engine 类型
///
/// 职责范围：
/// - 根据 TxFrameMeta 序列化 L4/L3/L2 头
/// - 将帧拷贝到调用方提供的缓冲区前部
///
/// 注意：
/// - 当前 payload 填充为零（占位）
/// - 真实实现需在阶段六补完 payload copy-in
const std = @import("std");
const types = @import("types.zig");
const core = types;
const buffer_mod = @import("../mem/buffer.zig");
const event_mod = @import("event.zig");
const ethernet = @import("../l2/ethernet.zig");
const ipv4_mod = @import("../l3/ipv4.zig");
const ipv6_mod = @import("../l3/ipv6.zig");
const udp_mod = @import("../udp/udp.zig");
const tcp_mod = @import("../tcp/tcp.zig");
const config_mod = @import("config.zig");

pub const TxFrameMeta = event_mod.TxFrameMeta;
pub const EventL3Proto = event_mod.EventL3Proto;
pub const EventL4Proto = event_mod.EventL4Proto;

/// 将 TxFrameMeta 描述的帧序列化写入 `out[0..frame_len]`。
///
/// 参数：
/// - `out`: 调用方提供的输出缓冲区，长度 >= meta.frame_len
/// - `meta`: 帧描述元数据
/// - `cfg`: 接口配置（本端 IP/MAC）
///
/// 返回：写入的字节数（= meta.frame_len）
///
/// 内部细节：
/// - 使用 prepend 风格缓冲区（head 从末尾开始）构建帧
/// - 构建完毕后 copyForwards 到 out[0..]，保证调用方可用 out[0..written]
/// - UDP 校验和已实现（IPv4/IPv6）
pub fn serializeTx(out: []u8, meta: TxFrameMeta, payload_data: []const u8, cfg: config_mod.Config) types.Error!usize {
    if (out.len < meta.frame_len) return types.Error.NoMem;

    var buf = buffer_mod.Buffer{
        .data = out.ptr,
        .head = @intCast(out.len),
        .len = 0,
        .capacity = @intCast(out.len),
        .owner_core = 0,
        .refcnt = 1,
        .flags = .{},
    };
    buffer_mod.clear(&buf);

    if (meta.payload_len > 0) {
        const start = out.len - meta.payload_len;
        if (payload_data.len < meta.payload_len) return types.Error.Invalid;
        @memcpy(out[start..out.len], payload_data[0..meta.payload_len]);
        buf.head = @intCast(start);
        buf.len = meta.payload_len;
    }

    const l4_len: u16 = switch (meta.l4_proto orelse return types.Error.NotSupported) {
        .udp => blk: {
            const udp_len = udp_mod.UDP_HDR_SIZE + meta.payload_len;
            const checksum: u16 = switch (meta.l3_proto) {
                .ipv4 => blk2: {
                    const pseudo_payload = buffer_mod.sliceConst(&buf);
                    break :blk2 udp_mod.checksumIpv4(
                        cfg.iface.ip,
                        meta.dst_ip orelse 0,
                        udp_len,
                        pseudo_payload,
                    );
                },
                .ipv6 => blk2: {
                    const src6 = cfg.ipv6_addr orelse [_]u8{0} ** 16;
                    var dst6: core.Ipv6Addr = [_]u8{0} ** 16;
                    if (meta.dst_ip) |ip4| {
                        dst6[10] = 0xFF;
                        dst6[11] = 0xFF;
                        dst6[12] = @intCast((ip4 >> 24) & 0xFF);
                        dst6[13] = @intCast((ip4 >> 16) & 0xFF);
                        dst6[14] = @intCast((ip4 >> 8) & 0xFF);
                        dst6[15] = @intCast(ip4 & 0xFF);
                    }
                    const pseudo_payload = buffer_mod.sliceConst(&buf);
                    break :blk2 udp_mod.checksumIpv6(src6, dst6, udp_len, pseudo_payload);
                },
                .arp => 0,
            };
            try udp_mod.write(&buf, .{
                .src_port = meta.src_port,
                .dst_port = meta.dst_port,
                .length = udp_len,
                .checksum = checksum,
            });
            break :blk udp_mod.UDP_HDR_SIZE;
        },
        .tcp => blk: {
            try tcp_mod.write(&buf, .{
                .src_port = meta.src_port,
                .dst_port = meta.dst_port,
                .seq_num = 0,
                .ack_num = 0,
                .data_offset_flags = tcp_mod.buildOffsetFlags(5, meta.tcp_flags),
                .window = 65535,
                .checksum = 0,
                .urgent_ptr = 0,
            });
            break :blk tcp_mod.TCP_HDR_MIN_SIZE;
        },
        .icmpv6 => return types.Error.NotSupported,
    };

    // L3 序列化
    const ether_type: u16 = switch (meta.l3_proto) {
        .ipv4 => blk: {
            const proto: u8 = switch (meta.l4_proto.?) {
                .udp => @intFromEnum(types.Proto.udp),
                .tcp => @intFromEnum(types.Proto.tcp),
                .icmpv6 => return types.Error.NotSupported,
            };
            try ipv4_mod.write(&buf, ipv4_mod.buildHeader(
                cfg.iface.ip,
                0,
                proto,
                l4_len + meta.payload_len,
            ));
            break :blk ethernet.ETHER_TYPE_IPV4;
        },
        .ipv6 => blk: {
            const next_header: u8 = switch (meta.l4_proto.?) {
                .udp => ipv6_mod.IPV6_NEXT_UDP,
                .tcp => ipv6_mod.IPV6_NEXT_TCP,
                .icmpv6 => ipv6_mod.IPV6_NEXT_ICMPV6,
            };
            const src6 = cfg.ipv6_addr orelse [_]u8{0} ** 16;
            try ipv6_mod.write(&buf, ipv6_mod.buildHeader(
                src6,
                [_]u8{0} ** 16,
                next_header,
                l4_len + meta.payload_len,
            ));
            break :blk ethernet.ETHER_TYPE_IPV6;
        },
        .arp => return types.Error.NotSupported,
    };

    // L2 序列化
    try ethernet.buildFrame(&buf, [_]u8{0} ** 6, cfg.iface.mac, ether_type);

    // 将帧从 prepend 区移到 out[0..frame_len]
    const frame_data = buffer_mod.sliceConst(&buf);
    std.mem.copyForwards(u8, out[0..frame_data.len], frame_data);

    return buf.len;
}
