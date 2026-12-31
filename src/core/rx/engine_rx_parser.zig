//! Engine 硬件加速与通用 TCP 解析器。
/// 引擎硬件加速与通用 TCP 解析器
const std = @import("std");
const builtin = @import("builtin");
const types = @import("../types.zig");
const tcp_mod = @import("../../l4/tcp/tcp.zig");
const tcp_impl = @import("../tcp/engine_tcp.zig");

pub const FastParser = struct {
    pub const TcpParseResult = struct {
        meta: tcp_impl.TcpParsedMeta,
        src_ip: u32,
        dst_ip: u32,
        peer_mac: types.MacAddr,
    };

    pub const ParsedTcpOptions = struct {
        sack_permitted: bool = false,
        sack_blocks: [4]tcp_mod.SackBlock = [_]tcp_mod.SackBlock{.{ .left = 0, .right = 0 }} ** 4,
        sack_blocks_len: u8 = 0,
        tsval: ?u32 = null,
        tsecr: ?u32 = null,
        /// MSS（Kind=2）：握手包携带，决定本端发送分段上限
        mss: ?u16 = null,
        /// Window Scale（Kind=3）：只在 SYN/SYN-ACK 中生效
        wscale: ?u8 = null,
    };

    inline fn readU32(data: [*]const u8, offset: usize) u32 {
        return (@as(u32, data[offset]) << 24) |
            (@as(u32, data[offset + 1]) << 16) |
            (@as(u32, data[offset + 2]) << 8) |
            @as(u32, data[offset + 3]);
    }

    pub inline fn parseTcpOptions(data: [*]const u8, tcp_off: usize, tcp_hlen: u8) ParsedTcpOptions {
        var parsed = ParsedTcpOptions{};
        if (tcp_hlen <= tcp_mod.TCP_HDR_MIN_SIZE) return parsed;

        var i = tcp_off + tcp_mod.TCP_HDR_MIN_SIZE;
        const end = tcp_off + @as(usize, tcp_hlen);
        while (i < end) {
            const kind = data[i];
            if (kind == tcp_mod.OPT_EOL) break;
            if (kind == tcp_mod.OPT_NOP) {
                i += 1;
                continue;
            }
            if (i + 1 >= end) break;
            const len = data[i + 1];
            if (len < 2 or i + @as(usize, len) > end) break;

            switch (kind) {
                tcp_mod.OPT_MSS => {
                    if (len == 4) parsed.mss = std.mem.readInt(u16, data[i + 2 ..][0..2], .big);
                },
                tcp_mod.OPT_WSCALE => {
                    if (len == 3) parsed.wscale = @min(data[i + 2], 14);
                },
                tcp_mod.OPT_SACK_PERM => {
                    if (len == 2) parsed.sack_permitted = true;
                },
                tcp_mod.OPT_SACK => {
                    const block_count = @min(@as(usize, 4), (@as(usize, len) - 2) / 8);
                    parsed.sack_blocks_len = @intCast(block_count);
                    for (0..block_count) |block_idx| {
                        const offset = i + 2 + block_idx * 8;
                        parsed.sack_blocks[block_idx] = .{
                            .left = readU32(data, offset),
                            .right = readU32(data, offset + 4),
                        };
                    }
                },
                tcp_mod.OPT_TIMESTAMP => {
                    if (len == 10) {
                        parsed.tsval = readU32(data, i + 2);
                        parsed.tsecr = readU32(data, i + 6);
                    }
                },
                else => {},
            }
            i += len;
        }
        return parsed;
    }

    pub inline fn parseTcpIpv4Generic(data: [*]const u8, data_len: usize, seed: [16]u8) ?TcpParseResult {
        if (data_len < 54) return null;
        const eth_type = std.mem.readInt(u16, data[12..14], .big);
        if (eth_type != 0x0800) return null;
        const ip_ver_ihl = data[14];
        const ip_proto = data[23];
        if (ip_ver_ihl != 0x45 or ip_proto != 6) return null;

        const ip_total_len = std.mem.readInt(u16, data[16..18], .big);
        const tcp_off = 14 + 20;
        const tcp_flags_raw = std.mem.readInt(u16, data[tcp_off + 12 .. tcp_off + 14], .big);
        const tcp_hlen = @as(u8, @intCast((tcp_flags_raw >> 12) & 0xF)) * 4;
        const tcp_flags = @as(u8, @intCast(tcp_flags_raw & 0xFF));
        if (tcp_hlen < 20 or tcp_hlen > 60) return null;
        const ip_hlen = @as(usize, ip_ver_ihl & 0x0F) * 4;
        if (ip_hlen != 20 or 14 + ip_hlen + tcp_hlen > data_len) return null;
        const header_total = ip_hlen + @as(usize, tcp_hlen);
        if (ip_total_len < header_total or @as(usize, 14) + @as(usize, ip_total_len) > data_len) return null;

        const src_ip = std.mem.readInt(u32, data[26..30], .big);
        const dst_ip = std.mem.readInt(u32, data[30..34], .big);
        var peer_mac: types.MacAddr = undefined;
        @memcpy(&peer_mac, data[6..12]);

        _ = seed;
        const options = if (tcp_hlen > 20) parseTcpOptions(data, tcp_off, tcp_hlen) else ParsedTcpOptions{};
        return .{
            .src_ip = src_ip,
            .dst_ip = dst_ip,
            .peer_mac = peer_mac,
            .meta = .{
                .src_port = std.mem.readInt(u16, data[tcp_off .. tcp_off + 2], .big),
                .dst_port = std.mem.readInt(u16, data[tcp_off + 2 .. tcp_off + 4], .big),
                .seq_num = std.mem.readInt(u32, data[tcp_off + 4 .. tcp_off + 8], .big),
                .ack_num = std.mem.readInt(u32, data[tcp_off + 8 .. tcp_off + 12], .big),
                .window = std.mem.readInt(u16, data[tcp_off + 14 .. tcp_off + 16], .big),
                .flags = tcp_flags,
                .hlen = tcp_hlen,
                .payload_len = ip_total_len - @as(u16, @intCast(header_total)),
                .flow_hash = 0,
                .sack_permitted = options.sack_permitted,
                .sack_blocks = options.sack_blocks,
                .sack_blocks_len = options.sack_blocks_len,
                .tsval = options.tsval,
                .tsecr = options.tsecr,
                .mss = options.mss,
                .wscale = options.wscale,
            },
        };
    }

    /// 使用 AVX-512 指令集的一键式报文解析
    pub inline fn parseTcpIpv4AVX512(data: [*]const u8, data_len: usize, seed: [16]u8) ?TcpParseResult {
        if (!builtin.cpu.arch.isX86() or !std.Target.x86.featureSetHas(builtin.cpu.features, .avx512f)) return null;
        if (data_len < 64) return null;

        const header = @as(@Vector(64, u8), data[0..64].*);

        const eth_v = @shuffle(u8, header, undefined, @Vector(2, i32){ 12, 13 });
        const eth_type = @as(u16, @bitCast(eth_v));
        if (eth_type != 0x0008) return null;

        if (header[14] != 0x45) return null;
        if (header[23] != 0x06) return null;

        const tcp_off_v = @shuffle(u8, header, undefined, @Vector(2, i32){ 46, 47 });
        const tcp_off_raw = @as(u16, @bitCast(tcp_off_v));
        const tcp_hlen = @as(u8, @intCast((@byteSwap(tcp_off_raw) >> 12) & 0xF)) * 4;
        if (tcp_hlen < 20 or tcp_hlen > 60) return null;
        if (14 + 20 + tcp_hlen > 64) return null;

        const tcp_flags = @as(u8, @intCast(@byteSwap(tcp_off_raw) & 0xFF));
        if ((tcp_flags & (tcp_mod.TCP_FLAG_SYN | tcp_mod.TCP_FLAG_FIN | tcp_mod.TCP_FLAG_RST)) != 0) return null;

        const src_ip = std.mem.readInt(u32, data[26..30], .big);
        const dst_ip = std.mem.readInt(u32, data[30..34], .big);
        const src_port = std.mem.readInt(u16, data[34..36], .big);
        const dst_port = std.mem.readInt(u16, data[36..38], .big);

        const seq_num = std.mem.readInt(u32, data[38..42], .big);
        const ack_num = std.mem.readInt(u32, data[42..46], .big);
        const ip_total_len = std.mem.readInt(u16, data[16..18], .big);
        const header_total = 20 + @as(usize, tcp_hlen);
        if (ip_total_len < header_total or @as(usize, 14) + @as(usize, ip_total_len) > data_len) return null;

        var peer_mac: types.MacAddr = undefined;
        @memcpy(&peer_mac, data[6..12]);

        const options = parseTcpOptions(data, 14 + 20, tcp_hlen);
        return .{
            .src_ip = src_ip,
            .dst_ip = dst_ip,
            .peer_mac = peer_mac,
            .meta = tcp_impl.TcpParsedMeta{
                .src_port = src_port,
                .dst_port = dst_port,
                .seq_num = seq_num,
                .ack_num = ack_num,
                .window = std.mem.readInt(u16, data[48..50], .big),
                .flags = tcp_flags,
                .hlen = tcp_hlen,
                .payload_len = ip_total_len - @as(u16, @intCast(header_total)),
                .flow_hash = @import("../../session/types.zig").hashKeyWithSeed(.{
                    .proto = .tcp,
                    .local_ip = dst_ip,
                    .local_port = dst_port,
                    .remote_ip = src_ip,
                    .remote_port = src_port,
                }, seed),
                .sack_permitted = options.sack_permitted,
                .sack_blocks = options.sack_blocks,
                .sack_blocks_len = options.sack_blocks_len,
                .tsval = options.tsval,
                .tsecr = options.tsecr,
                .mss = options.mss,
                .wscale = options.wscale,
            },
        };
    }
};

test "engine_rx_parser: generic fast parser rejects oversized IPv4 total_len" {
    const testing = std.testing;

    var frame = [_]u8{0} ** 54;
    std.mem.writeInt(u16, frame[12..14], 0x0800, .big);
    frame[14] = 0x45;
    std.mem.writeInt(u16, frame[16..18], 1000, .big);
    frame[23] = 6;
    frame[46] = 0x50;
    const seed = [_]u8{0} ** 16;
    try testing.expect(FastParser.parseTcpIpv4Generic(&frame, frame.len, seed) == null);
}
