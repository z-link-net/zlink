/// TCP SYN Cookie 模块
/// TCP SYN Cookie module
///
/// 功能说明：
/// - 使用 SYN Cookie 机制防御 SYN Flood 攻击
/// - 基于 SipHash 生成和验证 Cookie
/// - 通过时间槽机制限制重放窗口
/// - 无状态的连接建立验证，服务端无需为半连接分配资源
///
/// 算法说明：
/// - 使用 SipHash(1,3) 对四元组(源IP、目的IP、源端口、目的端口)和时间槽进行哈希
/// - 将哈希结果作为初始序列号(ISN)返回
/// - 验证时检查 ACK-1 是否等于 ISN，支持当前和前 N 个时间槽
const std = @import("std");
const builtin = @import("builtin");

/// 简易 SipHash 实现
const SipHash = std.crypto.auth.siphash.SipHash128(1, 3);

/// SYN Cookie 结构
/// 包含密钥、时间槽配置和可接受的时间槽数量
pub const SynCookie = struct {
    /// 密钥
    secret_key: [16]u8,
    /// 每个时间槽的秒数
    slot_seconds: u64,
    /// 可接受的时间槽数量（用于验证时放宽窗口）
    accepted_slots: u32,

    /// 初始化 SYN Cookie
    pub fn init(key: [16]u8, slot_seconds: u64, accepted_slots: u32) SynCookie {
        return .{
            .secret_key = key,
            .slot_seconds = slot_seconds,
            .accepted_slots = accepted_slots,
        };
    }

    /// 计算当前时间槽索引
    pub fn getTimestampSlot(self: *const SynCookie, now_ns: u64) u32 {
        return @intCast(now_ns / (self.slot_seconds * std.time.ns_per_s));
    }

    /// 生成 SYN Cookie ISN
    /// 对四元组和时间槽使用 SipHash 计算哈希值
    pub fn generate(self: *const SynCookie, src_ip: u32, dst_ip: u32, src_port: u16, dst_port: u16, slot: u32) u32 {
        var hasher = SipHash.init(&self.secret_key);
        hasher.update(std.mem.asBytes(&src_ip));
        hasher.update(std.mem.asBytes(&dst_ip));
        hasher.update(std.mem.asBytes(&src_port));
        hasher.update(std.mem.asBytes(&dst_port));
        hasher.update(std.mem.asBytes(&slot));

        var hash_result: [16]u8 = undefined;
        hasher.final(&hash_result);
        return std.mem.readInt(u32, hash_result[0..4], .little);
    }

    /// Stateless passive open: reserve four ISN bits for the peer's WS option.
    /// The remaining 28 keyed bits still authenticate tuple and time slot.
    /// 15 means the peer sent no WS (0 is a valid negotiated scale).
    pub const VerifiedOptions = struct { peer_wscale: ?u8 };

    fn encodeOptions(self: *const SynCookie, hash: u32, peer_wscale: ?u8) u32 {
        const code: u8 = if (peer_wscale) |ws| @min(ws, 14) else 15;
        // Bind the visible option code to the keyed authenticator. Otherwise
        // an ACK could change the scale by changing only the low four bits.
        var hasher = SipHash.init(&self.secret_key);
        var input: [5]u8 = undefined;
        std.mem.writeInt(u32, input[0..4], hash, .little);
        input[4] = code;
        hasher.update(&input);
        var digest: [16]u8 = undefined;
        hasher.final(&digest);
        return (std.mem.readInt(u32, digest[0..4], .little) & 0xfffffff0) | code;
    }

    fn decodeOptions(isn: u32) VerifiedOptions {
        const code: u8 = @intCast(isn & 15);
        return .{ .peer_wscale = if (code == 15) null else code };
    }

    pub fn generateWithOptions(self: *const SynCookie, src_ip: u32, dst_ip: u32, src_port: u16, dst_port: u16, slot: u32, peer_wscale: ?u8) u32 {
        return self.encodeOptions(self.generate(src_ip, dst_ip, src_port, dst_port, slot), peer_wscale);
    }

    pub fn verifyWithOptions(self: *const SynCookie, ack_num: u32, src_ip: u32, dst_ip: u32, src_port: u16, dst_port: u16, now_ns: u64) ?VerifiedOptions {
        const isn = ack_num -% 1;
        const current_slot = self.getTimestampSlot(now_ns);
        var offset: u32 = 0;
        while (offset < self.accepted_slots) : (offset += 1) {
            if (current_slot >= offset and self.generateWithOptions(src_ip, dst_ip, src_port, dst_port, current_slot - offset, decodeOptions(isn).peer_wscale) == isn) {
                return decodeOptions(isn);
            }
        }
        return null;
    }

    pub fn generateV6(self: *const SynCookie, src_ip: [16]u8, dst_ip: [16]u8, src_port: u16, dst_port: u16, slot: u32) u32 {
        var hasher = SipHash.init(&self.secret_key);
        hasher.update(&src_ip);
        hasher.update(&dst_ip);
        hasher.update(std.mem.asBytes(&src_port));
        hasher.update(std.mem.asBytes(&dst_port));
        hasher.update(std.mem.asBytes(&slot));

        var hash_result: [16]u8 = undefined;
        hasher.final(&hash_result);
        return std.mem.readInt(u32, hash_result[0..4], .little);
    }

    pub fn generateV6WithOptions(self: *const SynCookie, src_ip: [16]u8, dst_ip: [16]u8, src_port: u16, dst_port: u16, slot: u32, peer_wscale: ?u8) u32 {
        return self.encodeOptions(self.generateV6(src_ip, dst_ip, src_port, dst_port, slot), peer_wscale);
    }

    pub fn verifyV6WithOptions(self: *const SynCookie, ack_num: u32, src_ip: [16]u8, dst_ip: [16]u8, src_port: u16, dst_port: u16, now_ns: u64) ?VerifiedOptions {
        const isn = ack_num -% 1;
        const current_slot = self.getTimestampSlot(now_ns);
        var offset: u32 = 0;
        while (offset < self.accepted_slots) : (offset += 1) {
            if (current_slot >= offset and self.generateV6WithOptions(src_ip, dst_ip, src_port, dst_port, current_slot - offset, decodeOptions(isn).peer_wscale) == isn) {
                return decodeOptions(isn);
            }
        }
        return null;
    }

    /// 验证 ACK_NUM - 1 是否是合法的 SYN Cookie
    /// 当前仅接受当前时间槽和前一个时间槽，避免过宽的重放窗口。
    pub fn verify(self: *const SynCookie, ack_num: u32, src_ip: u32, dst_ip: u32, src_port: u16, dst_port: u16, now_ns: u64) bool {
        const isn = ack_num -% 1;
        const current_slot = self.getTimestampSlot(now_ns);

        var slot_offset: u32 = 0;
        while (slot_offset < self.accepted_slots) : (slot_offset += 1) {
            if (current_slot >= slot_offset and self.generate(src_ip, dst_ip, src_port, dst_port, current_slot - slot_offset) == isn) {
                return true;
            }
        }

        return false;
    }

    pub fn verifyV6(self: *const SynCookie, ack_num: u32, src_ip: [16]u8, dst_ip: [16]u8, src_port: u16, dst_port: u16, now_ns: u64) bool {
        const isn = ack_num -% 1;
        const current_slot = self.getTimestampSlot(now_ns);

        var slot_offset: u32 = 0;
        while (slot_offset < self.accepted_slots) : (slot_offset += 1) {
            if (current_slot >= slot_offset and self.generateV6(src_ip, dst_ip, src_port, dst_port, current_slot - slot_offset) == isn) {
                return true;
            }
        }

        return false;
    }
};

test "tcp_syn_cookie: syn cookie generate and verify" {
    const testing = std.testing;
    const cookie = SynCookie.init([_]u8{0} ** 16, 64, 2);

    const now_ns = 100 * std.time.ns_per_s; // 100s
    const src_ip: u32 = 0xC0A80101;
    const dst_ip: u32 = 0xC0A80102;
    const src_port: u16 = 12345;
    const dst_port: u16 = 80;

    const slot = cookie.getTimestampSlot(now_ns);
    const isn = cookie.generate(src_ip, dst_ip, src_port, dst_port, slot);

    // 验证正确的 ACK
    try testing.expect(cookie.verify(isn + 1, src_ip, dst_ip, src_port, dst_port, now_ns));

    // 验证延迟在合理范围内的 ACK (150s 属于前一个 slot)
    const delayed_ns = 150 * std.time.ns_per_s;
    try testing.expect(cookie.verify(isn + 1, src_ip, dst_ip, src_port, dst_port, delayed_ns));

    // 验证伪造的 ACK
    try testing.expect(!cookie.verify(isn + 2, src_ip, dst_ip, src_port, dst_port, now_ns));
    try testing.expect(!cookie.verify(isn + 1, 0xC0A80103, dst_ip, src_port, dst_port, now_ns));
}

test "tcp_syn_cookie: syn cookie preserves peer scale without retaining SYN state" {
    const testing = std.testing;
    const cookie = SynCookie.init([_]u8{0x42} ** 16, 64, 2);
    const slot = cookie.getTimestampSlot(100 * std.time.ns_per_s);
    for ([_]?u8{ null, 0, 10, 14 }) |scale| {
        const isn = cookie.generateWithOptions(0x01020304, 0x05060708, 1234, 8080, slot, scale);
        const found = cookie.verifyWithOptions(isn +% 1, 0x01020304, 0x05060708, 1234, 8080, 100 * std.time.ns_per_s) orelse return error.TestUnexpectedResult;
        try testing.expectEqual(scale, found.peer_wscale);
        try testing.expect(cookie.verifyWithOptions(isn +% 1, 0x01020305, 0x05060708, 1234, 8080, 100 * std.time.ns_per_s) == null);
        try testing.expect(cookie.verifyWithOptions((isn ^ 1) +% 1, 0x01020304, 0x05060708, 1234, 8080, 100 * std.time.ns_per_s) == null);
    }
    const src_v6 = [_]u8{1} ** 16;
    const dst_v6 = [_]u8{2} ** 16;
    const isn_v6 = cookie.generateV6WithOptions(src_v6, dst_v6, 1234, 8080, slot, 10);
    const found_v6 = cookie.verifyV6WithOptions(isn_v6 +% 1, src_v6, dst_v6, 1234, 8080, 100 * std.time.ns_per_s) orelse return error.TestUnexpectedResult;
    try testing.expectEqual(@as(?u8, 10), found_v6.peer_wscale);
}
