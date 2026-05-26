const std = @import("std");
const builtin = @import("builtin");

/// 简易 SipHash 实现
const SipHash = std.crypto.auth.siphash.SipHash128(1, 3);

pub const SynCookie = struct {
    secret_key: [16]u8,
    slot_seconds: u64,
    accepted_slots: u32,

    pub fn init(key: [16]u8, slot_seconds: u64, accepted_slots: u32) SynCookie {
        return .{
            .secret_key = key,
            .slot_seconds = slot_seconds,
            .accepted_slots = accepted_slots,
        };
    }

    /// 计算当前时间槽（例如每 64 秒一个槽）
    pub fn getTimestampSlot(self: *const SynCookie, now_ns: u64) u32 {
        return @intCast(now_ns / (self.slot_seconds * std.time.ns_per_s));
    }

    /// 生成 SYN Cookie ISN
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
};

test "syn cookie generate and verify" {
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
