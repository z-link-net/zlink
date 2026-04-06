const std = @import("std");

/// 简易 SipHash 实现
const SipHash = std.crypto.auth.siphash.SipHash128(1, 3);

pub const SynCookie = struct {
    secret_key: [16]u8,

    pub fn init() SynCookie {
        var key: [16]u8 = undefined;
        // 生产环境应使用随机安全种子，这里简单初始化为伪随机，因为禁止动态分配和系统调用
        // 测试时可以直接填入硬编码值
        @memcpy(&key, "ZLinkSecretKey12");
        return .{ .secret_key = key };
    }

    /// 计算当前时间槽（例如每 64 秒一个槽）
    pub fn getTimestampSlot(now_ns: u64) u32 {
        return @intCast(now_ns / (64 * std.time.ns_per_s));
    }

    /// 生成 SYN Cookie ISN
    pub fn generate(self: *const SynCookie, src_ip: u32, dst_ip: u32, src_port: u16, dst_port: u16, slot: u32) u32 {
        // ...
        // 考虑到这里只需要一个简单的 hash 即可，我们用 Fnv1a
        var hasher = std.hash.Fnv1a_64.init();
        hasher.update(&self.secret_key);
        hasher.update(std.mem.asBytes(&src_ip));
        hasher.update(std.mem.asBytes(&dst_ip));
        hasher.update(std.mem.asBytes(&src_port));
        hasher.update(std.mem.asBytes(&dst_port));
        hasher.update(std.mem.asBytes(&slot));

        const hash_result = hasher.final();
        // 取低 32 位作为 ISN
        return @as(u32, @truncate(hash_result));
    }

    /// 验证 ACK_NUM - 1 是否是合法的 SYN Cookie
    pub fn verify(self: *const SynCookie, ack_num: u32, src_ip: u32, dst_ip: u32, src_port: u16, dst_port: u16, now_ns: u64) bool {
        const isn = ack_num -% 1;
        const current_slot = getTimestampSlot(now_ns);

        // 验证当前时间槽
        if (self.generate(src_ip, dst_ip, src_port, dst_port, current_slot) == isn) {
            return true;
        }

        // 验证前一个时间槽（允许一定延迟）
        if (current_slot > 0) {
            if (self.generate(src_ip, dst_ip, src_port, dst_port, current_slot - 1) == isn) {
                return true;
            }
        }

        return false;
    }
};

test "syn cookie generate and verify" {
    const testing = std.testing;
    const cookie = SynCookie.init();

    const now_ns = 100 * std.time.ns_per_s; // 100s
    const src_ip: u32 = 0xC0A80101;
    const dst_ip: u32 = 0xC0A80102;
    const src_port: u16 = 12345;
    const dst_port: u16 = 80;

    const slot = SynCookie.getTimestampSlot(now_ns);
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
