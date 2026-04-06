/// ARP协议模块
/// ARP (Address Resolution Protocol) module
///
/// 功能说明：
/// - IP地址到MAC地址的解析
/// - ARP缓存管理
/// - ARP请求/响应处理
///
/// 协议格式 (28字节):
/// +------+------+------+------+------+
/// | HType| PType| HLen | PLen | Oper |
/// +------+------+------+------+------+
/// | Sender HA (6B)    | Sender PA (4B)|
/// +------+------+------+------+------+
/// | Target HA (6B)    | Target PA (4B)|
/// +------+------+------+------+------+
const std = @import("std");
const core = @import("../core/types.zig");
const mem = @import("../mem/buffer.zig");
const spsc_ring_mod = @import("../mem/spsc_ring.zig");
const iface_mod = @import("../l3/iface.zig");

/// ARP操作码
/// ARP operation codes
pub const ARP_OP_REQUEST: u16 = 1;
pub const ARP_OP_REPLY: u16 = 2;

/// ARP缓存最大条目数
/// Maximum ARP cache entries
pub const ARP_CACHE_SIZE = 1024;

/// ARP缓存超时时间 (纳秒, 30秒)
/// ARP cache timeout (nanoseconds, 30 seconds)
pub const ARP_CACHE_TIMEOUT_NS = 30 * 1000 * 1000 * 1000;

pub const ArpState = enum {
    incomplete,
    reachable,
    stale,
    delay,
    probe,
};

pub const ArpEntry = struct {
    ip: core.Ipv4Addr,
    mac: core.MacAddr,
    state: ArpState,
    updated_at: u64,

    // 挂起队列：当处于 incomplete 时，暂存待发送的 PacketBuf
    pending_queue: ?*mem.PacketBuf,
    retries: u8,

    // 兼容旧接口
    valid: bool,
    expires_at_ns: u64,
};

/// ARP头结构
/// ARP header structure
pub const ArpHdr = packed struct {
    /// 硬件类型 (1=以太网)
    htype: u16,
    /// 协议类型 (0x0800=IPv4)
    ptype: u16,
    /// 硬件地址长度 (6)
    hlen: u8,
    /// 协议地址长度 (4)
    plen: u8,
    /// 操作码 (1=请求, 2=响应)
    oper: u16,
    /// 发送方硬件地址
    sha: core.MacAddr,
    /// 发送方协议地址
    spa: core.Ipv4Addr,
    /// 目标硬件地址
    tha: core.MacAddr,
    /// 目标协议地址
    tpa: core.Ipv4Addr,
};

/// ARP缓存
/// ARP cache
pub const ArpCache = struct {
    /// 缓存条目
    entries: [ARP_CACHE_SIZE]ArpEntry,
    /// 条目数量
    count: u32,

    /// 初始化ARP缓存
    pub fn init() ArpCache {
        var cache: ArpCache = undefined;
        for (&cache.entries) |*entry| {
            entry.valid = false;
        }
        cache.count = 0;
        return cache;
    }

    /// 收到 ARP Reply 时的回放处理
    pub fn onArpReply(self: *ArpCache, ip: core.Ipv4Addr, mac: core.MacAddr, now_ns: u64, tx_ring: *spsc_ring_mod.SpscRing) void {
        if (self.get(ip)) |entry| {
            entry.mac = mac;
            entry.state = .reachable;
            entry.updated_at = now_ns;

            var curr = entry.pending_queue;
            entry.pending_queue = null; // 清空挂起队列

            // 回放所有被挂起的报文
            while (curr) |pkt| {
                const next = pkt.next;
                pkt.next = null;
                // 这里应该填充 MAC 头，实际通过 engine_tx 或是直接操作 buffer
                // 由于此处没有 engine local_mac，简化处理为由外层负责或假设 MAC 已经填好
                _ = tx_ring.push(pkt); // 重新进入发送队列
                curr = next;
            }
        }
    }
    pub fn lookup(self: *ArpCache, ip: core.Ipv4Addr, now_ns: u64) ?core.MacAddr {
        for (&self.entries) |*entry| {
            if (entry.valid and entry.ip == ip) {
                if (now_ns < entry.expires_at_ns) {
                    return entry.mac;
                }
                entry.valid = false;
                entry.state = .stale;
                self.count -= 1;
            }
        }
        return null;
    }

    /// 获取或创建 incomplete 条目
    pub fn getOrCreateIncomplete(self: *ArpCache, ip: core.Ipv4Addr, now_ns: u64) *ArpEntry {
        for (&self.entries) |*entry| {
            if (entry.valid and entry.ip == ip) {
                return entry;
            }
        }

        for (&self.entries) |*entry| {
            if (!entry.valid) {
                entry.ip = ip;
                entry.mac = [_]u8{0} ** 6;
                entry.expires_at_ns = now_ns + ARP_CACHE_TIMEOUT_NS;
                entry.valid = true;
                entry.state = .incomplete;
                entry.updated_at = now_ns;
                entry.pending_queue = null;
                entry.retries = 0;
                self.count += 1;
                return entry;
            }
        }
        // 如果满了，返回第一个 (这里只是简单处理)
        return &self.entries[0];
    }

    /// 添加ARP条目
    pub fn insert(self: *ArpCache, ip: core.Ipv4Addr, mac: core.MacAddr, now_ns: u64) void {
        for (&self.entries) |*entry| {
            if (entry.valid and entry.ip == ip) {
                entry.mac = mac;
                entry.expires_at_ns = now_ns + ARP_CACHE_TIMEOUT_NS;
                entry.state = .reachable;
                entry.updated_at = now_ns;
                return;
            }
        }

        for (&self.entries) |*entry| {
            if (!entry.valid) {
                entry.ip = ip;
                entry.mac = mac;
                entry.expires_at_ns = now_ns + ARP_CACHE_TIMEOUT_NS;
                entry.valid = true;
                entry.state = .reachable;
                entry.updated_at = now_ns;
                entry.pending_queue = null;
                entry.retries = 0;
                self.count += 1;
                return;
            }
        }
    }

    /// 删除ARP条目
    pub fn remove(self: *ArpCache, ip: core.Ipv4Addr) void {
        for (&self.entries) |*entry| {
            if (entry.valid and entry.ip == ip) {
                entry.valid = false;
                self.count -= 1;
                return;
            }
        }
    }
};

/// 解析ARP头
/// Parse ARP header from buffer
pub fn parse(buf: *mem.Buffer) core.Error!ArpHdr {
    if (buf.len < 28) return core.Error.Invalid;

    const data = mem.slice(buf);

    const htype = std.mem.readInt(u16, data[0..2], .big);
    const ptype = std.mem.readInt(u16, data[2..4], .big);
    const hlen = data[4];
    const plen = data[5];
    const oper = std.mem.readInt(u16, data[6..8], .big);

    var sha: core.MacAddr = undefined;
    @memcpy(&sha, data[8..14]);
    const spa = std.mem.readInt(u32, data[14..18], .big);

    var tha: core.MacAddr = undefined;
    @memcpy(&tha, data[18..24]);
    const tpa = std.mem.readInt(u32, data[24..28], .big);

    return ArpHdr{
        .htype = htype,
        .ptype = ptype,
        .hlen = hlen,
        .plen = plen,
        .oper = oper,
        .sha = sha,
        .spa = spa,
        .tha = tha,
        .tpa = tpa,
    };
}

/// 写入ARP请求
/// Write ARP request to buffer
pub fn writeRequest(buf: *mem.Buffer, iface: iface_mod.Iface, target_ip: core.Ipv4Addr) core.Error!void {
    const hdr_space = try mem.prepend(buf, 28);

    std.mem.writeInt(u16, hdr_space[0..2], 1, .big); // htype
    std.mem.writeInt(u16, hdr_space[2..4], 0x0800, .big); // ptype
    hdr_space[4] = 6; // hlen
    hdr_space[5] = 4; // plen
    std.mem.writeInt(u16, hdr_space[6..8], ARP_OP_REQUEST, .big); // oper

    @memcpy(hdr_space[8..14], &iface.mac);
    std.mem.writeInt(u32, hdr_space[14..18], iface.ip, .big);

    const tha = [_]u8{ 0, 0, 0, 0, 0, 0 };
    @memcpy(hdr_space[18..24], &tha);
    std.mem.writeInt(u32, hdr_space[24..28], target_ip, .big);
}

/// 写入ARP响应
/// Write ARP reply to buffer
pub fn writeReply(buf: *mem.Buffer, iface: iface_mod.Iface, target_mac: core.MacAddr, target_ip: core.Ipv4Addr) core.Error!void {
    const hdr_space = try mem.prepend(buf, 28);

    std.mem.writeInt(u16, hdr_space[0..2], 1, .big); // htype
    std.mem.writeInt(u16, hdr_space[2..4], 0x0800, .big); // ptype
    hdr_space[4] = 6; // hlen
    hdr_space[5] = 4; // plen
    std.mem.writeInt(u16, hdr_space[6..8], ARP_OP_REPLY, .big); // oper

    @memcpy(hdr_space[8..14], &iface.mac);
    std.mem.writeInt(u32, hdr_space[14..18], iface.ip, .big);

    @memcpy(hdr_space[18..24], &target_mac);
    std.mem.writeInt(u32, hdr_space[24..28], target_ip, .big);
}

test "arp header parse" {
    const testing = std.testing;

    var data: [64]u8 = undefined;
    var buf = mem.Buffer{
        .data = &data,
        .head = 64,
        .len = 0,
        .capacity = 64,
        .owner_core = 0,
        .refcnt = 1,
        .flags = .{},
    };

    const iface = iface_mod.Iface{
        .mac = core.MacAddr{ 0x00, 0x11, 0x22, 0x33, 0x44, 0x55 },
        .ip = 0xC0A80101,
        .netmask = 0xFFFFFF00,
        .gw = 0xC0A801FE,
        .mtu = 1500,
    };

    try writeRequest(&buf, iface, 0xC0A80102);
    try testing.expectEqual(@as(u16, 28), buf.len);

    const hdr = try parse(&buf);
    try testing.expectEqual(@as(u16, 1), hdr.htype);
    try testing.expectEqual(@as(u16, 0x0800), hdr.ptype);
    try testing.expectEqual(@as(u8, 6), hdr.hlen);
    try testing.expectEqual(@as(u8, 4), hdr.plen);
    try testing.expectEqual(ARP_OP_REQUEST, hdr.oper);
}

test "arp cache operations" {
    const testing = std.testing;

    var cache = ArpCache.init();
    const mac = core.MacAddr{ 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF };
    const ip: core.Ipv4Addr = 0xC0A80101;

    cache.insert(ip, mac, 0);

    const result = cache.lookup(ip, 1000);
    try testing.expect(result != null);
    try testing.expectEqualSlices(u8, &mac, &result.?);

    cache.remove(ip);
    const result2 = cache.lookup(ip, 1000);
    try testing.expect(result2 == null);
}
