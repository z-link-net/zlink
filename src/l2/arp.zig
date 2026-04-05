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
const worker_ctx = @import("../core/worker_ctx.zig");
const netif = @import("../netif/netif.zig");
const eth = @import("ethernet.zig");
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

/// ARP缓存条目
/// ARP cache entry
pub const Entry = struct {
    /// IP地址
    ip: core.Ipv4Addr,
    /// MAC地址
    mac: core.MacAddr,
    /// 过期时间 (纳秒)
    expires_at_ns: u64,
    /// 是否有效
    valid: bool,
};

/// 待发送数据包
/// Pending TX packet
pub const PendingTx = struct {
    /// 目标IP地址
    target_ip: core.Ipv4Addr,
    /// 数据缓冲区
    buf: *mem.Buffer,
    /// 入队时间 (纳秒)
    enqueued_at_ns: u64,
};

/// ARP解析状态
/// ARP resolution state
pub const Pending = struct {
    /// 目标IP地址
    target_ip: core.Ipv4Addr,
    /// 最后请求时间 (纳秒)
    last_request_ns: u64,
    /// 重试次数
    retry_count: u8,
};

/// ARP头结构
/// ARP header structure
pub const ArpHdr = struct {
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
    entries: [ARP_CACHE_SIZE]Entry,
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

    /// 查找ARP条目
    pub fn lookup(self: *ArpCache, ip: core.Ipv4Addr, now_ns: u64) ?core.MacAddr {
        for (&self.entries) |*entry| {
            if (entry.valid and entry.ip == ip) {
                if (now_ns < entry.expires_at_ns) {
                    return entry.mac;
                }
                entry.valid = false;
                self.count -= 1;
            }
        }
        return null;
    }

    /// 添加ARP条目
    pub fn insert(self: *ArpCache, ip: core.Ipv4Addr, mac: core.MacAddr, now_ns: u64) void {
        for (&self.entries) |*entry| {
            if (entry.valid and entry.ip == ip) {
                entry.mac = mac;
                entry.expires_at_ns = now_ns + ARP_CACHE_TIMEOUT_NS;
                return;
            }
        }

        for (&self.entries) |*entry| {
            if (!entry.valid) {
                entry.ip = ip;
                entry.mac = mac;
                entry.expires_at_ns = now_ns + ARP_CACHE_TIMEOUT_NS;
                entry.valid = true;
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

/// 处理接收到的ARP包
/// Handle received ARP packet
pub fn handleRx(ctx: *worker_ctx.WorkerCtx, buf: *mem.Buffer) core.Error!void {
    const hdr = try parse(buf);

    if (hdr.htype != 1 or hdr.ptype != 0x0800) {
        return;
    }

    if (hdr.hlen != 6 or hdr.plen != 4) {
        return;
    }

    const now_ns: u64 = 0;

    if (hdr.spa != 0) {
        ctx.arp_cache.insert(hdr.spa, hdr.sha, now_ns);
    }

    if (hdr.tpa == ctx.iface.ip) {
        if (hdr.oper == ARP_OP_REQUEST) {
            try sendReply(ctx, hdr.sha, hdr.spa);
        }
    }
}

/// 发送ARP请求
/// Send ARP request
pub fn sendRequest(ctx: *worker_ctx.WorkerCtx, target_ip: core.Ipv4Addr) core.Error!void {
    const buf = try ctx.pool.alloc(ctx.id);
    errdefer ctx.pool.free(buf);

    mem.clear(buf);
    try writeRequest(buf, ctx.iface, target_ip);

    const broadcast = core.MacAddr{ 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF };
    try eth.buildFrame(buf, broadcast, ctx.iface.mac, eth.ETHER_TYPE_ARP);

    const pkt = netif.TxPacket{ .buf = buf };
    try ctx.netif.tx(pkt);
}

/// 发送ARP响应
/// Send ARP reply
pub fn sendReply(ctx: *worker_ctx.WorkerCtx, target_mac: core.MacAddr, target_ip: core.Ipv4Addr) core.Error!void {
    const buf = try ctx.pool.alloc(ctx.id);
    errdefer ctx.pool.free(buf);

    mem.clear(buf);
    try writeReply(buf, ctx.iface, target_mac, target_ip);
    try eth.buildFrame(buf, target_mac, ctx.iface.mac, eth.ETHER_TYPE_ARP);

    const pkt = netif.TxPacket{ .buf = buf };
    try ctx.netif.tx(pkt);
}

/// 使用MAC地址发送数据
/// Transmit with MAC address
pub fn txWithMac(ctx: *worker_ctx.WorkerCtx, dst_mac: core.MacAddr, buf: *mem.Buffer, ether_type: u16) core.Error!void {
    try eth.buildFrame(buf, dst_mac, ctx.iface.mac, ether_type);
    const pkt = netif.TxPacket{ .buf = buf };
    return ctx.netif.tx(pkt);
}

/// 解析IP地址并获取MAC (如果缓存中存在)
/// Resolve IP address to MAC (if cached)
pub fn resolve(ctx: *worker_ctx.WorkerCtx, ip: core.Ipv4Addr, now_ns: u64) ?core.MacAddr {
    return ctx.arp_cache.lookup(ip, now_ns);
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
