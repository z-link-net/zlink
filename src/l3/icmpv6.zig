/// ICMPv6协议模块
/// ICMPv6 protocol module
///
/// 功能说明：
/// - 实现ICMPv6消息处理
/// - 支持邻居发现协议(NDP)
/// - 支持Ping功能
///
/// ICMPv6消息类型:
/// - 128: Echo Request (Ping请求)
/// - 129: Echo Reply (Ping响应)
/// - 133: Router Solicitation (路由器请求)
/// - 134: Router Advertisement (路由器通告)
/// - 135: Neighbor Solicitation (邻居请求)
/// - 136: Neighbor Advertisement (邻居通告)
const std = @import("std");
const core = @import("../core/types.zig");
const mem = @import("../mem/buffer.zig");
const ipv6 = @import("../l3/ipv6.zig");
const checksum_mod = @import("../l4/checksum.zig");

/// ICMPv6消息类型
/// ICMPv6 message types
pub const ICMPV6_ECHO_REQUEST: u8 = 128;
pub const ICMPV6_ECHO_REPLY: u8 = 129;
pub const ICMPV6_ROUTER_SOLICIT: u8 = 133;
pub const ICMPV6_ROUTER_ADVERT: u8 = 134;
pub const ICMPV6_NEIGHBOR_SOLICIT: u8 = 135;
pub const ICMPV6_NEIGHBOR_ADVERT: u8 = 136;

/// ICMPv6头结构
/// ICMPv6 header structure
pub const Icmpv6Hdr = struct {
    /// 消息类型
    msg_type: u8,
    /// 代码
    code: u8,
    /// 校验和
    checksum: u16,
};

/// Echo消息结构
/// Echo message structure
pub const EchoMsg = struct {
    hdr: Icmpv6Hdr,
    /// 标识符
    identifier: u16,
    /// 序列号
    sequence: u16,
};

/// 解析 ICMPv6 Echo 消息
/// 参数 buf: 缓冲区指针
/// 返回: 解析后的 Echo 消息
pub fn parseEcho(buf: *mem.Buffer) core.Error!EchoMsg {
    const data = mem.sliceConst(buf);
    if (data.len < 8) return core.Error.Invalid;

    return EchoMsg{
        .hdr = Icmpv6Hdr{
            .msg_type = data[0],
            .code = data[1],
            .checksum = std.mem.readInt(u16, data[2..4], .big),
        },
        .identifier = std.mem.readInt(u16, data[4..6], .big),
        .sequence = std.mem.readInt(u16, data[6..8], .big),
    };
}

/// 计算 ICMPv6 伪首部校验和
pub fn checksumIpv6(src_ip: core.Ipv6Addr, dst_ip: core.Ipv6Addr, payload: []const u8) u16 {
    return checksum_mod.checksumIpv6(ipv6.IPV6_NEXT_ICMPV6, src_ip, dst_ip, @intCast(payload.len), payload);
}

/// 邻居请求消息
/// Neighbor Solicitation message
pub const NeighborSolicit = struct {
    /// ICMPv6 头
    hdr: Icmpv6Hdr,
    /// 保留字段
    reserved: u32,
    /// 目标地址
    target_addr: core.Ipv6Addr,
};

/// 邻居通告消息
/// Neighbor Advertisement message
pub const NeighborAdvert = struct {
    /// ICMPv6 头
    hdr: Icmpv6Hdr,
    /// 标志位（Router/Solicited/Override）
    flags: u32,
    /// 目标地址
    target_addr: core.Ipv6Addr,
};

/// 路由器请求消息
pub const RouterSolicit = struct {
    /// ICMPv6 头
    hdr: Icmpv6Hdr,
    /// 保留字段
    reserved: u32,
};

/// 路由器通告消息
pub const RouterAdvert = struct {
    /// ICMPv6 头
    hdr: Icmpv6Hdr,
    /// 跳数限制
    hop_limit: u8,
    /// 标志位
    flags: u8,
    /// 路由器生命周期（秒）
    router_lifetime: u16,
    /// 可达时间（毫秒）
    reachable_time: u32,
    /// 重传定时器（毫秒）
    retrans_timer: u32,
};

/// 前缀信息选项
pub const PrefixInfo = struct {
    /// 前缀长度
    prefix_len: u8,
    /// 标志位
    flags: u8,
    /// 有效生命周期
    valid_lifetime: u32,
    /// 首选生命周期
    preferred_lifetime: u32,
    /// 前缀地址
    prefix: core.Ipv6Addr,
};

pub const PREFIX_FLAG_ON_LINK: u8 = 0x80;
pub const PREFIX_FLAG_AUTO: u8 = 0x40;

/// NDP选项类型
/// NDP option types
pub const NDP_OPT_SRC_LINK_ADDR: u8 = 1;
pub const NDP_OPT_TARGET_LINK_ADDR: u8 = 2;
pub const NDP_OPT_PREFIX_INFO: u8 = 3;
pub const NDP_OPT_MTU: u8 = 5;

/// NDP选项头
/// NDP option header
pub const NdpOptHdr = struct {
    /// 选项类型
    opt_type: u8,
    /// 选项长度(8字节单位)
    opt_len: u8,
};

/// 邻居缓存条目
/// Neighbor cache entry
pub const NeighborEntry = struct {
    /// IP地址
    ip: core.Ipv6Addr,
    /// MAC地址
    mac: core.MacAddr,
    /// 是否为路由器
    is_router: bool,
    /// 是否可达
    is_reachable: bool,
    /// 创建时间(纳秒)
    created_ns: u64,
    /// 过期时间(纳秒)
    expires_ns: u64,
};

/// 邻居缓存
/// Neighbor cache
pub const NeighborCache = struct {
    allocator: std.mem.Allocator,
    capacity: u32,
    /// 条目数组
    entries: []NeighborEntry,
    /// 条目数量
    count: u32,

    /// 默认有效期(30秒)
    pub const DEFAULT_REACHABLE_TIME_NS: u64 = 30_000_000_000;

    /// 初始化邻居缓存
    pub fn init(allocator: std.mem.Allocator, capacity: u32) core.Error!NeighborCache {
        const entries = allocator.alloc(NeighborEntry, capacity) catch return core.Error.NoMem;
        return NeighborCache{
            .allocator = allocator,
            .capacity = capacity,
            .entries = entries,
            .count = 0,
        };
    }

        /// 释放 ICMPv6 模块占用的所有资源
    pub fn deinit(self: *NeighborCache) void {
        self.allocator.free(self.entries);
    }

    /// 查找邻居
    pub fn lookup(self: *const NeighborCache, ip: core.Ipv6Addr, now_ns: u64) ?core.MacAddr {
        for (self.entries[0..self.count]) |entry| {
            if (ipv6AddrsEqual(entry.ip, ip)) {
                if (now_ns < entry.expires_ns and entry.is_reachable) {
                    return entry.mac;
                }
                break;
            }
        }
        return null;
    }

    /// 插入邻居
    pub fn insert(self: *NeighborCache, ip: core.Ipv6Addr, mac: core.MacAddr, is_router: bool, now_ns: u64) void {
        for (self.entries[0..self.count]) |*entry| {
            if (ipv6AddrsEqual(entry.ip, ip)) {
                entry.mac = mac;
                entry.is_router = is_router;
                entry.is_reachable = true;
                entry.expires_ns = now_ns + DEFAULT_REACHABLE_TIME_NS;
                return;
            }
        }

        if (self.count < self.capacity) {
            self.entries[self.count] = NeighborEntry{
                .ip = ip,
                .mac = mac,
                .is_router = is_router,
                .is_reachable = true,
                .created_ns = now_ns,
                .expires_ns = now_ns + DEFAULT_REACHABLE_TIME_NS,
            };
            self.count += 1;
        }
    }

    /// 删除邻居
    pub fn remove(self: *NeighborCache, ip: core.Ipv6Addr) void {
        var i: u32 = 0;
        while (i < self.count) {
            if (ipv6AddrsEqual(self.entries[i].ip, ip)) {
                self.entries[i] = self.entries[self.count - 1];
                self.count -= 1;
                return;
            }
            i += 1;
        }
    }
};

/// 比较两个IPv6地址是否相等
fn ipv6AddrsEqual(a: core.Ipv6Addr, b: core.Ipv6Addr) bool {
    for (a, b) |byte_a, byte_b| {
        if (byte_a != byte_b) return false;
    }
    return true;
}

/// 解析ICMPv6头
/// 参数 buf: 缓冲区指针
/// 返回: ICMPv6 头结构
pub fn parse(buf: *mem.Buffer) core.Error!Icmpv6Hdr {
    if (buf.data_len < 4) return core.Error.Invalid;

    const data = mem.sliceConst(buf);
    return Icmpv6Hdr{
        .msg_type = data[0],
        .code = data[1],
        .checksum = std.mem.readInt(u16, data[2..4], .big),
    };
}

/// 写入ICMPv6头
/// 参数 buf: 缓冲区指针
/// 参数 hdr: ICMPv6 头结构
pub fn write(buf: *mem.Buffer, hdr: Icmpv6Hdr) core.Error!void {
    const hdr_space = try mem.prepend(buf, 4);
    hdr_space[0] = hdr.msg_type;
    hdr_space[1] = hdr.code;
    std.mem.writeInt(u16, hdr_space[2..4], hdr.checksum, .big);
}

/// 构建Echo Request消息
/// 参数 src_ip: 源 IPv6 地址
/// 参数 dst_ip: 目标 IPv6 地址
/// 参数 identifier: 标识符
/// 参数 sequence: 序列号
/// 参数 payload: 负载数据
/// 参数 buf: 缓冲区指针
pub fn buildEchoRequest(src_ip: core.Ipv6Addr, dst_ip: core.Ipv6Addr, identifier: u16, sequence: u16, payload: []const u8, buf: *mem.Buffer) core.Error!void {
    try mem.copyFrom(buf, payload);

    const hdr_space = try mem.prepend(buf, 8);
    hdr_space[0] = ICMPV6_ECHO_REQUEST;
    hdr_space[1] = 0;
    std.mem.writeInt(u16, hdr_space[2..4], 0, .big);
    std.mem.writeInt(u16, hdr_space[4..6], identifier, .big);
    std.mem.writeInt(u16, hdr_space[6..8], sequence, .big);

    const checksum = ~checksumIpv6(src_ip, dst_ip, mem.sliceConst(buf));
    std.mem.writeInt(u16, hdr_space[2..4], checksum, .big);
}

/// 构建Echo Reply消息
/// 参数 src_ip: 源 IPv6 地址
/// 参数 dst_ip: 目标 IPv6 地址
/// 参数 identifier: 标识符
/// 参数 sequence: 序列号
/// 参数 payload: 负载数据
/// 参数 buf: 缓冲区指针
pub fn buildEchoReply(src_ip: core.Ipv6Addr, dst_ip: core.Ipv6Addr, identifier: u16, sequence: u16, payload: []const u8, buf: *mem.Buffer) core.Error!void {
    try mem.copyFrom(buf, payload);

    const hdr_space = try mem.prepend(buf, 8);
    hdr_space[0] = ICMPV6_ECHO_REPLY;
    hdr_space[1] = 0;
    std.mem.writeInt(u16, hdr_space[2..4], 0, .big);
    std.mem.writeInt(u16, hdr_space[4..6], identifier, .big);
    std.mem.writeInt(u16, hdr_space[6..8], sequence, .big);

    const checksum = ~checksumIpv6(src_ip, dst_ip, mem.sliceConst(buf));
    std.mem.writeInt(u16, hdr_space[2..4], checksum, .big);
}

/// 构建邻居请求消息
/// 参数 target: 目标 IPv6 地址
/// 参数 buf: 缓冲区指针
pub fn buildNeighborSolicit(target: core.Ipv6Addr, buf: *mem.Buffer) core.Error!void {
    const hdr_space = try mem.prepend(buf, 24);
    hdr_space[0] = ICMPV6_NEIGHBOR_SOLICIT;
    hdr_space[1] = 0;
    std.mem.writeInt(u16, hdr_space[2..4], 0, .big);
    std.mem.writeInt(u32, hdr_space[4..8], 0, .big);
    @memcpy(hdr_space[8..24], &target);
}

/// 构建邻居通告消息
/// 参数 target: 目标 IPv6 地址
/// 参数 mac: 目标链路层地址（MAC）
/// 参数 is_router: 是否为路由器
/// 参数 solicited: 是否为请求响应
/// 参数 buf: 缓冲区指针
pub fn buildNeighborAdvert(target: core.Ipv6Addr, mac: core.MacAddr, is_router: bool, solicited: bool, buf: *mem.Buffer) core.Error!void {
    var flags: u32 = 0;
    if (is_router) flags |= 0x80000000;
    if (solicited) flags |= 0x40000000;
    flags |= 0x20000000;

    const hdr_space = try mem.prepend(buf, 24);
    hdr_space[0] = ICMPV6_NEIGHBOR_ADVERT;
    hdr_space[1] = 0;
    std.mem.writeInt(u16, hdr_space[2..4], 0, .big);
    std.mem.writeInt(u32, hdr_space[4..8], flags, .big);
    @memcpy(hdr_space[8..24], &target);

    buf.data_len += 8;
    const opt_space = mem.slice(buf);
    opt_space[24] = NDP_OPT_TARGET_LINK_ADDR;
    opt_space[25] = 1;
    @memcpy(opt_space[26..32], &mac);
}

/// 构建路由器请求消息（含源链路层地址选项）
/// 参数 src_ip: 源 IPv6 地址
/// 参数 dst_ip: 目标 IPv6 地址
/// 参数 src_mac: 源 MAC 地址
/// 参数 buf: 缓冲区指针
pub fn buildRouterSolicit(src_ip: core.Ipv6Addr, dst_ip: core.Ipv6Addr, src_mac: core.MacAddr, buf: *mem.Buffer) core.Error!void {
    const opt_space = try mem.prepend(buf, 8);
    opt_space[0] = NDP_OPT_SRC_LINK_ADDR;
    opt_space[1] = 1;
    @memcpy(opt_space[2..8], &src_mac);

    const hdr_space = try mem.prepend(buf, 8);
    hdr_space[0] = ICMPV6_ROUTER_SOLICIT;
    hdr_space[1] = 0;
    std.mem.writeInt(u16, hdr_space[2..4], 0, .big);
    std.mem.writeInt(u32, hdr_space[4..8], 0, .big);

    const checksum = ~checksumIpv6(src_ip, dst_ip, mem.sliceConst(buf));
    std.mem.writeInt(u16, hdr_space[2..4], checksum, .big);
}

/// 构建路由器请求消息（不含选项）
/// 参数 src_ip: 源 IPv6 地址
/// 参数 dst_ip: 目标 IPv6 地址
/// 参数 buf: 缓冲区指针
pub fn buildRouterSolicitNoOption(src_ip: core.Ipv6Addr, dst_ip: core.Ipv6Addr, buf: *mem.Buffer) core.Error!void {
    const hdr_space = try mem.prepend(buf, 8);
    hdr_space[0] = ICMPV6_ROUTER_SOLICIT;
    hdr_space[1] = 0;
    std.mem.writeInt(u16, hdr_space[2..4], 0, .big);
    std.mem.writeInt(u32, hdr_space[4..8], 0, .big);

    const checksum = ~checksumIpv6(src_ip, dst_ip, mem.sliceConst(buf));
    std.mem.writeInt(u16, hdr_space[2..4], checksum, .big);
}

/// 构建路由器通告消息
/// 参数 src_ip: 源 IPv6 地址
/// 参数 dst_ip: 目标 IPv6 地址
/// 参数 hop_limit: 跳数限制
/// 参数 is_router: 是否为路由器
/// 参数 lifetime: 路由器生命周期（秒）
/// 参数 reachable_time: 可达时间（毫秒）
/// 参数 retrans_timer: 重传定时器（毫秒）
/// 参数 src_mac: 源 MAC 地址
/// 参数 buf: 缓冲区指针
pub fn buildRouterAdvert(src_ip: core.Ipv6Addr, dst_ip: core.Ipv6Addr, hop_limit: u8, is_router: bool, lifetime: u16, reachable_time: u32, retrans_timer: u32, src_mac: core.MacAddr, buf: *mem.Buffer) core.Error!void {
    const opt_space = try mem.prepend(buf, 8);
    opt_space[0] = NDP_OPT_SRC_LINK_ADDR;
    opt_space[1] = 1;
    @memcpy(opt_space[2..8], &src_mac);

    const hdr_space = try mem.prepend(buf, 16);
    hdr_space[0] = ICMPV6_ROUTER_ADVERT;
    hdr_space[1] = 0; // code
    std.mem.writeInt(u16, hdr_space[2..4], 0, .big); // placeholder for checksum
    hdr_space[4] = hop_limit;
    var flags: u8 = 0;
    if (is_router) flags |= 0x80;
    hdr_space[5] = flags;
    std.mem.writeInt(u16, hdr_space[6..8], lifetime, .big);
    std.mem.writeInt(u32, hdr_space[8..12], reachable_time, .big);
    std.mem.writeInt(u32, hdr_space[12..16], retrans_timer, .big);

    const checksum = ~checksumIpv6(src_ip, dst_ip, mem.sliceConst(buf));
    std.mem.writeInt(u16, hdr_space[2..4], checksum, .big);
}

/// 解析路由器请求消息
/// 参数 data: 数据切片
/// 返回: 路由器请求消息结构
pub fn parseRouterSolicit(data: []const u8) core.Error!RouterSolicit {
    if (data.len < 8) return core.Error.Invalid;
    return RouterSolicit{
        .hdr = Icmpv6Hdr{
            .msg_type = data[0],
            .code = data[1],
            .checksum = std.mem.readInt(u16, data[2..4], .big),
        },
        .reserved = std.mem.readInt(u32, data[4..8], .big),
    };
}

/// 解析路由器通告消息
/// 参数 data: 数据切片
/// 返回: 路由器通告消息结构
pub fn parseRouterAdvert(data: []const u8) core.Error!RouterAdvert {
    if (data.len < 16) return core.Error.Invalid;
    return RouterAdvert{
        .hdr = Icmpv6Hdr{
            .msg_type = data[0],
            .code = data[1],
            .checksum = std.mem.readInt(u16, data[2..4], .big),
        },
        .hop_limit = data[4],
        .flags = data[5],
        .router_lifetime = std.mem.readInt(u16, data[6..8], .big),
        .reachable_time = std.mem.readInt(u32, data[8..12], .big),
        .retrans_timer = std.mem.readInt(u32, data[12..16], .big),
    };
}

/// 解析前缀信息选项
/// 参数 data: 数据切片
/// 返回: 前缀信息结构
pub fn parsePrefixInfo(data: []const u8) core.Error!PrefixInfo {
    if (data.len < 32) return core.Error.Invalid;
    var prefix: core.Ipv6Addr = undefined;
    @memcpy(&prefix, data[16..32]);
    return PrefixInfo{
        .prefix_len = data[0],
        .flags = data[1],
        .valid_lifetime = std.mem.readInt(u32, data[4..8], .big),
        .preferred_lifetime = std.mem.readInt(u32, data[8..12], .big),
        .prefix = prefix,
    };
}

/// 处理ICMPv6消息
/// 自动处理路由器请求/通告、邻居请求/通告等 NDP 消息
/// 参数 cache: 邻居缓存
/// 参数 buf: 缓冲区指针
/// 参数 src_ip: 源 IPv6 地址
/// 参数 now_ns: 当前时间（纳秒）
pub fn handleMsg(cache: *NeighborCache, buf: *mem.Buffer, src_ip: core.Ipv6Addr, now_ns: u64) core.Error!void {
    const hdr = try parse(buf);
    const data = mem.slice(buf);

    switch (hdr.msg_type) {
        ICMPV6_ECHO_REQUEST => {},
        ICMPV6_ROUTER_SOLICIT => {
            if (buf.data_len >= 8) {
                var offset: usize = 8;
                while (offset + 2 <= data.len) {
                    const opt_type = data[offset];
                    const opt_len_bytes = @as(usize, data[offset + 1]) * 8;
                    if (opt_len_bytes == 0) break;
                    if (offset + opt_len_bytes > data.len) break;
                    if (opt_type == NDP_OPT_SRC_LINK_ADDR and opt_len_bytes >= 8) {
                        var mac: core.MacAddr = undefined;
                        @memcpy(&mac, data[offset + 2 .. offset + 8]);
                        cache.insert(src_ip, mac, false, now_ns);
                    }
                    offset += opt_len_bytes;
                }
            }
        },
        ICMPV6_ROUTER_ADVERT => {
            if (buf.data_len >= 16) {
                const ra = try parseRouterAdvert(data);
                const is_router = (ra.flags & 0x80) != 0;

                var offset: usize = 16;
                while (offset + 2 <= data.len) {
                    const opt_type = data[offset];
                    const opt_len_bytes = @as(usize, data[offset + 1]) * 8;
                    if (opt_len_bytes == 0) break;
                    if (offset + opt_len_bytes > data.len) break;
                    if (opt_type == NDP_OPT_SRC_LINK_ADDR and opt_len_bytes >= 8) {
                        var mac: core.MacAddr = undefined;
                        @memcpy(&mac, data[offset + 2 .. offset + 8]);
                        cache.insert(src_ip, mac, is_router, now_ns);
                    }
                    offset += opt_len_bytes;
                }
            }
        },
        ICMPV6_NEIGHBOR_SOLICIT => {
            if (buf.data_len >= 24) {
                // handle solicit if needed
            }
        },
        ICMPV6_NEIGHBOR_ADVERT => {
            if (buf.data_len >= 24) {
                const flags = std.mem.readInt(u32, data[4..8], .big);
                const is_router = (flags & 0x80000000) != 0;

                var target_addr: core.Ipv6Addr = undefined;
                @memcpy(&target_addr, data[8..24]);

                if (buf.data_len >= 32) {
                    const opt_type = data[24];
                    const opt_len = data[25];
                    if (opt_type == NDP_OPT_TARGET_LINK_ADDR and opt_len >= 1) {
                        var mac: core.MacAddr = undefined;
                        @memcpy(&mac, data[26..32]);
                        cache.insert(target_addr, mac, is_router, now_ns);
                    }
                }
            }
        },
        else => {},
    }
}

test "icmpv6 neighbor cache" {
    const testing = std.testing;
 
    var cache = try NeighborCache.init(testing.allocator, 256);
    defer cache.deinit();
    try testing.expectEqual(@as(u32, 0), cache.count);

    const ip = [_]u8{ 0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 };
    const mac = [_]u8{ 0x00, 0x11, 0x22, 0x33, 0x44, 0x55 };

    cache.insert(ip, mac, false, 0);
    try testing.expectEqual(@as(u32, 1), cache.count);

    const found = cache.lookup(ip, 0);
    try testing.expect(found != null);
    try testing.expectEqualSlices(u8, &mac, &found.?);

    const not_found = cache.lookup([_]u8{ 0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2 }, 0);
    try testing.expect(not_found == null);
}

test "icmpv6 echo request" {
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

    const src_ip = [_]u8{ 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 };
    const dst_ip = [_]u8{ 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2 };
    const payload = "hello";
    try buildEchoRequest(src_ip, dst_ip, 1234, 1, payload, &buf);

    try testing.expect(buf.data_len >= @sizeOf(EchoMsg) + payload.len);

    const msg = try parseEcho(&buf);
    try testing.expectEqual(ICMPV6_ECHO_REQUEST, msg.hdr.msg_type);
    try testing.expect(msg.hdr.checksum != 0);
    try testing.expectEqual(@as(u16, 0xFFFF), checksumIpv6(src_ip, dst_ip, mem.sliceConst(&buf)));
}

test "icmpv6 router solicit build and parse" {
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

    const src_ip = [_]u8{ 0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 };
    const dst_ip = [_]u8{ 0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2 };
    const src_mac = [_]u8{ 0x00, 0x11, 0x22, 0x33, 0x44, 0x55 };

    try buildRouterSolicit(src_ip, dst_ip, src_mac, &buf);

    const buf_data = mem.sliceConst(&buf);
    const rs = try parseRouterSolicit(buf_data);
    try testing.expectEqual(ICMPV6_ROUTER_SOLICIT, rs.hdr.msg_type);
    try testing.expectEqual(@as(u32, 0), rs.reserved);

    try testing.expect(buf.data_len >= 16);
    try testing.expectEqual(@as(u8, NDP_OPT_SRC_LINK_ADDR), buf_data[8]);
    try testing.expectEqual(@as(u8, 1), buf_data[9]);
    try testing.expectEqualSlices(u8, &src_mac, buf_data[10..16]);
}

test "icmpv6 router advert build and parse" {
    const testing = std.testing;

    var data: [256]u8 = undefined;
    var buf = mem.Buffer{
        .buf_addr = &data,
        .data_off = 256,
        .data_len = 0,
        .buf_len = 256,
        .owner_core = 0,
        .refcnt = 1,
        .ol_flags = 0,
        .next = null,
        .l2_len = 0,
        .l3_len = 0,
        .l4_len = 0,
        .seq = 0,
    };

    const src_ip = [_]u8{ 0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 };
    const dst_ip = [_]u8{ 0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 };
    const src_mac = [_]u8{ 0x00, 0x11, 0x22, 0x33, 0x44, 0x55 };

    try buildRouterAdvert(src_ip, dst_ip, 64, true, 1800, 30000, 1000, src_mac, &buf);

    const buf_data = mem.sliceConst(&buf);
    const ra = try parseRouterAdvert(buf_data);
    try testing.expectEqual(ICMPV6_ROUTER_ADVERT, ra.hdr.msg_type);
    try testing.expectEqual(@as(u8, 64), ra.hop_limit);
    try testing.expect(ra.flags & 0x80 != 0);
    try testing.expectEqual(@as(u16, 1800), ra.router_lifetime);
    try testing.expectEqual(@as(u32, 30000), ra.reachable_time);
    try testing.expectEqual(@as(u32, 1000), ra.retrans_timer);
}

test "icmpv6 handleMsg processes router advert" {
    const testing = std.testing;
 
    var cache = try NeighborCache.init(testing.allocator, 256);
    defer cache.deinit();

    var data: [256]u8 = undefined;
    var buf = mem.Buffer{
        .buf_addr = &data,
        .data_off = 256,
        .data_len = 0,
        .buf_len = 256,
        .owner_core = 0,
        .refcnt = 1,
        .ol_flags = 0,
        .next = null,
        .l2_len = 0,
        .l3_len = 0,
        .l4_len = 0,
        .seq = 0,
    };

    const src_ip = [_]u8{ 0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 };
    const dst_ip = [_]u8{ 0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 };
    const src_mac = [_]u8{ 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF };

    try buildRouterAdvert(src_ip, dst_ip, 64, true, 1800, 0, 0, src_mac, &buf);

    try handleMsg(&cache, &buf, src_ip, 0);

    const found = cache.lookup(src_ip, 0);
    try testing.expect(found != null);
    try testing.expectEqualSlices(u8, &src_mac, &found.?);
}
