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
pub const Icmpv6Hdr = packed struct {
    /// 消息类型
    msg_type: u8,
    /// 代码
    code: u8,
    /// 校验和
    checksum: u16,
};

/// Echo消息结构
/// Echo message structure
pub const EchoMsg = packed struct {
    hdr: Icmpv6Hdr,
    /// 标识符
    identifier: u16,
    /// 序列号
    sequence: u16,
};

/// 邻居请求消息
/// Neighbor Solicitation message
pub const NeighborSolicit = packed struct {
    hdr: Icmpv6Hdr,
    /// 保留字段
    reserved: u32,
    /// 目标地址
    target_addr: core.Ipv6Addr,
};

/// 邻居通告消息
/// Neighbor Advertisement message
pub const NeighborAdvert = packed struct {
    hdr: Icmpv6Hdr,
    /// 标志位 (R=路由器, S=请求, O=覆盖)
    flags: u32,
    /// 目标地址
    target_addr: core.Ipv6Addr,
};

/// NDP选项类型
/// NDP option types
pub const NDP_OPT_SRC_LINK_ADDR: u8 = 1;
pub const NDP_OPT_TARGET_LINK_ADDR: u8 = 2;
pub const NDP_OPT_PREFIX_INFO: u8 = 3;
pub const NDP_OPT_MTU: u8 = 5;

/// NDP选项头
/// NDP option header
pub const NdpOptHdr = packed struct {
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
    /// 条目数组
    entries: [NEIGHBOR_CACHE_SIZE]NeighborEntry,
    /// 条目数量
    count: u32,

    /// 缓存大小
    pub const NEIGHBOR_CACHE_SIZE: u32 = 256;
    /// 默认有效期(30秒)
    pub const DEFAULT_REACHABLE_TIME_NS: u64 = 30_000_000_000;

    /// 初始化邻居缓存
    pub fn init() NeighborCache {
        return NeighborCache{
            .entries = undefined,
            .count = 0,
        };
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

        if (self.count < NEIGHBOR_CACHE_SIZE) {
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
pub fn parse(buf: *mem.Buffer) core.Error!Icmpv6Hdr {
    if (buf.len < @sizeOf(Icmpv6Hdr)) return core.Error.Invalid;

    const data = mem.slice(buf);
    const hdr_ptr: *const Icmpv6Hdr = @ptrCast(@alignCast(data[0..@sizeOf(Icmpv6Hdr)]));
    return hdr_ptr.*;
}

/// 写入ICMPv6头
pub fn write(buf: *mem.Buffer, hdr: Icmpv6Hdr) core.Error!void {
    const hdr_space = try mem.prepend(buf, @sizeOf(Icmpv6Hdr));
    @memcpy(hdr_space, std.mem.asBytes(&hdr));
}

/// 构建Echo Request消息
pub fn buildEchoRequest(identifier: u16, sequence: u16, payload: []const u8, buf: *mem.Buffer) core.Error!void {
    try mem.copyFrom(buf, payload);

    const echo = EchoMsg{
        .hdr = Icmpv6Hdr{
            .msg_type = ICMPV6_ECHO_REQUEST,
            .code = 0,
            .checksum = 0,
        },
        .identifier = std.mem.nativeToBig(u16, identifier),
        .sequence = std.mem.nativeToBig(u16, sequence),
    };

    const hdr_space = try mem.prepend(buf, @sizeOf(EchoMsg));
    @memcpy(hdr_space, std.mem.asBytes(&echo));
}

/// 构建Echo Reply消息
pub fn buildEchoReply(identifier: u16, sequence: u16, payload: []const u8, buf: *mem.Buffer) core.Error!void {
    try mem.copyFrom(buf, payload);

    const echo = EchoMsg{
        .hdr = Icmpv6Hdr{
            .msg_type = ICMPV6_ECHO_REPLY,
            .code = 0,
            .checksum = 0,
        },
        .identifier = std.mem.nativeToBig(u16, identifier),
        .sequence = std.mem.nativeToBig(u16, sequence),
    };

    const hdr_space = try mem.prepend(buf, @sizeOf(EchoMsg));
    @memcpy(hdr_space, std.mem.asBytes(&echo));
}

/// 构建邻居请求消息
pub fn buildNeighborSolicit(target: core.Ipv6Addr, buf: *mem.Buffer) core.Error!void {
    const ns = NeighborSolicit{
        .hdr = Icmpv6Hdr{
            .msg_type = ICMPV6_NEIGHBOR_SOLICIT,
            .code = 0,
            .checksum = 0,
        },
        .reserved = 0,
        .target_addr = target,
    };

    const hdr_space = try mem.prepend(buf, @sizeOf(NeighborSolicit));
    @memcpy(hdr_space, std.mem.asBytes(&ns));
}

/// 构建邻居通告消息
pub fn buildNeighborAdvert(target: core.Ipv6Addr, mac: core.MacAddr, is_router: bool, solicited: bool, buf: *mem.Buffer) core.Error!void {
    var flags: u32 = 0;
    if (is_router) flags |= 0x80000000;
    if (solicited) flags |= 0x40000000;
    flags |= 0x20000000;

    const na = NeighborAdvert{
        .hdr = Icmpv6Hdr{
            .msg_type = ICMPV6_NEIGHBOR_ADVERT,
            .code = 0,
            .checksum = 0,
        },
        .flags = std.mem.nativeToBig(u32, flags),
        .target_addr = target,
    };

    const hdr_space = try mem.prepend(buf, @sizeOf(NeighborAdvert));
    @memcpy(hdr_space, std.mem.asBytes(&na));

    const opt = NdpOptHdr{
        .opt_type = NDP_OPT_TARGET_LINK_ADDR,
        .opt_len = 1,
    };
    const opt_space = try mem.append(buf, std.mem.asBytes(&opt));
    _ = opt_space;

    try mem.append(buf, &mac);
}

/// 处理ICMPv6消息
pub fn handleMsg(cache: *NeighborCache, buf: *mem.Buffer, src_ip: core.Ipv6Addr, now_ns: u64) core.Error!void {
    _ = src_ip;
    const hdr = try parse(buf);
    const data = mem.slice(buf);

    switch (hdr.msg_type) {
        ICMPV6_ECHO_REQUEST => {},
        ICMPV6_NEIGHBOR_SOLICIT => {
            if (buf.len >= @sizeOf(NeighborSolicit)) {
                const ns_ptr: *const NeighborSolicit = @ptrCast(@alignCast(data[0..@sizeOf(NeighborSolicit)]));
                _ = ns_ptr;
            }
        },
        ICMPV6_NEIGHBOR_ADVERT => {
            if (buf.len >= @sizeOf(NeighborAdvert)) {
                const na_ptr: *const NeighborAdvert = @ptrCast(@alignCast(data[0..@sizeOf(NeighborAdvert)]));
                const flags = std.mem.bigToNative(u32, na_ptr.flags);
                const is_router = (flags & 0x80000000) != 0;

                if (buf.len > @sizeOf(NeighborAdvert) + @sizeOf(NdpOptHdr)) {
                    const opt_off = @sizeOf(NeighborAdvert);
                    const opt_ptr: *const NdpOptHdr = @ptrCast(@alignCast(data[opt_off .. opt_off + @sizeOf(NdpOptHdr)]));
                    if (opt_ptr.opt_type == NDP_OPT_TARGET_LINK_ADDR and opt_ptr.opt_len >= 1) {
                        const mac_off = opt_off + @sizeOf(NdpOptHdr);
                        if (buf.len >= mac_off + 6) {
                            var mac: core.MacAddr = undefined;
                            @memcpy(&mac, data[mac_off .. mac_off + 6]);
                            cache.insert(na_ptr.target_addr, mac, is_router, now_ns);
                        }
                    }
                }
            }
        },
        else => {},
    }
}

test "icmpv6 neighbor cache" {
    const testing = std.testing;

    var cache = NeighborCache.init();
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
        .data = &data,
        .head = 128,
        .len = 0,
        .capacity = 128,
        .owner_core = 0,
        .refcnt = 1,
        .flags = .{},
    };

    const payload = "hello";
    try buildEchoRequest(1234, 1, payload, &buf);

    try testing.expect(buf.len >= @sizeOf(EchoMsg) + payload.len);

    const view = try parse(&buf);
    try testing.expectEqual(ICMPV6_ECHO_REQUEST, view.msg_type);
}
