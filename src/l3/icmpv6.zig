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
const ndp_mod = @import("ndp.zig");

pub const NdpState = ndp_mod.NdpState;
pub const NdpActionType = ndp_mod.NdpActionType;
pub const NdpAction = ndp_mod.NdpAction;
pub const computeSolicitedNodeIp = ndp_mod.computeSolicitedNodeIp;
pub const computeSolicitedNodeMac = ndp_mod.computeSolicitedNodeMac;
pub const computeMulticastMac = ndp_mod.computeMulticastMac;

/// ICMPv6 消息类型 (RFC 4443 / RFC 4861)
pub const ICMPV6_DEST_UNREACH: u8 = 1;
pub const ICMPV6_TIME_EXCEEDED: u8 = 3;
pub const ICMPV6_ECHO_REQUEST: u8 = 128;
pub const ICMPV6_ECHO_REPLY: u8 = 129;
pub const ICMPV6_ROUTER_SOLICIT: u8 = 133;
pub const ICMPV6_ROUTER_ADVERT: u8 = 134;
pub const ICMPV6_NEIGHBOR_SOLICIT: u8 = 135;
pub const ICMPV6_NEIGHBOR_ADVERT: u8 = 136;

/// RFC 4443 Type 1 目的不可达代码
pub const ICMPV6_CODE_NO_ROUTE: u8 = 0;
pub const ICMPV6_CODE_PROHIBITED: u8 = 1;
pub const ICMPV6_CODE_ADDR_UNREACH: u8 = 3;
pub const ICMPV6_CODE_PORT_UNREACH: u8 = 4;

/// RFC 4443 Type 3 超时代码
pub const ICMPV6_CODE_HOP_LIMIT_EXCEEDED: u8 = 0;
pub const ICMPV6_CODE_FRAG_REASSEMBLY_TIME_EXCEEDED: u8 = 1;

/// 差错报文回填原始包的字节上限（不含 IPv6 与 ICMPv6 头）
/// RFC 4443 §2.4：尽量多回填，但差错报文总长不得超过最小 IPv6 MTU，即 40 + 8 + 1232 = 1280
pub const ICMPV6_MAX_INVOKING: u16 = 1232;

/// RFC 4861 组播地址与常数
pub const ALL_ROUTERS_MULTICAST_IP: core.Ipv6Addr = [_]u8{
    0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2,
};
pub const ALL_NODES_MULTICAST_IP: core.Ipv6Addr = [_]u8{
    0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1,
};
pub const ALL_ROUTERS_MULTICAST_MAC: core.MacAddr = [_]u8{
    0x33, 0x33, 0x00, 0x00, 0x00, 0x02,
};
pub const ALL_NODES_MULTICAST_MAC: core.MacAddr = [_]u8{
    0x33, 0x33, 0x00, 0x00, 0x00, 0x01,
};
pub const MAX_RTR_SOLICITATIONS: u8 = 3;
pub const RTR_SOLICITATION_INTERVAL_NS: u64 = 4 * std.time.ns_per_s;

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

/// RFC 4443 目的不可达消息结构
pub const DestUnreachMsg = struct {
    hdr: Icmpv6Hdr,
    unused: u32,
};

/// RFC 4443 超时消息结构
pub const TimeExceededMsg = struct {
    hdr: Icmpv6Hdr,
    unused: u32,
};

/// 解析目的不可达消息
pub fn parseDestUnreach(buf: *mem.Buffer) core.Error!DestUnreachMsg {
    const data = mem.sliceConst(buf);
    if (data.len < 8) return core.Error.Invalid;
    return DestUnreachMsg{
        .hdr = Icmpv6Hdr{
            .msg_type = data[0],
            .code = data[1],
            .checksum = std.mem.readInt(u16, data[2..4], .big),
        },
        .unused = std.mem.readInt(u32, data[4..8], .big),
    };
}

/// 构建目的不可达消息 (Type 1)
pub fn buildDestUnreach(
    src_ip: core.Ipv6Addr,
    dst_ip: core.Ipv6Addr,
    code: u8,
    invoking_pkt: []const u8,
    buf: *mem.Buffer,
) core.Error!void {
    const copy_len = @min(invoking_pkt.len, @as(usize, ICMPV6_MAX_INVOKING));
    try mem.copyFrom(buf, invoking_pkt[0..copy_len]);

    const hdr_space = try mem.prepend(buf, 8);
    hdr_space[0] = ICMPV6_DEST_UNREACH;
    hdr_space[1] = code;
    std.mem.writeInt(u16, hdr_space[2..4], 0, .big);
    std.mem.writeInt(u32, hdr_space[4..8], 0, .big);

    const checksum = ~checksumIpv6(src_ip, dst_ip, mem.sliceConst(buf));
    std.mem.writeInt(u16, hdr_space[2..4], checksum, .big);
}

/// 解析超时消息
pub fn parseTimeExceeded(buf: *mem.Buffer) core.Error!TimeExceededMsg {
    const data = mem.sliceConst(buf);
    if (data.len < 8) return core.Error.Invalid;
    return TimeExceededMsg{
        .hdr = Icmpv6Hdr{
            .msg_type = data[0],
            .code = data[1],
            .checksum = std.mem.readInt(u16, data[2..4], .big),
        },
        .unused = std.mem.readInt(u32, data[4..8], .big),
    };
}

/// 构建超时消息 (Type 3)
pub fn buildTimeExceeded(
    src_ip: core.Ipv6Addr,
    dst_ip: core.Ipv6Addr,
    code: u8,
    invoking_pkt: []const u8,
    buf: *mem.Buffer,
) core.Error!void {
    const copy_len = @min(invoking_pkt.len, @as(usize, ICMPV6_MAX_INVOKING));
    try mem.copyFrom(buf, invoking_pkt[0..copy_len]);

    const hdr_space = try mem.prepend(buf, 8);
    hdr_space[0] = ICMPV6_TIME_EXCEEDED;
    hdr_space[1] = code;
    std.mem.writeInt(u16, hdr_space[2..4], 0, .big);
    std.mem.writeInt(u32, hdr_space[4..8], 0, .big);

    const checksum = ~checksumIpv6(src_ip, dst_ip, mem.sliceConst(buf));
    std.mem.writeInt(u16, hdr_space[2..4], checksum, .big);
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

/// 默认路由条目 (RFC 4861 路由器发现)
pub const DefaultRouter = struct {
    /// 路由器 IPv6 地址
    ip: core.Ipv6Addr,
    /// 路由器 MAC 地址
    mac: core.MacAddr,
    /// 路由器生存期（秒）
    lifetime_s: u16,
    /// 生存期过期时间戳 (纳秒)
    expires_ns: u64,
    /// 是否有效
    is_valid: bool,
    /// 通告前缀（若有）
    prefix: ?core.Ipv6Addr = null,
    /// 前缀长度
    prefix_len: u8 = 0,
    /// 链路 MTU
    mtu: u32 = 1280,
};

/// 邻居缓存条目 (RFC 4861 五态模型)
pub const NeighborEntry = struct {
    /// IP地址
    ip: core.Ipv6Addr,
    /// MAC地址
    mac: core.MacAddr,
    /// NUD 五状态机状态
    state: NdpState = .reachable,
    /// 是否为路由器
    is_router: bool = false,
    /// 是否可达（兼容旧字段）
    is_reachable: bool = true,
    /// 创建时间(纳秒)
    created_ns: u64 = 0,
    /// 过期时间(纳秒)
    expires_ns: u64 = 0,
    /// 当前状态已发送探测次数
    probes_sent: u8 = 0,
};

/// 邻居缓存与 RFC 4861 状态机引擎
pub const NeighborCache = struct {
    allocator: std.mem.Allocator,
    capacity: u32,
    /// 条目数组
    entries: []NeighborEntry,
    /// 条目数量
    count: u32,
    /// 学习到的默认网关
    default_router: ?DefaultRouter = null,
    /// REACHABLE 状态的保持时长（纳秒），由 `cfg.timers.ndp_cache_timeout_ms` 注入
    reachable_time_ns: u64 = DEFAULT_REACHABLE_TIME_NS,

    /// 默认可达期 (30秒)
    pub const DEFAULT_REACHABLE_TIME_NS: u64 = 30_000_000_000;
    /// 首个探测延迟 (5秒)
    pub const DELAY_FIRST_PROBE_TIME_NS: u64 = 5_000_000_000;
    /// 探测重传间隔 (1秒)
    pub const RETRANS_TIMER_NS: u64 = 1_000_000_000;
    /// 探测最大重传次数
    pub const MAX_MULTICAST_SOLICIT: u8 = 3;
    pub const MAX_UNICAST_SOLICIT: u8 = 3;

    /// 初始化邻居缓存
    pub fn init(allocator: std.mem.Allocator, capacity: u32) core.Error!NeighborCache {
        const entries = allocator.alloc(NeighborEntry, capacity) catch return core.Error.NoMem;
        return NeighborCache{
            .allocator = allocator,
            .capacity = capacity,
            .entries = entries,
            .count = 0,
            .default_router = null,
            .reachable_time_ns = DEFAULT_REACHABLE_TIME_NS,
        };
    }

    /// 设置 REACHABLE 保持时长（纳秒）；传 0 时回退到 RFC 4861 默认 30s
    pub fn setReachableTimeNs(self: *NeighborCache, reachable_time_ns: u64) void {
        self.reachable_time_ns = if (reachable_time_ns == 0) DEFAULT_REACHABLE_TIME_NS else reachable_time_ns;
    }

    /// 释放 ICMPv6 模块占用的所有资源
    pub fn deinit(self: *NeighborCache) void {
        self.allocator.free(self.entries);
    }

    /// 只读查找邻居 (兼容既有只读语义)
    pub fn lookup(self: *const NeighborCache, ip: core.Ipv6Addr, now_ns: u64) ?core.MacAddr {
        for (self.entries[0..self.count]) |entry| {
            if (ipv6AddrsEqual(entry.ip, ip)) {
                if (entry.is_reachable and (entry.expires_ns == 0 or now_ns < entry.expires_ns)) {
                    return entry.mac;
                }
                break;
            }
        }
        return null;
    }

    /// 查询邻居并推进 RFC 4861 状态流转 (REACHABLE -> STALE -> DELAY)
    pub fn lookupAndTouch(self: *NeighborCache, ip: core.Ipv6Addr, now_ns: u64) ?core.MacAddr {
        for (self.entries[0..self.count]) |*entry| {
            if (ipv6AddrsEqual(entry.ip, ip)) {
                switch (entry.state) {
                    .reachable => {
                        if (now_ns >= entry.expires_ns) {
                            entry.state = .stale;
                            entry.state = .delay;
                            entry.expires_ns = now_ns + DELAY_FIRST_PROBE_TIME_NS;
                        }
                        return entry.mac;
                    },
                    .stale => {
                        entry.state = .delay;
                        entry.expires_ns = now_ns + DELAY_FIRST_PROBE_TIME_NS;
                        return entry.mac;
                    },
                    .delay, .probe => {
                        return entry.mac;
                    },
                    .incomplete => {
                        return null;
                    },
                }
            }
        }
        return null;
    }

    /// 插入或直接刷新邻居为 REACHABLE
    pub fn insert(self: *NeighborCache, ip: core.Ipv6Addr, mac: core.MacAddr, is_router: bool, now_ns: u64) void {
        for (self.entries[0..self.count]) |*entry| {
            if (ipv6AddrsEqual(entry.ip, ip)) {
                entry.mac = mac;
                entry.is_router = is_router;
                entry.state = .reachable;
                entry.is_reachable = true;
                entry.expires_ns = now_ns + self.reachable_time_ns;
                entry.probes_sent = 0;
                return;
            }
        }

        if (self.count < self.capacity) {
            self.entries[self.count] = NeighborEntry{
                .ip = ip,
                .mac = mac,
                .state = .reachable,
                .is_router = is_router,
                .is_reachable = true,
                .created_ns = now_ns,
                .expires_ns = now_ns + self.reachable_time_ns,
                .probes_sent = 0,
            };
            self.count += 1;
        }
    }

    /// 处理收到的邻居通告 (RFC 4861 §7.2.5)
    pub fn onReceiveNa(
        self: *NeighborCache,
        ip: core.Ipv6Addr,
        mac: core.MacAddr,
        is_router: bool,
        solicited: bool,
        override: bool,
        now_ns: u64,
    ) bool {
        for (self.entries[0..self.count]) |*entry| {
            if (ipv6AddrsEqual(entry.ip, ip)) {
                entry.is_router = is_router;

                switch (entry.state) {
                    .incomplete => {
                        entry.mac = mac;
                        if (solicited) {
                            entry.state = .reachable;
                            entry.is_reachable = true;
                            entry.expires_ns = now_ns + self.reachable_time_ns;
                        } else {
                            entry.state = .stale;
                            entry.is_reachable = true;
                            entry.expires_ns = 0;
                        }
                        return true;
                    },
                    .reachable, .stale, .delay, .probe => {
                        const mac_same = std.mem.eql(u8, &entry.mac, &mac);
                        if (override or mac_same) {
                            entry.mac = mac;
                            if (solicited) {
                                entry.state = .reachable;
                                entry.is_reachable = true;
                                entry.expires_ns = now_ns + self.reachable_time_ns;
                            } else if (!mac_same) {
                                entry.state = .stale;
                                entry.is_reachable = true;
                            }
                        } else if (solicited and mac_same) {
                            entry.state = .reachable;
                            entry.is_reachable = true;
                            entry.expires_ns = now_ns + self.reachable_time_ns;
                        }
                        return true;
                    },
                }
            }
        }

        if (self.count < self.capacity) {
            self.entries[self.count] = NeighborEntry{
                .ip = ip,
                .mac = mac,
                .state = if (solicited) .reachable else .stale,
                .is_router = is_router,
                .is_reachable = true,
                .created_ns = now_ns,
                .expires_ns = if (solicited) now_ns + self.reachable_time_ns else 0,
                .probes_sent = 0,
            };
            self.count += 1;
            return true;
        }

        return false;
    }

    /// 上层确认拉回 (RFC 4861 §7.3.1: TCP ACK 正向确认)
    pub fn onUpperLayerConfirm(self: *NeighborCache, ip: core.Ipv6Addr, now_ns: u64) void {
        for (self.entries[0..self.count]) |*entry| {
            if (ipv6AddrsEqual(entry.ip, ip)) {
                if (entry.state == .delay or entry.state == .probe or entry.state == .stale) {
                    entry.state = .reachable;
                    entry.is_reachable = true;
                    entry.expires_ns = now_ns + self.reachable_time_ns;
                    entry.probes_sent = 0;
                }
                return;
            }
        }
    }

    /// 触发发包时的未解析探测检查
    pub fn onTransmitNeed(self: *NeighborCache, ip: core.Ipv6Addr, now_ns: u64) ?NdpAction {
        for (self.entries[0..self.count]) |*entry| {
            if (ipv6AddrsEqual(entry.ip, ip)) {
                return null;
            }
        }

        if (self.count < self.capacity) {
            const mcast_mac = computeSolicitedNodeMac(ip);
            self.entries[self.count] = NeighborEntry{
                .ip = ip,
                .mac = [_]u8{0} ** 6,
                .state = .incomplete,
                .is_router = false,
                .is_reachable = false,
                .created_ns = now_ns,
                .expires_ns = now_ns + RETRANS_TIMER_NS,
                .probes_sent = 1,
            };
            self.count += 1;

            return NdpAction{
                .action_type = .send_multicast_ns,
                .target_ip = ip,
                .dst_mac = mcast_mac,
            };
        }

        return null;
    }

    /// 周期时钟驱动 (推动超时老化、单播探测与重传控制)
    pub fn tick(self: *NeighborCache, now_ns: u64, actions_buf: []NdpAction) usize {
        var action_idx: usize = 0;
        var i: usize = 0;

        while (i < self.count) {
            var entry = &self.entries[i];
            var remove_entry = false;

            switch (entry.state) {
                .incomplete => {
                    if (now_ns >= entry.expires_ns) {
                        if (entry.probes_sent < MAX_MULTICAST_SOLICIT) {
                            entry.probes_sent += 1;
                            entry.expires_ns = now_ns + RETRANS_TIMER_NS;
                            if (action_idx < actions_buf.len) {
                                actions_buf[action_idx] = NdpAction{
                                    .action_type = .send_multicast_ns,
                                    .target_ip = entry.ip,
                                    .dst_mac = computeSolicitedNodeMac(entry.ip),
                                };
                                action_idx += 1;
                            }
                        } else {
                            if (action_idx < actions_buf.len) {
                                actions_buf[action_idx] = NdpAction{
                                    .action_type = .entry_failed,
                                    .target_ip = entry.ip,
                                    .dst_mac = entry.mac,
                                };
                                action_idx += 1;
                            }
                            remove_entry = true;
                        }
                    }
                },
                .reachable => {
                    if (now_ns >= entry.expires_ns) {
                        entry.state = .stale;
                    }
                },
                .stale => {},
                .delay => {
                    if (now_ns >= entry.expires_ns) {
                        entry.state = .probe;
                        entry.probes_sent = 1;
                        entry.expires_ns = now_ns + RETRANS_TIMER_NS;
                        if (action_idx < actions_buf.len) {
                            actions_buf[action_idx] = NdpAction{
                                .action_type = .send_unicast_ns,
                                .target_ip = entry.ip,
                                .dst_mac = entry.mac,
                            };
                            action_idx += 1;
                        }
                    }
                },
                .probe => {
                    if (now_ns >= entry.expires_ns) {
                        if (entry.probes_sent < MAX_UNICAST_SOLICIT) {
                            entry.probes_sent += 1;
                            entry.expires_ns = now_ns + RETRANS_TIMER_NS;
                            if (action_idx < actions_buf.len) {
                                actions_buf[action_idx] = NdpAction{
                                    .action_type = .send_unicast_ns,
                                    .target_ip = entry.ip,
                                    .dst_mac = entry.mac,
                                };
                                action_idx += 1;
                            }
                        } else {
                            if (action_idx < actions_buf.len) {
                                actions_buf[action_idx] = NdpAction{
                                    .action_type = .entry_failed,
                                    .target_ip = entry.ip,
                                    .dst_mac = entry.mac,
                                };
                                action_idx += 1;
                            }
                            remove_entry = true;
                        }
                    }
                },
            }

            if (remove_entry) {
                self.entries[i] = self.entries[self.count - 1];
                self.count -= 1;
            } else {
                i += 1;
            }
        }

        return action_idx;
    }

    /// 更新/失效默认路由器 (RFC 4861 §6.3.4)
    pub fn updateRouterAdvert(
        self: *NeighborCache,
        ra: RouterAdvert,
        src_ip: core.Ipv6Addr,
        src_mac: ?core.MacAddr,
        prefix: ?PrefixInfo,
        mtu: ?u32,
        now_ns: u64,
    ) void {
        if (ra.router_lifetime == 0) {
            // Lifetime 为 0 表示该路由器不能作为默认路由器，立即失效
            if (self.default_router) |dr| {
                if (ipv6AddrsEqual(dr.ip, src_ip)) {
                    self.default_router = null;
                }
            }
        } else {
            const mac = src_mac orelse (self.lookup(src_ip, now_ns) orelse [_]u8{0} ** 6);
            self.default_router = DefaultRouter{
                .ip = src_ip,
                .mac = mac,
                .lifetime_s = ra.router_lifetime,
                .expires_ns = now_ns + @as(u64, ra.router_lifetime) * std.time.ns_per_s,
                .is_valid = true,
                .prefix = if (prefix) |p| p.prefix else null,
                .prefix_len = if (prefix) |p| p.prefix_len else 0,
                .mtu = mtu orelse 1280,
            };
        }

        // 若有 MAC，更新邻居缓存
        if (src_mac) |mac| {
            const is_router = (ra.flags & 0x80) != 0;
            self.insert(src_ip, mac, is_router, now_ns);
        }
    }

    /// 获取有效的默认路由器 (若超时则返回 null)
    pub fn getDefaultRouter(self: *const NeighborCache, now_ns: u64) ?DefaultRouter {
        if (self.default_router) |dr| {
            if (dr.is_valid and now_ns < dr.expires_ns) {
                return dr;
            }
        }
        return null;
    }

    /// 清空默认路由器
    pub fn clearDefaultRouter(self: *NeighborCache) void {
        self.default_router = null;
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

/// 构建邻居请求消息（计算 IPv6 伪首部校验和）
pub fn buildNeighborSolicitWithIpv6(
    src_ip: core.Ipv6Addr,
    dst_ip: core.Ipv6Addr,
    target: core.Ipv6Addr,
    src_mac: ?core.MacAddr,
    buf: *mem.Buffer,
) core.Error!void {
    if (src_mac) |mac| {
        const opt_space = try mem.prepend(buf, 8);
        opt_space[0] = NDP_OPT_SRC_LINK_ADDR;
        opt_space[1] = 1;
        @memcpy(opt_space[2..8], &mac);
    }

    const hdr_space = try mem.prepend(buf, 24);
    hdr_space[0] = ICMPV6_NEIGHBOR_SOLICIT;
    hdr_space[1] = 0;
    std.mem.writeInt(u16, hdr_space[2..4], 0, .big);
    std.mem.writeInt(u32, hdr_space[4..8], 0, .big);
    @memcpy(hdr_space[8..24], &target);

    const checksum = ~checksumIpv6(src_ip, dst_ip, mem.sliceConst(buf));
    std.mem.writeInt(u16, hdr_space[2..4], checksum, .big);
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

    const opt_space = try mem.prepend(buf, 8);
    opt_space[0] = NDP_OPT_TARGET_LINK_ADDR;
    opt_space[1] = 1;
    @memcpy(opt_space[2..8], &mac);

    const hdr_space = try mem.prepend(buf, 24);
    hdr_space[0] = ICMPV6_NEIGHBOR_ADVERT;
    hdr_space[1] = 0;
    std.mem.writeInt(u16, hdr_space[2..4], 0, .big);
    std.mem.writeInt(u32, hdr_space[4..8], flags, .big);
    @memcpy(hdr_space[8..24], &target);
}

/// 构建邻居通告消息（计算 IPv6 伪首部校验和）
pub fn buildNeighborAdvertWithIpv6(
    src_ip: core.Ipv6Addr,
    dst_ip: core.Ipv6Addr,
    target: core.Ipv6Addr,
    mac: core.MacAddr,
    is_router: bool,
    solicited: bool,
    buf: *mem.Buffer,
) core.Error!void {
    var flags: u32 = 0;
    if (is_router) flags |= 0x80000000;
    if (solicited) flags |= 0x40000000;
    flags |= 0x20000000;

    const opt_space = try mem.prepend(buf, 8);
    opt_space[0] = NDP_OPT_TARGET_LINK_ADDR;
    opt_space[1] = 1;
    @memcpy(opt_space[2..8], &mac);

    const hdr_space = try mem.prepend(buf, 24);
    hdr_space[0] = ICMPV6_NEIGHBOR_ADVERT;
    hdr_space[1] = 0;
    std.mem.writeInt(u16, hdr_space[2..4], 0, .big);
    std.mem.writeInt(u32, hdr_space[4..8], flags, .big);
    @memcpy(hdr_space[8..24], &target);

    const checksum = ~checksumIpv6(src_ip, dst_ip, mem.sliceConst(buf));
    std.mem.writeInt(u16, hdr_space[2..4], checksum, .big);
}

/// 解析邻居请求消息
pub fn parseNeighborSolicit(buf: *mem.Buffer) core.Error!NeighborSolicit {
    const data = mem.sliceConst(buf);
    if (data.len < 24) return core.Error.Invalid;
    var target: core.Ipv6Addr = undefined;
    @memcpy(&target, data[8..24]);
    return NeighborSolicit{
        .hdr = Icmpv6Hdr{
            .msg_type = data[0],
            .code = data[1],
            .checksum = std.mem.readInt(u16, data[2..4], .big),
        },
        .reserved = std.mem.readInt(u32, data[4..8], .big),
        .target_addr = target,
    };
}

/// 解析邻居通告消息
pub fn parseNeighborAdvert(buf: *mem.Buffer) core.Error!NeighborAdvert {
    const data = mem.sliceConst(buf);
    if (data.len < 24) return core.Error.Invalid;
    var target: core.Ipv6Addr = undefined;
    @memcpy(&target, data[8..24]);
    return NeighborAdvert{
        .hdr = Icmpv6Hdr{
            .msg_type = data[0],
            .code = data[1],
            .checksum = std.mem.readInt(u16, data[2..4], .big),
        },
        .flags = std.mem.readInt(u32, data[4..8], .big),
        .target_addr = target,
    };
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
                var router_mac: ?core.MacAddr = null;
                var prefix_info: ?PrefixInfo = null;
                var mtu_val: ?u32 = null;

                var offset: usize = 16;
                while (offset + 2 <= data.len) {
                    const opt_type = data[offset];
                    const opt_len_bytes = @as(usize, data[offset + 1]) * 8;
                    if (opt_len_bytes == 0) break;
                    if (offset + opt_len_bytes > data.len) break;
                    if (opt_type == NDP_OPT_SRC_LINK_ADDR and opt_len_bytes >= 8) {
                        var mac: core.MacAddr = undefined;
                        @memcpy(&mac, data[offset + 2 .. offset + 8]);
                        router_mac = mac;
                    } else if (opt_type == NDP_OPT_PREFIX_INFO and opt_len_bytes >= 32) {
                        prefix_info = parsePrefixInfo(data[offset + 2 .. offset + opt_len_bytes]) catch null;
                    } else if (opt_type == NDP_OPT_MTU and opt_len_bytes >= 8) {
                        mtu_val = std.mem.readInt(u32, data[offset + 4 .. offset + 8][0..4], .big);
                    }
                    offset += opt_len_bytes;
                }
                cache.updateRouterAdvert(ra, src_ip, router_mac, prefix_info, mtu_val, now_ns);
            }
        },
        ICMPV6_NEIGHBOR_SOLICIT => {
            if (buf.data_len >= 24) {
                var offset: usize = 24;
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
        ICMPV6_NEIGHBOR_ADVERT => {
            if (buf.data_len >= 24) {
                const flags = std.mem.readInt(u32, data[4..8], .big);
                const is_router = (flags & 0x80000000) != 0;
                const solicited = (flags & 0x40000000) != 0;
                const override = (flags & 0x20000000) != 0;

                var target_addr: core.Ipv6Addr = undefined;
                @memcpy(&target_addr, data[8..24]);

                if (buf.data_len >= 32) {
                    var offset: usize = 24;
                    while (offset + 2 <= data.len) {
                        const opt_type = data[offset];
                        const opt_len_bytes = @as(usize, data[offset + 1]) * 8;
                        if (opt_len_bytes == 0) break;
                        if (offset + opt_len_bytes > data.len) break;
                        if (opt_type == NDP_OPT_TARGET_LINK_ADDR and opt_len_bytes >= 8) {
                            var mac: core.MacAddr = undefined;
                            @memcpy(&mac, data[offset + 2 .. offset + 8]);
                            _ = cache.onReceiveNa(target_addr, mac, is_router, solicited, override, now_ns);
                        }
                        offset += opt_len_bytes;
                    }
                }
            }
        },
        else => {},
    }
}

test "icmpv6: icmpv6 neighbor cache" {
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

test "icmpv6: icmpv6 neighbor cache honors configured reachable time" {
    const testing = std.testing;

    var cache = try NeighborCache.init(testing.allocator, 16);
    defer cache.deinit();

    // 未配置时沿用 RFC 4861 默认 30s
    try testing.expectEqual(NeighborCache.DEFAULT_REACHABLE_TIME_NS, cache.reachable_time_ns);

    // cfg.timers.ndp_cache_timeout_ms 注入后，REACHABLE 期按新值结束
    cache.setReachableTimeNs(2 * std.time.ns_per_s);
    const ip = [_]u8{ 0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x09 };
    const mac = [_]u8{ 0x02, 0, 0, 0, 0, 0x09 };
    cache.insert(ip, mac, false, 0);

    try testing.expect(cache.lookup(ip, std.time.ns_per_s) != null);
    try testing.expect(cache.lookup(ip, 2 * std.time.ns_per_s + 1) == null);

    // 传 0 回退到 RFC 默认值
    cache.setReachableTimeNs(0);
    try testing.expectEqual(NeighborCache.DEFAULT_REACHABLE_TIME_NS, cache.reachable_time_ns);
}

test "icmpv6: icmpv6 echo request" {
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

test "icmpv6: icmpv6 router solicit build and parse" {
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

test "icmpv6: icmpv6 router advert build and parse" {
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

test "icmpv6: icmpv6 handleMsg processes router advert" {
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

test "icmpv6: icmpv6 destination unreachable and time exceeded build and parse" {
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

    const src_ip = [_]u8{ 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 };
    const dst_ip = [_]u8{ 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2 };
    const invoking_pkt = "original-failing-ipv6-packet";

    // 1. Destination Unreachable (Code 4: Port Unreachable)
    try buildDestUnreach(src_ip, dst_ip, ICMPV6_CODE_PORT_UNREACH, invoking_pkt, &buf);
    try testing.expectEqual(@as(u16, 0xFFFF), checksumIpv6(src_ip, dst_ip, mem.sliceConst(&buf)));

    const unreach = try parseDestUnreach(&buf);
    try testing.expectEqual(ICMPV6_DEST_UNREACH, unreach.hdr.msg_type);
    try testing.expectEqual(ICMPV6_CODE_PORT_UNREACH, unreach.hdr.code);
    try testing.expectEqual(@as(u32, 0), unreach.unused);

    // 2. Time Exceeded (Code 0: Hop Limit Exceeded)
    buf.data_off = 256;
    buf.data_len = 0;
    try buildTimeExceeded(src_ip, dst_ip, ICMPV6_CODE_HOP_LIMIT_EXCEEDED, invoking_pkt, &buf);
    try testing.expectEqual(@as(u16, 0xFFFF), checksumIpv6(src_ip, dst_ip, mem.sliceConst(&buf)));

    const time_exc = try parseTimeExceeded(&buf);
    try testing.expectEqual(ICMPV6_TIME_EXCEEDED, time_exc.hdr.msg_type);
    try testing.expectEqual(ICMPV6_CODE_HOP_LIMIT_EXCEEDED, time_exc.hdr.code);
}

test "icmpv6: icmpv6 neighbor advert and solicit with ipv6 checksum" {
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
    const dst_ip = [_]u8{ 0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2 };
    const target = [_]u8{ 0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 };
    const mac = [_]u8{ 0x11, 0x22, 0x33, 0x44, 0x55, 0x66 };

    // NA with checksum
    try buildNeighborAdvertWithIpv6(src_ip, dst_ip, target, mac, false, true, &buf);
    try testing.expectEqual(@as(u16, 0xFFFF), checksumIpv6(src_ip, dst_ip, mem.sliceConst(&buf)));

    const na = try parseNeighborAdvert(&buf);
    try testing.expectEqual(ICMPV6_NEIGHBOR_ADVERT, na.hdr.msg_type);
    try testing.expectEqualSlices(u8, &target, &na.target_addr);

    // NS with checksum
    buf.data_off = 256;
    buf.data_len = 0;
    try buildNeighborSolicitWithIpv6(src_ip, dst_ip, target, mac, &buf);
    try testing.expectEqual(@as(u16, 0xFFFF), checksumIpv6(src_ip, dst_ip, mem.sliceConst(&buf)));

    const ns = try parseNeighborSolicit(&buf);
    try testing.expectEqual(ICMPV6_NEIGHBOR_SOLICIT, ns.hdr.msg_type);
    try testing.expectEqualSlices(u8, &target, &ns.target_addr);
}

test "icmpv6: icmpv6 default router discovery and lifetime expiration" {
    const testing = std.testing;

    var cache = try NeighborCache.init(testing.allocator, 16);
    defer cache.deinit();

    const router_ip = [_]u8{ 0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xfe };
    const router_mac = [_]u8{ 0x52, 0x54, 0x00, 0x12, 0x34, 0x56 };
    const prefix = [_]u8{ 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 };

    const ra = RouterAdvert{
        .hdr = Icmpv6Hdr{ .msg_type = ICMPV6_ROUTER_ADVERT, .code = 0, .checksum = 0 },
        .hop_limit = 64,
        .flags = 0x80,
        .router_lifetime = 1800,
        .reachable_time = 30000,
        .retrans_timer = 1000,
    };
    const prefix_info = PrefixInfo{
        .prefix_len = 64,
        .flags = PREFIX_FLAG_ON_LINK | PREFIX_FLAG_AUTO,
        .valid_lifetime = 86400,
        .preferred_lifetime = 14400,
        .prefix = prefix,
    };

    const now_ns: u64 = 1_000_000_000;
    cache.updateRouterAdvert(ra, router_ip, router_mac, prefix_info, 1500, now_ns);

    // 默认网关已学习
    const gw = cache.getDefaultRouter(now_ns);
    try testing.expect(gw != null);
    try testing.expectEqualSlices(u8, &router_ip, &gw.?.ip);
    try testing.expectEqualSlices(u8, &router_mac, &gw.?.mac);
    try testing.expectEqual(@as(u32, 1500), gw.?.mtu);
    try testing.expectEqual(@as(u8, 64), gw.?.prefix_len);
    try testing.expectEqualSlices(u8, &prefix, &gw.?.prefix.?);

    // Router Lifetime = 0 报文到达时立即撤销默认网关 (RFC 4861 §6.3.4)
    var zero_ra = ra;
    zero_ra.router_lifetime = 0;
    cache.updateRouterAdvert(zero_ra, router_ip, router_mac, null, null, now_ns + 1000);
    try testing.expect(cache.getDefaultRouter(now_ns + 1000) == null);
}
