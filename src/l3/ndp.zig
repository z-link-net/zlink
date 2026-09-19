/// 用户态 ICMPv6 邻居发现协议 (NDP) 与状态机引擎
/// User-Space ICMPv6 Neighbor Discovery Protocol (RFC 4861 / RFC 4291 / RFC 2464)
///
/// 功能说明：
/// - RFC 4861 邻居不可达检测 (NUD) 完整五状态机：INCOMPLETE, REACHABLE, STALE, DELAY, PROBE
/// - 上层正向确认 (Upper-layer Reachability Confirmation, 如 TCP ACK) 快速拉回
/// - Solicited-Node 组播 IPv6 与以太网组播 MAC 地址计算 (RFC 4291 §2.7.1, RFC 2464 §7)
/// - 定时器驱动与探测重传控制 (单播/组播 NS 触发)

const std = @import("std");
const core = @import("../core/types.zig");

/// RFC 4861 邻居缓存条目五状态
pub const NdpState = enum(u8) {
    /// 地址解析进行中，已发送组播 NS，等待 NA
    incomplete = 0,
    /// 邻居已知且在有效期内可达
    reachable = 1,
    /// 可达期已过，暂无双向确认，等待发包触发
    stale = 2,
    /// 已有报文发出，等待 5 秒上层确认
    delay = 3,
    /// 未获得上层确认，正在单播发送 NS 探测
    probe = 4,
};

/// RFC 4861 规范默认时间与重传常数
pub const NdpConstants = struct {
    /// 默认可达期 (30 秒)
    pub const REACHABLE_TIME_NS: u64 = 30 * std.time.ns_per_s;
    /// 首个单播探测延迟期 (5 秒)
    pub const DELAY_FIRST_PROBE_TIME_NS: u64 = 5 * std.time.ns_per_s;
    /// 重传探测间隔 (1 秒)
    pub const RETRANS_TIMER_NS: u64 = 1 * std.time.ns_per_s;
    /// 组播 NS 最大探测次数 (3 次)
    pub const MAX_MULTICAST_SOLICIT: u8 = 3;
    /// 单播 NS 最大探测次数 (3 次)
    pub const MAX_UNICAST_SOLICIT: u8 = 3;
};

/// NDP 状态机输出动作类型
pub const NdpActionType = enum(u8) {
    none = 0,
    /// 发送组播 NS 请求 (目标为被请求节点组播 MAC)
    send_multicast_ns,
    /// 发送单播 NS 探测 (目标为已知单播 MAC)
    send_unicast_ns,
    /// 邻居不可达判定确认，条目已清除
    entry_failed,
};

/// NDP 状态机输出动作事件
pub const NdpAction = struct {
    action_type: NdpActionType,
    target_ip: core.Ipv6Addr,
    dst_mac: core.MacAddr,
};

/// 邻居缓存条目
pub const NdpNeighborEntry = struct {
    /// IPv6 地址
    ip: core.Ipv6Addr,
    /// 链路层 MAC 地址
    mac: core.MacAddr,
    /// 当前 NUD 状态
    state: NdpState,
    /// 是否为路由器
    is_router: bool,
    /// 条目创建时间 (纳秒)
    created_ns: u64,
    /// 最后更新/确认时间 (纳秒)
    updated_ns: u64,
    /// 当前状态超时时间戳 (纳秒)
    state_timeout_ns: u64,
    /// 当前状态已发送探测次数
    probes_sent: u8,
};

/// 计算单播/任播 IPv6 对应的 Solicited-Node Multicast IPv6 地址 (RFC 4291 §2.7.1)
/// 格式: FF02::1:FFxx:xxxx (后 24 位取自单播 IPv6 地址的最后 24 位)
pub fn computeSolicitedNodeIp(unicast_ip: core.Ipv6Addr) core.Ipv6Addr {
    var mcast = [_]u8{0} ** 16;
    mcast[0] = 0xff;
    mcast[1] = 0x02;
    mcast[11] = 0x01;
    mcast[12] = 0xff;
    mcast[13] = unicast_ip[13];
    mcast[14] = unicast_ip[14];
    mcast[15] = unicast_ip[15];
    return mcast;
}

/// 计算 IPv6 组播地址对应的以太网组播 MAC 地址 (RFC 2464 §7)
/// 格式: 33:33:xx:xx:xx:xx (后 32 位取自 IPv6 组播地址后 32 位)
pub fn computeMulticastMac(mcast_ip: core.Ipv6Addr) core.MacAddr {
    return [6]u8{
        0x33,
        0x33,
        mcast_ip[12],
        mcast_ip[13],
        mcast_ip[14],
        mcast_ip[15],
    };
}

/// 直接根据单播 IPv6 地址计算对应的以太网被请求节点组播 MAC (33:33:FF:xx:xx:xx)
pub fn computeSolicitedNodeMac(unicast_ip: core.Ipv6Addr) core.MacAddr {
    return [6]u8{
        0x33,
        0x33,
        0xff,
        unicast_ip[13],
        unicast_ip[14],
        unicast_ip[15],
    };
}

/// 比较两个 IPv6 地址是否相等
pub inline fn ipv6Equals(a: core.Ipv6Addr, b: core.Ipv6Addr) bool {
    return std.mem.eql(u8, &a, &b);
}

/// 用户态 RFC 4861 NDP 邻居缓存与状态机驱动引擎
pub const NdpCache = struct {
    allocator: std.mem.Allocator,
    capacity: u32,
    entries: []NdpNeighborEntry,
    count: u32,

    /// 初始化邻居缓存
    pub fn init(allocator: std.mem.Allocator, capacity: u32) core.Error!NdpCache {
        const entries = allocator.alloc(NdpNeighborEntry, capacity) catch return core.Error.NoMem;
        return NdpCache{
            .allocator = allocator,
            .capacity = capacity,
            .entries = entries,
            .count = 0,
        };
    }

    /// 释放缓存
    pub fn deinit(self: *NdpCache) void {
        self.allocator.free(self.entries);
    }

    /// 查询邻居 MAC 地址
    /// 状态流转依据 RFC 4861 §7.3.3：
    /// - REACHABLE: 若在有效期内，直接返回 MAC
    /// - STALE: 发包触发流转到 DELAY，设置 5 秒等待定时器，并返回已有 MAC 继续转发
    /// - DELAY / PROBE: 返回已有 MAC
    /// - INCOMPLETE: 尚无 MAC，返回 null
    pub fn lookup(self: *NdpCache, ip: core.Ipv6Addr, now_ns: u64) ?core.MacAddr {
        for (self.entries[0..self.count]) |*entry| {
            if (ipv6Equals(entry.ip, ip)) {
                switch (entry.state) {
                    .reachable => {
                        if (now_ns >= entry.state_timeout_ns) {
                            // 逾期进入 STALE
                            entry.state = .stale;
                            // 立即由于当前查询发包跃迁至 DELAY
                            entry.state = .delay;
                            entry.state_timeout_ns = now_ns + NdpConstants.DELAY_FIRST_PROBE_TIME_NS;
                        }
                        return entry.mac;
                    },
                    .stale => {
                        // 有流量要发往该邻居，由 STALE 转为 DELAY
                        entry.state = .delay;
                        entry.state_timeout_ns = now_ns + NdpConstants.DELAY_FIRST_PROBE_TIME_NS;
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

    /// 上层有数据包需要发往目标 IP，但尚未解析 MAC 时调用
    /// 若不存在该条目，则创建 INCOMPLETE 条目，并返回需要发送的组播 NS 动作
    pub fn onTransmitNeed(self: *NdpCache, ip: core.Ipv6Addr, now_ns: u64) ?NdpAction {
        for (self.entries[0..self.count]) |*entry| {
            if (ipv6Equals(entry.ip, ip)) {
                if (entry.state == .incomplete) {
                    // 已在解析中，等待重传定时器或 NA，避免高频暴发 NS
                    return null;
                }
                return null;
            }
        }

        if (self.count < self.capacity) {
            const mcast_mac = computeSolicitedNodeMac(ip);
            self.entries[self.count] = NdpNeighborEntry{
                .ip = ip,
                .mac = [_]u8{0} ** 6,
                .state = .incomplete,
                .is_router = false,
                .created_ns = now_ns,
                .updated_ns = now_ns,
                .state_timeout_ns = now_ns + NdpConstants.RETRANS_TIMER_NS,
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

    /// 处理收到的邻居通告 (Neighbor Advertisement)
    /// 遵循 RFC 4861 §7.2.5 规范：
    /// - 若处于 INCOMPLETE：更新 MAC 并直接跃迁为 REACHABLE
    /// - 若处于 REACHABLE/STALE/DELAY/PROBE：
    ///   - 若 override 为 true 或当前记录与收到 MAC 相同：更新 MAC，若 solicited 为 true 跃迁为 REACHABLE
    pub fn onReceiveNa(
        self: *NdpCache,
        ip: core.Ipv6Addr,
        mac: core.MacAddr,
        is_router: bool,
        solicited: bool,
        override: bool,
        now_ns: u64,
    ) bool {
        for (self.entries[0..self.count]) |*entry| {
            if (ipv6Equals(entry.ip, ip)) {
                entry.is_router = is_router;
                entry.updated_ns = now_ns;

                switch (entry.state) {
                    .incomplete => {
                        entry.mac = mac;
                        if (solicited) {
                            entry.state = .reachable;
                            entry.state_timeout_ns = now_ns + NdpConstants.REACHABLE_TIME_NS;
                        } else {
                            entry.state = .stale;
                            entry.state_timeout_ns = 0;
                        }
                        return true;
                    },
                    .reachable, .stale, .delay, .probe => {
                        const mac_same = std.mem.eql(u8, &entry.mac, &mac);
                        if (override or mac_same) {
                            entry.mac = mac;
                            if (solicited) {
                                entry.state = .reachable;
                                entry.state_timeout_ns = now_ns + NdpConstants.REACHABLE_TIME_NS;
                            } else if (!mac_same) {
                                entry.state = .stale;
                            }
                        } else if (solicited and mac_same) {
                            entry.state = .reachable;
                            entry.state_timeout_ns = now_ns + NdpConstants.REACHABLE_TIME_NS;
                        }
                        return true;
                    },
                }
            }
        }

        // 若条目不存在且非请求通告，按需新增条目为 STALE (RFC 4861 §7.2.5)
        if (self.count < self.capacity) {
            self.entries[self.count] = NdpNeighborEntry{
                .ip = ip,
                .mac = mac,
                .state = if (solicited) .reachable else .stale,
                .is_router = is_router,
                .created_ns = now_ns,
                .updated_ns = now_ns,
                .state_timeout_ns = if (solicited) now_ns + NdpConstants.REACHABLE_TIME_NS else 0,
                .probes_sent = 0,
            };
            self.count += 1;
            return true;
        }

        return false;
    }

    /// 上层正向确认 (RFC 4861 §7.3.1: Upper-layer Reachability Confirmation)
    /// 当收到上层 TCP 确认包 (ACK) 证实前向数据已成功递达时调用
    /// 将 DELAY / PROBE / STALE 状态直接拉回 REACHABLE
    pub fn onUpperLayerConfirm(self: *NdpCache, ip: core.Ipv6Addr, now_ns: u64) void {
        for (self.entries[0..self.count]) |*entry| {
            if (ipv6Equals(entry.ip, ip)) {
                if (entry.state == .delay or entry.state == .probe or entry.state == .stale) {
                    entry.state = .reachable;
                    entry.updated_ns = now_ns;
                    entry.state_timeout_ns = now_ns + NdpConstants.REACHABLE_TIME_NS;
                    entry.probes_sent = 0;
                }
                return;
            }
        }
    }

    /// 周期时钟驱动 (推动状态机超时、单播探测与重传控制)
    /// 参数 actions_buf: 接收待执行动作数组 (如发送 NS 或通知失败)
    /// 返回生成的动作数量
    pub fn tick(self: *NdpCache, now_ns: u64, actions_buf: []NdpAction) usize {
        var action_idx: usize = 0;
        var i: usize = 0;

        while (i < self.count) {
            var entry = &self.entries[i];
            var remove_entry = false;

            switch (entry.state) {
                .incomplete => {
                    if (now_ns >= entry.state_timeout_ns) {
                        if (entry.probes_sent < NdpConstants.MAX_MULTICAST_SOLICIT) {
                            entry.probes_sent += 1;
                            entry.state_timeout_ns = now_ns + NdpConstants.RETRANS_TIMER_NS;
                            if (action_idx < actions_buf.len) {
                                actions_buf[action_idx] = NdpAction{
                                    .action_type = .send_multicast_ns,
                                    .target_ip = entry.ip,
                                    .dst_mac = computeSolicitedNodeMac(entry.ip),
                                };
                                action_idx += 1;
                            }
                        } else {
                            // 探测超限，判定不可达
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
                    if (now_ns >= entry.state_timeout_ns) {
                        // ReachableTime 满，转入 STALE
                        entry.state = .stale;
                    }
                },
                .stale => {
                    // STALE 状态无超时动作，直至下次发包
                },
                .delay => {
                    if (now_ns >= entry.state_timeout_ns) {
                        // 5 秒未收到上层确认，转入 PROBE 并立即发送第 1 次单播 NS 探测
                        entry.state = .probe;
                        entry.probes_sent = 1;
                        entry.state_timeout_ns = now_ns + NdpConstants.RETRANS_TIMER_NS;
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
                    if (now_ns >= entry.state_timeout_ns) {
                        if (entry.probes_sent < NdpConstants.MAX_UNICAST_SOLICIT) {
                            entry.probes_sent += 1;
                            entry.state_timeout_ns = now_ns + NdpConstants.RETRANS_TIMER_NS;
                            if (action_idx < actions_buf.len) {
                                actions_buf[action_idx] = NdpAction{
                                    .action_type = .send_unicast_ns,
                                    .target_ip = entry.ip,
                                    .dst_mac = entry.mac,
                                };
                                action_idx += 1;
                            }
                        } else {
                            // 单播探测超限，判定邻居不可达，移除条目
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
                // 删除条目 (快速移动末尾覆盖)
                self.entries[i] = self.entries[self.count - 1];
                self.count -= 1;
            } else {
                i += 1;
            }
        }

        return action_idx;
    }
};
