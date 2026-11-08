/// IPv4 路由表模块
/// IPv4 routing table module
///
/// 功能说明：
/// - 基于 DXR 算法的 24-8 LPM（最长前缀匹配）路由表
/// - Level 1: 前 24 位直接查找表（2^24 × 4 B = 64 MiB，首次 addRoute 时懒分配）
/// - Level 2: 后 8 位查找表（当掩码 > 24）
/// - 支持增量热更新（RCU 风格）
/// - O(1) 最长前缀匹配
const std = @import("std");
const core = @import("../core/types.zig");

/// 路由表条目
pub const RouteEntry = struct {
    /// 前缀地址（网络字节序）
    prefix: core.Ipv4Addr,
    /// 掩码长度
    mask_len: u8,
    /// 网关地址（0 表示直连）
    gateway: core.Ipv4Addr, // 0 = directly connected
    /// 出接口索引
    iface_idx: u32,
    /// 路由度量值
    metric: u32,
};

/// 简单的 DXR 启发的 24-8 LPM 路由表
/// Level 1: 前 24 位直查表（`1 << 24` 个 u32 = 64 MiB，懒分配；不是 16 MB）
/// Level 2: 后 8 位查找表 (如果掩码 > 24)
///
/// 内存说明：64 MiB 是**单实例**成本，`calculateMemorySize()` 不包含它（路由表按需创建）。
/// 多核多实例部署时按实例数线性放大，若只做静态路由可考虑改成二级表或直接哈希匹配。
pub const RouteTable = struct {
    allocator: std.mem.Allocator,

    // dir24 存储的是直接下一跳索引，或者指向 dir8 的偏移量
    // 最高位 = 0: 表示直接命中，低 31 位是下一跳索引
    // 最高位 = 1: 表示掩码 > 24，低 31 位是 dir8_table 的索引基址
    /// 24 位直接查找表
    dir24: ?[]u32,
    /// 8 位扩展查找表
    dir8: std.ArrayList(u32),
    /// 默认路由索引
    default_route_idx: u32 = 0,

    /// 路由条目列表
    entries: std.ArrayList(RouteEntry),

    /// 初始化路由表
    /// 参数 allocator: 内存分配器
    /// 返回: 初始化后的路由表指针
    pub fn init(allocator: std.mem.Allocator) !*RouteTable {
        const rt = try allocator.create(RouteTable);
        errdefer allocator.destroy(rt);

        rt.* = .{
            .allocator = allocator,
            .dir24 = null,
            .dir8 = try std.ArrayList(u32).initCapacity(allocator, 0),
            .default_route_idx = 0,
            .entries = try std.ArrayList(RouteEntry).initCapacity(allocator, 0),
        };

        // 索引 0 保留为空路由
        try rt.entries.append(allocator, RouteEntry{
            .prefix = 0,
            .mask_len = 0,
            .gateway = 0,
            .iface_idx = 0,
            .metric = 0xFFFFFFFF,
        });

        return rt;
    }

    /// 释放路由表
    pub fn deinit(self: *RouteTable) void {
        if (self.dir24) |dir24| self.allocator.free(dir24);
        self.dir8.deinit(self.allocator);
        self.entries.deinit(self.allocator);
        self.allocator.destroy(self);
    }

    fn ensureDir24(self: *RouteTable) ![]u32 {
        if (self.dir24 == null) {
            const dir24 = try self.allocator.alloc(u32, 1 << 24);
            if (self.default_route_idx == 0) {
                @memset(dir24, 0);
            } else {
                @memset(dir24, self.default_route_idx);
            }
            self.dir24 = dir24;
        }
        return self.dir24.?;
    }

    /// 添加路由条目
    /// 参数 prefix: 前缀地址
    /// 参数 mask_len: 掩码长度
    /// 参数 gateway: 网关地址
    /// 参数 iface_idx: 出接口索引
    /// 参数 metric: 路由度量值
    pub fn addRoute(self: *RouteTable, prefix: core.Ipv4Addr, mask_len: u8, gateway: core.Ipv4Addr, iface_idx: u32, metric: u32) !void {
        if (mask_len > 32) return error.InvalidMask;

        const entry_idx = @as(u32, @intCast(self.entries.items.len));
        try self.entries.append(self.allocator, .{
            .prefix = prefix,
            .mask_len = mask_len,
            .gateway = gateway,
            .iface_idx = iface_idx,
            .metric = metric,
        });

        if (mask_len == 0) {
            self.default_route_idx = entry_idx;
            if (self.dir24 == null) return;
        } else {
            _ = try self.ensureDir24();
        }

        // 增量热更新 (RCU 风格)
        // 避免了每次添加路由时对 16MB 的 dir24 数组进行全量 memset 和重新遍历
        try self.incrementalUpdate(entry_idx);
    }

    /// 删除路由条目
    /// 参数 prefix: 前缀地址
    /// 参数 mask_len: 掩码长度
    pub fn removeRoute(self: *RouteTable, prefix: core.Ipv4Addr, mask_len: u8) !void {
        if (mask_len > 32) return error.InvalidMask;

        var found_idx: ?u32 = null;
        for (self.entries.items, 0..) |entry, idx| {
            if (idx == 0) continue;
            if (entry.prefix == prefix and entry.mask_len == mask_len) {
                found_idx = @intCast(idx);
                break;
            }
        }

        const target_idx = found_idx orelse return;

        if (target_idx == self.default_route_idx) {
            self.default_route_idx = 0;
        }

        _ = self.entries.orderedRemove(target_idx);

        for (self.entries.items, 0..) |*entry, idx| {
            if (idx == 0) continue;
            if (entry.mask_len == 0 and self.default_route_idx == 0) {
                self.default_route_idx = @intCast(idx);
            }
        }

        try self.rebuild();
    }

    /// 增量更新路由表
    fn incrementalUpdate(self: *RouteTable, entry_idx: u32) !void {
        const dir24 = self.dir24 orelse return;
        const entry = self.entries.items[entry_idx];

        if (entry.mask_len == 0) {
            // 默认路由
            var idx24: u32 = 0;
            while (idx24 < (1 << 24)) : (idx24 += 1) {
                const val = @atomicLoad(u32, &dir24[idx24], .acquire);

                if ((val & 0x8000_0000) != 0) {
                    const dir8_base = val & 0x7FFF_FFFF;
                    var j: u32 = 0;
                    while (j < 256) : (j += 1) {
                        const old_idx = @atomicLoad(u32, &self.dir8.items[dir8_base + j], .acquire);
                        const old_mask_len = if (old_idx == 0) 0 else self.entries.items[old_idx].mask_len;
                        if (entry.mask_len >= old_mask_len) {
                            @atomicStore(u32, &self.dir8.items[dir8_base + j], entry_idx, .release);
                        }
                    }
                } else {
                    const old_idx = val;
                    const old_mask_len = if (old_idx == 0) 0 else self.entries.items[old_idx].mask_len;
                    if (entry.mask_len >= old_mask_len) {
                        @atomicStore(u32, &dir24[idx24], entry_idx, .release);
                    }
                }
            }
        } else if (entry.mask_len <= 24) {
            const shift = 32 - entry.mask_len;
            const base = entry.prefix >> @as(u5, @intCast(shift));
            const count = @as(u32, 1) << @as(u5, @intCast(24 - entry.mask_len));

            var i: u32 = 0;
            while (i < count) : (i += 1) {
                const idx24 = (base << @as(u5, @intCast(24 - entry.mask_len))) + i;
                const val = @atomicLoad(u32, &dir24[idx24], .acquire);

                if ((val & 0x8000_0000) != 0) {
                    // 已经被细化到 dir8，遍历 dir8 块进行增量覆盖
                    const dir8_base = val & 0x7FFF_FFFF;
                    if (dir8_base + 256 <= self.dir8.items.len) {
                        var j: u32 = 0;
                        while (j < 256) : (j += 1) {
                            const old_idx = @atomicLoad(u32, &self.dir8.items[dir8_base + j], .acquire);
                            const old_mask_len = if (old_idx == 0) 0 else self.entries.items[old_idx].mask_len;
                            if (entry.mask_len >= old_mask_len) {
                                @atomicStore(u32, &self.dir8.items[dir8_base + j], entry_idx, .release);
                            }
                        }
                    }
                } else {
                    const old_idx = val;
                    const old_mask_len = if (old_idx == 0) 0 else self.entries.items[old_idx].mask_len;
                    if (entry.mask_len >= old_mask_len) {
                        @atomicStore(u32, &dir24[idx24], entry_idx, .release);
                    }
                }
            }
        } else {
            // mask_len > 24
            const idx24 = entry.prefix >> 8;
            var dir8_base: u32 = 0;
            const val = @atomicLoad(u32, &dir24[idx24], .acquire);

            if ((val & 0x8000_0000) == 0) {
                // 需要分配一个新的 dir8 块
                const old_idx = val;
                dir8_base = @as(u32, @intCast(self.dir8.items.len));
                try self.dir8.appendNTimes(self.allocator, old_idx, 256);
                // 发布新的 dir8 块指针
                @atomicStore(u32, &dir24[idx24], 0x8000_0000 | dir8_base, .release);
            } else {
                dir8_base = val & 0x7FFF_FFFF;
            }

            const shift = 32 - entry.mask_len;
            const base = (entry.prefix & 0xFF) >> @as(u5, @intCast(shift));
            const count = @as(u32, 1) << @as(u5, @intCast(32 - entry.mask_len));

            var i: u32 = 0;
            while (i < count) : (i += 1) {
                const idx8 = (base << @as(u5, @intCast(32 - entry.mask_len))) + i;
                const old_idx = @atomicLoad(u32, &self.dir8.items[dir8_base + idx8], .acquire);
                const old_mask_len = if (old_idx == 0) 0 else self.entries.items[old_idx].mask_len;
                if (entry.mask_len >= old_mask_len) {
                    @atomicStore(u32, &self.dir8.items[dir8_base + idx8], entry_idx, .release);
                }
            }
        }
    }

    /// 全量重建路由表结构 (保留用于垃圾回收或碎片整理)
    fn rebuild(self: *RouteTable) !void {
        const dir24 = self.dir24 orelse return;
        if (self.default_route_idx == 0) {
            @memset(dir24, 0);
        } else {
            @memset(dir24, self.default_route_idx);
        }
        self.dir8.clearRetainingCapacity();

        // 按 mask_len 从小到大排序 (短前缀先插入，长前缀后插入会覆盖)
        const sorted_indices = try self.allocator.alloc(u32, self.entries.items.len - 1);
        defer self.allocator.free(sorted_indices);

        for (sorted_indices, 0..) |*item, i| {
            item.* = @as(u32, @intCast(i + 1));
        }

        const SortContext = struct {
            entries: []const RouteEntry,
            /// 路由条目比较函数（用于排序，先按前缀长度降序，再按 metric）
            pub fn lessThan(ctx: @This(), a: u32, b: u32) bool {
                return ctx.entries[a].mask_len < ctx.entries[b].mask_len;
            }
        };
        std.mem.sort(u32, sorted_indices, SortContext{ .entries = self.entries.items }, SortContext.lessThan);

        for (sorted_indices) |entry_idx| {
            const entry = self.entries.items[entry_idx];

            if (entry.mask_len <= 24) {
                const shift = 32 - entry.mask_len;
                const base = entry.prefix >> @as(u5, @intCast(shift));
                const count = @as(u32, 1) << @as(u5, @intCast(24 - entry.mask_len));

                var i: u32 = 0;
                while (i < count) : (i += 1) {
                    const idx24 = (base << @as(u5, @intCast(24 - entry.mask_len))) + i;
                    // 如果该槽位已经被更长的前缀转换成了 dir8 (最高位为1)，则只更新 dir8 中的条目
                    if ((dir24[idx24] & 0x8000_0000) != 0) {
                        const dir8_base = dir24[idx24] & 0x7FFF_FFFF;
                        var j: u32 = 0;
                        while (j < 256) : (j += 1) {
                            if (self.dir8.items[dir8_base + j] == 0) {
                                self.dir8.items[dir8_base + j] = entry_idx;
                            }
                        }
                    } else {
                        dir24[idx24] = entry_idx;
                    }
                }
            } else {
                // mask_len > 24
                const idx24 = entry.prefix >> 8;
                var dir8_base: u32 = 0;

                if ((dir24[idx24] & 0x8000_0000) == 0) {
                    // 需要分配一个 dir8 块
                    const old_entry = dir24[idx24];
                    dir8_base = @as(u32, @intCast(self.dir8.items.len));
                    try self.dir8.appendNTimes(old_entry, 256);
                    dir24[idx24] = 0x8000_0000 | dir8_base;
                } else {
                    dir8_base = dir24[idx24] & 0x7FFF_FFFF;
                }

                const shift = 32 - entry.mask_len;
                const base = (entry.prefix & 0xFF) >> @as(u5, @intCast(shift));
                const count = @as(u32, 1) << @as(u5, @intCast(32 - entry.mask_len));

                var i: u32 = 0;
                while (i < count) : (i += 1) {
                    const idx8 = (base << @as(u5, @intCast(32 - entry.mask_len))) + i;
                    self.dir8.items[dir8_base + idx8] = entry_idx;
                }
            }
        }
    }

    /// O(1) 最长前缀匹配
    /// 参数 ip: 目标 IP 地址
    /// 返回: 匹配到的路由条目，未匹配则返回 null
    pub fn lookup(self: *const RouteTable, ip: core.Ipv4Addr) ?*const RouteEntry {
        const dir24 = self.dir24 orelse {
            if (self.default_route_idx == 0) return null;
            return &self.entries.items[self.default_route_idx];
        };
        const idx24 = ip >> 8;
        const val = @atomicLoad(u32, &dir24[idx24], .acquire);

        var entry_idx: u32 = 0;
        if ((val & 0x8000_0000) != 0) {
            const dir8_base = val & 0x7FFF_FFFF;
            const idx8 = ip & 0xFF;
            entry_idx = @atomicLoad(u32, &self.dir8.items[dir8_base + idx8], .acquire);
        } else {
            entry_idx = val;
        }

        if (entry_idx == 0) return null;
        return &self.entries.items[entry_idx];
    }
};

test "route: route table lpm" {
    const testing = std.testing;
    var rt = try RouteTable.init(testing.allocator);
    defer rt.deinit();

    // Default route
    try rt.addRoute(0x0000_0000, 0, 0xC0A80101, 1, 100);
    // 192.168.1.0/24
    try rt.addRoute(0xC0A8_0100, 24, 0, 1, 10);
    // 192.168.1.128/25
    try rt.addRoute(0xC0A8_0180, 25, 0xC0A80102, 2, 10);
    // 10.0.0.0/8
    try rt.addRoute(0x0A00_0000, 8, 0x0A000001, 3, 10);

    // Test 1: Match /25
    const r1 = rt.lookup(0xC0A8_0181).?;
    try testing.expectEqual(@as(u8, 25), r1.mask_len);
    try testing.expectEqual(@as(u32, 2), r1.iface_idx);

    // Test 2: Match /24
    const r2 = rt.lookup(0xC0A8_0105).?;
    try testing.expectEqual(@as(u8, 24), r2.mask_len);
    try testing.expectEqual(@as(u32, 1), r2.iface_idx);

    // Test 3: Match /8
    const r3 = rt.lookup(0x0A02_0304).?;
    try testing.expectEqual(@as(u8, 8), r3.mask_len);
    try testing.expectEqual(@as(u32, 3), r3.iface_idx);

    // Test 4: Default route
    const r4 = rt.lookup(0x0808_0808).?;
    try testing.expectEqual(@as(u8, 0), r4.mask_len);
    try testing.expectEqual(@as(u32, 0xC0A80101), r4.gateway);
}
