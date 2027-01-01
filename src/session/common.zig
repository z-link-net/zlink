//! 会话表公共模块。
///
/// 功能说明：
/// - 定义会话表的核心通用数据结构和常量
/// - 提供泛型 ProtocolTable 实现，支持 TCP/UDP 协议表的热/冷数据分离
/// - 实现 PortMap（端口→槽位映射）和 WayCache（多路组相联端口缓存）
/// - 实现两级哈希索引（Level-1/Level-2 Group）加速查找
///
/// 关键数据结构：
/// - ProtocolTable: 泛型协议表，支持热/冷数据分离存储
/// - Shard: 哈希表分片，通过分片减少缓存争用
/// - SessionGroup: 8路组相联的快速查找组
/// - PortMap: 端口到槽位的直接映射
/// - WayCache: 多端口共享场景下的端口缓存
const std = @import("std");
const core = @import("../core/types.zig");
const types = @import("types.zig");

/// 默认哈希表大小（缺省回退值，可在配置中覆盖）
pub const DEFAULT_TABLE_SIZE: u32 = 262144;
pub const TABLE_SIZE = DEFAULT_TABLE_SIZE;
/// 默认最大会话数（缺省回退值，可在配置中覆盖）
pub const DEFAULT_MAX_SESSIONS: u32 = 131072;
pub const MAX_SESSIONS = DEFAULT_MAX_SESSIONS;
/// 无效索引标记
pub const INVALID_IDX = 0xFFFFFFFF;
/// 墓碑标记（用于开放寻址哈希表删除）
pub const TOMBSTONE_IDX = 0xFFFFFFFE;
/// 无效套接字 ID
pub const SOCKET_ID_INVALID: u32 = 0;

/// 端口→槽位单映射（非链表，用于监听器/通配符）
pub const PortMap = struct {
    allocator: std.mem.Allocator,
    buckets: []u32,
    mask: u32,

    /// 初始化端口映射
    pub fn init(allocator: std.mem.Allocator, size: u32) !PortMap {
        // 端口是 u16：分配完整域，使不同端口
        // 无论监听器容量如何配置都不会别名。
        _ = size;
        const port_count: u32 = @as(u32, std.math.maxInt(core.Port)) + 1;
        const buckets = try allocator.alloc(u32, port_count);
        @memset(buckets, INVALID_IDX);
        return .{ .allocator = allocator, .buckets = buckets, .mask = port_count - 1 };
    }

    /// 释放端口映射资源
    pub fn deinit(self: *PortMap) void {
        self.allocator.free(self.buckets);
    }

    /// 插入端口→槽位映射
    pub fn put(self: *PortMap, port: core.Port, slot: u32) void {
        self.buckets[@as(u32, port) & self.mask] = slot;
    }

    /// 移除端口映射
    pub fn remove(self: *PortMap, port: core.Port) void {
        self.buckets[@as(u32, port) & self.mask] = INVALID_IDX;
    }

    /// 根据端口查找映射的槽位
    pub fn get(self: *const PortMap, port: core.Port) u32 {
        return self.buckets[@as(u32, port) & self.mask];
    }
};

test "common: port map preserves colliding low-capacity ports" {
    var map = try PortMap.init(std.testing.allocator, 64);
    defer map.deinit();
    map.put(80, 1);
    map.put(144, 2);
    try std.testing.expectEqual(@as(u32, 1), map.get(80));
    try std.testing.expectEqual(@as(u32, 2), map.get(144));
    map.remove(80);
    try std.testing.expectEqual(INVALID_IDX, map.get(80));
    try std.testing.expectEqual(@as(u32, 2), map.get(144));
}

/// 8-way 组相联端口缓存，用于多连接共享端口场景（如通配符连接）
/// 相比 4-way，8-way 进一步减少单端口多连接场景下的缓存颠簸
pub const WAY_COUNT: u32 = 8;

/// 8-way 组相联端口缓存条目
const WayEntry = struct {
    port: core.Port = 0,
    slot: u32 = INVALID_IDX,
};

/// 8-way 组相联端口缓存，用于多连接共享端口场景（如通配符连接）
/// 相比 4-way，8-way 进一步减少单端口多连接场景下的缓存颠簸
pub const WayCache = struct {
    allocator: std.mem.Allocator,
    entries: []WayEntry,
    next_way: []u8,
    mask: u32,

    /// 初始化多路缓存
    pub fn init(allocator: std.mem.Allocator, size: u32) !WayCache {
        const entries = try allocator.alloc(WayEntry, size * WAY_COUNT);
        @memset(entries, .{ .port = 0, .slot = INVALID_IDX });
        const nw = try allocator.alloc(u8, size);
        @memset(nw, 0);
        return .{ .allocator = allocator, .entries = entries, .next_way = nw, .mask = size - 1 };
    }

    /// 释放多路缓存资源
    pub fn deinit(self: *WayCache) void {
        self.allocator.free(self.entries);
        self.allocator.free(self.next_way);
    }

    /// 插入端口→槽位映射（8-way 组相联替换策略）
    pub fn put(self: *WayCache, port: core.Port, slot: u32) void {
        const base = @as(u32, port) & self.mask;
        const bucket = base * WAY_COUNT;
        for (0..WAY_COUNT) |i| {
            const idx = bucket + i;
            if (self.entries[idx].port == port) {
                self.entries[idx].slot = slot;
                return;
            }
        }
        const nw = self.next_way[base];
        self.entries[bucket + nw] = .{ .port = port, .slot = slot };
        self.next_way[base] = @as(u8, @intCast((nw + 1) % WAY_COUNT));
    }

    /// 根据端口查找槽位
    pub fn get(self: *const WayCache, port: core.Port) u32 {
        const base = @as(u32, port) & self.mask;
        const bucket = base * WAY_COUNT;
        for (0..WAY_COUNT) |i| {
            const e = self.entries[bucket + i];
            if (e.port == port and e.slot != INVALID_IDX) {
                return e.slot;
            }
        }
        return INVALID_IDX;
    }

    /// 移除端口映射
    pub fn remove(self: *WayCache, port: core.Port) void {
        const base = @as(u32, port) & self.mask;
        const bucket = base * WAY_COUNT;
        for (0..WAY_COUNT) |i| {
            if (self.entries[bucket + i].port == port) {
                self.entries[bucket + i].slot = INVALID_IDX;
                return;
            }
        }
    }
};

/// 套接字索引条目：SocketId → 槽位映射
pub const SocketIndexEntry = struct {
    id: u32 = SOCKET_ID_INVALID,
    slot: u32 = INVALID_IDX,
};

/// 会话状态枚举（引擎内部使用）
pub const SessionState = enum(u8) {
    /// 关闭/未使用
    closed = 0,
    /// 监听中
    listening = 1,
    /// SYN 已发送
    syn_sent = 2,
    /// SYN 已接收
    syn_received = 3,
    /// 已建立连接
    established = 4,
    /// 主动关闭等待 FIN
    fin_wait_1 = 5,
    /// 主动关闭 FIN_WAIT_2
    fin_wait_2 = 6,
    /// 正在关闭
    closing = 7,
    /// 等待 2MSL
    time_wait = 8,
    /// 被动关闭等待
    close_wait = 9,
    /// 最后确认等待
    last_ack = 10,
    /// UDP 活跃
    udp_active = 11,
};

/// 8路组相联的会话组（用于两级哈希索引的快速查找）
/// control 数组存储每个槽位的 h2 哈希值（0x80 表示空）
/// slots 数组存储每个槽位对应的会话索引
pub const SessionGroup = struct {
    control: [8]u8 align(64),
    slots: [8]u32,
    _padding: [24]u8 = undefined,
};

/// 哈希表分片配置：分为 N 个独立分片以减少缓存争用和冲突链长度
/// 每个分片有独立的 buckets/level1_groups/level2_groups
/// 通过哈希高位选择分片，低位用于分片内部
pub const TABLE_SHARD_COUNT: u32 = 4;
pub const TABLE_SHARD_BITS: u32 = 2;
pub const TABLE_SHARD_SHIFT: u5 = 30;

/// 哈希表分片
pub const Shard = struct {
    /// 主哈希桶数组
    buckets: []u32,
    /// 一级组相联缓存
    level1_groups: []SessionGroup,
    /// 二级组相联缓存
    level2_groups: []SessionGroup,
    /// 分片内掩码
    mask: u32,
    /// group_count 为 2 的幂次时的组索引掩码；0 表示长度不是 2 的幂次（回退取模）
    group_mask: u32 = 0,
};

/// 热/冷数据分离的泛型协议表
/// Proto 为协议类型（TCP/UDP）
/// THot 为热数据（经常访问），TCold 为冷数据（不常访问）
/// 热数据：每个数据包处理都需要访问的字段（序列号、窗口、状态等）
/// 冷数据：仅在连接建立/关闭时访问的字段（初始参数、选项等）
pub fn ProtocolTable(comptime Proto: core.Proto, comptime THot: type, comptime TCold: type) type {
    return struct {
        const Self = @This();

        /// 内存分配器
        allocator: std.mem.Allocator,
        /// 热数据数组
        hot: []THot align(64),
        /// 冷数据数组
        cold: []TCold align(64),
        /// 分片数组
        shards: []Shard,
        /// 空闲链表头指针（复用已释放的槽位）
        free_head: u32,
        /// 已使用槽位上界（高水位标记）。历史任务10 2026-09-09:
        /// 原实现在 init 时把 all 槽位串进自由链表 + 全量 memset cold，
        /// 导致 max_sessions 个槽位的物理页在启动瞬间全部提交
        /// （16384 槽 ≈ 16MB/engine；131072 槽 ≈ 500MB/engine）。
        /// 现改为惰性高水位分配：物理页只在槽位首次 alloc 时触碰。
        next_free: u32,
        /// 最大槽位数
        max_sessions: u32,
        /// 当前已分配的会话数量
        count: u32 = 0,

        /// 初始化协议表
        pub fn init(allocator: std.mem.Allocator, size: u32, max_sessions: u32) !Self {
            // shard_size/group_count 的掩码与 group_mask 优化依赖 2 的幂次布局；
            // 最小 64 保证 shard_size>=16、group_count>=2。
            if (size < 64 or !std.math.isPowerOfTwo(size)) return error.InvalidTableSize;
            // 历史任务10: 仅预留虚拟地址空间，不触碰物理页。
            // allocator.alloc 不写内存 → 惰性按需提交（Linux demand paging）。
            const hot = try allocator.alloc(THot, max_sessions);
            const cold = try allocator.alloc(TCold, max_sessions);

            const shard_size = size / TABLE_SHARD_COUNT;
            const group_count = shard_size / 8;

            const shards = try allocator.alloc(Shard, TABLE_SHARD_COUNT);
            for (shards) |*shard| {
                shard.buckets = try allocator.alloc(u32, shard_size);
                @memset(shard.buckets, INVALID_IDX);

                shard.level1_groups = try allocator.alloc(SessionGroup, group_count);
                for (shard.level1_groups) |*g| {
                    @memset(&g.control, 0x80);
                    @memset(&g.slots, 0);
                }

                shard.level2_groups = try allocator.alloc(SessionGroup, group_count);
                for (shard.level2_groups) |*g| {
                    @memset(&g.control, 0x80);
                    @memset(&g.slots, 0);
                }

                shard.mask = shard_size - 1;
                shard.group_mask = if (std.math.isPowerOfTwo(group_count) and group_count > 1)
                    @as(u32, @intCast(group_count - 1))
                else
                    0;
            }

            return Self{
                .allocator = allocator,
                .hot = hot,
                .cold = cold,
                .shards = shards,
                .free_head = INVALID_IDX,
                .next_free = 0,
                .max_sessions = max_sessions,
            };
        }

        /// 释放协议表资源
        pub fn deinit(self: *Self) void {
            for (self.shards) |*shard| {
                self.allocator.free(shard.buckets);
                self.allocator.free(shard.level1_groups);
                self.allocator.free(shard.level2_groups);
            }
            self.allocator.free(self.shards);
            self.allocator.free(self.hot);
            self.allocator.free(self.cold);
        }

        /// 从空闲链表（复用槽）或高水位光标（新增槽）分配会话槽位。
        /// 高水位槽首次 alloc 时才初始化热数据字段并触碰 cold 页，（历史任务 10）
        /// 使物理内存与真实会话数成正比，消除启动即全量提交。
        pub fn alloc(self: *Self) !u32 {
            const idx = self.takeFreeSlot() orelse return core.Error.NoMem;
            self.count += 1;
            self.initHotOnAlloc(idx);
            self.initColdOnAlloc(idx);
            return idx;
        }

        /// 从空闲链表或高水位取槽（不递增 count，不初始化）。
        fn takeFreeSlot(self: *Self) ?u32 {
            if (self.free_head != INVALID_IDX) {
                const idx = self.free_head;
                self.free_head = self.hot[idx].next;
                return idx;
            }
            if (self.next_free < self.max_sessions) {
                const idx = self.next_free;
                self.next_free += 1;
                return idx;
            }
            return null;
        }

        /// 初始化（或重置）热数据槽位为待用状态。
        /// 高水位槽的物理页此前从未触碰，内存为 undefined，（历史任务 10）
        /// 必须用字段默认值整体重置（.= .{}），否则垃圾数据会污染
        /// last_rx_ns/pcb_id/generation/state 等非显式设置字段。
        fn initHotOnAlloc(self: *Self, idx: u32) void {
            self.hot[idx] = .{};
            const h = &self.hot[idx];
            h.key.proto = Proto;
            h.slot_index = @as(u32, @intCast(idx + 1));
            h.next = INVALID_IDX;
            h.in_use = true;
        }

        /// 清零（或调用 reset()）冷数据槽位。
        fn initColdOnAlloc(self: *Self, idx: u32) void {
            @memset(std.mem.asBytes(&self.cold[idx]), 0);
            if (@hasDecl(TCold, "reset")) {
                self.cold[idx].reset();
            }
        }

        /// 释放会话槽位，将其加回空闲链表
        pub fn free(self: *Self, idx: u32) void {
            self.hot[idx].in_use = false;
            self.hot[idx].next = self.free_head;
            self.free_head = idx;
            self.count -= 1;
        }

        /// 返回完整的 32 位哈希（不屏蔽高位），用于 shard 选择
        /// 使用种子 seed 对 key 进行哈希计算，完整哈希值的高位用于分片选择，低位用于组内匹配
        pub inline fn hashKeyFull(self: *const Self, key: types.PcbKey, seed: [16]u8) u32 {
            _ = self;
            return types.hashKeyWithSeed(key, seed);
        }

        /// 返回屏蔽后的哈希值（仅保留低位），用于传统调用兼容（分片前段查找）
        pub inline fn hashKey(self: *const Self, key: types.PcbKey, seed: [16]u8) u32 {
            _ = self;
            return types.hashKeyWithSeed(key, seed);
        }

        /// 从完整哈希中提取分片索引（取哈希值的高位作为分片 ID）
        inline fn shardIndex(full_hash: u32) usize {
            return @as(usize, full_hash >> TABLE_SHARD_SHIFT) & (TABLE_SHARD_COUNT - 1);
        }

        /// 获取对应分片（只读）
        pub inline fn getShard(self: *const Self, full_hash: u32) *const Shard {
            return &self.shards[shardIndex(full_hash)];
        }

        /// 获取对应分片（可变引用）
        inline fn getShardMut(self: *Self, full_hash: u32) *Shard {
            return &self.shards[shardIndex(full_hash)];
        }

        /// 计算二级哈希值（用于 Level-2 Group 索引）
        /// 使用 avalanche 函数处理一级哈希，减少组间冲突
        inline fn hashKeyL2(h1: u32, mask: u32) u32 {
            var h = h1;
            h ^= h >> 16;
            h = h *% 0x85ebca6b;
            h ^= h >> 13;
            h = h *% 0xc2b2ae35;
            h ^= h >> 16;
            return h & mask;
        }

        /// 根据 key 查找会话（使用内部哈希计算）
        pub fn find(self: *const Self, key: types.PcbKey, seed: [16]u8) ?*THot {
            const full_hash = self.hashKeyFull(key, seed);
            return self.findByHash(key, full_hash);
        }

        /// 组索引：group_count 为 2 的幂次时用掩码替代运行时整数取模。
        inline fn groupIndex(shard: *const Shard, value: u32, groups_len: usize) usize {
            if (shard.group_mask != 0) return @as(usize, value) & @as(usize, shard.group_mask);
            if (groups_len <= 1) return 0;
            return @as(usize, value) % groups_len;
        }

        /// 根据预计算哈希值查找会话
        /// 查找顺序：Level-1 Group → Level-2 Group → 主哈希桶链表
        pub fn findByHash(self: *const Self, key: types.PcbKey, full_hash: u32) ?*THot {
            const shard = self.getShard(full_hash);
            const h1 = full_hash & shard.mask;
            const h2_ctrl = @as(u8, @intCast(full_hash & 0x7F));

            const g1_idx = groupIndex(shard, h1 >> 3, shard.level1_groups.len);
            if (self.findInGroup(&shard.level1_groups[g1_idx], h2_ctrl, key)) |s| return s;

            const h2 = hashKeyL2(h1, shard.mask);
            const g2_idx = groupIndex(shard, h2 >> 3, shard.level2_groups.len);
            if (self.findInGroup(&shard.level2_groups[g2_idx], h2_ctrl, key)) |s| return s;

            var idx = shard.buckets[h1];
            while (idx != INVALID_IDX) {
                const s = &self.hot[idx];
                if (s.in_use and std.meta.eql(s.key, key)) return s;
                idx = s.next;
            }
            return null;
        }

        /// 在组相联缓存中查找会话
        /// 使用 SIMD 友好的逐槽位比较 control 数组，匹配则校验完整 key
        inline fn findInGroup(self: *const Self, group: *const SessionGroup, h2_ctrl: u8, key: types.PcbKey) ?*THot {
            const control_vec: @Vector(8, u8) = group.control;
            const target: @Vector(8, u8) = @splat(h2_ctrl);
            const mask = @as(u8, @bitCast(control_vec == target));

            if (mask != 0) {
                var m = mask;
                while (m != 0) {
                    const bit = @ctz(m);
                    const s_idx = group.slots[bit];
                    const s = &self.hot[s_idx];
                    if (s.in_use and std.meta.eql(s.key, key)) return s;
                    m &= m - 1;
                }
            }
            return null;
        }

        /// 将会话绑定到哈希索引中
        /// 插入优先级：Level-1 Group → Level-2 Group → 主哈希桶链表
        pub fn bind(self: *Self, session: *THot, full_hash: u32) void {
            const shard = self.getShardMut(full_hash);
            const h1 = full_hash & shard.mask;
            const h2_ctrl = @as(u8, @intCast(full_hash & 0x7F));
            const slot_idx = @as(u32, @intCast((@intFromPtr(session) - @intFromPtr(self.hot.ptr)) / @sizeOf(THot)));
            session.next = INVALID_IDX;

            const g1_idx = groupIndex(shard, h1 >> 3, shard.level1_groups.len);
            if (self.insertIntoGroup(&shard.level1_groups[g1_idx], h2_ctrl, slot_idx)) return;

            const h2 = hashKeyL2(h1, shard.mask);
            const g2_idx = groupIndex(shard, h2 >> 3, shard.level2_groups.len);
            if (self.insertIntoGroup(&shard.level2_groups[g2_idx], h2_ctrl, slot_idx)) return;

            var idx = shard.buckets[h1];
            while (idx != INVALID_IDX) {
                if (idx == slot_idx) return;
                idx = self.hot[idx].next;
            }

            session.next = shard.buckets[h1];
            shard.buckets[h1] = slot_idx;
        }

        /// 从哈希索引中解绑会话
        /// 查找与 bind 一致，从对应的组或链表中删除
        pub fn unbind(self: *Self, session: *THot, full_hash: u32) void {
            const shard = self.getShardMut(full_hash);
            const h1 = full_hash & shard.mask;
            const h2_ctrl = @as(u8, @intCast(full_hash & 0x7F));
            const slot_idx = @as(u32, @intCast((@intFromPtr(session) - @intFromPtr(self.hot.ptr)) / @sizeOf(THot)));

            const g1_idx = groupIndex(shard, h1 >> 3, shard.level1_groups.len);
            if (self.removeFromGroup(&shard.level1_groups[g1_idx], h2_ctrl, slot_idx)) {
                session.next = INVALID_IDX;
                return;
            }

            const h2 = hashKeyL2(h1, shard.mask);
            const g2_idx = groupIndex(shard, h2 >> 3, shard.level2_groups.len);
            if (self.removeFromGroup(&shard.level2_groups[g2_idx], h2_ctrl, slot_idx)) {
                session.next = INVALID_IDX;
                return;
            }

            var cur_idx = &shard.buckets[h1];
            while (cur_idx.* != INVALID_IDX) {
                if (cur_idx.* == slot_idx) {
                    cur_idx.* = self.hot[slot_idx].next;
                    session.next = INVALID_IDX;
                    return;
                }
                cur_idx = &self.hot[cur_idx.*].next;
            }
            session.next = INVALID_IDX;
        }

        /// 获取哈希承载结构的占用统计
        ///
        /// 口径（2026-10-31，fix-plan 附录 B F-17）：`bind()` 优先把条目放进
        /// Level-1/Level-2 组相联，只有两级组都满时才落到主桶链。历史实现只遍历
        /// `shard.buckets`，常态负载下（组未满）统计因此恒为 0。本表不知道哈希
        /// 种子，无法按 h1 反推条目归属，只能把两类承载结构都当作“承载槽”统一计数：
        /// - 主桶链深度 = 链上条目数；
        /// - 组深度 = 该组已占用的路数（≤ 8）。
        /// `max_chain` 是单槽最大条目数，`avg_depth_x100` 是非空槽平均条目数 ×100。
        pub fn bucketStatsAll(self: *const Self) struct { max_chain: u32, avg_depth_x100: u32 } {
            var total_depth: u64 = 0;
            var non_empty: u64 = 0;
            var max_chain: u32 = 0;

            for (self.shards) |*shard| {
                for (shard.buckets) |head_idx| {
                    const depth = self.chainDepth(head_idx);
                    if (depth == 0) continue;
                    total_depth += depth;
                    non_empty += 1;
                    if (depth > max_chain) max_chain = depth;
                }
                inline for (.{ shard.level1_groups, shard.level2_groups }) |groups| {
                    for (groups) |*group| {
                        const depth = groupOccupancy(group);
                        if (depth == 0) continue;
                        total_depth += depth;
                        non_empty += 1;
                        if (depth > max_chain) max_chain = depth;
                    }
                }
            }

            const avg_depth_x100: u32 = if (non_empty == 0)
                0
            else
                @intCast((total_depth * 100) / non_empty);

            return .{ .max_chain = max_chain, .avg_depth_x100 = avg_depth_x100 };
        }

        /// 统计单条主哈希桶链上的条目数（带环路保护）
        fn chainDepth(self: *const Self, head_idx: u32) u32 {
            var depth: u32 = 0;
            var idx = head_idx;
            var guard: usize = 0;
            while (idx != INVALID_IDX and guard < self.hot.len) : (guard += 1) {
                if (idx >= self.hot.len) break;
                depth += 1;
                idx = self.hot[idx].next;
            }
            return depth;
        }

        /// 统计单个组相联组的已占用路数
        /// 空位哨兵为 0x80（与 `insertIntoGroup` / `removeFromGroup` 一致），
        /// 因为写入的 control 值是 `full_hash & 0x7F`，不会与哨兵相撞
        fn groupOccupancy(group: *const SessionGroup) u32 {
            const control_vec: @Vector(8, u8) = group.control;
            const empty: @Vector(8, u8) = @splat(0x80);
            const occupied = @as(u8, @bitCast(control_vec != empty));
            return @as(u32, @popCount(occupied));
        }

        /// 获取指定分片的 Level-1 或 Level-2 Group
        pub fn getShardGroups(self: *const Self, full_hash: u32, comptime level: enum { l1, l2 }) *const SessionGroup {
            const shard = self.getShard(full_hash);
            const h1 = full_hash & shard.mask;
            const h2 = if (level == .l1) h1 else hashKeyL2(h1, shard.mask);
            const g_idx = groupIndex(shard, h2 >> 3, if (level == .l1) shard.level1_groups.len else shard.level2_groups.len);
            return if (level == .l1) &shard.level1_groups[g_idx] else &shard.level2_groups[g_idx];
        }

        inline fn insertIntoGroup(self: *Self, group: *SessionGroup, h2_ctrl: u8, slot_idx: u32) bool {
            _ = self;
            for (0..8) |i| {
                if (group.control[i] == 0x80) {
                    group.control[i] = h2_ctrl;
                    group.slots[i] = slot_idx;
                    return true;
                }
            }
            return false;
        }

        inline fn removeFromGroup(self: *Self, group: *SessionGroup, h2_ctrl: u8, slot_idx: u32) bool {
            _ = self;
            for (0..8) |i| {
                if (group.control[i] == h2_ctrl and group.slots[i] == slot_idx) {
                    group.control[i] = 0x80;
                    group.slots[i] = 0;
                    return true;
                }
            }
            return false;
        }
    };
}

test "common: protocol table validates power-of-two size and sets group_mask" {
    const testing = std.testing;
    const TestHot = struct { next: u32 = INVALID_IDX, in_use: bool = false };
    const TestCold = struct {};

    try testing.expectError(error.InvalidTableSize, ProtocolTable(.tcp, TestHot, TestCold).init(testing.allocator, 32, 16));
    try testing.expectError(error.InvalidTableSize, ProtocolTable(.tcp, TestHot, TestCold).init(testing.allocator, 96, 16));

    var table = try ProtocolTable(.tcp, TestHot, TestCold).init(testing.allocator, 128, 32);
    defer table.deinit();
    // size=128 → shard_size=32 → group_count=4 → group_mask=3
    for (table.shards) |shard| {
        try testing.expectEqual(@as(u32, 3), shard.group_mask);
        try testing.expectEqual(@as(u32, 31), shard.mask);
        try testing.expectEqual(@as(usize, 4), shard.level1_groups.len);
    }
}
