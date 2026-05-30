const std = @import("std");
const core = @import("../core/types.zig");
const types = @import("types.zig");

pub const TABLE_SIZE = 131072;
pub const MAX_SESSIONS = 65536;
pub const INVALID_IDX = 0xFFFFFFFF;
pub const TOMBSTONE_IDX = 0xFFFFFFFE;
pub const SOCKET_ID_INVALID: u32 = 0;

/// 端口→槽位单映射（非链表，用于监听器/通配符）
pub const PortMap = struct {
    allocator: std.mem.Allocator,
    buckets: []u32,
    mask: u32,

    pub fn init(allocator: std.mem.Allocator, size: u32) !PortMap {
        const buckets = try allocator.alloc(u32, size);
        @memset(buckets, INVALID_IDX);
        return .{ .allocator = allocator, .buckets = buckets, .mask = size - 1 };
    }

    pub fn deinit(self: *PortMap) void {
        self.allocator.free(self.buckets);
    }

    pub fn put(self: *PortMap, port: core.Port, slot: u32) void {
        self.buckets[@as(u32, port) & self.mask] = slot;
    }

    pub fn remove(self: *PortMap, port: core.Port) void {
        self.buckets[@as(u32, port) & self.mask] = INVALID_IDX;
    }

    pub fn get(self: *const PortMap, port: core.Port) u32 {
        return self.buckets[@as(u32, port) & self.mask];
    }
};

/// 8-way 组相联端口缓存，用于多连接共享端口场景（如通配符连接）
/// 相比 4-way，8-way 进一步减少单端口多连接场景下的缓存颠簸
pub const WAY_COUNT: u32 = 8;

const WayEntry = struct {
    port: core.Port = 0,
    slot: u32 = INVALID_IDX,
};

pub const WayCache = struct {
    allocator: std.mem.Allocator,
    entries: []WayEntry,
    next_way: []u8,
    mask: u32,

    pub fn init(allocator: std.mem.Allocator, size: u32) !WayCache {
        const entries = try allocator.alloc(WayEntry, size * WAY_COUNT);
        @memset(entries, .{ .port = 0, .slot = INVALID_IDX });
        const nw = try allocator.alloc(u8, size);
        @memset(nw, 0);
        return .{ .allocator = allocator, .entries = entries, .next_way = nw, .mask = size - 1 };
    }

    pub fn deinit(self: *WayCache) void {
        self.allocator.free(self.entries);
        self.allocator.free(self.next_way);
    }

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

pub const SocketIndexEntry = struct {
    id: u32 = SOCKET_ID_INVALID,
    slot: u32 = INVALID_IDX,
};

pub const SessionState = enum(u8) {
    closed = 0,
    listening = 1,
    syn_sent = 2,
    syn_received = 3,
    established = 4,
    fin_wait_1 = 5,
    fin_wait_2 = 6,
    closing = 7,
    time_wait = 8,
    close_wait = 9,
    last_ack = 10,
    udp_active = 11,
};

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

pub const Shard = struct {
    buckets: []u32,
    level1_groups: []SessionGroup,
    level2_groups: []SessionGroup,
    mask: u32,
};

pub fn ProtocolTable(comptime Proto: core.Proto, comptime THot: type, comptime TCold: type) type {
    return struct {
        const Self = @This();

        allocator: std.mem.Allocator,
        hot: []THot,
        cold: []TCold,
        shards: []Shard,
        free_head: u32,
        count: u32 = 0,

        pub fn init(allocator: std.mem.Allocator, size: u32, max_sessions: u32) !Self {
            const hot = try allocator.alloc(THot, max_sessions);
            for (hot, 0..) |*h, i| {
                @memset(std.mem.asBytes(h), 0);
                h.key.proto = Proto;
                h.slot_index = @as(u32, @intCast(i + 1));
                h.next = if (i < max_sessions - 1) @as(u32, @intCast(i + 1)) else INVALID_IDX;
                h.in_use = false;
            }

            const cold = try allocator.alloc(TCold, max_sessions);
            @memset(std.mem.sliceAsBytes(cold), 0);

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
            }

            return Self{
                .allocator = allocator,
                .hot = hot,
                .cold = cold,
                .shards = shards,
                .free_head = 0,
            };
        }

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

        pub fn alloc(self: *Self) !u32 {
            if (self.free_head == INVALID_IDX) return core.Error.NoMem;
            const idx = self.free_head;
            self.free_head = self.hot[idx].next;
            self.count += 1;

            self.hot[idx].in_use = true;
            self.hot[idx].next = INVALID_IDX;
            @memset(std.mem.asBytes(&self.cold[idx]), 0);
            return idx;
        }

        pub fn free(self: *Self, idx: u32) void {
            self.hot[idx].in_use = false;
            self.hot[idx].next = self.free_head;
            self.free_head = idx;
            self.count -= 1;
        }

        /// 返回完整的 32 位哈希（不屏蔽高位），用于 shard 选择
        pub inline fn hashKeyFull(self: *const Self, key: types.PcbKey, seed: [16]u8) u32 {
            _ = self;
            return types.hashKeyWithSeed(key, seed);
        }

        /// masked hash 用于传统调用兼容（仅使用低位）
        pub inline fn hashKey(self: *const Self, key: types.PcbKey, seed: [16]u8) u32 {
            _ = self;
            return types.hashKeyWithSeed(key, seed);
        }

        /// 从完整哈希中提取分片索引
        inline fn shardIndex(full_hash: u32) usize {
            return @as(usize, full_hash >> TABLE_SHARD_SHIFT) & (TABLE_SHARD_COUNT - 1);
        }

        /// 获取对应分片
        pub inline fn getShard(self: *const Self, full_hash: u32) *const Shard {
            return &self.shards[shardIndex(full_hash)];
        }

        inline fn getShardMut(self: *Self, full_hash: u32) *Shard {
            return &self.shards[shardIndex(full_hash)];
        }

        inline fn hashKeyL2(h1: u32, mask: u32) u32 {
            var h = h1;
            h ^= h >> 16;
            h = h *% 0x85ebca6b;
            h ^= h >> 13;
            h = h *% 0xc2b2ae35;
            h ^= h >> 16;
            return h & mask;
        }

        pub fn find(self: *const Self, key: types.PcbKey, seed: [16]u8) ?*THot {
            const full_hash = self.hashKeyFull(key, seed);
            return self.findByHash(key, full_hash);
        }

        pub fn findByHash(self: *const Self, key: types.PcbKey, full_hash: u32) ?*THot {
            const shard = self.getShard(full_hash);
            const h1 = full_hash & shard.mask;
            const h2_ctrl = @as(u8, @intCast(full_hash & 0x7F));

            const g1_idx = (h1 / 8) % (shard.level1_groups.len);
            if (self.findInGroup(&shard.level1_groups[g1_idx], h2_ctrl, key)) |s| return s;

            const h2 = hashKeyL2(h1, shard.mask);
            const g2_idx = (h2 / 8) % (shard.level2_groups.len);
            if (self.findInGroup(&shard.level2_groups[g2_idx], h2_ctrl, key)) |s| return s;

            var idx = shard.buckets[h1];
            while (idx != INVALID_IDX) {
                const s = &self.hot[idx];
                if (s.in_use and std.meta.eql(s.key, key)) return s;
                idx = s.next;
            }
            return null;
        }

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

        pub fn bind(self: *Self, session: *THot, full_hash: u32) void {
            const shard = self.getShardMut(full_hash);
            const h1 = full_hash & shard.mask;
            const h2_ctrl = @as(u8, @intCast(full_hash & 0x7F));
            const slot_idx = @as(u32, @intCast((@intFromPtr(session) - @intFromPtr(self.hot.ptr)) / @sizeOf(THot)));
            session.next = INVALID_IDX;

            const g1_idx = (h1 / 8) % (shard.level1_groups.len);
            if (self.insertIntoGroup(&shard.level1_groups[g1_idx], h2_ctrl, slot_idx)) return;

            const h2 = hashKeyL2(h1, shard.mask);
            const g2_idx = (h2 / 8) % (shard.level2_groups.len);
            if (self.insertIntoGroup(&shard.level2_groups[g2_idx], h2_ctrl, slot_idx)) return;

            var idx = shard.buckets[h1];
            while (idx != INVALID_IDX) {
                if (idx == slot_idx) return;
                idx = self.hot[idx].next;
            }

            session.next = shard.buckets[h1];
            shard.buckets[h1] = slot_idx;
        }

        pub fn unbind(self: *Self, session: *THot, full_hash: u32) void {
            const shard = self.getShardMut(full_hash);
            const h1 = full_hash & shard.mask;
            const h2_ctrl = @as(u8, @intCast(full_hash & 0x7F));
            const slot_idx = @as(u32, @intCast((@intFromPtr(session) - @intFromPtr(self.hot.ptr)) / @sizeOf(THot)));

            const g1_idx = (h1 / 8) % (shard.level1_groups.len);
            if (self.removeFromGroup(&shard.level1_groups[g1_idx], h2_ctrl, slot_idx)) {
                session.next = INVALID_IDX;
                return;
            }

            const h2 = hashKeyL2(h1, shard.mask);
            const g2_idx = (h2 / 8) % (shard.level2_groups.len);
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

        /// 获取分片级所有 bucket 的统计信息
        pub fn bucketStatsAll(self: *const Self) struct { max_chain: u32, avg_depth_x100: u32 } {
            var total_depth: u64 = 0;
            var non_empty: u64 = 0;
            var max_chain: u32 = 0;

            for (self.shards) |*shard| {
                for (shard.buckets) |head_idx| {
                    var depth: u32 = 0;
                    var idx = head_idx;
                    var guard: usize = 0;
                    while (idx != INVALID_IDX and guard < self.hot.len) : (guard += 1) {
                        if (idx >= self.hot.len) break;
                        depth += 1;
                        idx = self.hot[idx].next;
                    }
                    if (depth > 0) {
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

        pub fn getShardGroups(self: *const Self, full_hash: u32, comptime level: enum { l1, l2 }) *const SessionGroup {
            const shard = self.getShard(full_hash);
            const h1 = full_hash & shard.mask;
            const h2 = if (level == .l1) h1 else hashKeyL2(h1, shard.mask);
            const g_idx = (h2 / 8) % (if (level == .l1) shard.level1_groups.len else shard.level2_groups.len);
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
