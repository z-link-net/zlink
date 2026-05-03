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

pub fn ProtocolTable(comptime Proto: core.Proto, comptime THot: type, comptime TCold: type) type {
    return struct {
        const Self = @This();

        allocator: std.mem.Allocator,
        hot: []THot,
        cold: []TCold,
        level1_groups: []SessionGroup,
        level2_groups: []SessionGroup,
        buckets: []u32,
        free_head: u32,
        mask: u32,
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

            const buckets = try allocator.alloc(u32, size);
            @memset(buckets, INVALID_IDX);

            const group_count = size / 8;
            const level1_groups = try allocator.alloc(SessionGroup, group_count);
            for (level1_groups) |*g| {
                @memset(&g.control, 0x80);
                @memset(&g.slots, 0);
            }

            const level2_groups = try allocator.alloc(SessionGroup, group_count);
            for (level2_groups) |*g| {
                @memset(&g.control, 0x80);
                @memset(&g.slots, 0);
            }

            return Self{
                .allocator = allocator,
                .hot = hot,
                .cold = cold,
                .level1_groups = level1_groups,
                .level2_groups = level2_groups,
                .buckets = buckets,
                .free_head = 0,
                .mask = size - 1,
            };
        }

        pub fn deinit(self: *Self) void {
            self.allocator.free(self.hot);
            self.allocator.free(self.cold);
            self.allocator.free(self.buckets);
            self.allocator.free(self.level1_groups);
            self.allocator.free(self.level2_groups);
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

        pub inline fn hashKey(self: *const Self, key: types.PcbKey, seed: [16]u8) u32 {
            const family_bits: u64 = switch (key.family) {
                .ipv4 => 0,
                .ipv6 => 1,
            };
            const proto_bits: u64 = switch (key.proto) {
                .tcp => 1,
                .udp => 2,
                .icmp => 3,
                else => 0,
            };
            const lo: u64 = (@as(u64, key.local_ip) << 32) | key.remote_ip;
            const hi: u64 = (@as(u64, key.local_port) << 48) | (@as(u64, key.remote_port) << 32) | (family_bits << 8) | proto_bits;
            const s: u64 = @as(u64, seed[0]) | (@as(u64, seed[1]) << 8) |
                (@as(u64, seed[2]) << 16) | (@as(u64, seed[3]) << 24) |
                (@as(u64, seed[4]) << 32) | (@as(u64, seed[5]) << 40) |
                (@as(u64, seed[6]) << 48) | (@as(u64, seed[7]) << 56);
            var a = (lo ^ s) *% 0x517cc1b727220a95;
            const b = (hi ^ s) *% 0x6c62272e07bb0142;
            a ^= b;
            a ^= a >> 31;
            a *%= 0x9e3779b97f4a7c15;
            a ^= a >> 27;
            return @as(u32, @intCast(a & self.mask));
        }

        inline fn hashKeyL2(self: *const Self, h1: u32) u32 {
            var h = h1;
            h ^= h >> 16;
            h = h *% 0x85ebca6b;
            h ^= h >> 13;
            h = h *% 0xc2b2ae35;
            h ^= h >> 16;
            return h & self.mask;
        }

        pub fn find(self: *const Self, key: types.PcbKey, seed: [16]u8) ?*THot {
            const h1 = self.hashKey(key, seed);
            return self.findByHash(key, h1);
        }

        pub fn findByHash(self: *const Self, key: types.PcbKey, h1: u32) ?*THot {
            const h2_ctrl = @as(u8, @intCast(h1 & 0x7F));

            const g1_idx = (h1 / 8) % self.level1_groups.len;
            if (self.findInGroup(&self.level1_groups[g1_idx], h2_ctrl, key)) |s| return s;

            const h2 = self.hashKeyL2(h1);
            const g2_idx = (h2 / 8) % self.level2_groups.len;
            if (self.findInGroup(&self.level2_groups[g2_idx], h2_ctrl, key)) |s| return s;

            var idx = self.buckets[h1];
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

        pub fn bind(self: *Self, session: *THot, h1: u32) void {
            const h2_ctrl = @as(u8, @intCast(h1 & 0x7F));
            const slot_idx = @as(u32, @intCast((@intFromPtr(session) - @intFromPtr(self.hot.ptr)) / @sizeOf(THot)));
            session.next = INVALID_IDX;

            const g1_idx = (h1 / 8) % self.level1_groups.len;
            if (self.insertIntoGroup(&self.level1_groups[g1_idx], h2_ctrl, slot_idx)) return;

            const h2 = self.hashKeyL2(h1);
            const g2_idx = (h2 / 8) % self.level2_groups.len;
            if (self.insertIntoGroup(&self.level2_groups[g2_idx], h2_ctrl, slot_idx)) return;

            var idx = self.buckets[h1];
            while (idx != INVALID_IDX) {
                if (idx == slot_idx) return;
                idx = self.hot[idx].next;
            }

            session.next = self.buckets[h1];
            self.buckets[h1] = slot_idx;
        }

        pub fn unbind(self: *Self, session: *THot, h1: u32) void {
            const h2_ctrl = @as(u8, @intCast(h1 & 0x7F));
            const slot_idx = @as(u32, @intCast((@intFromPtr(session) - @intFromPtr(self.hot.ptr)) / @sizeOf(THot)));

            const g1_idx = (h1 / 8) % self.level1_groups.len;
            if (self.removeFromGroup(&self.level1_groups[g1_idx], h2_ctrl, slot_idx)) {
                session.next = INVALID_IDX;
                return;
            }

            const h2 = self.hashKeyL2(h1);
            const g2_idx = (h2 / 8) % self.level2_groups.len;
            if (self.removeFromGroup(&self.level2_groups[g2_idx], h2_ctrl, slot_idx)) {
                session.next = INVALID_IDX;
                return;
            }

            var cur_idx = &self.buckets[h1];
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
