//! Engine RX 流查找缓存。
/// Engine RX flow lookup cache
const std = @import("std");
const types = @import("types.zig");
const handles = @import("handles.zig");

pub const ConnHandle = handles.ConnHandle;

pub const FLOW_CACHE_WAYS = 8;

pub const TcpRxFlowCacheEntry = struct {
    src_ip: u32 = 0,
    dst_ip: u32 = 0,
    src_port: types.Port = 0,
    dst_port: types.Port = 0,
    conn: ConnHandle = ConnHandle.invalid(),
};

pub const UdpRxFlowCacheEntry = struct {
    dst_ip: u32 = 0,
    dst_port: types.Port = 0,
    src_ip: u32 = 0,
    src_port: types.Port = 0,
    conn: ConnHandle = ConnHandle.invalid(),
};

pub const TcpRxFlowCacheSet = struct {
    entries: [FLOW_CACHE_WAYS]TcpRxFlowCacheEntry = [_]TcpRxFlowCacheEntry{.{}} ** FLOW_CACHE_WAYS,
};

pub const TcpRxFlowCache = struct {
    allocator: std.mem.Allocator,
    sets: []TcpRxFlowCacheSet,
    conn_to_index: []usize,
    invalid_index: usize,
    mask: usize,

    /// 初始化流缓存条目
    pub fn init(allocator: std.mem.Allocator, entry_count: usize, handle_slots: usize) !TcpRxFlowCache {
        var set_count: usize = 1;
        if (entry_count >= 8) {
            set_count = entry_count / 8;
            if ((set_count & (set_count - 1)) != 0) {
                var p: usize = 1;
                while (p < set_count) : (p <<= 1) {}
                set_count = p;
            }
        }
        const sets = allocator.alloc(TcpRxFlowCacheSet, set_count) catch return types.Error.NoMem;
        errdefer allocator.free(sets);
        for (sets) |*set| {
            set.* = .{};
        }
        const conn_to_index = allocator.alloc(usize, handle_slots) catch return types.Error.NoMem;
        errdefer allocator.free(conn_to_index);
        const invalid_index = set_count * FLOW_CACHE_WAYS;
        @memset(conn_to_index, invalid_index);
        return .{
            .allocator = allocator,
            .sets = sets,
            .conn_to_index = conn_to_index,
            .invalid_index = invalid_index,
            .mask = set_count - 1,
        };
    }

    /// 释放流缓存条目资源
    pub fn deinit(self: *TcpRxFlowCache) void {
        self.allocator.free(self.sets);
        self.allocator.free(self.conn_to_index);
    }

    /// 计算流哈希（内联优化）
    pub inline fn flowHash(src_ip: u32, dst_ip: u32, src_port: types.Port, dst_port: types.Port, mask: usize) usize {
        var h: usize = @as(usize, src_ip) *% 2654435761;
        h ^= @as(usize, dst_ip) *% 2246822519;
        h ^= @as(usize, src_port) *% 3266489917;
        h ^= @as(usize, dst_port) *% 668265263;
        return h & mask;
    }

    /// 查找流缓存条目
    pub fn lookup(self: *TcpRxFlowCache, src_ip: u32, dst_ip: u32, src_port: types.Port, dst_port: types.Port) ?ConnHandle {
        if (self.sets.len == 0) return null;
        const set_idx = flowHash(src_ip, dst_ip, src_port, dst_port, self.mask);
        const set = &self.sets[set_idx];
        inline for (0..FLOW_CACHE_WAYS) |way| {
            const entry = &set.entries[way];
            if (entry.src_ip == src_ip and entry.dst_ip == dst_ip and entry.src_port == src_port and entry.dst_port == dst_port) {
                return entry.conn;
            }
        }
        return null;
    }

    /// 插入流缓存条目
    pub fn insert(self: *TcpRxFlowCache, src_ip: u32, dst_ip: u32, src_port: types.Port, dst_port: types.Port, conn: ConnHandle) void {
        if (self.sets.len == 0) return;
        const set_idx = flowHash(src_ip, dst_ip, src_port, dst_port, self.mask);
        const set = &self.sets[set_idx];

        inline for (0..FLOW_CACHE_WAYS) |way| {
            const entry = &set.entries[way];
            if (entry.src_ip == src_ip and entry.dst_ip == dst_ip and entry.src_port == src_port and entry.dst_port == dst_port) {
                entry.conn = conn;
                if (conn.slot < self.conn_to_index.len) {
                    self.conn_to_index[conn.slot] = set_idx * FLOW_CACHE_WAYS + way;
                }
                return;
            }
        }

        var target_way: ?usize = null;
        inline for (0..FLOW_CACHE_WAYS) |way| {
            if (!set.entries[way].conn.isValid()) {
                target_way = way;
            }
        }

        const final_way = target_way orelse blk: {
            const evict_way = (src_ip ^ dst_ip ^ src_port ^ dst_port) % FLOW_CACHE_WAYS;
            const evicted_entry = &set.entries[evict_way];
            if (evicted_entry.conn.slot < self.conn_to_index.len) {
                self.conn_to_index[evicted_entry.conn.slot] = self.invalid_index;
            }
            break :blk evict_way;
        };

        const entry = &set.entries[final_way];
        entry.* = .{
            .src_ip = src_ip,
            .dst_ip = dst_ip,
            .src_port = src_port,
            .dst_port = dst_port,
            .conn = conn,
        };
        if (conn.slot < self.conn_to_index.len) {
            self.conn_to_index[conn.slot] = set_idx * FLOW_CACHE_WAYS + final_way;
        }
    }

    /// 使指定连接的缓存条目失效（O(1) 时间复杂度）
    pub fn invalidate(self: *TcpRxFlowCache, conn: ConnHandle) void {
        if (self.sets.len == 0) return;
        if (conn.slot >= self.conn_to_index.len) return;
        const idx = self.conn_to_index[conn.slot];
        if (idx < self.invalid_index) {
            const set_idx = idx / FLOW_CACHE_WAYS;
            const way_idx = idx % FLOW_CACHE_WAYS;
            const entry = &self.sets[set_idx].entries[way_idx];
            if (entry.conn.slot == conn.slot) {
                entry.* = .{};
                self.conn_to_index[conn.slot] = self.invalid_index;
            }
        }
    }
};

pub const UdpRxFlowCacheSet = struct {
    entries: [FLOW_CACHE_WAYS]UdpRxFlowCacheEntry = [_]UdpRxFlowCacheEntry{.{}} ** FLOW_CACHE_WAYS,
};

pub const UdpRxFlowCache = struct {
    allocator: std.mem.Allocator,
    sets: []UdpRxFlowCacheSet,
    conn_to_index: []usize,
    invalid_index: usize,
    mask: usize,

    /// 初始化流缓存条目
    pub fn init(allocator: std.mem.Allocator, entry_count: usize, handle_slots: usize) !UdpRxFlowCache {
        var set_count: usize = 1;
        if (entry_count >= 4) {
            set_count = entry_count / 4;
            if ((set_count & (set_count - 1)) != 0) {
                var p: usize = 1;
                while (p < set_count) : (p <<= 1) {}
                set_count = p;
            }
        }
        const sets = allocator.alloc(UdpRxFlowCacheSet, set_count) catch return types.Error.NoMem;
        errdefer allocator.free(sets);
        for (sets) |*set| {
            set.* = .{};
        }
        const conn_to_index = allocator.alloc(usize, handle_slots) catch return types.Error.NoMem;
        errdefer allocator.free(conn_to_index);
        const invalid_index = set_count * FLOW_CACHE_WAYS;
        @memset(conn_to_index, invalid_index);
        return .{
            .allocator = allocator,
            .sets = sets,
            .conn_to_index = conn_to_index,
            .invalid_index = invalid_index,
            .mask = set_count - 1,
        };
    }

    /// 释放流缓存条目资源
    pub fn deinit(self: *UdpRxFlowCache) void {
        self.allocator.free(self.sets);
        self.allocator.free(self.conn_to_index);
    }

    pub inline fn flowHash(dst_ip: u32, dst_port: types.Port, src_ip: u32, src_port: types.Port, mask: usize) usize {
        var h: usize = @as(usize, dst_ip) *% 2654435761;
        h ^= @as(usize, dst_port) *% 2246822519;
        h ^= @as(usize, src_ip) *% 3266489917;
        h ^= @as(usize, src_port) *% 668265263;
        return h & mask;
    }

    /// 查找流缓存中的 UDP 连接
    pub fn lookup(self: *UdpRxFlowCache, dst_ip: u32, dst_port: types.Port, src_ip: u32, src_port: types.Port) ?ConnHandle {
        if (self.sets.len == 0) return null;
        const set_idx = flowHash(dst_ip, dst_port, src_ip, src_port, self.mask);
        const set = &self.sets[set_idx];
        inline for (0..FLOW_CACHE_WAYS) |way| {
            const entry = &set.entries[way];
            if (entry.dst_ip == dst_ip and entry.dst_port == dst_port and entry.src_ip == src_ip and entry.src_port == src_port) {
                return entry.conn;
            }
        }
        return null;
    }

    /// 插入流缓存条目
    pub fn insert(self: *UdpRxFlowCache, dst_ip: u32, dst_port: types.Port, src_ip: u32, src_port: types.Port, conn: ConnHandle) void {
        if (self.sets.len == 0) return;
        const set_idx = flowHash(dst_ip, dst_port, src_ip, src_port, self.mask);
        const set = &self.sets[set_idx];

        inline for (0..FLOW_CACHE_WAYS) |way| {
            const entry = &set.entries[way];
            if (entry.dst_ip == dst_ip and entry.dst_port == dst_port and entry.src_ip == src_ip and entry.src_port == src_port) {
                entry.conn = conn;
                if (conn.slot < self.conn_to_index.len) {
                    self.conn_to_index[conn.slot] = set_idx * FLOW_CACHE_WAYS + way;
                }
                return;
            }
        }

        var target_way: ?usize = null;
        inline for (0..FLOW_CACHE_WAYS) |way| {
            if (!set.entries[way].conn.isValid()) {
                target_way = way;
            }
        }

        const final_way = target_way orelse blk: {
            const evict_way = (dst_ip ^ dst_port ^ src_ip ^ src_port) % FLOW_CACHE_WAYS;
            const evicted_entry = &set.entries[evict_way];
            if (evicted_entry.conn.slot < self.conn_to_index.len) {
                self.conn_to_index[evicted_entry.conn.slot] = self.invalid_index;
            }
            break :blk evict_way;
        };

        const entry = &set.entries[final_way];
        entry.* = .{
            .dst_ip = dst_ip,
            .dst_port = dst_port,
            .src_ip = src_ip,
            .src_port = src_port,
            .conn = conn,
        };
        if (conn.slot < self.conn_to_index.len) {
            self.conn_to_index[conn.slot] = set_idx * FLOW_CACHE_WAYS + final_way;
        }
    }

    /// 作废流缓存条目
    pub fn invalidate(self: *UdpRxFlowCache, conn: ConnHandle) void {
        if (self.sets.len == 0) return;
        if (conn.slot >= self.conn_to_index.len) return;
        const idx = self.conn_to_index[conn.slot];
        if (idx < self.invalid_index) {
            const set_idx = idx / FLOW_CACHE_WAYS;
            const way_idx = idx % FLOW_CACHE_WAYS;
            const entry = &self.sets[set_idx].entries[way_idx];
            if (entry.conn.slot == conn.slot) {
                entry.* = .{};
                self.conn_to_index[conn.slot] = self.invalid_index;
            }
        }
    }
};
