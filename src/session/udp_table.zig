const std = @import("std");
const core = @import("../core/types.zig");
const types = @import("types.zig");
const common = @import("common.zig");

pub const UdpSessionEntry = struct {
    last_rx_ns: u64 = 0,
    slot_index: types.HandleIndex = 0,
    socket_id: types.SocketId = 0,
    pcb_id: types.PcbId = 0,
    conn_generation: types.HandleGeneration = 0,
    listener_generation: types.HandleGeneration = 0,
    next_pending: u32 = common.INVALID_IDX,
    next: u32 = common.INVALID_IDX,
    next_listener: u32 = common.INVALID_IDX,
    key: types.PcbKey = .{ .proto = .udp, .family = .ipv4, .local_ip = 0, .local_port = 0, .remote_ip = 0, .remote_port = 0 },
    addr_family: types.AddressFamily = .ipv4,
    state: common.SessionState = .closed,
    flags: u8 = 0,
    in_use: bool = false,

    pub fn connHandle(self: *const UdpSessionEntry) types.ConnHandle {
        return .{ .slot = self.slot_index, .generation = self.conn_generation };
    }
};

pub const UdpSession = struct {
    dst_mac: [6]u8 = [_]u8{0} ** 6,
    remote_ip: u32 = 0,
    remote_ip6: [16]u8 = [_]u8{0} ** 16,
    remote_port: u16 = 0,
    tx_template: [42]u8 = [_]u8{0} ** 42,
    tx_template_valid: bool = false,
};

pub const UdpProtocolTableV6 = struct {
    allocator: std.mem.Allocator,
    buckets: []u32,
    mask: u32,

    pub fn init(allocator: std.mem.Allocator, size: u32) !UdpProtocolTableV6 {
        const buckets = try allocator.alloc(u32, size);
        @memset(buckets, common.INVALID_IDX);
        return .{ .allocator = allocator, .buckets = buckets, .mask = size - 1 };
    }

    pub fn deinit(self: *UdpProtocolTableV6) void {
        self.allocator.free(self.buckets);
    }

    pub fn hashKey(self: *const UdpProtocolTableV6, key: types.PcbKeyV6, seed: [16]u8) u32 {
        var h = std.hash.Wyhash.init(0);
        h.update(std.mem.asBytes(&key));
        h.update(&seed);
        return @as(u32, @intCast(h.final() & self.mask));
    }

    pub fn bind(self: *UdpProtocolTableV6, hot: []UdpSessionEntry, session: *UdpSessionEntry, key: types.PcbKeyV6, seed: [16]u8) void {
        const h1 = self.hashKey(key, seed);
        const slot_idx = @as(u32, @intCast((@intFromPtr(session) - @intFromPtr(hot.ptr)) / @sizeOf(UdpSessionEntry)));
        session.next = common.INVALID_IDX;
        var idx = self.buckets[h1];
        while (idx != common.INVALID_IDX) {
            if (idx == slot_idx) return;
            idx = hot[idx].next;
        }
        session.next = self.buckets[h1];
        self.buckets[h1] = slot_idx;
    }

    pub fn unbind(self: *UdpProtocolTableV6, hot: []UdpSessionEntry, session: *UdpSessionEntry, key: types.PcbKeyV6, seed: [16]u8) void {
        const h1 = self.hashKey(key, seed);
        const slot_idx = @as(u32, @intCast((@intFromPtr(session) - @intFromPtr(hot.ptr)) / @sizeOf(UdpSessionEntry)));
        var cur_idx = &self.buckets[h1];
        while (cur_idx.* != common.INVALID_IDX) {
            if (cur_idx.* == slot_idx) {
                cur_idx.* = hot[slot_idx].next;
                session.next = common.INVALID_IDX;
                return;
            }
            cur_idx = &hot[cur_idx.*].next;
        }
        session.next = common.INVALID_IDX;
    }

    pub fn find(self: *const UdpProtocolTableV6, hot: []UdpSessionEntry, cold: []UdpSession, key: types.PcbKeyV6, seed: [16]u8) ?*UdpSessionEntry {
        const h1 = self.hashKey(key, seed);
        var idx = self.buckets[h1];
        while (idx != common.INVALID_IDX) {
            const s = &hot[idx];
            if (s.in_use and s.addr_family == .ipv6 and s.key.local_port == key.local_port and s.key.remote_port == key.remote_port and std.mem.eql(u8, cold[idx].remote_ip6[0..], key.remote_ip[0..])) {
                return s;
            }
            idx = s.next;
        }
        return null;
    }

    pub fn findWildcard(self: *const UdpProtocolTableV6, hot: []UdpSessionEntry, local_port: core.Port) ?*UdpSessionEntry {
        for (self.buckets) |head_idx| {
            var idx = head_idx;
            var guard: usize = 0;
            while (idx != common.INVALID_IDX and guard < hot.len) : (guard += 1) {
                if (idx >= hot.len) break;
                const s = &hot[idx];
                if (s.in_use and s.addr_family == .ipv6 and s.key.local_port == local_port and s.key.remote_port == 0) return s;
                idx = s.next;
            }
        }
        return null;
    }
};

pub const UdpTable = struct {
    inner: common.ProtocolTable(.udp, UdpSessionEntry, UdpSession),

    pub fn init(allocator: std.mem.Allocator, size: u32, max_sessions: u32) !UdpTable {
        return UdpTable{
            .inner = try common.ProtocolTable(.udp, UdpSessionEntry, UdpSession).init(allocator, size, max_sessions),
        };
    }

    pub fn deinit(self: *UdpTable) void {
        self.inner.deinit();
    }

    pub fn getEntry(self: *UdpTable, idx: u32) *UdpSessionEntry {
        return &self.inner.hot[idx];
    }

    pub fn getCtrl(self: *UdpTable, idx: u32) *UdpSession {
        return &self.inner.cold[idx];
    }

    pub fn find(self: *const UdpTable, key: types.PcbKey, seed: [16]u8) ?*UdpSessionEntry {
        return self.inner.find(key, seed);
    }

    pub fn findByHash(self: *const UdpTable, key: types.PcbKey, h1: u32) ?*UdpSessionEntry {
        return self.inner.findByHash(key, h1);
    }

    pub fn alloc(self: *UdpTable) !u32 {
        return self.inner.alloc();
    }

    pub fn free(self: *UdpTable, idx: u32) void {
        self.inner.free(idx);
    }

    pub fn bind(self: *UdpTable, session: *UdpSessionEntry, h1: u32) void {
        self.inner.bind(session, h1);
    }

    pub fn unbind(self: *UdpTable, session: *UdpSessionEntry, h1: u32) void {
        self.inner.unbind(session, h1);
    }

    pub fn hashKey(self: *const UdpTable, key: types.PcbKey, seed: [16]u8) u32 {
        return self.inner.hashKey(key, seed);
    }

    pub fn getByConnHandle(self: *const UdpTable, conn: types.ConnHandle, max_sessions: u32) ?*UdpSessionEntry {
        if (conn.slot <= max_sessions or conn.slot > max_sessions * 2) return null;
        const idx = conn.slot - max_sessions - 1;
        const s = &self.inner.hot[idx];
        if (s.in_use and s.conn_generation == conn.generation) return s;
        return null;
    }
};
