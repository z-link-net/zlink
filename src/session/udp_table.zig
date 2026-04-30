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
    key: types.PcbKey = .{ .proto = .udp, .local_ip = 0, .local_port = 0, .remote_ip = 0, .remote_port = 0 },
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

    pub fn createUdpHandle(self: *UdpTable, local_port: core.Port, socket_id: types.SocketId, conn_gen: types.HandleGeneration, max_sessions: u32, seed: [16]u8) core.Error!types.ConnHandle {
        const idx = try self.alloc();
        const s = self.getEntry(idx);
        s.slot_index = @as(u32, @intCast(idx + 1 + max_sessions));
        s.key = .{ .proto = .udp, .local_ip = 0, .local_port = local_port, .remote_ip = 0, .remote_port = 0 };
        s.conn_generation = conn_gen;
        s.socket_id = socket_id;

        const h1 = self.hashKey(s.key, seed);
        self.bind(s, h1);

        return s.connHandle();
    }
};
