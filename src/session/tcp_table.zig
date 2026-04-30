const std = @import("std");
const core = @import("../core/types.zig");
const types = @import("types.zig");
const common = @import("common.zig");
const tcp_mod = @import("../l4/tcp/tcp.zig");
const buffer_mod = @import("../mem/buffer.zig");

pub const TcpSessionEntry = struct {
    last_rx_ns: u64 = 0,
    slot_index: types.HandleIndex = 0,
    socket_id: types.SocketId = 0,
    pcb_id: types.PcbId = 0,
    conn_generation: types.HandleGeneration = 0,
    listener_generation: types.HandleGeneration = 0,
    next_pending: u32 = common.INVALID_IDX,
    next: u32 = common.INVALID_IDX,
    next_listener: u32 = common.INVALID_IDX,
    key: types.PcbKey = .{ .proto = .tcp, .local_ip = 0, .local_port = 0, .remote_ip = 0, .remote_port = 0 },
    addr_family: types.AddressFamily = .ipv4,
    state: common.SessionState = .closed,
    tcp_state: types.TcpState = .closed,
    fast_path_mask: u32 = 0,
    fast_path_expected: u32 = 0,
    in_use: bool = false,

    pub fn connHandle(self: *const TcpSessionEntry) types.ConnHandle {
        return .{ .slot = self.slot_index, .generation = self.conn_generation };
    }

    pub fn listenerHandle(self: *const TcpSessionEntry) types.ListenerHandle {
        return .{ .slot = self.slot_index, .generation = self.listener_generation };
    }
};

pub const TcpSession = struct {
    snd_una: u32 = 0,
    snd_nxt: u32 = 0,
    snd_wnd: u32 = 0,
    rcv_nxt: u32 = 0,
    rcv_wnd: u32 = 0,
    iss: u32 = 0,
    last_ack: u32 = 0,
    dup_ack_cnt: u8 = 0,
    retrans_count: u8 = 0,
    fast_retx_sent: bool = false,
    sack_permitted: bool = false,
    rto: u64 = 0,
    srtt: u32 = 0,
    rttvar: u32 = 0,
    recv_sack_blocks: [4]tcp_mod.SackBlock = [_]tcp_mod.SackBlock{.{ .left = 0, .right = 0 }} ** 4,
    recv_sack_blocks_len: u8 = 0,
    rtx_list: ?*buffer_mod.PacketBuf = null,
    rtx_tail: ?*buffer_mod.PacketBuf = null,
    ooo_list: ?*buffer_mod.PacketBuf = null,
    ooo_bytes: u32 = 0,
    ooo_slots: [8]?*buffer_mod.PacketBuf = [_]?*buffer_mod.PacketBuf{null} ** 8,
    ooo_bitmap: u64 = 0,
    ooo_bitmap_base: u8 = 0,
    ooo_bitmap_slots: [64]?*buffer_mod.PacketBuf = [_]?*buffer_mod.PacketBuf{null} ** 64,
    ts_recent: u32 = 0,
    ts_recent_update: u64 = 0,
    keepalive_probe_count: u8 = 0,
    unacked_pkts: u32 = 0,
    ts_enabled: bool = false,
    wscale_ok: bool = false,
    snd_wscale: u8 = 0,
    rcv_wscale: u8 = 0,
    dst_mac: [6]u8 = [_]u8{0} ** 6,
    remote_ip6: [16]u8 = [_]u8{0} ** 16,
    ack_template: [54]u8 = [_]u8{0} ** 54,
    ack_template_valid: bool = false,
    ack_template_headroom: u16 = 0,
};

pub const TcpTable = struct {
    inner: common.ProtocolTable(.tcp, TcpSessionEntry, TcpSession),

    pub fn init(allocator: std.mem.Allocator, size: u32, max_sessions: u32) !TcpTable {
        return TcpTable{
            .inner = try common.ProtocolTable(.tcp, TcpSessionEntry, TcpSession).init(allocator, size, max_sessions),
        };
    }

    pub fn deinit(self: *TcpTable) void {
        self.inner.deinit();
    }

    pub fn getEntry(self: *TcpTable, idx: u32) *TcpSessionEntry {
        return &self.inner.hot[idx];
    }

    pub fn getCtrl(self: *TcpTable, idx: u32) *TcpSession {
        return &self.inner.cold[idx];
    }

    pub fn find(self: *const TcpTable, key: types.PcbKey, seed: [16]u8) ?*TcpSessionEntry {
        return self.inner.find(key, seed);
    }

    pub fn alloc(self: *TcpTable) !u32 {
        return self.inner.alloc();
    }

    pub fn free(self: *TcpTable, idx: u32) void {
        self.inner.free(idx);
    }

    pub fn bind(self: *TcpTable, session: *TcpSessionEntry, h1: u32) void {
        self.inner.bind(session, h1);
    }

    pub fn hashKey(self: *const TcpTable, key: types.PcbKey, seed: [16]u8) u32 {
        return self.inner.hashKey(key, seed);
    }

    pub fn getByConnHandle(self: *const TcpTable, conn: types.ConnHandle) ?*TcpSessionEntry {
        if (conn.slot == 0 or conn.slot > common.MAX_SESSIONS) return null;
        const s = &self.inner.hot[conn.slot - 1];
        if (s.in_use and s.conn_generation == conn.generation) return s;
        return null;
    }

    pub fn getByListenerHandle(self: *const TcpTable, listener: types.ListenerHandle) ?*TcpSessionEntry {
        if (listener.slot == 0 or listener.slot > common.MAX_SESSIONS) return null;
        const s = &self.inner.hot[listener.slot - 1];
        if (s.in_use and s.listener_generation == listener.generation) return s;
        return null;
    }

    pub fn connectTcpHandle(self: *TcpTable, remote_ip: core.Ipv4Addr, remote_port: core.Port, socket_id: types.SocketId, conn_gen: types.HandleGeneration) core.Error!types.ConnHandle {
        const idx = try self.alloc();
        const s = self.getEntry(idx);
        s.slot_index = @as(u32, @intCast(idx + 1));
        s.key = .{ .proto = .tcp, .local_ip = 0, .local_port = 0, .remote_ip = remote_ip, .remote_port = remote_port };
        s.addr_family = .ipv4;
        s.state = .syn_sent;
        s.tcp_state = .syn_sent;
        s.conn_generation = conn_gen;
        s.socket_id = socket_id;
        return s.connHandle();
    }

    pub fn connectTcpHandleV6(self: *TcpTable, remote_ip: [16]u8, remote_port: core.Port, socket_id: types.SocketId, conn_gen: types.HandleGeneration) core.Error!types.ConnHandle {
        const idx = try self.alloc();
        const s = self.getEntry(idx);
        s.slot_index = @as(u32, @intCast(idx + 1));
        // NOTE: PcbKey only supports Ipv4 for now, we use Ipv4Addr(0) and store IPv6 in cold session if needed
        // Or we might need to extend PcbKey. For now, let's keep consistency with current PcbKey.
        s.key = .{ .proto = .tcp, .local_ip = 0, .local_port = 0, .remote_ip = 0, .remote_port = remote_port };
        s.addr_family = .ipv6;
        s.state = .syn_sent;
        s.tcp_state = .syn_sent;
        s.conn_generation = conn_gen;
        s.socket_id = socket_id;

        const cold = self.getCtrl(idx);
        @memcpy(&cold.remote_ip6, &remote_ip);

        return s.connHandle();
    }

    pub fn createTcpListenerHandle(self: *TcpTable, local_port: core.Port, socket_id: types.SocketId, listener_gen: types.HandleGeneration, seed: [16]u8) core.Error!types.ListenerHandle {
        const idx = try self.alloc();
        const s = self.getEntry(idx);
        s.slot_index = @as(u32, @intCast(idx + 1));
        s.key = .{ .proto = .tcp, .local_ip = 0, .local_port = local_port, .remote_ip = 0, .remote_port = 0 };
        s.addr_family = .ipv4;
        s.state = .listening;
        s.tcp_state = .listen;
        s.listener_generation = listener_gen;
        s.socket_id = socket_id;

        const h1 = self.hashKey(s.key, seed);
        self.bind(s, h1);

        return s.listenerHandle();
    }

    pub fn createTcpListenerHandleV6(self: *TcpTable, local_port: core.Port, socket_id: types.SocketId, listener_gen: types.HandleGeneration, seed: [16]u8) core.Error!types.ListenerHandle {
        const idx = try self.alloc();
        const s = self.getEntry(idx);
        s.slot_index = @as(u32, @intCast(idx + 1));
        s.key = .{ .proto = .tcp, .local_ip = 0, .local_port = local_port, .remote_ip = 0, .remote_port = 0 };
        s.addr_family = .ipv6;
        s.state = .listening;
        s.tcp_state = .listen;
        s.listener_generation = listener_gen;
        s.socket_id = socket_id;

        const h1 = self.hashKey(s.key, seed);
        self.bind(s, h1);

        return s.listenerHandle();
    }

    pub fn createAcceptedTcpHandle(self: *TcpTable, local_port: core.Port, socket_id: types.SocketId, conn_gen: types.HandleGeneration) core.Error!types.ConnHandle {
        const idx = try self.alloc();
        const s = self.getEntry(idx);
        s.slot_index = @as(u32, @intCast(idx + 1));
        s.key = .{ .proto = .tcp, .local_ip = 0, .local_port = local_port, .remote_ip = 0, .remote_port = 0 };
        s.state = .established;
        s.tcp_state = .established;
        s.conn_generation = conn_gen;
        s.socket_id = socket_id;
        return s.connHandle();
    }
};
