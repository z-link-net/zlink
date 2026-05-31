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
    key: types.PcbKey = .{ .proto = .tcp, .family = .ipv4, .local_ip = 0, .local_port = 0, .remote_ip = 0, .remote_port = 0 },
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
    pub const PendingAccept = struct {
        local_ip: u32 = 0,
        remote_ip: u32 = 0,
        remote_ip6: [16]u8 = [_]u8{0} ** 16,
        remote_port: u16 = 0,
        rcv_nxt: u32 = 0,
        peer_mac: [6]u8 = [_]u8{0} ** 6,
    };
    pub const MAX_PENDING_ACCEPTS: u16 = 16384;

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
    pending_accepts: [MAX_PENDING_ACCEPTS]PendingAccept = [_]PendingAccept{.{}} ** MAX_PENDING_ACCEPTS,
    pending_accept_head: u16 = 0,
    pending_accept_len: u16 = 0,
    pending_local_ip: u32 = 0,
    pending_remote_ip: u32 = 0,
    pending_remote_ip6: [16]u8 = [_]u8{0} ** 16,
    pending_remote_port: u16 = 0,
    pending_rcv_nxt: u32 = 0,
    pending_peer_mac: [6]u8 = [_]u8{0} ** 6,
    pending_valid: bool = false,
    ack_template: [54]u8 = [_]u8{0} ** 54,
    ack_template_valid: bool = false,
    ack_template_headroom: u16 = 0,

    pub fn enqueuePendingAccept(self: *TcpSession, pending: PendingAccept, max_limit: u16) bool {
        const limit = @min(max_limit, MAX_PENDING_ACCEPTS);
        if (self.pending_accept_len >= limit) return false;
        const idx = (self.pending_accept_head + self.pending_accept_len) % MAX_PENDING_ACCEPTS;
        self.pending_accepts[idx] = pending;
        self.pending_accept_len += 1;
        return true;
    }

    pub fn popPendingAccept(self: *TcpSession) ?PendingAccept {
        if (self.pending_accept_len == 0) return null;
        const idx = self.pending_accept_head;
        const pending = self.pending_accepts[idx];
        self.pending_accept_head = (self.pending_accept_head + 1) % MAX_PENDING_ACCEPTS;
        self.pending_accept_len -= 1;
        if (self.pending_accept_len == 0) self.pending_accept_head = 0;
        return pending;
    }
};

pub const TcpProtocolTableV6 = struct {
    allocator: std.mem.Allocator,
    buckets: []u32,
    mask: u32,

    pub fn init(allocator: std.mem.Allocator, size: u32) !TcpProtocolTableV6 {
        const buckets = try allocator.alloc(u32, size);
        @memset(buckets, common.INVALID_IDX);
        return .{ .allocator = allocator, .buckets = buckets, .mask = size - 1 };
    }

    pub fn deinit(self: *TcpProtocolTableV6) void {
        self.allocator.free(self.buckets);
    }

    pub fn hashKey(self: *const TcpProtocolTableV6, key: types.PcbKeyV6, seed: [16]u8) u32 {
        var h = std.hash.Wyhash.init(0);
        h.update(std.mem.asBytes(&key));
        h.update(&seed);
        return @as(u32, @intCast(h.final() & self.mask));
    }

    pub fn bind(self: *TcpProtocolTableV6, hot: []TcpSessionEntry, session: *TcpSessionEntry, key: types.PcbKeyV6, seed: [16]u8) void {
        const h1 = self.hashKey(key, seed);
        const slot_idx = @as(u32, @intCast((@intFromPtr(session) - @intFromPtr(hot.ptr)) / @sizeOf(TcpSessionEntry)));
        session.next = common.INVALID_IDX;

        var idx = self.buckets[h1];
        while (idx != common.INVALID_IDX) {
            if (idx == slot_idx) return;
            idx = hot[idx].next;
        }

        session.next = self.buckets[h1];
        self.buckets[h1] = slot_idx;
    }

    pub fn unbind(self: *TcpProtocolTableV6, hot: []TcpSessionEntry, session: *TcpSessionEntry, key: types.PcbKeyV6, seed: [16]u8) void {
        const h1 = self.hashKey(key, seed);
        const slot_idx = @as(u32, @intCast((@intFromPtr(session) - @intFromPtr(hot.ptr)) / @sizeOf(TcpSessionEntry)));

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

    pub fn find(self: *const TcpProtocolTableV6, hot: []TcpSessionEntry, cold: []TcpSession, key: types.PcbKeyV6, seed: [16]u8) ?*TcpSessionEntry {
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

    pub fn getMaxCollisionChainLength(self: *const TcpProtocolTableV6, hot: []TcpSessionEntry) u32 {
        var max_chain: u32 = 0;
        for (self.buckets) |head_idx| {
            var depth: u32 = 0;
            var idx = head_idx;
            var guard: usize = 0;
            while (idx != common.INVALID_IDX and guard < hot.len) : (guard += 1) {
                if (idx >= hot.len) break;
                depth += 1;
                idx = hot[idx].next;
            }
            if (depth > max_chain) max_chain = depth;
        }
        return max_chain;
    }

    pub fn getAverageBucketDepthX100(self: *const TcpProtocolTableV6, hot: []TcpSessionEntry) u32 {
        var total_depth: u64 = 0;
        var non_empty: u64 = 0;
        for (self.buckets) |head_idx| {
            var depth: u32 = 0;
            var idx = head_idx;
            var guard: usize = 0;
            while (idx != common.INVALID_IDX and guard < hot.len) : (guard += 1) {
                if (idx >= hot.len) break;
                depth += 1;
                idx = hot[idx].next;
            }
            if (depth > 0) {
                total_depth += depth;
                non_empty += 1;
            }
        }
        return if (non_empty == 0) 0 else @intCast((total_depth * 100) / non_empty);
    }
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
};

pub fn indexTcpPcb(pcb_index: []u32, session: *const TcpSessionEntry) void {
    if (session.pcb_id == types.PCB_ID_INVALID) return;

    const slot_idx = session.slot_index - 1;
    const mask: u32 = @as(u32, @intCast(pcb_index.len - 1));
    var pos = session.pcb_id & mask;
    var first_tombstone: u32 = common.INVALID_IDX;
    var probes: usize = 0;
    while (probes < pcb_index.len) : (probes += 1) {
        const existing = pcb_index[pos];
        if (existing == common.INVALID_IDX) {
            const target = if (first_tombstone != common.INVALID_IDX) first_tombstone else pos;
            pcb_index[target] = slot_idx;
            return;
        }
        if (existing == common.TOMBSTONE_IDX) {
            if (first_tombstone == common.INVALID_IDX) first_tombstone = pos;
        } else if (existing == slot_idx) {
            return;
        }
        pos = (pos + 1) & mask;
    }

    if (first_tombstone != common.INVALID_IDX) pcb_index[first_tombstone] = slot_idx;
}

pub fn removeTcpPcbIndex(pcb_index: []u32, pcb_id: types.PcbId, slot_idx: u32) void {
    if (pcb_id == types.PCB_ID_INVALID) return;

    const mask: u32 = @as(u32, @intCast(pcb_index.len - 1));
    var pos = pcb_id & mask;
    var probes: usize = 0;
    while (probes < pcb_index.len) : (probes += 1) {
        const existing = pcb_index[pos];
        if (existing == common.INVALID_IDX) return;
        if (existing == slot_idx) {
            pcb_index[pos] = common.TOMBSTONE_IDX;
            return;
        }
        pos = (pos + 1) & mask;
    }
}

pub fn getByPcb(pcb_index: []const u32, tcp_hot: []const TcpSessionEntry, pcb_id: types.PcbId) ?*TcpSessionEntry {
    if (pcb_id == types.PCB_ID_INVALID) return null;
    const mask: u32 = @as(u32, @intCast(pcb_index.len - 1));
    var pos = pcb_id & mask;
    var probes: usize = 0;
    while (probes < pcb_index.len) : (probes += 1) {
        const slot_idx = pcb_index[pos];
        if (slot_idx == common.INVALID_IDX) return null;
        if (slot_idx != common.TOMBSTONE_IDX and slot_idx < tcp_hot.len) {
            const s = &tcp_hot[slot_idx];
            if (s.in_use and s.pcb_id == pcb_id) return @constCast(s);
        }
        pos = (pos + 1) & mask;
    }
    return null;
}
