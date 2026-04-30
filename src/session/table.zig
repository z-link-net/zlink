/// 会话表模块
/// Session table module for connection tracking
const std = @import("std");
const core = @import("../core/types.zig");
const traits = @import("../core/traits.zig");
const types = @import("types.zig");
const tcp_mod = @import("../l4/tcp/tcp.zig");
const buffer_mod = @import("../mem/buffer.zig");

pub const TABLE_SIZE = 131072;
pub const MAX_SESSIONS = 65536;
pub const INVALID_IDX = 0xFFFFFFFF;
pub const TOMBSTONE_IDX = 0xFFFFFFFE;
pub const SOCKET_ID_INVALID: u32 = 0;

pub const SocketIndexEntry = struct {
    id: u32 = SOCKET_ID_INVALID,
    slot: u32 = INVALID_IDX,
};

/// 会话状态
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

/// 模式 2: 角度分组 (维度 2)
/// 严格对齐到 64 字节 Cache Line 避免跨缓存行读取
pub const SessionGroup = struct {
    control: [8]u8 align(64),
    slots: [8]u32,
    _padding: [24]u8 = undefined, // 填充到 64 字节
};

/// TCP 会话条目 (Hot Path - 64 字节)
pub const TcpSessionEntry = struct {
    last_rx_ns: u64 = 0,
    slot_index: types.HandleIndex = 0,
    socket_id: types.SocketId = 0,
    pcb_id: types.PcbId = 0,
    conn_generation: types.HandleGeneration = 0,
    listener_generation: types.HandleGeneration = 0,
    next_pending: u32 = INVALID_IDX,
    next: u32 = INVALID_IDX,
    next_listener: u32 = INVALID_IDX,
    key: types.PcbKey = .{ .proto = .tcp, .local_ip = 0, .local_port = 0, .remote_ip = 0, .remote_port = 0 },
    addr_family: types.AddressFamily = .ipv4,
    state: SessionState = .closed,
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

/// UDP 会话条目 (Hot Path - 64 字节)
pub const UdpSessionEntry = struct {
    last_rx_ns: u64 = 0,
    slot_index: types.HandleIndex = 0,
    socket_id: types.SocketId = 0,
    pcb_id: types.PcbId = 0,
    conn_generation: types.HandleGeneration = 0,
    listener_generation: types.HandleGeneration = 0,
    next_pending: u32 = INVALID_IDX,
    next: u32 = INVALID_IDX,
    next_listener: u32 = INVALID_IDX,
    key: types.PcbKey = .{ .proto = .udp, .local_ip = 0, .local_port = 0, .remote_ip = 0, .remote_port = 0 },
    addr_family: types.AddressFamily = .ipv4,
    state: SessionState = .closed,
    flags: u8 = 0,
    in_use: bool = false,

    pub fn connHandle(self: *const UdpSessionEntry) types.ConnHandle {
        return .{ .slot = self.slot_index, .generation = self.conn_generation };
    }
};

pub const Session = TcpSessionEntry;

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
    // ACK 模板：三次握手完成后预构建，发送时只更新 ack_num（4B）
    // 避免每次 enqueueTcpControlPacket 重新构建完整 L2/L3/L4 头
    ack_template: [54]u8 = [_]u8{0} ** 54, // 14(ETH) + 20(IP) + 20(TCP)
    ack_template_valid: bool = false,
    ack_template_headroom: u16 = 0,
};

pub const UdpSession = struct {
    dst_mac: [6]u8 = [_]u8{0} ** 6,
    remote_ip: u32 = 0,
};

/// 协议专用会话表 (Generic Protocol Table)
/// 实现双级 Hash (Level 1 & Level 2 SwissTable Groups) + Fallback Buckets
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
            // 使用默认值初始化 cold 数据，避免对大型可选数组（如 ooo_bitmap_slots）的全量 memset
            self.cold[idx] = .{};
            return idx;
        }

        pub fn free(self: *Self, idx: u32) void {
            self.hot[idx].in_use = false;
            self.hot[idx].next = self.free_head;
            self.free_head = idx;
            self.count -= 1;
        }

        /// 内联乘法-混合 Hash，替代 SipHash 系 Wyhash
        /// perf 显示 SipHash.final 占 1.23% CPU，此实现无函数调用，纯位运算
        /// 质量足够驱动 SwissTable 分布（128 bit 输入 → 32 bit 输出，充分雪崩）
        inline fn hashKey(self: *const Self, key: types.PcbKey, seed: [16]u8) u32 {
            // 将关键字段打包为 64 bit 整数，避免多次内存读
            const lo: u64 = (@as(u64, key.local_ip) << 32) | key.remote_ip;
            const hi: u64 = (@as(u64, key.local_port) << 48) | (@as(u64, key.remote_port) << 32);
            // seed 取前 8 字节做常量扰动
            const s: u64 = @as(u64, seed[0]) | (@as(u64, seed[1]) << 8) |
                (@as(u64, seed[2]) << 16) | (@as(u64, seed[3]) << 24) |
                (@as(u64, seed[4]) << 32) | (@as(u64, seed[5]) << 40) |
                (@as(u64, seed[6]) << 48) | (@as(u64, seed[7]) << 56);
            // wyhash-style: 两次混合，每次 64x64→128 取低位
            var a = (lo ^ s) *% 0x517cc1b727220a95;
            const b = (hi ^ s) *% 0x6c62272e07bb0142;
            a ^= b;
            a ^= a >> 31;
            a *%= 0x9e3779b97f4a7c15;
            a ^= a >> 27;
            return @as(u32, @intCast(a & self.mask));
        }

        /// 第二级 Hash 函数：通过对原始 Hash 进行变换得到
        inline fn hashKeyL2(self: *const Self, h1: u32) u32 {
            // 使用简单的扰动函数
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

            // Level 1: SwissTable Group
            const g1_idx = (h1 / 8) % self.level1_groups.len;
            if (self.findInGroup(&self.level1_groups[g1_idx], h2_ctrl, key)) |s| return s;

            // Level 2: Secondary SwissTable Group
            const h2 = self.hashKeyL2(h1);
            const g2_idx = (h2 / 8) % self.level2_groups.len;
            if (self.findInGroup(&self.level2_groups[g2_idx], h2_ctrl, key)) |s| return s;

            // Level 3: Fallback Buckets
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

            // 优先尝试 Level 1
            const g1_idx = (h1 / 8) % self.level1_groups.len;
            if (self.insertIntoGroup(&self.level1_groups[g1_idx], h2_ctrl, slot_idx)) return;

            // 尝试 Level 2
            const h2 = self.hashKeyL2(h1);
            const g2_idx = (h2 / 8) % self.level2_groups.len;
            if (self.insertIntoGroup(&self.level2_groups[g2_idx], h2_ctrl, slot_idx)) return;

            // 回退到链表
            session.next = self.buckets[h1];
            self.buckets[h1] = slot_idx;
        }

        pub fn unbind(self: *Self, session: *THot, h1: u32) void {
            const h2_ctrl = @as(u8, @intCast(h1 & 0x7F));
            const slot_idx = @as(u32, @intCast((@intFromPtr(session) - @intFromPtr(self.hot.ptr)) / @sizeOf(THot)));

            // 优先尝试 Level 1
            const g1_idx = (h1 / 8) % self.level1_groups.len;
            if (self.removeFromGroup(&self.level1_groups[g1_idx], h2_ctrl, slot_idx)) return;

            // 尝试 Level 2
            const h2 = self.hashKeyL2(h1);
            const g2_idx = (h2 / 8) % self.level2_groups.len;
            if (self.removeFromGroup(&self.level2_groups[g2_idx], h2_ctrl, slot_idx)) return;

            // 从链表移除
            var cur_idx = &self.buckets[h1];
            while (cur_idx.* != INVALID_IDX) {
                if (cur_idx.* == slot_idx) {
                    cur_idx.* = self.hot[slot_idx].next;
                    return;
                }
                cur_idx = &self.hot[cur_idx.*].next;
            }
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

pub const SessionTable = struct {
    allocator: std.mem.Allocator,
    platform: traits.Platform,
    hash_seed: [16]u8,

    tcp: ProtocolTable(.tcp, TcpSessionEntry, TcpSession),
    udp: ProtocolTable(.udp, UdpSessionEntry, UdpSession),

    listener_buckets: []u32,
    listener_groups: []SessionGroup,
    pending_tcp_buckets: []u32,
    socket_index: []SocketIndexEntry,
    pcb_index: []u32,

    sock_opts: []types.SockOpt,

    next_socket_id: u32 = 1,
    next_pcb_id: u32 = 1,
    next_conn_generation: u32 = 1,
    next_listener_generation: u32 = 1,
    next_ephemeral_port: u16 = 49152,

    inline fn pcbIndexMask(self: *const SessionTable) u32 {
        return @as(u32, @intCast(self.pcb_index.len - 1));
    }

    fn indexTcpPcb(self: *SessionTable, session: *const TcpSessionEntry) void {
        if (session.pcb_id == types.PCB_ID_INVALID) return;

        const slot_idx = session.slot_index - 1;
        var pos = session.pcb_id & self.pcbIndexMask();
        var first_tombstone: u32 = INVALID_IDX;
        var probes: usize = 0;
        while (probes < self.pcb_index.len) : (probes += 1) {
            const existing = self.pcb_index[pos];
            if (existing == INVALID_IDX) {
                const target = if (first_tombstone != INVALID_IDX) first_tombstone else pos;
                self.pcb_index[target] = slot_idx;
                return;
            }
            if (existing == TOMBSTONE_IDX) {
                if (first_tombstone == INVALID_IDX) first_tombstone = pos;
            } else if (existing == slot_idx) {
                return;
            }
            pos = (pos + 1) & self.pcbIndexMask();
        }

        if (first_tombstone != INVALID_IDX) self.pcb_index[first_tombstone] = slot_idx;
    }

    fn removeTcpPcbIndex(self: *SessionTable, pcb_id: types.PcbId, slot_idx: u32) void {
        if (pcb_id == types.PCB_ID_INVALID) return;

        var pos = pcb_id & self.pcbIndexMask();
        var probes: usize = 0;
        while (probes < self.pcb_index.len) : (probes += 1) {
            const existing = self.pcb_index[pos];
            if (existing == INVALID_IDX) return;
            if (existing == slot_idx) {
                self.pcb_index[pos] = TOMBSTONE_IDX;
                return;
            }
            pos = (pos + 1) & self.pcbIndexMask();
        }
    }

    fn indexSocketId(self: *SessionTable, id: u32, slot: u32) void {
        if (id == SOCKET_ID_INVALID) return;
        var pos = id & (self.socket_index.len - 1);
        var probes: usize = 0;
        while (probes < self.socket_index.len) : (probes += 1) {
            if (self.socket_index[pos].id == SOCKET_ID_INVALID or self.socket_index[pos].id == 0xFFFFFFFF) {
                self.socket_index[pos] = .{ .id = id, .slot = slot };
                return;
            }
            if (self.socket_index[pos].id == id) {
                self.socket_index[pos].slot = slot;
                return;
            }
            pos = (pos + 1) & (self.socket_index.len - 1);
        }
    }

    fn unindexSocketId(self: *SessionTable, id: u32) void {
        if (id == SOCKET_ID_INVALID) return;
        var pos = id & (self.socket_index.len - 1);
        var probes: usize = 0;
        while (probes < self.socket_index.len) : (probes += 1) {
            if (self.socket_index[pos].id == SOCKET_ID_INVALID) return;
            if (self.socket_index[pos].id == id) {
                self.socket_index[pos].id = 0xFFFFFFFF; // Tombstone
                self.socket_index[pos].slot = INVALID_IDX;
                return;
            }
            pos = (pos + 1) & (self.socket_index.len - 1);
        }
    }

    fn getSlotBySocketId(self: *const SessionTable, id: u32) u32 {
        if (id == SOCKET_ID_INVALID) return INVALID_IDX;
        var pos = id & (self.socket_index.len - 1);
        var probes: usize = 0;
        while (probes < self.socket_index.len) : (probes += 1) {
            if (self.socket_index[pos].id == SOCKET_ID_INVALID) return INVALID_IDX;
            if (self.socket_index[pos].id == id) return self.socket_index[pos].slot;
            pos = (pos + 1) & (self.socket_index.len - 1);
        }
        return INVALID_IDX;
    }

    pub fn initWithPlatform(allocator: std.mem.Allocator, cfg: anytype, platform: traits.Platform) core.Error!SessionTable {
        var self: SessionTable = undefined;
        self.allocator = allocator;
        self.platform = platform;
        self.hash_seed = [_]u8{ 0x12, 0x34, 0x56, 0x78, 0x90, 0xAB, 0xCD, 0xEF, 0xFE, 0xDC, 0xBA, 0x09, 0x87, 0x65, 0x43, 0x21 };

        self.tcp = ProtocolTable(.tcp, TcpSessionEntry, TcpSession).init(allocator, TABLE_SIZE, MAX_SESSIONS) catch return core.Error.NoMem;
        self.udp = ProtocolTable(.udp, UdpSessionEntry, UdpSession).init(allocator, TABLE_SIZE, MAX_SESSIONS) catch return core.Error.NoMem;

        self.listener_buckets = allocator.alloc(u32, TABLE_SIZE) catch return core.Error.NoMem;
        @memset(self.listener_buckets, INVALID_IDX);

        self.pending_tcp_buckets = allocator.alloc(u32, TABLE_SIZE) catch return core.Error.NoMem;
        @memset(self.pending_tcp_buckets, INVALID_IDX);

        self.socket_index = allocator.alloc(SocketIndexEntry, TABLE_SIZE * 2) catch return core.Error.NoMem;
        @memset(self.socket_index, .{ .id = SOCKET_ID_INVALID, .slot = INVALID_IDX });

        self.pcb_index = allocator.alloc(u32, MAX_SESSIONS * 2) catch return core.Error.NoMem;
        @memset(self.pcb_index, INVALID_IDX);

        self.sock_opts = allocator.alloc(types.SockOpt, MAX_SESSIONS * 2) catch return core.Error.NoMem;
        @memset(std.mem.sliceAsBytes(self.sock_opts), 0);

        self.listener_groups = allocator.alloc(SessionGroup, TABLE_SIZE / 16) catch return core.Error.NoMem;
        for (self.listener_groups) |*g| {
            @memset(&g.control, 0x80);
            @memset(&g.slots, 0);
        }

        _ = cfg;
        return self;
    }

    pub fn init(allocator: std.mem.Allocator, cfg: anytype) core.Error!SessionTable {
        return initWithPlatform(allocator, cfg, traits.defaultPlatform());
    }

    pub fn deinit(self: *SessionTable) void {
        self.tcp.deinit();
        self.udp.deinit();
        self.allocator.free(self.listener_buckets);
        self.allocator.free(self.pending_tcp_buckets);
        self.allocator.free(self.socket_index);
        self.allocator.free(self.pcb_index);
        self.allocator.free(self.sock_opts);
        self.allocator.free(self.listener_groups);
    }

    pub fn getTcpCtrl(self: *SessionTable, session: *TcpSessionEntry) *TcpSession {
        return &self.tcp.cold[session.slot_index - 1];
    }

    pub fn getTcpCtrlConst(self: *const SessionTable, session: *const TcpSessionEntry) *const TcpSession {
        return &self.tcp.cold[session.slot_index - 1];
    }

    pub fn getUdpCtrl(self: *SessionTable, session: *UdpSessionEntry) *UdpSession {
        const idx = session.slot_index - MAX_SESSIONS - 1;
        return &self.udp.cold[idx];
    }

    pub fn findTcpConnByTupleFamily(self: *const SessionTable, local_ip: core.Ipv4Addr, local_port: core.Port, remote_ip: core.Ipv4Addr, remote_port: core.Port, family: types.AddressFamily, opt_hash: ?u32) ?*TcpSessionEntry {
        _ = family;
        const key = types.PcbKey{ .proto = .tcp, .local_ip = local_ip, .local_port = local_port, .remote_ip = remote_ip, .remote_port = remote_port };
        if (opt_hash) |h| {
            if (self.tcp.findByHash(key, h & self.tcp.mask)) |s| return s;
        }
        return self.tcp.find(key, self.hash_seed);
    }

    pub fn findTcpConnForPacketFamily(self: *const SessionTable, local_ip: core.Ipv4Addr, local_port: core.Port, remote_ip: core.Ipv4Addr, remote_port: core.Port, family: types.AddressFamily, opt_hash: ?u32) ?*TcpSessionEntry {
        return self.findTcpConnByTupleFamily(local_ip, local_port, remote_ip, remote_port, family, opt_hash);
    }

    pub fn findTcpConnByLocalPortFamily(self: *const SessionTable, local_port: core.Port, family: types.AddressFamily) ?*TcpSessionEntry {
        _ = family;
        const key = types.PcbKey{ .proto = .tcp, .local_ip = 0, .local_port = local_port, .remote_ip = 0, .remote_port = 0 };
        return self.tcp.find(key, self.hash_seed);
    }

    pub fn findTcpListenerByLocalPortFamily(self: *const SessionTable, local_port: core.Port, family: types.AddressFamily) ?*TcpSessionEntry {
        return self.findTcpConnByLocalPortFamily(local_port, family);
    }

    pub fn findUdpByLocalPortFamily(self: *const SessionTable, local_port: core.Port, family: types.AddressFamily) ?*UdpSessionEntry {
        _ = family;
        const key = types.PcbKey{ .proto = .udp, .local_ip = 0, .local_port = local_port, .remote_ip = 0, .remote_port = 0 };
        return self.udp.find(key, self.hash_seed);
    }

    pub fn findUdpByLocalPort(self: *const SessionTable, local_port: core.Port) ?*UdpSessionEntry {
        return self.findUdpByLocalPortFamily(local_port, .ipv4);
    }

    pub fn findUdpByTupleFamily(self: *const SessionTable, local_ip: core.Ipv4Addr, local_port: core.Port, remote_ip: core.Ipv4Addr, remote_port: core.Port, family: types.AddressFamily) ?*UdpSessionEntry {
        _ = family;
        const key = types.PcbKey{ .proto = .udp, .local_ip = local_ip, .local_port = local_port, .remote_ip = remote_ip, .remote_port = remote_port };
        // Try exact match first
        if (self.udp.find(key, self.hash_seed)) |s| return s;
        // Try wildcard match (local port only)
        return self.findUdpByLocalPortFamily(local_port, .ipv4);
    }

    pub fn getByConnHandle(self: *const SessionTable, conn: types.ConnHandle) ?*TcpSessionEntry {
        if (conn.slot == 0 or conn.slot > MAX_SESSIONS) return null;
        const s = &self.tcp.hot[conn.slot - 1];
        if (s.in_use and s.conn_generation == conn.generation) return s;
        return null;
    }

    pub fn getByUdpConnHandle(self: *const SessionTable, conn: types.ConnHandle) ?*UdpSessionEntry {
        if (conn.slot <= MAX_SESSIONS or conn.slot > MAX_SESSIONS * 2) return null;
        const idx = conn.slot - MAX_SESSIONS - 1;
        const s = &self.udp.hot[idx];
        if (s.in_use and s.conn_generation == conn.generation) return s;
        return null;
    }

    pub fn getByListenerHandle(self: *const SessionTable, listener: types.ListenerHandle) ?*TcpSessionEntry {
        if (listener.slot == 0 or listener.slot > MAX_SESSIONS) return null;
        const s = &self.tcp.hot[listener.slot - 1];
        if (s.in_use and s.listener_generation == listener.generation) return s;
        return null;
    }

    pub fn getBySocket(self: *const SessionTable, socket_id: types.SocketId) ?*TcpSessionEntry {
        for (self.tcp.hot) |*s| {
            if (s.in_use and s.socket_id == socket_id) return s;
        }
        return null;
    }

    pub fn createUdpHandle(self: *SessionTable, local_port: core.Port) core.Error!types.ConnHandle {
        const idx = try self.udp.alloc();
        const s = &self.udp.hot[idx];
        s.slot_index = @as(u32, @intCast(idx + 1 + MAX_SESSIONS)); // Offset for UDP to avoid collision with TCP slots in Engine arrays
        s.key = .{ .proto = .udp, .local_ip = 0, .local_port = local_port, .remote_ip = 0, .remote_port = 0 };
        s.conn_generation = @as(u16, @intCast(self.next_conn_generation & 0xFFFF));
        s.socket_id = self.next_socket_id;
        self.next_socket_id += 1;
        self.indexSocketId(s.socket_id, idx);
        self.next_conn_generation += 1;

        const h1 = self.udp.hashKey(s.key, self.hash_seed);
        self.udp.bind(s, h1);

        return s.connHandle();
    }

    pub fn createUdpHandleV6(self: *SessionTable, local_port: core.Port) core.Error!types.ConnHandle {
        return self.createUdpHandle(local_port);
    }

    pub fn createTcpListenerHandle(self: *SessionTable, local_port: core.Port) core.Error!types.ListenerHandle {
        const idx = try self.tcp.alloc();
        const s = &self.tcp.hot[idx];
        s.key = .{ .proto = .tcp, .local_ip = 0, .local_port = local_port, .remote_ip = 0, .remote_port = 0 };
        s.state = .listening;
        s.tcp_state = .listen;
        s.listener_generation = @as(u16, @intCast(self.next_listener_generation & 0xFFFF));
        s.socket_id = self.next_socket_id;
        self.next_socket_id += 1;
        self.indexSocketId(s.socket_id, idx);
        self.next_listener_generation += 1;

        const h1 = self.tcp.hashKey(s.key, self.hash_seed);
        self.tcp.bind(s, h1);

        return s.listenerHandle();
    }

    pub fn createTcpListenerHandleV6(self: *SessionTable, local_port: core.Port) core.Error!types.ListenerHandle {
        return self.createTcpListenerHandle(local_port);
    }

    pub fn createAcceptedTcpHandle(self: *SessionTable, local_port: core.Port) core.Error!types.ConnHandle {
        const idx = try self.tcp.alloc();
        const s = &self.tcp.hot[idx];
        s.slot_index = @as(u32, @intCast(idx + 1));
        s.key = .{ .proto = .tcp, .local_ip = 0, .local_port = local_port, .remote_ip = 0, .remote_port = 0 };
        s.state = .established;
        s.tcp_state = .established;
        s.conn_generation = @as(u16, @intCast(self.next_conn_generation & 0xFFFF));
        s.socket_id = self.next_socket_id;
        s.pcb_id = self.next_pcb_id;
        self.next_socket_id += 1;
        self.next_conn_generation += 1;
        self.next_pcb_id += 1;
        self.indexTcpPcb(s);
        self.indexSocketId(s.socket_id, idx);
        const tcp_ctrl = &self.tcp.cold[idx];
        tcp_ctrl.snd_wnd = 65535;
        tcp_ctrl.rcv_wnd = 65535;
        return s.connHandle();
    }

    pub fn createAcceptedTcpHandleV6(self: *SessionTable, local_port: core.Port) core.Error!types.ConnHandle {
        const conn = try self.createAcceptedTcpHandle(local_port);
        if (self.getByConnHandle(conn)) |s| s.addr_family = .ipv6;
        return conn;
    }

    pub fn connectTcpHandle(self: *SessionTable, remote_ip: core.Ipv4Addr, remote_port: core.Port) core.Error!types.ConnHandle {
        const local_port = self.next_ephemeral_port;
        self.next_ephemeral_port +%= 1;
        if (self.next_ephemeral_port == 0) self.next_ephemeral_port = 49152;

        const idx = try self.tcp.alloc();
        const s = &self.tcp.hot[idx];
        s.slot_index = @as(u32, @intCast(idx + 1));
        s.key = .{ .proto = .tcp, .local_ip = 0, .local_port = local_port, .remote_ip = remote_ip, .remote_port = remote_port };
        s.addr_family = .ipv4;
        s.state = .syn_sent;
        s.tcp_state = .syn_sent;
        s.conn_generation = @as(u16, @intCast(self.next_conn_generation & 0xFFFF));
        s.socket_id = self.next_socket_id;
        s.pcb_id = self.next_pcb_id;
        self.next_socket_id += 1;
        self.next_conn_generation += 1;
        self.next_pcb_id += 1;
        self.indexTcpPcb(s);

        const h1 = self.tcp.hashKey(s.key, self.hash_seed);
        self.tcp.bind(s, h1);

        const tcp_ctrl = &self.tcp.cold[idx];
        tcp_ctrl.snd_wnd = 65535;
        tcp_ctrl.rcv_wnd = 65535;

        return s.connHandle();
    }

    pub fn getByPcb(self: *const SessionTable, pcb_id: types.PcbId) ?*TcpSessionEntry {
        if (pcb_id == types.PCB_ID_INVALID) return null;
        var pos = pcb_id & self.pcbIndexMask();
        var probes: usize = 0;
        while (probes < self.pcb_index.len) : (probes += 1) {
            const slot_idx = self.pcb_index[pos];
            if (slot_idx == INVALID_IDX) return null;
            if (slot_idx != TOMBSTONE_IDX and slot_idx < self.tcp.hot.len) {
                const s = &self.tcp.hot[slot_idx];
                if (s.in_use and s.pcb_id == pcb_id) return s;
            }
            pos = (pos + 1) & self.pcbIndexMask();
        }
        return null;
    }

    pub fn setLookupStatsEnabled(self: *SessionTable, enabled: bool) void {
        _ = self;
        _ = enabled;
    }

    pub fn getLookupHits(self: *const SessionTable) u64 {
        _ = self;
        return 0;
    }

    pub fn getLookupMisses(self: *const SessionTable) u64 {
        _ = self;
        return 0;
    }

    pub fn getListenerLookupHits(self: *const SessionTable) u64 {
        _ = self;
        return 0;
    }

    pub fn getListenerLookupMisses(self: *const SessionTable) u64 {
        _ = self;
        return 0;
    }

    pub fn getMaxCollisionChainLength(self: *const SessionTable, listener: bool) u32 {
        _ = self;
        _ = listener;
        return 0;
    }

    pub fn getAverageBucketDepthX100(self: *const SessionTable, listener: bool) u32 {
        _ = self;
        _ = listener;
        return 0;
    }

    pub fn prefetchByHash(self: *const SessionTable, hash: u32) void {
        const g1_idx = (hash / 16) % self.tcp.level1_groups.len;
        @prefetch(&self.tcp.level1_groups[g1_idx], .{ .cache = .data, .rw = .read, .locality = 3 });

        // 可选：预取第二级
        // var h = hash;
        // h ^= h >> 16; h = h *% 0x85ebca6b; h ^= h >> 13; h = h *% 0xc2b2ae35; h ^= h >> 16;
        // const g2_idx = (h & self.tcp.mask) / 16;
        // @prefetch(&self.tcp.level2_groups[g2_idx], .{ .cache = .data, .rw = .read, .locality = 3 });
    }

    pub inline fn listenerHashKey(self: *const SessionTable, proto: core.Proto, addr: core.Ipv4Addr, port: core.Port) u32 {
        _ = addr;
        var h = std.hash.Wyhash.init(0);
        h.update(std.mem.asBytes(&proto));
        h.update(std.mem.asBytes(&port));
        h.update(&self.hash_seed);
        return @as(u32, @intCast(h.final() & self.tcp.mask));
    }

    pub fn close(self: *SessionTable, socket_id: types.SocketId) void {
        const slot = self.getSlotBySocketId(socket_id);
        if (slot == INVALID_IDX) return;

        // 尝试从 TCP table 移除
        if (slot < self.tcp.hot.len) {
            const s = &self.tcp.hot[slot];
            if (s.in_use and s.socket_id == socket_id) {
                const h1 = self.tcp.hashKey(s.key, self.hash_seed);
                self.tcp.unbind(s, h1);
                self.removeTcpPcbIndex(s.pcb_id, slot);
                self.unindexSocketId(socket_id);
                self.tcp.free(slot);
                return;
            }
        }

        // 尝试从 UDP table 移除
        if (slot < self.udp.hot.len) {
            const s = &self.udp.hot[slot];
            if (s.in_use and s.socket_id == socket_id) {
                const h1 = self.udp.hashKey(s.key, self.hash_seed);
                self.udp.unbind(s, h1);
                self.unindexSocketId(socket_id);
                self.udp.free(slot);
                return;
            }
        }
    }

    pub fn bindTcpConnTuple(self: *SessionTable, session: *TcpSessionEntry, local_ip: core.Ipv4Addr, remote_ip: core.Ipv4Addr, remote_port: core.Port) void {
        session.key.local_ip = local_ip;
        session.key.remote_ip = remote_ip;
        session.key.remote_port = remote_port;
        const h1 = self.tcp.hashKey(session.key, self.hash_seed);
        self.tcp.bind(session, h1);
    }

    pub fn closeTcp(self: *SessionTable, slot_idx: u32) void {
        if (slot_idx < self.tcp.hot.len) {
            const s = &self.tcp.hot[slot_idx];
            if (s.in_use) {
                const h1 = self.tcp.hashKey(s.key, self.hash_seed);
                self.tcp.unbind(s, h1);
                self.removeTcpPcbIndex(s.pcb_id, slot_idx);
            }
        }
        self.tcp.free(slot_idx);
    }

    pub fn closeUdp(self: *SessionTable, slot_idx: u32) void {
        if (slot_idx < self.udp.hot.len) {
            const s = &self.udp.hot[slot_idx];
            if (s.in_use) {
                const h1 = self.udp.hashKey(s.key, self.hash_seed);
                self.udp.unbind(s, h1);
            }
        }
        self.udp.free(slot_idx);
    }

    pub fn getSockOptConst(self: *const SessionTable, session: *const TcpSessionEntry) types.SockOpt {
        _ = self;
        _ = session;
        return std.mem.zeroes(types.SockOpt);
    }
};

test "session table indexes tcp pcb ids for timer lookup" {
    const testing = std.testing;

    var table = try SessionTable.init(testing.allocator, .{});
    defer table.deinit();

    const conn = try table.connectTcpHandle(0x0A00_0001, 443);
    const session = table.getByConnHandle(conn).?;
    const pcb_id = session.pcb_id;

    try testing.expectEqual(session, table.getByPcb(pcb_id).?);
}

test "session table removes tcp pcb index on close" {
    const testing = std.testing;

    var table = try SessionTable.init(testing.allocator, .{});
    defer table.deinit();

    const conn = try table.connectTcpHandle(0x0A00_0001, 443);
    const session = table.getByConnHandle(conn).?;
    const pcb_id = session.pcb_id;
    table.close(session.socket_id);

    try testing.expect(table.getByPcb(pcb_id) == null);
}
