/// 会话表模块
/// Session table module
///
/// 功能说明：
/// - 统一的会话管理入口，整合 TCP/UDP 会话表
/// - 提供五元组查找、监听器查找、通配符连接查找
/// - 支持 IPv4/IPv6 双栈查找
/// - PCB 索引和 Socket ID 索引
///
/// 关键数据结构：
/// - SessionTable: 主会话表，包含 TCP/UDP 子表、监听器哈希表、套接字索引
/// - 查找优先级：精确四元组 → 等待连接 → 通配符/监听器
///
/// 查找策略：
/// - IPv4: 精确四元组查找 → 等待连接查找 → 通配符查找
/// - IPv6: 精确四元组查找 → 零源地址匹配 → 通配符/监听器查找
const std = @import("std");
const core = @import("../core/types.zig");
const traits = @import("../core/traits.zig");
const types = @import("types.zig");

const common = @import("common.zig");
const config_mod = @import("../core/config.zig");
const tcp_table_mod = @import("tcp_table.zig");
const udp_table_mod = @import("udp_table.zig");

pub const DEFAULT_TABLE_SIZE = common.DEFAULT_TABLE_SIZE;
pub const DEFAULT_MAX_SESSIONS = common.DEFAULT_MAX_SESSIONS;
pub const TABLE_SIZE = common.TABLE_SIZE;
pub const MAX_SESSIONS = common.MAX_SESSIONS;
pub const INVALID_IDX = common.INVALID_IDX;
pub const TOMBSTONE_IDX = common.TOMBSTONE_IDX;
pub const SOCKET_ID_INVALID = common.SOCKET_ID_INVALID;
pub const SocketIndexEntry = common.SocketIndexEntry;
pub const SessionState = common.SessionState;
pub const SessionGroup = common.SessionGroup;
pub const ProtocolTable = common.ProtocolTable;

pub const TcpSessionEntry = tcp_table_mod.TcpSessionEntry;
pub const TcpSession = tcp_table_mod.TcpSession;
pub const TcpTable = tcp_table_mod.TcpTable;

pub const UdpSessionEntry = udp_table_mod.UdpSessionEntry;
pub const UdpSession = udp_table_mod.UdpSession;
pub const UdpTable = udp_table_mod.UdpTable;

pub const Session = TcpSessionEntry;

pub const SessionTable = struct {
    /// 内存分配器
    allocator: std.mem.Allocator,
    /// 平台抽象接口（时间、系统调用等）
    platform: traits.Platform,
    /// 哈希种子
    hash_seed: [16]u8,
    /// TCP 槽位数
    tcp_slot_count: u32,
    /// UDP 槽位数
    udp_slot_count: u32,

    /// TCP 会话表（热/冷数据分离）
    tcp: ProtocolTable(.tcp, TcpSessionEntry, TcpSession),
    /// UDP 会话表（热/冷数据分离）
    udp: ProtocolTable(.udp, UdpSessionEntry, UdpSession),

    /// 等待连接的 TCP 连接哈希桶（SYN_RCVD 尚未完成三次握手）
    pending_tcp_buckets: []u32,
    /// Socket ID → 槽位索引数组（开放寻址）
    socket_index: []SocketIndexEntry,
    /// PCB ID → TCP 槽位索引数组
    pcb_index: []u32,

    /// IPv6 TCP 精确连接哈希表
    tcp_v6_exact: tcp_table_mod.TcpProtocolTableV6,
    /// IPv6 TCP 监听器端口映射
    tcp_v6_listeners: common.PortMap,
    /// IPv6 TCP 通配符端口映射
    tcp_v6_wildcard: common.PortMap,
    /// IPv6 UDP 精确连接哈希表
    udp_v6_exact: udp_table_mod.UdpProtocolTableV6,
    /// IPv6 UDP 通配符端口映射
    udp_v6_wildcard: common.PortMap,

    /// socket 选项数组
    sock_opts: []types.SockOpt,

    /// 查找统计开关
    lookup_stats_enabled: bool = true,
    /// 查找命中次数
    lookup_hits: std.atomic.Value(u64) = std.atomic.Value(u64).init(0),
    /// 查找未命中次数
    lookup_misses: std.atomic.Value(u64) = std.atomic.Value(u64).init(0),
    /// 监听器查找命中次数
    listener_lookup_hits: std.atomic.Value(u64) = std.atomic.Value(u64).init(0),
    /// 监听器查找未命中次数
    listener_lookup_misses: std.atomic.Value(u64) = std.atomic.Value(u64).init(0),
    /// Session 插入次数（Phase 2 / Task 2.3）
    inserts: std.atomic.Value(u64) = std.atomic.Value(u64).init(0),
    /// Session 驱逐次数（Phase 2 / Task 2.3）
    evictions: std.atomic.Value(u64) = std.atomic.Value(u64).init(0),

    /// 下一个 Socket ID
    next_socket_id: u32 = 1,
    /// 下一个 PCB ID
    next_pcb_id: u32 = 1,
    /// 下一个连接代数（用于句柄验证）
    next_conn_generation: u32 = 1,
    /// 下一个监听器代数（用于句柄验证）
    next_listener_generation: u32 = 1,
    /// 下一个临时端口（用于主动连接本地端口分配）
    next_ephemeral_port: u16 = 49152,
    /// IPv4 通配符连接计数
    ipv4_wildcard_conn_count: u32 = 0,
    /// IPv4 通配符端口索引（8-way 组相联缓存）
    ipv4_wildcard_port_index: common.WayCache = undefined,
    /// 缓存的 IPv4 通配符连接（优化单通配符场景）
    cached_wildcard_ipv4: ?*TcpSessionEntry = null,
    /// 当前 IPv4 通配符（pre-accept / remote_port==0 且非 listening）连接的
    /// hot 槽位列表。与 ipv4_wildcard_conn_count 并行维护，避免高压连接建立
    /// 时 findTcpWildcardConnByLocalPortFamily 退化为对整张 hot 表的线性扫描。
    /// 仅在槽位创建/绑定/关闭时维护，扫描该列表比扫描 16384 槽位快得多。
    ipv4_wildcard_slots: []u32 = &.{},

    /// 计算大于等于 min_value 的最小 2 的幂
    fn nextPow2AtLeast(value: u32, min_value: u32) u32 {
        const result = @max(value, min_value);
        if ((result & (result - 1)) == 0) return result;
        var p: u32 = 1;
        while (p < result) : (p <<= 1) {}
        return p;
    }

    /// 获取 UDP 槽位基地址（TCP 槽位之后）
    pub fn udpSlotBase(self: *const SessionTable) u32 {
        return self.tcp_slot_count;
    }

    /// 获取总句柄槽位数（TCP + UDP + 1）
    pub fn totalHandleSlots(self: *const SessionTable) usize {
        return @as(usize, self.tcp_slot_count + self.udp_slot_count + 1);
    }

    inline fn recordLookupHit(self: *SessionTable) void {
        if (self.lookup_stats_enabled) _ = self.lookup_hits.fetchAdd(1, .monotonic);
    }

    inline fn recordLookupMiss(self: *SessionTable) void {
        if (self.lookup_stats_enabled) _ = self.lookup_misses.fetchAdd(1, .monotonic);
    }

    inline fn recordListenerLookupHit(self: *SessionTable) void {
        if (self.lookup_stats_enabled) _ = self.listener_lookup_hits.fetchAdd(1, .monotonic);
    }

    inline fn recordListenerLookupMiss(self: *SessionTable) void {
        if (self.lookup_stats_enabled) _ = self.listener_lookup_misses.fetchAdd(1, .monotonic);
    }

    /// 向 IPv4 通配符槽位列表添加一个 hot 槽位（O(1) 更新）。
    fn wildcardSlotPush(self: *SessionTable, slot_idx: u32) void {
        const n = self.ipv4_wildcard_conn_count;
        if (n < self.ipv4_wildcard_slots.len) {
            self.ipv4_wildcard_slots[n] = slot_idx;
            if (slot_idx < self.tcp.cold.len) {
                self.tcp.cold[slot_idx].wildcard_slot_pos = n;
            }
        }
    }

    /// 从 IPv4 通配符槽位列表移除一个 hot 槽位（O(1) 绝对常数时间 swap-remove，保持紧凑）。
    fn wildcardSlotRemove(self: *SessionTable, slot_idx: u32) void {
        if (slot_idx >= self.tcp.cold.len) return;
        const pos = self.tcp.cold[slot_idx].wildcard_slot_pos;
        if (pos == common.INVALID_IDX) return;
        self.tcp.cold[slot_idx].wildcard_slot_pos = common.INVALID_IDX;
        const n = self.ipv4_wildcard_conn_count;
        if (pos < n) {
            const last_slot = self.ipv4_wildcard_slots[n - 1];
            self.ipv4_wildcard_slots[pos] = last_slot;
            if (last_slot != common.INVALID_IDX and last_slot < self.tcp.cold.len) {
                self.tcp.cold[last_slot].wildcard_slot_pos = pos;
            }
            self.ipv4_wildcard_slots[n - 1] = common.INVALID_IDX;
        }
    }

    /// 若会话当前位于 IPv4 通配符表中，则将其安全移除（O(1) 清收 + 引用计数同步）。
    pub fn removeIfWildcard(self: *SessionTable, session: *TcpSessionEntry) void {
        if (session.addr_family != .ipv4) return;
        const slot_idx = session.slot_index - 1;
        if (slot_idx >= self.tcp.cold.len) return;
        if (self.tcp.cold[slot_idx].wildcard_slot_pos != common.INVALID_IDX) {
            if (self.ipv4_wildcard_conn_count > 0) {
                self.ipv4_wildcard_conn_count -= 1;
            }
            self.wildcardSlotRemove(slot_idx);
            self.ipv4_wildcard_port_index.remove(session.key.local_port);
            if (self.ipv4_wildcard_conn_count == 0) self.cached_wildcard_ipv4 = null;
        }
    }

    fn bucketStats(table: anytype) struct { max_chain: u32, avg_depth_x100: u32 } {
        var total_depth: u64 = 0;
        var non_empty: u64 = 0;
        var max_chain: u32 = 0;
        if (@hasField(@TypeOf(table), "shards")) {
            const s = table.bucketStatsAll();
            return .{ .max_chain = s.max_chain, .avg_depth_x100 = s.avg_depth_x100 };
        }
        for (table.buckets) |head_idx| {
            var depth: u32 = 0;
            var idx = head_idx;
            var guard: usize = 0;
            while (idx != INVALID_IDX and guard < table.hot.len) : (guard += 1) {
                if (idx >= table.hot.len) break;
                depth += 1;
                idx = table.hot[idx].next;
            }
            if (depth > 0) {
                total_depth += depth;
                non_empty += 1;
                if (depth > max_chain) max_chain = depth;
            }
        }

        const avg_depth_x100: u32 = if (non_empty == 0)
            0
        else
            @intCast((total_depth * 100) / non_empty);

        return .{ .max_chain = max_chain, .avg_depth_x100 = avg_depth_x100 };
    }

    fn listenerBucketStats(self: *const SessionTable) struct { max_chain: u32, avg_depth_x100: u32 } {
        // 监听器与普通 TCP 会话共用 `tcp` 张 hash 表（listener 从同一槽位池分配）。
        // 2026-10-31（fix-plan ZL-07）：删除了从未被写入的 `listener_buckets`/`listener_groups`，
        // 该统计以前恒为 0；现在直接复用 TCP 表的真实桶深（含监听器条目）。
        const s = bucketStats(self.tcp);
        return .{ .max_chain = s.max_chain, .avg_depth_x100 = s.avg_depth_x100 };
    }

    fn makeTcpKeyV6(proto: core.Proto, local_ip: core.Ipv6Addr, local_port: core.Port, remote_ip: core.Ipv6Addr, remote_port: core.Port) types.PcbKeyV6 {
        return .{ .proto = proto, .local_ip = local_ip, .local_port = local_port, .remote_ip = remote_ip, .remote_port = remote_port };
    }

    fn makeUdpKeyV6(proto: core.Proto, local_ip: core.Ipv6Addr, local_port: core.Port, remote_ip: core.Ipv6Addr, remote_port: core.Port) types.PcbKeyV6 {
        return .{ .proto = proto, .local_ip = local_ip, .local_port = local_port, .remote_ip = remote_ip, .remote_port = remote_port };
    }

    fn bindTcpV6Exact(self: *SessionTable, session: *TcpSessionEntry, local_ip: core.Ipv6Addr, remote_ip: core.Ipv6Addr, remote_port: core.Port) core.Error!void {
        const key = makeTcpKeyV6(.tcp, local_ip, session.key.local_port, remote_ip, remote_port);
        self.tcp_v6_exact.bind(self.tcp.hot, session, key, self.hash_seed);
    }

    fn bindTcpV6Listener(self: *SessionTable, session: *TcpSessionEntry) void {
        self.tcp_v6_listeners.put(session.key.local_port, session.slot_index - 1);
    }

    fn bindTcpV6Wildcard(self: *SessionTable, session: *TcpSessionEntry) void {
        self.tcp_v6_wildcard.put(session.key.local_port, session.slot_index - 1);
    }

    fn bindUdpV6Wildcard(self: *SessionTable, session: *UdpSessionEntry) void {
        self.udp_v6_wildcard.put(session.key.local_port, session.slot_index - self.udpSlotBase() - 1);
    }

    fn unbindTcpV6Exact(self: *SessionTable, session: *const TcpSessionEntry) void {
        const ctrl = self.getTcpCtrlConst(session);
        const key = makeTcpKeyV6(.tcp, [_]u8{0} ** 16, session.key.local_port, ctrl.remote_ip6, session.key.remote_port);
        self.tcp_v6_exact.unbind(self.tcp.hot, @constCast(session), key, self.hash_seed);
    }

    fn unbindTcpV6Listener(self: *SessionTable, session: *const TcpSessionEntry) void {
        self.tcp_v6_listeners.remove(session.key.local_port);
    }

    fn unbindTcpV6Wildcard(self: *SessionTable, session: *const TcpSessionEntry) void {
        self.tcp_v6_wildcard.remove(session.key.local_port);
    }

    fn unbindUdpV6Wildcard(self: *SessionTable, session: *const UdpSessionEntry) void {
        self.udp_v6_wildcard.remove(session.key.local_port);
    }

    /// 索引 Socket ID → 槽位映射（开放寻址法）
    pub fn indexSocketId(self: *SessionTable, id: u32, slot: u32) void {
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
                self.socket_index[pos].id = 0xFFFFFFFF;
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

    /// 使用平台接口初始化会话表
    pub fn initWithPlatform(allocator: std.mem.Allocator, cfg: anytype, platform: traits.Platform) core.Error!SessionTable {
        var self = SessionTable{
            .allocator = allocator,
            .platform = platform,
            // A fixed seed lets an attacker precompute collisions against the
            // session tables. Honour the configured seed, otherwise draw one
            // from the platform RNG (getrandom by default).
            .hash_seed = cfg.hash_seed orelse blk: {
                var seed = [_]u8{0} ** 16;
                platform.random(platform.ctx, &seed);
                break :blk seed;
            },
            .tcp_slot_count = undefined,
            .udp_slot_count = undefined,
            .tcp = undefined,
            .udp = undefined,
            .pending_tcp_buckets = undefined,
            .socket_index = undefined,
            .pcb_index = undefined,
            .tcp_v6_exact = undefined,
            .tcp_v6_listeners = undefined,
            .tcp_v6_wildcard = undefined,
            .udp_v6_exact = undefined,
            .udp_v6_wildcard = undefined,
            .sock_opts = undefined,
            .ipv4_wildcard_conn_count = 0,
        };

        const tcp_slots = nextPow2AtLeast(cfg.tables.max_tcp_conn, 1);
        const udp_slots = nextPow2AtLeast(cfg.tables.max_udp_sessions, 1);
        const listener_slots = nextPow2AtLeast(cfg.tables.max_listeners, 1);
        const exact_entries = tcp_slots + udp_slots;
        const exact_table_size = nextPow2AtLeast(exact_entries * 4, 64);
        const listener_table_size = nextPow2AtLeast(listener_slots * 4, 64);
        const table_size = @max(exact_table_size, listener_table_size);
        self.tcp_slot_count = tcp_slots;
        self.udp_slot_count = udp_slots;

        self.tcp = ProtocolTable(.tcp, TcpSessionEntry, TcpSession).init(allocator, table_size, tcp_slots) catch return core.Error.NoMem;
        self.udp = ProtocolTable(.udp, UdpSessionEntry, UdpSession).init(allocator, table_size, udp_slots) catch return core.Error.NoMem;

        self.pending_tcp_buckets = allocator.alloc(u32, table_size) catch return core.Error.NoMem;
        @memset(self.pending_tcp_buckets, INVALID_IDX);

        const socket_index_size = nextPow2AtLeast(exact_entries * 2, 64);
        self.socket_index = allocator.alloc(SocketIndexEntry, socket_index_size) catch return core.Error.NoMem;
        @memset(self.socket_index, .{ .id = SOCKET_ID_INVALID, .slot = INVALID_IDX });

        self.pcb_index = allocator.alloc(u32, tcp_slots * 2) catch return core.Error.NoMem;
        @memset(self.pcb_index, INVALID_IDX);

        self.tcp_v6_exact = tcp_table_mod.TcpProtocolTableV6.init(allocator, 256) catch return core.Error.NoMem;
        self.tcp_v6_listeners = common.PortMap.init(allocator, @max(1, nextPow2AtLeast(listener_slots * 2, 64))) catch return core.Error.NoMem;
        self.tcp_v6_wildcard = common.PortMap.init(allocator, @max(1, nextPow2AtLeast(exact_entries * 2, 64))) catch return core.Error.NoMem;
        self.udp_v6_exact = udp_table_mod.UdpProtocolTableV6.init(allocator, 256) catch return core.Error.NoMem;
        self.udp_v6_wildcard = common.PortMap.init(allocator, @max(1, nextPow2AtLeast(udp_slots * 2, 64))) catch return core.Error.NoMem;
        self.ipv4_wildcard_port_index = common.WayCache.init(allocator, @max(1, nextPow2AtLeast(tcp_slots * 2, 64))) catch return core.Error.NoMem;

        self.ipv4_wildcard_slots = allocator.alloc(u32, tcp_slots) catch return core.Error.NoMem;
        @memset(self.ipv4_wildcard_slots, INVALID_IDX);

        self.sock_opts = allocator.alloc(types.SockOpt, tcp_slots + udp_slots) catch return core.Error.NoMem;
        @memset(std.mem.sliceAsBytes(self.sock_opts), 0);

        return self;
    }

    /// 初始化会话表（使用默认平台接口）
    pub fn init(allocator: std.mem.Allocator, cfg: anytype) core.Error!SessionTable {
        return initWithPlatform(allocator, cfg, traits.defaultPlatform());
    }

    /// 释放会话表所有资源
    pub fn deinit(self: *SessionTable) void {
        for (self.tcp.cold[0..self.tcp.next_free]) |*c| {
            c.deinit();
        }
        self.tcp.deinit();
        self.udp.deinit();
        self.tcp_v6_exact.deinit();
        self.tcp_v6_listeners.deinit();
        self.tcp_v6_wildcard.deinit();
        self.udp_v6_exact.deinit();
        self.udp_v6_wildcard.deinit();
        self.ipv4_wildcard_port_index.deinit();
        self.allocator.free(self.ipv4_wildcard_slots);
        self.allocator.free(self.pending_tcp_buckets);
        self.allocator.free(self.socket_index);
        self.allocator.free(self.pcb_index);
        self.allocator.free(self.sock_opts);
    }

    /// 获取 TCP 会话控制块（冷数据）
    pub fn getTcpCtrl(self: *SessionTable, session: *TcpSessionEntry) *TcpSession {
        return &self.tcp.cold[session.slot_index - 1];
    }

    /// 获取 TCP 会话控制块（const 版本，用于只读访问）
    pub fn getTcpCtrlConst(self: *const SessionTable, session: *const TcpSessionEntry) *const TcpSession {
        return &self.tcp.cold[session.slot_index - 1];
    }

    /// 获取 UDP 会话控制块
    pub fn getUdpCtrl(self: *SessionTable, session: *UdpSessionEntry) *UdpSession {
        const idx = session.slot_index - self.udpSlotBase() - 1;
        return &self.udp.cold[idx];
    }

    /// 根据五元组族查找 TCP 连接
    pub fn findTcpConnByTupleFamily(self: *SessionTable, local_ip: core.Ipv4Addr, local_port: core.Port, remote_ip: core.Ipv4Addr, remote_port: core.Port, family: types.AddressFamily, opt_hash: ?u32) ?*TcpSessionEntry {
        const key = types.PcbKey{ .proto = .tcp, .family = family, .local_ip = local_ip, .local_port = local_port, .remote_ip = remote_ip, .remote_port = remote_port };
        if (opt_hash) |h| {
            if (h != 0) {
                if (self.tcp.findByHash(key, h)) |s| {
                    self.recordLookupHit();
                    if (s.slot_index > 0 and s.slot_index - 1 < self.tcp.cold.len) {
                        @prefetch(&self.tcp.cold[s.slot_index - 1], .{ .rw = .read, .locality = 3, .cache = .data });
                    }
                    return s;
                }
            }
        }
        if (self.tcp.find(key, self.hash_seed)) |s| {
            self.recordLookupHit();
            if (s.slot_index > 0 and s.slot_index - 1 < self.tcp.cold.len) {
                @prefetch(&self.tcp.cold[s.slot_index - 1], .{ .rw = .read, .locality = 3, .cache = .data });
            }
            return s;
        }
        self.recordLookupMiss();
        return null;
    }

    /// 根据数据包五元组查找匹配的 TCP 连接
    pub fn findTcpConnForPacketFamily(self: *SessionTable, local_ip: core.Ipv4Addr, local_port: core.Port, remote_ip: core.Ipv4Addr, remote_port: core.Port, family: types.AddressFamily, opt_hash: ?u32) ?*TcpSessionEntry {
        return self.findTcpConnByTupleFamily(local_ip, local_port, remote_ip, remote_port, family, opt_hash);
    }

    /// 查找待决（pending）TCP 连接
    pub fn findPendingTcpConnByTupleFamily(self: *SessionTable, local_ip: core.Ipv4Addr, local_port: core.Port, remote_ip: core.Ipv4Addr, remote_port: core.Port, family: types.AddressFamily, opt_hash: ?u32) ?*TcpSessionEntry {
        if (family != .ipv4) return null;
        const key = types.PcbKey{ .proto = .tcp, .family = family, .local_ip = local_ip, .local_port = local_port, .remote_ip = remote_ip, .remote_port = remote_port };
        _ = opt_hash;
        const h1 = self.tcp.hashKey(key, self.hash_seed);
        const bucket_idx = h1 & (self.pending_tcp_buckets.len - 1);
        var idx = self.pending_tcp_buckets[bucket_idx];
        while (idx != INVALID_IDX) {
            const s = &self.tcp.hot[idx];
            if (s.in_use and std.meta.eql(s.key, key)) {
                self.recordLookupHit();
                return s;
            }
            idx = s.next_pending;
        }
        self.recordLookupMiss();
        return null;
    }

    /// 绑定待决 TCP 连接的五元组
    pub fn bindPendingTcpConnTuple(self: *SessionTable, session: *TcpSessionEntry, local_ip: core.Ipv4Addr, remote_ip: core.Ipv4Addr, remote_port: core.Port) void {
        if (session.addr_family != .ipv4) return;
        self.removeIfWildcard(session);
        session.key.local_ip = local_ip;
        session.key.remote_ip = remote_ip;
        session.key.remote_port = remote_port;
        const h1 = self.tcp.hashKey(session.key, self.hash_seed);
        const slot_idx = session.slot_index - 1;
        session.next_pending = INVALID_IDX;

        const bucket_idx = h1 & (self.pending_tcp_buckets.len - 1);
        var idx = self.pending_tcp_buckets[bucket_idx];
        while (idx != INVALID_IDX) {
            if (idx == slot_idx) return;
            idx = self.tcp.hot[idx].next_pending;
        }

        session.next_pending = self.pending_tcp_buckets[bucket_idx];
        self.pending_tcp_buckets[bucket_idx] = slot_idx;
    }

    /// 解绑待决 TCP 连接的五元组
    pub fn unbindPendingTcpConnTuple(self: *SessionTable, session: *TcpSessionEntry) void {
        if (session.addr_family != .ipv4) {
            session.next_pending = INVALID_IDX;
            return;
        }
        const h1 = self.tcp.hashKey(session.key, self.hash_seed);
        const slot_idx = session.slot_index - 1;
        var cur_idx = &self.pending_tcp_buckets[h1 & (self.pending_tcp_buckets.len - 1)];
        while (cur_idx.* != INVALID_IDX) {
            if (cur_idx.* == slot_idx) {
                cur_idx.* = self.tcp.hot[slot_idx].next_pending;
                session.next_pending = INVALID_IDX;
                return;
            }
            cur_idx = &self.tcp.hot[cur_idx.*].next_pending;
        }
        session.next_pending = INVALID_IDX;
    }

    /// 提升待决 TCP 连接为正选连接（正式绑定五元组）
    pub fn promotePendingTcpConnTuple(self: *SessionTable, session: *TcpSessionEntry) void {
        if (session.addr_family != .ipv4) return;
        self.removeIfWildcard(session);
        self.unbindPendingTcpConnTuple(session);
        const h1 = self.tcp.hashKey(session.key, self.hash_seed);
        self.tcp.bind(session, h1);
    }

    /// 统一查找 TCP 连接（根据地址族自动选择 v4/v6 表）
    pub fn findTcpConnForPacketUnified(self: *SessionTable, local_ip: core.Ipv4Addr, local_port: core.Port, remote_ip: core.Ipv4Addr, remote_port: core.Port, family: types.AddressFamily, opt_hash: ?u32, remote_ip6: ?core.Ipv6Addr) ?*TcpSessionEntry {
        if (family == .ipv4) {
            if (self.findTcpConnByTupleFamily(local_ip, local_port, remote_ip, remote_port, family, opt_hash)) |s| return s;
            if (self.findPendingTcpConnByTupleFamily(local_ip, local_port, remote_ip, remote_port, family, opt_hash)) |s| return s;
            return self.findTcpWildcardConnByLocalPortFamily(local_port, family);
        }
        if (remote_ip6) |ip6| {
            if (self.findTcpConnByTuple6(local_port, ip6, remote_port)) |s| return s;

            // Priority 1.5 for IPv6: local_ip = 0
            if (self.findTcpConnByTuple6(local_port, [_]u8{0} ** 16, remote_port)) |s| return s;
        }
        return self.findTcpWildcardConnByLocalPortFamily(local_port, family);
    }

    /// 根据本地端口族查找 TCP 连接
    pub fn findTcpConnByLocalPortFamily(self: *SessionTable, local_port: core.Port, family: types.AddressFamily) ?*TcpSessionEntry {
        if (family == .ipv6) {
            const wildcard_idx = self.tcp_v6_wildcard.get(local_port);
            if (wildcard_idx != common.INVALID_IDX) {
                self.recordListenerLookupHit();
                return &self.tcp.hot[wildcard_idx];
            }
            const listener_idx = self.tcp_v6_listeners.get(local_port);
            if (listener_idx != common.INVALID_IDX) {
                self.recordListenerLookupHit();
                return &self.tcp.hot[listener_idx];
            }
            self.recordListenerLookupMiss();
            return null;
        }
        const key = types.PcbKey{ .proto = .tcp, .family = .ipv4, .local_ip = 0, .local_port = local_port, .remote_ip = 0, .remote_port = 0 };
        if (self.tcp.find(key, self.hash_seed)) |s| {
            self.recordListenerLookupHit();
            return s;
        }
        self.recordListenerLookupMiss();
        return null;
    }

    /// 根据本地端口查找通配符 TCP 连接
    pub fn findTcpWildcardConnByLocalPortFamily(self: *SessionTable, local_port: core.Port, family: types.AddressFamily) ?*TcpSessionEntry {
        if (family == .ipv4 and self.ipv4_wildcard_conn_count == 0) {
            self.recordLookupMiss();
            return null;
        }
        if (family == .ipv4) {
            if (self.cached_wildcard_ipv4) |cached| {
                if (cached.in_use and cached.state != .listening and cached.key.remote_port == 0 and cached.key.local_port == local_port) {
                    self.recordLookupHit();
                    return cached;
                }
            }
            const idx = self.ipv4_wildcard_port_index.get(local_port);
            if (idx != common.INVALID_IDX) {
                const s = &self.tcp.hot[idx];
                if (s.in_use and s.state != .listening and s.key.remote_port == 0 and s.key.local_port == local_port) {
                    self.recordLookupHit();
                    return s;
                }
            }
        }
        // IPv4：扫描有界通配符槽位列表（与 ipv4_wildcard_conn_count 并行维护），
        // 替代历史上对整张 hot 表的 O(N) 线性扫描。高压连接建立（大量并发
        // pre-accept / SYN_RECEIVED）时 8-way 端口索引会溢出，扫描整表成为
        // daemon 最大热点；本列表使回退查找变为 O(#wildcards)。
        if (family == .ipv4) {
            const n = @min(self.ipv4_wildcard_conn_count, @as(u32, @intCast(self.ipv4_wildcard_slots.len)));
            var i: u32 = 0;
            while (i < n) : (i += 1) {
                const slot_idx = self.ipv4_wildcard_slots[i];
                if (slot_idx == common.INVALID_IDX or slot_idx >= self.tcp.hot.len) continue;
                const session = &self.tcp.hot[slot_idx];
                if (!session.in_use) continue;
                if (session.state == .listening) continue;
                if (session.addr_family != family) continue;
                if (session.key.local_port != local_port) continue;
                if (session.key.remote_port == 0) {
                    self.recordLookupHit();
                    return session;
                }
            }
        } else {
            for (self.tcp.hot) |*session| {
                if (!session.in_use) continue;
                if (session.state == .listening) continue;
                if (session.addr_family != family) continue;
                if (session.key.local_port != local_port) continue;
                if (session.key.remote_port == 0) {
                    self.recordLookupHit();
                    return session;
                }
            }
        }
        self.recordLookupMiss();
        return null;
    }

    /// 根据本地端口族查找 TCP 监听器
    pub fn findTcpListenerByLocalPortFamily(self: *SessionTable, local_port: core.Port, family: types.AddressFamily) ?*TcpSessionEntry {
        return self.findTcpConnByLocalPortFamily(local_port, family);
    }

    /// 根据本地端口族查找 UDP 会话
    pub fn findUdpByLocalPortFamily(self: *SessionTable, local_port: core.Port, family: types.AddressFamily) ?*UdpSessionEntry {
        if (family == .ipv6) return self.findUdpByLocalPort6(local_port);
        const key = types.PcbKey{ .proto = .udp, .family = family, .local_ip = 0, .local_port = local_port, .remote_ip = 0, .remote_port = 0 };
        if (self.udp.find(key, self.hash_seed)) |s| {
            self.recordListenerLookupHit();
            return s;
        }
        self.recordListenerLookupMiss();
        return null;
    }

    /// 根据本地端口查找 UDP 会话
    pub fn findUdpByLocalPort(self: *SessionTable, local_port: core.Port) ?*UdpSessionEntry {
        return self.findUdpByLocalPortFamily(local_port, .ipv4);
    }

    /// 根据四元组族查找 UDP 会话
    pub fn findUdpByTupleFamily(self: *SessionTable, local_ip: core.Ipv4Addr, local_port: core.Port, remote_ip: core.Ipv4Addr, remote_port: core.Port, family: types.AddressFamily) ?*UdpSessionEntry {
        if (family == .ipv6) {
            return self.findUdpByTuple6(local_port, remote_port, [_]u8{0} ** 16);
        }
        const key = types.PcbKey{ .proto = .udp, .family = family, .local_ip = local_ip, .local_port = local_port, .remote_ip = remote_ip, .remote_port = remote_port };
        if (self.udp.find(key, self.hash_seed)) |s| {
            self.recordLookupHit();
            return s;
        }
        return self.findUdpByLocalPortFamily(local_port, family);
    }

    /// 统一查找 TCP 连接（IPv4/IPv6 统一入口）
    pub fn findTcpConnByTupleUnified(self: *SessionTable, local_port: core.Port, remote_port: core.Port, family: types.AddressFamily, remote_ip4: core.Ipv4Addr, remote_ip6: ?core.Ipv6Addr) ?*TcpSessionEntry {
        return switch (family) {
            .ipv4 => self.findTcpConnByTupleFamily(0, local_port, remote_ip4, remote_port, .ipv4, null),
            .ipv6 => if (remote_ip6) |ip6| self.findTcpConnByTuple6(local_port, ip6, remote_port) else {
                self.recordLookupMiss();
                return null;
            },
        };
    }

    /// 统一查找 TCP 监听器（IPv4/IPv6 统一入口）
    pub fn findTcpListenerUnified(self: *SessionTable, local_port: core.Port, family: types.AddressFamily) ?*TcpSessionEntry {
        return self.findTcpListenerByLocalPortFamily(local_port, family);
    }

    /// 统一查找 UDP 会话（IPv4/IPv6 统一入口）
    pub fn findUdpByLocalPortUnified(self: *SessionTable, local_port: core.Port, family: types.AddressFamily) ?*UdpSessionEntry {
        return self.findUdpByLocalPortFamily(local_port, family);
    }

    /// 查找 IPv6 UDP 会话（通过四元组）
    pub fn findUdpByTuple6(self: *SessionTable, local_port: core.Port, remote_port: core.Port, remote_ip6: core.Ipv6Addr) ?*UdpSessionEntry {
        const key = makeUdpKeyV6(.udp, [_]u8{0} ** 16, local_port, remote_ip6, remote_port);
        if (self.udp_v6_exact.find(self.udp.hot, self.udp.cold, key, self.hash_seed)) |s| {
            self.recordLookupHit();
            return s;
        }
        return self.findUdpByLocalPort6(local_port);
    }

    /// 查找 IPv6 TCP 连接（通过五元组）
    pub fn findTcpConnByTuple6(self: *SessionTable, local_port: core.Port, remote_ip6: core.Ipv6Addr, remote_port: core.Port) ?*TcpSessionEntry {
        const key = makeTcpKeyV6(.tcp, [_]u8{0} ** 16, local_port, remote_ip6, remote_port);
        if (self.tcp_v6_exact.find(self.tcp.hot, self.tcp.cold, key, self.hash_seed)) |s| {
            self.recordLookupHit();
            return s;
        }
        self.recordLookupMiss();
        return null;
    }

    /// 查找 IPv6 TCP 监听器（通过本地端口）
    pub fn findTcpListenerByLocalPort6(self: *SessionTable, local_port: core.Port) ?*TcpSessionEntry {
        const idx = self.tcp_v6_listeners.get(local_port);
        if (idx != common.INVALID_IDX) {
            self.recordListenerLookupHit();
            return &self.tcp.hot[idx];
        }
        self.recordListenerLookupMiss();
        return null;
    }

    /// 查找 IPv6 UDP 会话（通过本地端口）
    pub fn findUdpByLocalPort6(self: *SessionTable, local_port: core.Port) ?*UdpSessionEntry {
        const idx = self.udp_v6_wildcard.get(local_port);
        if (idx != common.INVALID_IDX) {
            self.recordListenerLookupHit();
            return &self.udp.hot[idx];
        }
        self.recordListenerLookupMiss();
        return null;
    }

    /// 根据连接句柄查找会话条目（验证代数）
    pub fn getByConnHandle(self: *const SessionTable, conn: types.ConnHandle) ?*TcpSessionEntry {
        if (conn.slot == 0 or conn.slot > self.tcp_slot_count) return null;
        const s = &self.tcp.hot[conn.slot - 1];
        if (s.in_use and s.conn_generation == conn.generation) {
            @prefetch(&self.tcp.cold[conn.slot - 1], .{ .rw = .read, .locality = 3, .cache = .data });
            return s;
        }
        return null;
    }

    /// 根据 UDP 连接句柄查找会话条目
    pub fn getByUdpConnHandle(self: *const SessionTable, conn: types.ConnHandle) ?*UdpSessionEntry {
        const udp_base = self.udpSlotBase();
        if (conn.slot <= udp_base or conn.slot > udp_base + self.udp_slot_count) return null;
        const idx = conn.slot - udp_base - 1;
        const s = &self.udp.hot[idx];
        if (s.in_use and s.conn_generation == conn.generation) return s;
        return null;
    }

    /// 根据监听器句柄查找监听器条目
    pub fn getByListenerHandle(self: *SessionTable, listener: types.ListenerHandle) ?*TcpSessionEntry {
        if (listener.slot == 0 or listener.slot > self.tcp_slot_count) return null;
        const s = &self.tcp.hot[listener.slot - 1];
        if (s.in_use and s.listener_generation == listener.generation) return s;
        return null;
    }

    /// 根据 Socket ID 查找会话条目
    pub fn getBySocket(self: *SessionTable, socket_id: types.SocketId) ?*TcpSessionEntry {
        const slot = self.getSlotBySocketId(socket_id);
        if (slot == INVALID_IDX) return null;
        if (slot < self.tcp.hot.len) {
            const s = &self.tcp.hot[slot];
            if (s.in_use and s.socket_id == socket_id) return s;
        }
        return null;
    }

    /// 根据 PCB ID 查找 TCP 会话
    pub fn getByPcb(self: *const SessionTable, pcb_id: types.PcbId) ?*TcpSessionEntry {
        return tcp_table_mod.getByPcb(self.pcb_index, self.tcp.hot, pcb_id);
    }

    /// 创建 UDP 连接句柄（IPv4）
    pub fn createUdpHandle(self: *SessionTable, local_port: core.Port) core.Error!types.ConnHandle {
        const idx = try self.udp.alloc();
        _ = self.inserts.fetchAdd(1, .monotonic);
        const s = &self.udp.hot[idx];
        s.slot_index = @as(u32, @intCast(idx + 1 + self.udpSlotBase()));
        s.key = .{ .proto = .udp, .family = .ipv4, .local_ip = 0, .local_port = local_port, .remote_ip = 0, .remote_port = 0 };
        s.conn_generation = self.next_conn_generation;
        s.last_rx_ns = self.platform.get_time_ns(self.platform.ctx);
        s.socket_id = self.next_socket_id;
        self.next_socket_id += 1;
        self.indexSocketId(s.socket_id, idx);
        self.next_conn_generation += 1;

        const h1 = self.udp.hashKey(s.key, self.hash_seed);
        self.udp.bind(s, h1);

        return s.connHandle();
    }

    /// 创建 UDP 连接句柄（IPv6）
    pub fn createUdpHandleV6(self: *SessionTable, local_port: core.Port) core.Error!types.ConnHandle {
        const conn = try self.createUdpHandle(local_port);
        if (self.getByUdpConnHandle(conn)) |s| {
            const h1 = self.udp.hashKey(s.key, self.hash_seed);
            self.udp.unbind(s, h1);
            s.addr_family = .ipv6;
            s.key.family = .ipv6;
            self.bindUdpV6Wildcard(s);
        }
        return conn;
    }

    /// 创建 TCP 监听器句柄（IPv4）
    pub fn createTcpListenerHandle(self: *SessionTable, local_port: core.Port) core.Error!types.ListenerHandle {
        const idx = try self.tcp.alloc();
        _ = self.inserts.fetchAdd(1, .monotonic);
        const s = &self.tcp.hot[idx];
        s.key = .{ .proto = .tcp, .family = .ipv4, .local_ip = 0, .local_port = local_port, .remote_ip = 0, .remote_port = 0 };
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

    /// 创建 TCP 监听器句柄（IPv6）
    pub fn createTcpListenerHandleV6(self: *SessionTable, local_port: core.Port) core.Error!types.ListenerHandle {
        const listener = try self.createTcpListenerHandle(local_port);
        if (self.getByListenerHandle(listener)) |s| {
            const h1 = self.tcp.hashKey(s.key, self.hash_seed);
            self.tcp.unbind(s, h1);
            s.addr_family = .ipv6;
            s.key.family = .ipv6;
            self.bindTcpV6Listener(s);
        }
        return listener;
    }

    /// 创建预接受 TCP 连接句柄（IPv4）
    pub fn createAcceptedTcpHandle(self: *SessionTable, local_port: core.Port, rx_queue_id: u16) core.Error!types.ConnHandle {
        const idx = try self.tcp.alloc();
        _ = self.inserts.fetchAdd(1, .monotonic);
        const s = &self.tcp.hot[idx];
        s.slot_index = @as(u32, @intCast(idx + 1));
        s.key = .{ .proto = .tcp, .family = .ipv4, .local_ip = 0, .local_port = local_port, .remote_ip = 0, .remote_port = 0 };
        s.state = .syn_received;
        s.tcp_state = .syn_received;
        s.conn_generation = self.next_conn_generation;
        s.socket_id = self.next_socket_id;
        s.pcb_id = self.next_pcb_id;
        self.next_socket_id += 1;
        self.next_conn_generation += 1;
        self.next_pcb_id += 1;
        tcp_table_mod.indexTcpPcb(self.pcb_index, s);
        self.indexSocketId(s.socket_id, idx);
        const tcp_ctrl = &self.tcp.cold[idx];
        tcp_ctrl.snd_wnd = 65535;
        tcp_ctrl.rcv_wnd = 65535;
        tcp_ctrl.rx_queue_id = rx_queue_id;
        tcp_ctrl.wildcard_slot_pos = common.INVALID_IDX;
        tcp_ctrl.rto = 50 * std.time.ns_per_ms;
        self.wildcardSlotPush(idx);
        self.ipv4_wildcard_conn_count += 1;
        self.ipv4_wildcard_port_index.put(local_port, idx);
        if (self.ipv4_wildcard_conn_count == 1) {
            self.cached_wildcard_ipv4 = s;
        }
        return s.connHandle();
    }

    /// 创建预接受 TCP 连接句柄（IPv6）
    pub fn createAcceptedTcpHandleV6(self: *SessionTable, local_port: core.Port, rx_queue_id: u16) core.Error!types.ConnHandle {
        const conn = try self.createAcceptedTcpHandle(local_port, rx_queue_id);
        if (self.getByConnHandle(conn)) |s| {
            s.addr_family = .ipv6;
            s.key.family = .ipv6;
            self.removeIfWildcard(s);
            self.bindTcpV6Wildcard(s);
        }
        return conn;
    }

    /// 完成已接受 TCP 连接的会话态初始化（绑定五元组、状态推进、ACK 模板准备）。
    pub fn finalizeAcceptedTcpConn(self: *SessionTable, session: *TcpSessionEntry, pending: tcp_table_mod.TcpSession.PendingAccept, now_ns: u64) void {
        session.last_rx_ns = now_ns;
        self.removeIfWildcard(session);
        session.key.remote_port = pending.remote_port;
        const tcp_ctrl = self.getTcpCtrl(session);
        tcp_ctrl.is_accepted = true;
        if (pending.conn_id.slot == 0 or session.rcv_nxt == 0) {
            session.rcv_nxt = pending.rcv_nxt;
            session.fast_path_expected = pending.rcv_nxt;
            session.last_ack = pending.rcv_nxt;
            tcp_ctrl.rcv_nxt = pending.rcv_nxt;
        } else {
            tcp_ctrl.rcv_nxt = session.rcv_nxt;
            session.fast_path_expected = session.rcv_nxt;
        }
        if (pending.conn_id.slot == 0 or session.snd_nxt == 0) {
            session.snd_nxt = pending.snd_nxt;
            session.snd_una = pending.snd_nxt;
            tcp_ctrl.snd_nxt = pending.snd_nxt;
            tcp_ctrl.snd_una = pending.snd_nxt;
        } else {
            tcp_ctrl.snd_nxt = session.snd_nxt;
            tcp_ctrl.snd_una = session.snd_una;
        }
        tcp_ctrl.dst_mac = pending.peer_mac;
        tcp_ctrl.ecn_enabled = tcp_ctrl.ecn_enabled or pending.ecn_enabled;
        session.ecn_enabled = tcp_ctrl.ecn_enabled;
        session.rcv_wnd = tcp_ctrl.rcv_wnd;
        session.snd_wnd = tcp_ctrl.snd_wnd;
        session.snd_hiwat = tcp_ctrl.snd_hiwat;
        session.snd_wscale = tcp_ctrl.snd_wscale;
        session.rcv_wscale = tcp_ctrl.rcv_wscale;
        session.wscale_ok = tcp_ctrl.wscale_ok;
        session.peer_mss = tcp_ctrl.peer_mss;
        session.snd_mss = tcp_ctrl.snd_mss;
        if (session.addr_family == .ipv4) {
            session.key.remote_ip = pending.remote_ip;
            self.bindPendingTcpConnTuple(session, pending.local_ip, pending.remote_ip, pending.remote_port);
            // finalizeAcceptedTcpConn: SYN Cookie 验证通过后的内部提升，直接设置为 established
            // （此路径不是网络包处理，是内部生命周期管理，直接赋值是正确的）
            session.state = .established;
            session.tcp_state = .established;
            self.promotePendingTcpConnTuple(session);
        } else {
            tcp_ctrl.remote_ip6 = pending.remote_ip6;
            self.unbindTcpV6Wildcard(session);
            self.bindTcpV6Exact(session, pending.local_ip6, pending.remote_ip6, pending.remote_port) catch {
                // IPv6 绑定失败不应崩溃 daemon：标记会话为 closed 并记账
                session.state = .closed;
                session.tcp_state = .closed;
                return;
            };
            // finalizeAcceptedTcpConn: SYN Cookie 验证通过后的内部提升
            session.state = .established;
            session.tcp_state = .established;
        }
    }

    /// 创建主动打开 TCP 连接句柄（IPv4）
    pub fn connectTcpHandle(self: *SessionTable, remote_ip: core.Ipv4Addr, remote_port: core.Port) core.Error!types.ConnHandle {
        const local_port = self.next_ephemeral_port;
        self.next_ephemeral_port +%= 1;
        if (self.next_ephemeral_port == 0) self.next_ephemeral_port = 49152;

        const idx = try self.tcp.alloc();
        _ = self.inserts.fetchAdd(1, .monotonic);
        const s = &self.tcp.hot[idx];
        s.slot_index = @as(u32, @intCast(idx + 1));
        s.key = .{ .proto = .tcp, .family = .ipv4, .local_ip = 0, .local_port = local_port, .remote_ip = remote_ip, .remote_port = remote_port };
        s.addr_family = .ipv4;
        s.state = .syn_sent;
        s.tcp_state = .syn_sent;
        s.conn_generation = self.next_conn_generation;
        s.socket_id = self.next_socket_id;
        s.pcb_id = self.next_pcb_id;
        self.next_socket_id += 1;
        self.next_conn_generation += 1;
        self.next_pcb_id += 1;
        tcp_table_mod.indexTcpPcb(self.pcb_index, s);
        self.indexSocketId(s.socket_id, idx);

        const h1 = self.tcp.hashKey(s.key, self.hash_seed);
        self.tcp.bind(s, h1);

        const tcp_ctrl = &self.tcp.cold[idx];
        tcp_ctrl.snd_wnd = 65535;
        tcp_ctrl.rcv_wnd = 65535;
        tcp_ctrl.is_accepted = true;

        return s.connHandle();
    }

    /// 创建主动打开 TCP 连接句柄（IPv6）
    pub fn connectTcpHandleV6(self: *SessionTable, remote_ip: core.Ipv6Addr, remote_port: core.Port) core.Error!types.ConnHandle {
        const conn = try self.connectTcpHandle(0, remote_port);
        if (self.getByConnHandle(conn)) |s| {
            const h1 = self.tcp.hashKey(s.key, self.hash_seed);
            self.tcp.unbind(s, h1);
            s.addr_family = .ipv6;
            s.key.family = .ipv6;
            self.getTcpCtrl(s).remote_ip6 = remote_ip;
            try self.bindTcpV6Exact(s, [_]u8{0} ** 16, remote_ip, remote_port);
        }
        return conn;
    }

    /// 启用/禁用查找统计
    pub fn setLookupStatsEnabled(self: *SessionTable, enabled: bool) void {
        self.lookup_stats_enabled = enabled;
    }

    /// 获取精确查找哈希命中次数
    pub fn getLookupHits(self: *const SessionTable) u64 {
        return self.lookup_hits.load(.monotonic);
    }

    /// 获取精确查找哈希未命中次数
    pub fn getLookupMisses(self: *const SessionTable) u64 {
        return self.lookup_misses.load(.monotonic);
    }

    /// 获取监听器查找哈希命中次数
    pub fn getListenerLookupHits(self: *const SessionTable) u64 {
        return self.listener_lookup_hits.load(.monotonic);
    }

    /// 获取监听器查找哈希未命中次数
    pub fn getListenerLookupMisses(self: *const SessionTable) u64 {
        return self.listener_lookup_misses.load(.monotonic);
    }

    /// 获取 Session 插入次数（Phase 2 / Task 2.3）
    pub fn getInserts(self: *const SessionTable) u64 {
        return self.inserts.load(.monotonic);
    }

    /// 获取 Session 驱逐次数（Phase 2 / Task 2.3）
    pub fn getEvictions(self: *const SessionTable) u64 {
        return self.evictions.load(.monotonic);
    }

    /// 获取最大冲突链长度
    pub fn getMaxCollisionChainLength(self: *const SessionTable, listener: bool) u32 {
        if (listener) return self.listenerBucketStats().max_chain;
        const tcp_stats = bucketStats(self.tcp);
        const udp_stats = bucketStats(self.udp);
        const tcp_v6_exact_stats = self.tcp_v6_exact.getMaxCollisionChainLength(self.tcp.hot);
        return @max(@max(tcp_stats.max_chain, udp_stats.max_chain), tcp_v6_exact_stats);
    }

    /// 获取哈希桶平均深度 × 100
    pub fn getAverageBucketDepthX100(self: *const SessionTable, listener: bool) u32 {
        if (listener) return self.listenerBucketStats().avg_depth_x100;
        const tcp_stats = bucketStats(self.tcp);
        const udp_stats = bucketStats(self.udp);
        const tcp_v6_exact_avg = self.tcp_v6_exact.getAverageBucketDepthX100(self.tcp.hot);
        return @max(@max(tcp_stats.avg_depth_x100, udp_stats.avg_depth_x100), tcp_v6_exact_avg);
    }

    /// 根据哈希值预取会话数据到缓存
    pub fn prefetchByHash(self: *const SessionTable, hash: u32) void {
        const shard = self.tcp.getShard(hash);
        const h1 = hash & shard.mask;
        const g1_idx = (h1 / 8) % shard.level1_groups.len;
        @prefetch(&shard.level1_groups[g1_idx], .{ .cache = .data, .rw = .read, .locality = 3 });
    }

    pub inline fn listenerHashKey(self: *const SessionTable, proto: core.Proto, addr: core.Ipv4Addr, port: core.Port) u32 {
        _ = addr;
        var h = std.hash.Wyhash.init(0);
        h.update(std.mem.asBytes(&proto));
        h.update(std.mem.asBytes(&port));
        h.update(&self.hash_seed);
        const full_hash: u32 = @truncate(h.final());
        return full_hash;
    }

    /// 关闭指定连接句柄的会话（TCP/UDP 通用）
    pub fn close(self: *SessionTable, socket_id: types.SocketId) void {
        const slot = self.getSlotBySocketId(socket_id);
        if (slot == INVALID_IDX) return;

        if (slot < self.tcp.hot.len) {
            const s = &self.tcp.hot[slot];
            if (s.in_use and s.socket_id == socket_id) {
                if (s.addr_family == .ipv6) {
                    if (s.state == .listening) {
                        self.unbindTcpV6Listener(s);
                    } else if (s.key.remote_port == 0) {
                        self.unbindTcpV6Wildcard(s);
                    } else {
                        self.unbindTcpV6Exact(s);
                    }
                } else {
                    self.removeIfWildcard(s);
                    if (s.state == .listening or s.key.remote_port != 0) {
                        const h1 = self.tcp.hashKey(s.key, self.hash_seed);
                        self.tcp.unbind(s, h1);
                    }
                }
                tcp_table_mod.removeTcpPcbIndex(self.pcb_index, s.pcb_id, slot);
                self.unindexSocketId(socket_id);
                self.tcp.free(slot);
                _ = self.evictions.fetchAdd(1, .monotonic);
                return;
            }
        }

        if (slot < self.udp.hot.len) {
            const s = &self.udp.hot[slot];
            if (s.in_use and s.socket_id == socket_id) {
                if (s.addr_family == .ipv6) {
                    self.unbindUdpV6Wildcard(s);
                } else {
                    const h1 = self.udp.hashKey(s.key, self.hash_seed);
                    self.udp.unbind(s, h1);
                }
                self.unindexSocketId(socket_id);
                self.udp.free(slot);
                _ = self.evictions.fetchAdd(1, .monotonic);
                return;
            }
        }
    }

    /// 绑定 TCP 五元组到连接
    pub fn bindTcpConnTuple(self: *SessionTable, session: *TcpSessionEntry, local_ip: core.Ipv4Addr, remote_ip: core.Ipv4Addr, remote_port: core.Port) void {
        if (session.addr_family == .ipv6) return;
        self.removeIfWildcard(session);
        session.key.local_ip = local_ip;
        session.key.remote_ip = remote_ip;
        session.key.remote_port = remote_port;
        const h1 = self.tcp.hashKey(session.key, self.hash_seed);
        self.tcp.bind(session, h1);
    }

    /// 关闭 TCP 连接
    pub fn closeTcp(self: *SessionTable, slot_idx: u32) void {
        if (slot_idx < self.tcp.hot.len) {
            const s = &self.tcp.hot[slot_idx];
            if (s.in_use) {
                self.removeIfWildcard(s);
                if (s.addr_family == .ipv6) {
                    if (s.state == .listening) {
                        self.unbindTcpV6Listener(s);
                    } else if (s.key.remote_port == 0) {
                        self.unbindTcpV6Wildcard(s);
                    } else {
                        self.unbindTcpV6Exact(s);
                    }
                } else {
                    if (s.state == .listening or s.key.remote_port != 0) {
                        const h1 = self.tcp.hashKey(s.key, self.hash_seed);
                        self.tcp.unbind(s, h1);
                    }
                }
                tcp_table_mod.removeTcpPcbIndex(self.pcb_index, s.pcb_id, slot_idx);
            }
        }
        self.tcp.free(slot_idx);
        _ = self.evictions.fetchAdd(1, .monotonic);
    }

    /// 关闭 UDP 会话
    pub fn closeUdp(self: *SessionTable, slot_idx: u32) void {
        if (slot_idx < self.udp.hot.len) {
            const s = &self.udp.hot[slot_idx];
            if (s.in_use) {
                if (s.addr_family == .ipv6) {
                    self.unbindUdpV6Wildcard(s);
                } else {
                    const h1 = self.udp.hashKey(s.key, self.hash_seed);
                    self.udp.unbind(s, h1);
                }
                self.unindexSocketId(s.socket_id);
            }
        }
        self.udp.free(slot_idx);
        _ = self.evictions.fetchAdd(1, .monotonic);
    }

    /// 获取 TCP Socket 选项（const 版本）
    pub fn getSockOptConst(self: *const SessionTable, session: *const TcpSessionEntry) types.SockOpt {
        if (session.slot_index == 0) return std.mem.zeroes(types.SockOpt);
        const idx = session.slot_index - 1;
        if (idx >= self.sock_opts.len) return std.mem.zeroes(types.SockOpt);
        return self.sock_opts[idx];
    }

    /// 设置 TCP Socket 选项
    pub fn setSockOpt(self: *SessionTable, session: *const TcpSessionEntry, opt: types.SockOpt) void {
        if (session.slot_index == 0) return;
        const idx = session.slot_index - 1;
        if (idx >= self.sock_opts.len) return;
        self.sock_opts[idx] = opt;
    }

    /// 获取 UDP Socket 选项
    pub fn getSockOptUdp(self: *const SessionTable, session: *const UdpSessionEntry) types.SockOpt {
        if (session.slot_index <= self.udpSlotBase()) return std.mem.zeroes(types.SockOpt);
        const idx = self.tcp_slot_count + (session.slot_index - self.udpSlotBase() - 1);
        if (idx >= self.sock_opts.len) return std.mem.zeroes(types.SockOpt);
        return self.sock_opts[idx];
    }

    /// 设置 UDP Socket 选项
    pub fn setSockOptUdp(self: *SessionTable, session: *const UdpSessionEntry, opt: types.SockOpt) void {
        if (session.slot_index <= self.udpSlotBase()) return;
        const idx = self.tcp_slot_count + (session.slot_index - self.udpSlotBase() - 1);
        if (idx >= self.sock_opts.len) return;
        self.sock_opts[idx] = opt;
    }
};

test "table: session table indexes tcp pcb ids for timer lookup" {
    const testing = std.testing;

    const cfg = config_mod.defaultConfig();
    var table = try SessionTable.init(testing.allocator, cfg);
    defer table.deinit();

    const conn = try table.connectTcpHandle(0x0A00_0001, 443);
    const session = table.getByConnHandle(conn).?;
    const pcb_id = session.pcb_id;

    try testing.expectEqual(session, table.getByPcb(pcb_id).?);
}

test "table: session table removes tcp pcb index on close" {
    const testing = std.testing;

    const cfg = config_mod.defaultConfig();
    var table = try SessionTable.init(testing.allocator, cfg);
    defer table.deinit();

    const conn = try table.connectTcpHandle(0x0A00_0001, 443);
    const session = table.getByConnHandle(conn).?;
    const pcb_id = session.pcb_id;
    table.close(session.socket_id);

    try testing.expect(table.getByPcb(pcb_id) == null);
}

test "table: session table unified IPv6 listener lookup" {
    const testing = std.testing;

    const cfg = config_mod.defaultConfig();
    var table = try SessionTable.init(testing.allocator, cfg);
    defer table.deinit();

    const listener = try table.createTcpListenerHandleV6(8080);
    const session = table.getByListenerHandle(listener).?;

    try testing.expectEqual(session, table.findTcpListenerUnified(8080, .ipv6).?);
    try testing.expectEqual(@as(u64, 1), table.getListenerLookupHits());
    try testing.expectEqual(@as(u64, 0), table.getListenerLookupMisses());
}

test "table: IPv6 port maps preserve aliased listener and wildcard ports" {
    const testing = std.testing;

    var cfg = config_mod.defaultConfig();
    cfg.tables.max_tcp_conn = 4;
    cfg.tables.max_udp_sessions = 2;
    cfg.tables.max_listeners = 2;
    var table = try SessionTable.init(testing.allocator, cfg);
    defer table.deinit();

    // These ports shared a bucket in the old capacity-sized PortMap.
    const low: core.Port = 80;
    const high: core.Port = 144;

    const low_listener = try table.createTcpListenerHandleV6(low);
    const high_listener = try table.createTcpListenerHandleV6(high);
    const low_wildcard = try table.createAcceptedTcpHandleV6(low, 0);
    const high_wildcard = try table.createAcceptedTcpHandleV6(high, 0);
    const low_udp = try table.createUdpHandleV6(low);
    const high_udp = try table.createUdpHandleV6(high);

    const low_listener_session = table.getByListenerHandle(low_listener).?;
    const high_listener_session = table.getByListenerHandle(high_listener).?;
    const low_wildcard_session = table.getByConnHandle(low_wildcard).?;
    const high_wildcard_session = table.getByConnHandle(high_wildcard).?;
    const low_udp_session = table.getByUdpConnHandle(low_udp).?;
    const high_udp_session = table.getByUdpConnHandle(high_udp).?;

    try testing.expectEqual(low_listener_session, table.findTcpListenerByLocalPort6(low).?);
    try testing.expectEqual(high_listener_session, table.findTcpListenerByLocalPort6(high).?);
    try testing.expectEqual(low_wildcard_session, table.findTcpConnByLocalPortFamily(low, .ipv6).?);
    try testing.expectEqual(high_wildcard_session, table.findTcpConnByLocalPortFamily(high, .ipv6).?);
    try testing.expectEqual(low_udp_session, table.findUdpByLocalPort6(low).?);
    try testing.expectEqual(high_udp_session, table.findUdpByLocalPort6(high).?);

    // Removing one aliased key must not erase the other key's mapping.
    table.close(high_listener_session.socket_id);
    table.close(high_wildcard_session.socket_id);
    table.closeUdp(high_udp_session.slot_index - table.udpSlotBase() - 1);
    try testing.expectEqual(low_listener_session, table.findTcpListenerByLocalPort6(low).?);
    try testing.expectEqual(low_wildcard_session, table.findTcpConnByLocalPortFamily(low, .ipv6).?);
    try testing.expectEqual(low_udp_session, table.findUdpByLocalPort6(low).?);
}

test "table: session table unified IPv6 exact tuple lookup" {
    const testing = std.testing;

    const cfg = config_mod.defaultConfig();
    var table = try SessionTable.init(testing.allocator, cfg);
    defer table.deinit();

    const remote_ip6 = [_]u8{ 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 };
    const conn = try table.connectTcpHandleV6(remote_ip6, 443);
    const session = table.getByConnHandle(conn).?;
    try testing.expectEqual(session, table.findTcpConnByTupleUnified(session.key.local_port, 443, .ipv6, 0, remote_ip6).?);
    try testing.expectEqual(@as(u64, 1), table.getLookupHits());
    try testing.expectEqual(@as(u64, 0), table.getLookupMisses());
}

test "table: session table unified IPv6 lookup miss counters" {
    const testing = std.testing;

    const cfg = config_mod.defaultConfig();
    var table = try SessionTable.init(testing.allocator, cfg);
    defer table.deinit();

    const remote_ip6 = [_]u8{ 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 };
    try testing.expect(table.findTcpConnByTupleUnified(8080, 443, .ipv6, 0, remote_ip6) == null);
    try testing.expectEqual(@as(u64, 1), table.getLookupMisses());

    try testing.expect(table.findTcpListenerUnified(8080, .ipv6) == null);
    try testing.expectEqual(@as(u64, 1), table.getListenerLookupMisses());
}

test "table: session table packet lookup does not fall back to IPv6 listener" {
    const testing = std.testing;

    const cfg = config_mod.defaultConfig();
    var table = try SessionTable.init(testing.allocator, cfg);
    defer table.deinit();

    _ = try table.createTcpListenerHandleV6(8080);
    const remote_ip6 = [_]u8{ 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 };

    try testing.expect(table.findTcpConnForPacketUnified(0, 8080, 0, 443, .ipv6, null, remote_ip6) == null);
}

test "table: session table dual-stack listeners do not cross-match families" {
    const testing = std.testing;

    const cfg = config_mod.defaultConfig();
    var table = try SessionTable.init(testing.allocator, cfg);
    defer table.deinit();

    const listener4 = try table.createTcpListenerHandle(8080);
    const listener6 = try table.createTcpListenerHandleV6(8080);

    try testing.expectEqual(table.getByListenerHandle(listener4).?, table.findTcpListenerUnified(8080, .ipv4).?);
    try testing.expectEqual(table.getByListenerHandle(listener6).?, table.findTcpListenerUnified(8080, .ipv6).?);
}

test "table: session table v6 wildcard bind and lookup via local port family" {
    const testing = std.testing;

    const cfg = config_mod.defaultConfig();
    var table = try SessionTable.init(testing.allocator, cfg);
    defer table.deinit();

    const conn = try table.createAcceptedTcpHandleV6(8080, 0);
    const session = table.getByConnHandle(conn).?;
    try testing.expectEqual(session, table.findTcpConnByLocalPortFamily(8080, .ipv6).?);
    try testing.expectEqual(@as(u64, 1), table.getListenerLookupHits());
}

test "table: session table v6 local udp wildcard bind and lookup" {
    const testing = std.testing;

    const cfg = config_mod.defaultConfig();
    var table = try SessionTable.init(testing.allocator, cfg);
    defer table.deinit();

    const conn = try table.createUdpHandleV6(5353);
    const session = table.getByUdpConnHandle(conn).?;
    try testing.expectEqual(session, table.findUdpByLocalPort6(5353).?);
    try testing.expectEqual(@as(u64, 1), table.getListenerLookupHits());
}

test "session table lookup stats reconciliation: hits + misses == total lookups" {
    const testing = std.testing;

    const cfg = config_mod.defaultConfig();
    var table = try SessionTable.init(testing.allocator, cfg);
    defer table.deinit();

    // 1. Establish 3 known sessions and 2 listeners
    const conn1 = try table.connectTcpHandle(0x0a000001, 80);
    const conn2 = try table.connectTcpHandle(0x0a000002, 443);
    const remote_ip6 = [_]u8{ 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 };
    const conn3 = try table.connectTcpHandleV6(remote_ip6, 8443);

    const s1 = table.getByConnHandle(conn1).?;
    const s2 = table.getByConnHandle(conn2).?;
    const s3 = table.getByConnHandle(conn3).?;

    _ = try table.createTcpListenerHandle(8080);
    _ = try table.createTcpListenerHandleV6(9090);

    // Initial counter assertions
    var expected_lookup_hits: u64 = 0;
    var expected_lookup_misses: u64 = 0;
    var expected_listener_hits: u64 = 0;
    var expected_listener_misses: u64 = 0;

    // 2. Perform 5 exact lookups (3 hits, 2 misses)
    _ = table.findTcpConnByTupleUnified(s1.key.local_port, 80, .ipv4, 0x0a000001, null);
    expected_lookup_hits += 1;

    _ = table.findTcpConnByTupleUnified(s2.key.local_port, 443, .ipv4, 0x0a000002, null);
    expected_lookup_hits += 1;

    _ = table.findTcpConnByTupleUnified(s3.key.local_port, 8443, .ipv6, 0, remote_ip6);
    expected_lookup_hits += 1;

    _ = table.findTcpConnByTupleUnified(12345, 9999, .ipv4, 0x0a000003, null); // miss
    expected_lookup_misses += 1;

    const dummy_ip6 = [_]u8{ 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 9 };
    _ = table.findTcpConnByTupleUnified(54321, 9999, .ipv6, 0, dummy_ip6); // miss
    expected_lookup_misses += 1;

    // 3. Perform 4 listener lookups (2 hits, 2 misses)
    _ = table.findTcpListenerUnified(8080, .ipv4); // hit
    expected_listener_hits += 1;

    _ = table.findTcpListenerUnified(9090, .ipv6); // hit
    expected_listener_hits += 1;

    _ = table.findTcpListenerUnified(7070, .ipv4); // miss
    expected_listener_misses += 1;

    _ = table.findTcpListenerUnified(7070, .ipv6); // miss
    expected_listener_misses += 1;

    // Exact reconciliation verification
    const actual_hits = table.getLookupHits();
    const actual_misses = table.getLookupMisses();
    const actual_l_hits = table.getListenerLookupHits();
    const actual_l_misses = table.getListenerLookupMisses();

    try testing.expectEqual(expected_lookup_hits, actual_hits);
    try testing.expectEqual(expected_lookup_misses, actual_misses);
    try testing.expectEqual(expected_lookup_hits + expected_lookup_misses, actual_hits + actual_misses);

    try testing.expectEqual(expected_listener_hits, actual_l_hits);
    try testing.expectEqual(expected_listener_misses, actual_l_misses);
    try testing.expectEqual(expected_listener_hits + expected_listener_misses, actual_l_hits + actual_l_misses);
}

test "table: verify key struct sizes and memory layout invariants" {
    const testing = std.testing;
    try testing.expect(@sizeOf(TcpSessionEntry) > 0);
    try testing.expect(@sizeOf(types.PcbKey) > 0);
    try testing.expect(@sizeOf(types.SessionEntry) > 0);
    try testing.expect(@alignOf(TcpSessionEntry) >= @alignOf(types.PcbKey));
}
