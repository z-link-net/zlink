/// 会话表模块
/// Session table module for connection tracking
///
/// 功能说明：
/// - 管理UDP和TCP会话
/// - 支持会话查找、创建、关闭
/// - 基于哈希表的高效查找
///
/// 性能特点：
/// - 时间复杂度: O(1) 平均查找
/// - 空间复杂度: O(n) n为会话数
const std = @import("std");
const builtin = @import("builtin");
const c = @cImport({
    @cInclude("sys/random.h");
});
const core = @import("../core/types.zig");
const types = @import("types.zig");
const tcp_state = @import("../l4/tcp/state.zig");
const tcp_mod = @import("../l4/tcp/tcp.zig");

var listener_hash_seed_initialized = false;
var listener_hash_seed: [16]u8 = undefined;

fn getListenerHashSeed() *const [16]u8 {
    if (!listener_hash_seed_initialized) {
        if (builtin.is_test) {
            listener_hash_seed = [_]u8{ 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x00 };
        } else {
            _ = c.getrandom(&listener_hash_seed, listener_hash_seed.len, 0);
        }
        listener_hash_seed_initialized = true;
    }
    return &listener_hash_seed;
}

/// 会话表配置
/// Session table configuration
pub const TABLE_SIZE = 131072;
pub const MAX_SESSIONS = 65536;

/// 会话表模式
pub const TableMode = enum {
    /// 模式 1: 基础位图探测 (减少无效内存读取)
    basic_bitmap,
    /// 模式 2: 位图 + 角度分组 (SIMD 并行查找)
    grouped_simd,
    /// 模式 3: 位图 + 角度 + 三维分层 (超大规模总量扩展)
    hierarchical_3d,
};

/// 维度 2: 角度分组 (16 字节对齐，适合 L1/L2 Cache Line)
const SessionGroup = struct {
    /// 元数据位图: 存储哈希特征值 (H2)
    /// 0x80: Empty, 0xFE: Deleted, 0x00-0x7F: H2
    control: [16]u8,
    /// 槽位索引 (指向实际的 Session 数组)
    slots: [16]u32,
};

/// 维度 3: 溢出/备份层 (处理冲突的深度维度)
const OverflowWay = struct {
    slots: [8]u32,
    count: u8,
};

/// 会话状态
/// Session state
pub const SessionState = enum {
    closed,
    listening,
    connecting,
    established,
    closing,
};

const buffer_mod = @import("../mem/buffer.zig");

/// TCP 特定状态块
pub const TcpSession = struct {
    // 接收端 (RX)
    rcv_nxt: u32 = 0, // 期望收到的下一个 Seq
    rcv_wnd: u32 = 0, // 当前通告接收窗口
    ooo_list: ?*buffer_mod.PacketBuf = null, // 乱序报文缓冲链表 (按 seq 排序)

    // 发送端 (TX)
    snd_una: u32 = 0, // 已发送但未被确认的最小 Seq
    snd_nxt: u32 = 0, // 下一个要发送的 Seq
    snd_wnd: u32 = 0, // 对端通告的窗口
    rtx_list: ?*buffer_mod.PacketBuf = null, // 待重传队列 (已发但未 ACK)

    // 窗口缩放 (RFC 1323)
    snd_wscale: u8 = 0, // 对端通告的窗口缩放因子
    rcv_wscale: u8 = 0, // 我方通告的窗口缩放因子
    wscale_ok: bool = false, // 双方是否都支持 Wscale

    // OOO 队列硬限相关
    ooo_bytes: u32 = 0,

    // 快速重传状态
    dup_ack_cnt: u8 = 0,
    last_ack: u32 = 0,

    // RTO 相关
    srtt: u32 = 0,
    rttvar: u32 = 0,
    rto: u64 = 0,

    // 累计确认相关
    unacked_pkts: u8 = 0,

    // SACK 相关
    sack_permitted: bool = false,
    recv_sack_blocks: [4]tcp_mod.SackBlock = [_]tcp_mod.SackBlock{.{ .left = 0, .right = 0 }} ** 4,
    recv_sack_blocks_len: u8 = 0,

    // Keepalive 内部状态
    keepalive_probe_count: u8 = 0,

    // TCP Timestamp 相关 (PAWS 和精确 RTT)
    ts_enabled: bool = false,
    ts_recent: u32 = 0,
    ts_recent_update: u64 = 0,

    // OOO 极速插槽 (方案 1: Hybrid Slot Array)
    // 覆盖 rcv_nxt 之后的 8 个 MSS 窗口，实现乱序 O(1) 处理
    ooo_slots: [8]?*buffer_mod.PacketBuf = [_]?*buffer_mod.PacketBuf{null} ** 8,

    // OOO 分段位图 (方案 3: Segmented Bitmap)
    // 覆盖 rcv_nxt 之后的 64 个段，每个 bit 对应一个 slot
    ooo_bitmap: u64 = 0,
    ooo_bitmap_slots: [64]?*buffer_mod.PacketBuf = [_]?*buffer_mod.PacketBuf{null} ** 64,

    // Fast Path 路由缓存
    dst_mac: [6]u8 = [_]u8{0} ** 6,
};

/// 会话条目
/// Session entry
pub const Session = struct {
    /// 槽位索引（用于稳定句柄 slot）
    slot_index: types.HandleIndex,
    /// 会话键
    key: types.PcbKey,
    /// 套接字 ID
    socket_id: types.SocketId,
    /// 协议控制块 ID
    pcb_id: types.PcbId,
    /// 稳定连接句柄代数
    conn_generation: types.HandleGeneration,
    /// 稳定监听器句柄代数
    listener_generation: types.HandleGeneration,
    /// 地址族
    addr_family: types.AddressFamily,
    /// IPv6 远端地址（仅 IPv6 会话使用）
    remote_ip6: core.Ipv6Addr,
    /// 会话状态
    state: SessionState,
    /// TCP状态 (仅TCP使用)
    tcp_state: tcp_state.State,
    /// TCP 传输可靠性控制块
    tcp_ctrl: TcpSession = .{},
    /// 是否在使用
    in_use: bool,
    /// 用户配置的套接字选项
    sock_opt: types.SockOpt = .{},
    /// 最后收到合法包的纳秒时间戳 (用于 keepalive 等超时计算)
    last_rx_ns: u64 = 0,
    /// 下一个条目 (精确 5-tuple 哈希冲突链)
    next: ?u32,
    /// 下一个监听器条目 (泛型 3-tuple 哈希冲突链)
    next_listener: ?u32,

    pub fn connHandle(self: *const Session) types.ConnHandle {
        return .{ .slot = self.slot_index, .generation = self.conn_generation };
    }

    pub fn listenerHandle(self: *const Session) types.ListenerHandle {
        return .{ .slot = self.slot_index, .generation = self.listener_generation };
    }
};

/// 会话表结构
/// Session table structure
pub const SessionTable = struct {
    /// 内存分配器
    allocator: std.mem.Allocator,
    /// 会话条目数组
    sessions: []Session,
    /// 当前优化的维度模式
    mode: TableMode = .grouped_simd,

    /// 模式 1: 占用位图 (维度 1 增强)
    /// 每个 bit 代表 sessions 中的一个槽位是否在使用
    occupancy_bitmap: ?[]u64 = null,

    /// 模式 2: 角度分组 (维度 2)
    /// 将哈希寻址平面划分为 16 字节对齐的 SIMD 组
    groups: ?[]SessionGroup = null,

    /// 模式 3: 溢出层 (维度 3)
    /// 处理 Y 轴冲突的额外深度空间
    overflow_tiers: ?[]OverflowWay = null,

    /// 哈希桶 (精确 5-tuple)
    buckets: []?u32,
    /// 监听器哈希桶 (泛型 3-tuple: proto, local_ip, local_port)
    listener_buckets: []?u32,
    /// Socket ID 到 session 索引的哈希桶 (O(1) 查找)
    socket_index: []?u32,
    /// PCB ID 到 session 索引的直接映射 (O(1) 查找)
    pcb_index: []?u32,
    /// 空闲链表头
    free_head: ?u32,
    /// 下一个Socket ID
    next_socket_id: types.SocketId,
    /// 下一个PCB ID
    next_pcb_id: types.PcbId,
    /// 下一连接句柄代数
    next_conn_generation: types.HandleGeneration,
    /// 下一监听器句柄代数
    next_listener_generation: types.HandleGeneration,
    /// 下一个临时端口
    next_ephemeral_port: core.Port,
    /// 当前会话数
    count: u32,
    /// 当前活跃TCP连接数（不含监听器）
    tcp_conn_count: u32,
    collect_lookup_stats: bool = false,
    lookup_hits: u64 = 0,
    lookup_misses: u64 = 0,
    listener_lookup_hits: u64 = 0,
    listener_lookup_misses: u64 = 0,

    /// 初始化会话表
    /// Initialize session table
    /// 参数 allocator: 内存分配器
    /// 返回: 初始化后的会话表
    pub fn init(allocator: std.mem.Allocator) core.Error!SessionTable {
        const sessions = allocator.alloc(Session, MAX_SESSIONS) catch {
            return core.Error.NoMem;
        };
        const buckets = allocator.alloc(?u32, TABLE_SIZE) catch {
            allocator.free(sessions);
            return core.Error.NoMem;
        };
        const listener_buckets = allocator.alloc(?u32, TABLE_SIZE) catch {
            allocator.free(buckets);
            allocator.free(sessions);
            return core.Error.NoMem;
        };
        const socket_index = allocator.alloc(?u32, TABLE_SIZE) catch {
            allocator.free(listener_buckets);
            allocator.free(buckets);
            allocator.free(sessions);
            return core.Error.NoMem;
        };
        const pcb_index = allocator.alloc(?u32, MAX_SESSIONS + 1) catch {
            allocator.free(socket_index);
            allocator.free(listener_buckets);
            allocator.free(buckets);
            allocator.free(sessions);
            return core.Error.NoMem;
        };

        @memset(buckets, null);
        @memset(listener_buckets, null);
        @memset(socket_index, null);
        @memset(pcb_index, null);

        for (sessions, 0..) |*session, i| {
            session.slot_index = @as(types.HandleIndex, @intCast(i + 1));
            session.in_use = false;
            session.next = if (i < MAX_SESSIONS - 1) @as(u32, @intCast(i + 1)) else null;
            session.next_listener = null;
        }

        // 分配模式 1 所需的位图 (可选)
        const occupancy_bitmap = allocator.alloc(u64, (MAX_SESSIONS + 63) / 64) catch null;
        if (occupancy_bitmap) |bm| @memset(bm, 0);

        // 分配模式 2/3 所需的分组 (可选)
        const groups = allocator.alloc(SessionGroup, TABLE_SIZE / 16) catch null;
        if (groups) |gs| {
            for (gs) |*g| {
                @memset(&g.control, 0x80); // 0x80 表示 Empty
                @memset(&g.slots, 0);
            }
        }

        // 分配模式 3 所需的溢出层 (可选)
        const overflow_tiers = allocator.alloc(OverflowWay, TABLE_SIZE / 32) catch null;
        if (overflow_tiers) |ots| {
            for (ots) |*ot| {
                @memset(&ot.slots, 0);
                ot.count = 0;
            }
        }

        return SessionTable{
            .allocator = allocator,
            .sessions = sessions,
            .buckets = buckets,
            .listener_buckets = listener_buckets,
            .socket_index = socket_index,
            .pcb_index = pcb_index,
            .occupancy_bitmap = occupancy_bitmap,
            .groups = groups,
            .overflow_tiers = overflow_tiers,
            .free_head = 0,
            .next_socket_id = 1,
            .next_pcb_id = 1,
            .next_conn_generation = 1,
            .next_listener_generation = 1,
            .next_ephemeral_port = 49152,
            .count = 0,
            .tcp_conn_count = 0,
            .collect_lookup_stats = false,
            .lookup_hits = 0,
            .lookup_misses = 0,
            .listener_lookup_hits = 0,
            .listener_lookup_misses = 0,
        };
    }

    /// 释放会话表资源
    /// Deinitialize session table
    pub fn deinit(self: *SessionTable) void {
        self.allocator.free(self.sessions);
        self.allocator.free(self.buckets);
        self.allocator.free(self.listener_buckets);
        self.allocator.free(self.socket_index);
        self.allocator.free(self.pcb_index);
        if (self.occupancy_bitmap) |bm| self.allocator.free(bm);
        if (self.groups) |gs| self.allocator.free(gs);
        if (self.overflow_tiers) |ots| self.allocator.free(ots);
    }

    /// 查找会话
    /// Lookup session by key
    /// 参数 key: 会话键
    /// 返回: PCB ID或null
    pub fn lookup(self: *SessionTable, key: types.PcbKey) ?types.PcbId {
        const hash = self.hashKey(key);
        var idx = self.buckets[hash];

        while (idx) |i| {
            const session = &self.sessions[i];
            if (session.in_use and keyEquals(session.key, key)) {
                if (self.collect_lookup_stats) self.lookup_hits += 1;
                return session.pcb_id;
            }
            idx = session.next;
        }

        if (self.collect_lookup_stats) self.lookup_misses += 1;
        return null;
    }

    /// 根据本地端口和地址族查找UDP会话
    /// Find UDP session by local port and address family
    pub fn findUdpByLocalPortFamily(self: *SessionTable, local_port: core.Port, family: types.AddressFamily) ?*Session {
        const hash = self.listenerHashKey(.udp, 0, local_port);
        var idx = self.listener_buckets[hash];

        while (idx) |i| {
            const session = &self.sessions[i];
            if (session.in_use and session.key.proto == .udp and session.key.local_port == local_port and session.addr_family == family) {
                if (self.collect_lookup_stats) self.listener_lookup_hits += 1;
                return session;
            }
            idx = session.next_listener;
        }
        if (self.collect_lookup_stats) self.listener_lookup_misses += 1;
        return null;
    }

    /// 根据本地端口查找UDP会话
    /// Find UDP session by local port
    pub fn findUdpByLocalPort(self: *SessionTable, local_port: core.Port) ?*Session {
        return self.findUdpByLocalPortFamily(local_port, .ipv4);
    }

    /// 根据本地端口和地址族查找TCP监听器
    /// Find TCP listener by local port and address family
    pub fn findTcpListenerByLocalPortFamily(self: *SessionTable, local_port: core.Port, family: types.AddressFamily) ?*Session {
        const hash = self.listenerHashKey(.tcp, 0, local_port);
        var idx = self.listener_buckets[hash];

        while (idx) |i| {
            const session = &self.sessions[i];
            if (session.in_use and session.key.proto == .tcp and session.state == .listening and session.key.local_port == local_port and session.addr_family == family) {
                if (self.collect_lookup_stats) self.listener_lookup_hits += 1;
                return session;
            }
            idx = session.next_listener;
        }

        if (self.collect_lookup_stats) self.listener_lookup_misses += 1;
        return null;
    }

    /// 根据本地端口查找TCP监听器
    /// Find TCP listener by local port
    pub fn findTcpListenerByLocalPort(self: *SessionTable, local_port: core.Port) ?*Session {
        return self.findTcpListenerByLocalPortFamily(local_port, .ipv4);
    }

    /// 预取会话桶到缓存
    /// Prefetch session bucket to cache
    pub fn prefetchBucket(self: *SessionTable, key: types.PcbKey) void {
        const h = self.hashKey(key);
        if (self.buckets[h]) |idx| {
            @prefetch(&self.sessions[idx], .{ .cache = .data, .rw = .read, .locality = 3 });
        }
        const lh = self.listenerHashKey(key.proto, 0, key.local_port);
        if (self.listener_buckets[lh]) |idx| {
            @prefetch(&self.sessions[idx], .{ .cache = .data, .rw = .read, .locality = 3 });
        }
    }

    /// 根据完整连接键查找已存在TCP连接
    /// Find active TCP connection by exact tuple and address family
    pub fn findTcpConnByTupleFamily(
        self: *SessionTable,
        local_ip: core.Ipv4Addr,
        local_port: core.Port,
        remote_ip: core.Ipv4Addr,
        remote_port: core.Port,
        family: types.AddressFamily,
        opt_hash: ?u32,
    ) ?*Session {
        const key = types.PcbKey{
            .proto = .tcp,
            .local_ip = local_ip,
            .local_port = local_port,
            .remote_ip = remote_ip,
            .remote_port = remote_port,
        };

        const hash_val = if (opt_hash) |h| h else self.hashKeyRaw(key);
        const bucket_idx = hash_val % TABLE_SIZE;

        // 根据当前的维度模式进行查找分发
        // Dispatch lookup based on current dimensionality mode
        switch (self.mode) {
            .basic_bitmap => {
                // 模式 1: 位图过滤 (维度 1 增强)
                // 如果位图显示对应槽位为空，直接返回
                if (self.occupancy_bitmap) |bm| {
                    if ((bm[bucket_idx / 64] & (@as(u64, 1) << @as(u6, @intCast(bucket_idx % 64)))) == 0) {
                        return null;
                    }
                }
            },
            .grouped_simd => {
                // 模式 2: 位图 + 角度分组 (维度 2)
                if (self.findInGroupSIMD(hash_val, key, family)) |s| return s;
                // 如果分组未中，作为容错回退到基础桶查找
            },
            .hierarchical_3d => {
                // 模式 3: 位图 + 角度 + 三维
                if (self.findInGroupSIMD(hash_val, key, family)) |s| return s;
                if (self.findInOverflowTier(hash_val, key, family)) |s| return s;
            },
        }

        // 基础路径：链地址法 (维度 1)
        var idx = self.buckets[bucket_idx];
        while (idx) |i| {
            const session = &self.sessions[i];
            if (session.in_use and session.addr_family == family and keyEquals(session.key, key)) {
                if (self.collect_lookup_stats) self.lookup_hits += 1;
                return session;
            }
            idx = session.next;
        }

        if (self.collect_lookup_stats) self.lookup_misses += 1;
        return null;
    }

    /// 模式 2/3: SIMD 组查找实现
    /// Mode 2/3: SIMD Group lookup implementation
    inline fn findInGroupSIMD(self: *SessionTable, hash_val: u32, key: types.PcbKey, family: types.AddressFamily) ?*Session {
        const groups = self.groups orelse return null;
        const g_idx = (hash_val / 16) % groups.len;
        const group = &groups[g_idx];
        const h2 = @as(u8, @intCast(hash_val & 0x7F));

        // 将数组转换为 Vector 进行并行匹配
        const control_vec: @Vector(16, u8) = group.control;
        const target: @Vector(16, u8) = @splat(h2);
        const cmp = control_vec == target;
        const mask = @as(u16, @bitCast(cmp));

        if (mask != 0) {
            var m = mask;
            while (m != 0) {
                const bit = @ctz(m);
                const s_idx = group.slots[bit];
                const s = &self.sessions[s_idx];
                if (s.in_use and s.addr_family == family and keyEquals(s.key, key)) return s;
                m &= m - 1;
            }
        }
        return null;
    }

    /// 模式 3: 三维溢出层查找实现
    /// Mode 3: 3D Overflow tier lookup implementation
    inline fn findInOverflowTier(self: *SessionTable, hash_val: u32, key: types.PcbKey, family: types.AddressFamily) ?*Session {
        const tiers = self.overflow_tiers orelse return null;
        const t_idx = hash_val % tiers.len;
        const tier = &tiers[t_idx];

        var i: usize = 0;
        while (i < tier.count) : (i += 1) {
            const s = &self.sessions[tier.slots[i]];
            if (s.in_use and s.addr_family == family and keyEquals(s.key, key)) return s;
        }
        return null;
    }

    /// 根据收到的 TCP 报文键查找连接（支持已知端点优先、未知端点回退）
    /// Find TCP connection for incoming packet with exact-first matching
    pub fn findTcpConnForPacketFamily(
        self: *SessionTable,
        local_ip: core.Ipv4Addr,
        local_port: core.Port,
        remote_ip: core.Ipv4Addr,
        remote_port: core.Port,
        family: types.AddressFamily,
        opt_hash: ?u32,
    ) ?*Session {
        if (self.findTcpConnByTupleFamily(local_ip, local_port, remote_ip, remote_port, family, opt_hash)) |exact| {
            return exact;
        }

        const hash = self.listenerHashKey(.tcp, 0, local_port);
        var idx = self.listener_buckets[hash];

        while (idx) |i| {
            const session = &self.sessions[i];
            if (session.in_use and session.key.proto == .tcp and session.state != .listening and session.addr_family == family and session.key.local_port == local_port) {
                const remote_port_match = session.key.remote_port == 0 or session.key.remote_port == remote_port;
                const remote_ip_match = session.key.remote_ip == 0 or session.key.remote_ip == remote_ip;
                if (remote_port_match and remote_ip_match) {
                    if (self.collect_lookup_stats) self.listener_lookup_hits += 1;
                    return session;
                }
            }
            idx = session.next_listener;
        }

        if (self.collect_lookup_stats) self.listener_lookup_misses += 1;
        return null;
    }

    /// 根据本地端口和地址族查找已存在TCP连接
    /// Find active TCP connection by local port and address family
    /// 使用 listener_buckets 进行 O(1) 平均查找
    pub fn findTcpConnByLocalPortFamily(self: *SessionTable, local_port: core.Port, family: types.AddressFamily) ?*Session {
        const hash = self.listenerHashKey(.tcp, 0, local_port);
        var idx = self.listener_buckets[hash];

        while (idx) |i| {
            const session = &self.sessions[i];
            if (session.in_use and session.key.proto == .tcp and session.state != .listening and session.key.local_port == local_port and session.addr_family == family) {
                if (self.collect_lookup_stats) self.listener_lookup_hits += 1;
                return session;
            }
            idx = session.next_listener;
        }
        if (self.collect_lookup_stats) self.listener_lookup_misses += 1;
        return null;
    }

    /// 根据本地端口查找已存在TCP连接
    /// Find active TCP connection by local port
    pub fn findTcpConnByLocalPort(self: *SessionTable, local_port: core.Port) ?*Session {
        return self.findTcpConnByLocalPortFamily(local_port, .ipv4);
    }

    /// 创建UDP会话
    /// Create UDP session
    /// 参数 local: 本地端口
    /// 返回: Socket ID
    pub fn createUdp(self: *SessionTable, local: core.Port) core.Error!types.SocketId {
        const idx = self.free_head orelse return core.Error.NoMem;
        const session = &self.sessions[idx];
        self.free_head = session.next;

        const socket_id = self.next_socket_id;
        self.next_socket_id += 1;

        const pcb_id = self.next_pcb_id;
        self.next_pcb_id += 1;

        const conn_generation = self.next_conn_generation;
        self.next_conn_generation +|= 1;

        const key = types.PcbKey{
            .proto = .udp,
            .local_ip = 0,
            .local_port = local,
            .remote_ip = 0,
            .remote_port = 0,
        };

        session.key = key;
        session.socket_id = socket_id;
        session.pcb_id = pcb_id;
        session.conn_generation = conn_generation;
        session.listener_generation = 0;
        session.addr_family = .ipv4;
        session.remote_ip6 = [_]u8{0} ** 16;
        session.state = .established;
        session.tcp_state = .closed;
        session.tcp_ctrl = .{};
        session.in_use = true;

        const listener_hash = self.listenerHashKey(.udp, 0, local);
        session.next_listener = self.listener_buckets[listener_hash];
        self.listener_buckets[listener_hash] = idx;

        const exact_hash = self.hashKey(key);
        session.next = self.buckets[exact_hash];
        self.buckets[exact_hash] = idx;

        const socket_hash = self.hashSocketId(socket_id);
        self.socket_index[socket_hash] = idx;
        self.pcb_index[pcb_id] = idx;

        self.count += 1;

        return socket_id;
    }

    /// 创建UDP连接句柄
    /// Create UDP connection handle
    pub fn createUdpHandle(self: *SessionTable, local: core.Port) core.Error!types.ConnHandle {
        const sock = try self.createUdp(local);
        const session = self.getBySocket(sock) orelse return core.Error.NotFound;
        return session.connHandle();
    }

    /// 创建IPv6 UDP会话
    /// Create IPv6 UDP session
    pub fn createUdpV6(self: *SessionTable, local: core.Port) core.Error!types.SocketId {
        const sock = try self.createUdp(local);
        const session = self.getBySocket(sock) orelse return core.Error.NotFound;
        session.addr_family = .ipv6;
        return sock;
    }

    /// 创建IPv6 UDP连接句柄
    /// Create IPv6 UDP connection handle
    pub fn createUdpHandleV6(self: *SessionTable, local: core.Port) core.Error!types.ConnHandle {
        const sock = try self.createUdpV6(local);
        const session = self.getBySocket(sock) orelse return core.Error.NotFound;
        return session.connHandle();
    }

    /// 获取键的原始哈希值
    inline fn hashKeyRaw(self: *const SessionTable, key: types.PcbKey) u32 {
        _ = self;
        return types.hashKey(key);
    }

    /// 同步多维索引数据
    /// Sync multidimensional index data for a new session
    fn syncMultidimensionalData(self: *SessionTable, idx: u32, key: types.PcbKey) void {
        const hash = self.hashKeyRaw(key);

        // 模式 1: 更新占用位图 (维度 1 增强)
        if (self.occupancy_bitmap) |bm| {
            const b_idx = hash % TABLE_SIZE;
            bm[b_idx / 64] |= (@as(u64, 1) << @as(u6, @intCast(b_idx % 64)));
        }

        // 模式 2: 更新 SIMD 分组 (维度 2)
        if (self.groups) |gs| {
            const g_idx = (hash / 16) % gs.len;
            const h2 = @as(u8, @intCast(hash & 0x7F));
            var group = &gs[g_idx];

            // 使用 SIMD 瞬间寻找第一个空余槽位 (标记为 0x80)
            const control_vec: @Vector(16, u8) = group.control;
            const empty_vec: @Vector(16, u8) = @splat(@as(u8, 0x80));
            const empty_mask = @as(u16, @bitCast(control_vec == empty_vec));

            if (empty_mask != 0) {
                const free_idx = @ctz(empty_mask);
                group.control[free_idx] = h2;
                group.slots[free_idx] = idx;
            } else {
                // 模式 3: 溢出层 (如果组已满且启用了维度 3)
                if (self.overflow_tiers) |ots| {
                    const t_idx = hash % ots.len;
                    var tier = &ots[t_idx];
                    if (tier.count < 8) {
                        tier.slots[tier.count] = idx;
                        tier.count += 1;
                    }
                }
            }
        }
    }

    /// 创建TCP监听器
    /// Create TCP listener
    /// 参数 local: 本地端口
    /// 返回: Socket ID
    pub fn createTcpListener(self: *SessionTable, local: core.Port) core.Error!types.SocketId {
        const idx = self.free_head orelse return core.Error.NoMem;
        const session = &self.sessions[idx];
        self.free_head = session.next;

        const socket_id = self.next_socket_id;
        self.next_socket_id += 1;

        const pcb_id = self.next_pcb_id;
        self.next_pcb_id += 1;

        const listener_generation = self.next_listener_generation;
        self.next_listener_generation +|= 1;

        const key = types.PcbKey{
            .proto = .tcp,
            .local_ip = 0,
            .local_port = local,
            .remote_ip = 0,
            .remote_port = 0,
        };

        session.key = key;
        session.socket_id = socket_id;
        session.pcb_id = pcb_id;
        session.conn_generation = 0;
        session.listener_generation = listener_generation;
        session.addr_family = .ipv4;
        session.remote_ip6 = [_]u8{0} ** 16;
        session.state = .listening;
        session.tcp_state = .listen; // set to listen state
        session.tcp_ctrl = .{};
        session.in_use = true;

        const listener_hash = self.listenerHashKey(.tcp, 0, local);
        session.next_listener = self.listener_buckets[listener_hash];
        self.listener_buckets[listener_hash] = idx;

        const exact_hash = self.hashKey(key);
        session.next = self.buckets[exact_hash];
        self.buckets[exact_hash] = idx;

        // 核心：同步到多维索引
        self.syncMultidimensionalData(idx, key);

        const socket_hash = self.hashSocketId(socket_id);
        self.socket_index[socket_hash] = idx;
        self.pcb_index[pcb_id] = idx;

        self.count += 1;

        return socket_id;
    }

    /// 创建TCP监听器句柄
    /// Create TCP listener handle
    pub fn createTcpListenerHandle(self: *SessionTable, local: core.Port) core.Error!types.ListenerHandle {
        const sock = try self.createTcpListener(local);
        const session = self.getBySocket(sock) orelse return core.Error.NotFound;
        return session.listenerHandle();
    }

    /// 创建IPv6 TCP监听器
    /// Create IPv6 TCP listener
    pub fn createTcpListenerV6(self: *SessionTable, local: core.Port) core.Error!types.SocketId {
        const sock = try self.createTcpListener(local);
        const session = self.getBySocket(sock) orelse return core.Error.NotFound;
        session.addr_family = .ipv6;
        return sock;
    }

    /// 创建IPv6 TCP监听器句柄
    /// Create IPv6 TCP listener handle
    pub fn createTcpListenerHandleV6(self: *SessionTable, local: core.Port) core.Error!types.ListenerHandle {
        const sock = try self.createTcpListenerV6(local);
        const session = self.getBySocket(sock) orelse return core.Error.NotFound;
        return session.listenerHandle();
    }

    /// 创建已接受的TCP连接
    /// Create an accepted TCP connection
    pub fn createAcceptedTcp(self: *SessionTable, local_port: core.Port) core.Error!types.SocketId {
        const idx = self.free_head orelse return core.Error.NoMem;
        const session = &self.sessions[idx];
        self.free_head = session.next;

        const socket_id = self.next_socket_id;
        self.next_socket_id += 1;

        const pcb_id = self.next_pcb_id;
        self.next_pcb_id += 1;

        const conn_generation = self.next_conn_generation;
        self.next_conn_generation +|= 1;

        const key = types.PcbKey{
            .proto = .tcp,
            .local_ip = 0,
            .local_port = local_port,
            .remote_ip = 0,
            .remote_port = 0,
        };

        session.key = key;
        session.socket_id = socket_id;
        session.pcb_id = pcb_id;
        session.conn_generation = conn_generation;
        session.listener_generation = 0;
        session.addr_family = .ipv4;
        session.remote_ip6 = [_]u8{0} ** 16;
        session.state = .established;
        session.tcp_state = .syn_received;
        session.tcp_ctrl = .{};
        session.in_use = true;

        const hash = self.hashKey(key);
        session.next = self.buckets[hash];
        self.buckets[hash] = idx;

        // 核心：同步到多维索引
        self.syncMultidimensionalData(idx, key);

        const listener_hash = self.listenerHashKey(.tcp, 0, local_port);
        session.next_listener = self.listener_buckets[listener_hash];
        self.listener_buckets[listener_hash] = idx;

        const socket_hash = self.hashSocketId(socket_id);
        self.socket_index[socket_hash] = idx;
        self.pcb_index[pcb_id] = idx;

        self.count += 1;
        self.tcp_conn_count += 1;

        return socket_id;
    }

    /// 创建已接受的TCP连接句柄
    /// Create accepted TCP connection handle
    pub fn createAcceptedTcpHandle(self: *SessionTable, local_port: core.Port) core.Error!types.ConnHandle {
        const sock = try self.createAcceptedTcp(local_port);
        const session = self.getBySocket(sock) orelse return core.Error.NotFound;
        return session.connHandle();
    }

    /// 创建IPv6已接受TCP连接
    /// Create accepted IPv6 TCP connection
    pub fn createAcceptedTcpV6(self: *SessionTable, local_port: core.Port) core.Error!types.SocketId {
        const sock = try self.createAcceptedTcp(local_port);
        const session = self.getBySocket(sock) orelse return core.Error.NotFound;
        session.addr_family = .ipv6;
        return sock;
    }

    /// 创建IPv6已接受TCP连接句柄
    /// Create accepted IPv6 TCP connection handle
    pub fn createAcceptedTcpHandleV6(self: *SessionTable, local_port: core.Port) core.Error!types.ConnHandle {
        const sock = try self.createAcceptedTcpV6(local_port);
        const session = self.getBySocket(sock) orelse return core.Error.NotFound;
        return session.connHandle();
    }

    /// 创建TCP连接
    /// Create TCP connection
    /// 参数 dst_ip: 目标IP
    /// 参数 dst_port: 目标端口
    /// 返回: Socket ID
    pub fn connectTcp(self: *SessionTable, dst_ip: core.Ipv4Addr, dst_port: core.Port) core.Error!types.SocketId {
        const idx = self.free_head orelse return core.Error.NoMem;
        const session = &self.sessions[idx];
        self.free_head = session.next;

        const socket_id = self.next_socket_id;
        self.next_socket_id += 1;

        const pcb_id = self.next_pcb_id;
        self.next_pcb_id += 1;

        const conn_generation = self.next_conn_generation;
        self.next_conn_generation +|= 1;

        const local_port = self.next_ephemeral_port;
        self.next_ephemeral_port +|= 1;
        if (self.next_ephemeral_port > 65535) {
            self.next_ephemeral_port = 49152;
        }

        const key = types.PcbKey{
            .proto = .tcp,
            .local_ip = 0,
            .local_port = local_port,
            .remote_ip = dst_ip,
            .remote_port = dst_port,
        };

        session.key = key;
        session.socket_id = socket_id;
        session.pcb_id = pcb_id;
        session.conn_generation = conn_generation;
        session.listener_generation = 0;
        session.addr_family = .ipv4;
        session.remote_ip6 = [_]u8{0} ** 16;
        session.state = .connecting;
        session.tcp_state = .syn_sent;
        session.tcp_ctrl = .{};
        session.in_use = true;

        const hash = self.hashKey(key);
        session.next = self.buckets[hash];
        self.buckets[hash] = idx;

        // 核心：同步到多维索引
        self.syncMultidimensionalData(idx, key);

        const listener_hash = self.listenerHashKey(.tcp, 0, local_port);
        session.next_listener = self.listener_buckets[listener_hash];
        self.listener_buckets[listener_hash] = idx;

        const socket_hash = self.hashSocketId(socket_id);
        self.socket_index[socket_hash] = idx;
        self.pcb_index[pcb_id] = idx;

        self.count += 1;
        self.tcp_conn_count += 1;

        return socket_id;
    }

    /// 创建TCP连接句柄
    /// Create TCP connection handle
    pub fn connectTcpHandle(self: *SessionTable, dst_ip: core.Ipv4Addr, dst_port: core.Port) core.Error!types.ConnHandle {
        const sock = try self.connectTcp(dst_ip, dst_port);
        const session = self.getBySocket(sock) orelse return core.Error.NotFound;
        return session.connHandle();
    }

    /// 创建IPv6 TCP连接
    /// Create IPv6 TCP connection
    pub fn connectTcpV6(self: *SessionTable, dst_ip6: core.Ipv6Addr, dst_port: core.Port) core.Error!types.SocketId {
        const sock = try self.connectTcp(0, dst_port);
        const session = self.getBySocket(sock) orelse return core.Error.NotFound;
        session.addr_family = .ipv6;
        session.remote_ip6 = dst_ip6;
        return sock;
    }

    /// 创建IPv6 TCP连接句柄
    /// Create IPv6 TCP connection handle
    pub fn connectTcpHandleV6(self: *SessionTable, dst_ip6: core.Ipv6Addr, dst_port: core.Port) core.Error!types.ConnHandle {
        const sock = try self.connectTcpV6(dst_ip6, dst_port);
        const session = self.getBySocket(sock) orelse return core.Error.NotFound;
        return session.connHandle();
    }

    /// 关闭会话
    /// Close session
    /// 参数 sock: Socket ID
    pub fn close(self: *SessionTable, sock: types.SocketId) void {
        const socket_hash = self.hashSocketId(sock);
        const idx = self.socket_index[socket_hash] orelse {
            return;
        };
        const session = &self.sessions[idx];

        if (!session.in_use or session.socket_id != sock) {
            return;
        }

        const exact_hash = self.hashKey(session.key);
        var prev_exact: ?u32 = null;
        var idx_exact = self.buckets[exact_hash];
        while (idx_exact) |j| {
            if (j == idx) {
                if (prev_exact) |p| {
                    self.sessions[p].next = session.next;
                } else {
                    self.buckets[exact_hash] = session.next;
                }
                break;
            }
            prev_exact = j;
            idx_exact = self.sessions[j].next;
        }

        const listener_hash = self.listenerHashKey(session.key.proto, session.key.local_ip, session.key.local_port);
        var prev_listener: ?u32 = null;
        var idx_listener = self.listener_buckets[listener_hash];
        while (idx_listener) |j| {
            if (j == idx) {
                if (prev_listener) |p| {
                    self.sessions[p].next_listener = session.next_listener;
                } else {
                    self.listener_buckets[listener_hash] = session.next_listener;
                }
                break;
            }
            prev_listener = j;
            idx_listener = self.sessions[j].next_listener;
        }

        self.socket_index[socket_hash] = null;
        if (session.pcb_id < self.pcb_index.len) {
            self.pcb_index[session.pcb_id] = null;
        }

        session.in_use = false;
        session.next = self.free_head;
        session.next_listener = null;
        self.free_head = idx;
        self.count -= 1;
        if (session.key.proto == .tcp and session.state != .listening) {
            self.tcp_conn_count -= 1;
        }
    }

    /// 根据Socket ID获取会话
    /// Get session by socket ID
    /// 参数 sock: Socket ID
    /// 返回: 会话指针或null
    pub fn getBySocket(self: *SessionTable, sock: types.SocketId) ?*Session {
        const socket_hash = self.hashSocketId(sock);
        const idx = self.socket_index[socket_hash] orelse return null;
        const session = &self.sessions[idx];
        if (session.in_use and session.socket_id == sock) {
            return session;
        }
        return null;
    }

    /// 根据连接句柄获取会话
    /// Get session by connection handle
    pub fn getByConnHandle(self: *SessionTable, handle: types.ConnHandle) ?*Session {
        if (!handle.isValid()) return null;
        if (handle.slot == 0 or handle.slot > self.sessions.len) return null;
        const session = &self.sessions[handle.slot - 1];
        if (!session.in_use) return null;
        if (session.conn_generation != handle.generation) return null;
        return session;
    }

    /// 根据监听器句柄获取会话
    /// Get session by listener handle
    pub fn getByListenerHandle(self: *SessionTable, handle: types.ListenerHandle) ?*Session {
        if (!handle.isValid()) return null;
        if (handle.slot == 0 or handle.slot > self.sessions.len) return null;
        const session = &self.sessions[handle.slot - 1];
        if (!session.in_use) return null;
        if (session.listener_generation != handle.generation) return null;
        return session;
    }

    /// 根据 PCB ID 获取会话
    /// Get session by PCB ID
    pub fn getByPcbId(self: *SessionTable, pcb_id: types.PcbId) ?*Session {
        if (pcb_id == types.PCB_ID_INVALID or pcb_id >= self.pcb_index.len) return null;
        const idx = self.pcb_index[pcb_id] orelse return null;
        const session = &self.sessions[idx];
        if (!session.in_use or session.pcb_id != pcb_id) return null;
        return session;
    }

    /// 获取某个哈希桶的冲突链长度统计信息
    /// 参数 listener: 是否检查监听器哈希桶
    /// 返回: 最大冲突链长度
    pub fn getMaxCollisionChainLength(self: *const SessionTable, listener: bool) u32 {
        var max_len: u32 = 0;
        const buckets_array = if (listener) self.listener_buckets else self.buckets;
        for (buckets_array) |head_idx| {
            var len: u32 = 0;
            var curr_idx = head_idx;
            while (curr_idx) |idx| {
                len += 1;
                curr_idx = if (listener) self.sessions[idx].next_listener else self.sessions[idx].next;
            }
            if (len > max_len) max_len = len;
        }
        return max_len;
    }

    pub fn getAverageBucketDepthX100(self: *const SessionTable, listener: bool) u32 {
        const buckets_array = if (listener) self.listener_buckets else self.buckets;
        var occupied: u64 = 0;
        var total_len: u64 = 0;
        for (buckets_array) |head_idx| {
            var len: u32 = 0;
            var curr_idx = head_idx;
            while (curr_idx) |idx| {
                len += 1;
                curr_idx = if (listener) self.sessions[idx].next_listener else self.sessions[idx].next;
            }
            if (len > 0) {
                occupied += 1;
                total_len += len;
            }
        }
        if (occupied == 0) return 0;
        return @intCast((total_len * 100) / occupied);
    }

    pub fn getLookupHits(self: *const SessionTable) u64 {
        return self.lookup_hits;
    }

    pub fn getLookupMisses(self: *const SessionTable) u64 {
        return self.lookup_misses;
    }

    pub fn getListenerLookupHits(self: *const SessionTable) u64 {
        return self.listener_lookup_hits;
    }

    pub fn getListenerLookupMisses(self: *const SessionTable) u64 {
        return self.listener_lookup_misses;
    }

    pub fn setLookupStatsEnabled(self: *SessionTable, enabled: bool) void {
        self.collect_lookup_stats = enabled;
        if (!enabled) {
            self.lookup_hits = 0;
            self.lookup_misses = 0;
            self.listener_lookup_hits = 0;
            self.listener_lookup_misses = 0;
        }
    }

    /// 计算精确键哈希值 (5-tuple)
    /// Calculate exact key hash
    /// 参数 key: 会话键
    /// 返回: 哈希值
    fn hashKey(self: *const SessionTable, key: types.PcbKey) u32 {
        _ = self;
        return types.hashKey(key) % TABLE_SIZE;
    }
    /// 计算监听器哈希值 (3-tuple)
    /// Calculate listener key hash
    /// 返回: 哈希值
    fn listenerHashKey(self: *const SessionTable, proto: core.Proto, local_ip: core.Ipv4Addr, local_port: core.Port) u32 {
        _ = self;
        const SipHash = std.crypto.auth.siphash.SipHash128(1, 3);
        var hasher = SipHash.init(getListenerHashSeed());

        const proto_u8 = @as(u8, @intFromEnum(proto));
        hasher.update(&[_]u8{proto_u8});
        hasher.update(std.mem.asBytes(&local_ip));
        hasher.update(std.mem.asBytes(&local_port));

        var result: [16]u8 = undefined;
        hasher.final(&result);
        const hash_u32 = std.mem.readInt(u32, result[0..4], .little);
        return hash_u32 % TABLE_SIZE;
    }

    /// 计算 Socket ID 哈希值
    /// Calculate socket ID hash
    /// 返回: 哈希值
    fn hashSocketId(self: *const SessionTable, socket_id: types.SocketId) u32 {
        _ = self;
        return @as(u32, @intCast(socket_id % @as(types.SocketId, TABLE_SIZE)));
    }

    /// 比较两个键是否相等
    /// Compare two keys for equality
    fn keyEquals(a: types.PcbKey, b: types.PcbKey) bool {
        return a.proto == b.proto and
            a.local_ip == b.local_ip and
            a.local_port == b.local_port and
            a.remote_ip == b.remote_ip and
            a.remote_port == b.remote_port;
    }
};

test "session table create and close" {
    const testing = std.testing;

    var table = try SessionTable.init(testing.allocator);
    defer table.deinit();

    const sock = try table.createUdp(8080);
    try testing.expectEqual(@as(types.SocketId, 1), sock);
    try testing.expectEqual(@as(u32, 1), table.count);

    table.close(sock);
    try testing.expectEqual(@as(u32, 0), table.count);
}

test "session table tcp listener" {
    const testing = std.testing;

    var table = try SessionTable.init(testing.allocator);
    defer table.deinit();

    const sock = try table.createTcpListener(80);
    const session = table.getBySocket(sock);
    try testing.expect(session != null);
    try testing.expectEqual(SessionState.listening, session.?.state);
    try testing.expectEqual(tcp_state.State.listen, session.?.tcp_state);
}

test "session table getByPcbId uses maintained index" {
    const testing = std.testing;

    var table = try SessionTable.init(testing.allocator);
    defer table.deinit();

    const sock = try table.connectTcp(0xC0A80102, 443);
    const session = table.getBySocket(sock).?;
    const pcb_id = session.pcb_id;

    try testing.expect(table.getByPcbId(pcb_id) != null);
    try testing.expectEqual(pcb_id, table.getByPcbId(pcb_id).?.pcb_id);

    table.close(sock);
    try testing.expect(table.getByPcbId(pcb_id) == null);
}
