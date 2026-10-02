/// UDP 会话表模块
/// UDP session table module
///
/// 功能说明：
/// - 定义 UDP 会话表的热/冷数据类型（UdpSessionEntry / UdpSession）
/// - 支持 IPv4/IPv6 双栈
/// - 精确连接哈希（四元组匹配）和通配符查找（仅端口匹配）
/// - 提供 UDP 发送模板缓存，减少报文构建开销
///
/// 关键数据结构：
/// - UdpSessionEntry: UDP 会话热数据
/// - UdpSession: UDP 会话冷数据（含发送模板）
/// - UdpProtocolTableV6: IPv6 UDP 精确和通配符哈希表
/// - UdpTable: UDP 协议表包装
const std = @import("std");
const core = @import("../core/types.zig");
const types = @import("types.zig");
const common = @import("common.zig");

/// UDP 会话热数据（每次数据包处理都需要访问）
pub const UdpSessionEntry = struct {
    /// 最后接收数据的时间戳 (ns)
    last_rx_ns: u64 = 0,
    /// 句柄索引
    slot_index: types.HandleIndex = 0,
    /// Socket ID
    socket_id: types.SocketId = 0,
    /// PCB ID
    pcb_id: types.PcbId = 0,
    /// 连接代数（句柄验证）
    conn_generation: types.HandleGeneration = 0,
    /// 监听器代数（句柄验证）
    listener_generation: types.HandleGeneration = 0,
    /// 等待连接链表 next 指针
    next_pending: u32 = common.INVALID_IDX,
    /// 哈希冲突链表 next 指针
    next: u32 = common.INVALID_IDX,
    /// 监听器链表 next 指针
    next_listener: u32 = common.INVALID_IDX,
    /// PCB 五元组键
    key: types.PcbKey = .{ .proto = .udp, .family = .ipv4, .local_ip = 0, .local_port = 0, .remote_ip = 0, .remote_port = 0 },
    /// 地址族（IPv4/IPv6）
    addr_family: types.AddressFamily = .ipv4,
    /// 会话状态
    state: common.SessionState = .closed,
    /// 标志位
    flags: u8 = 0,
    /// 会话是否在使用中
    in_use: bool = false,

    /// 生成连接句柄
    pub fn connHandle(self: *const UdpSessionEntry) types.ConnHandle {
        return .{ .slot = self.slot_index, .generation = self.conn_generation };
    }
};

/// UDP 会话冷数据（低频访问字段，含发送模板）
pub const UdpSession = struct {
    /// 对端 MAC 地址（用于二层转发）
    dst_mac: [6]u8 = [_]u8{0} ** 6,
    /// 对端 IPv4 地址
    remote_ip: u32 = 0,
    /// 对端 IPv6 地址
    remote_ip6: [16]u8 = [_]u8{0} ** 16,
    /// 对端端口
    remote_port: u16 = 0,
    /// UDP 发送报文模板（预构建头部，减少每次发送的开销）
    tx_template: [42]u8 = [_]u8{0} ** 42,
    /// 发送模板是否有效
    tx_template_valid: bool = false,
};

/// IPv6 UDP 精确连接哈希表
pub const UdpProtocolTableV6 = struct {
    allocator: std.mem.Allocator,
    buckets: []u32,
    mask: u32,

    /// 初始化 IPv6 UDP 哈希表
    pub fn init(allocator: std.mem.Allocator, size: u32) !UdpProtocolTableV6 {
        const buckets = try allocator.alloc(u32, size);
        @memset(buckets, common.INVALID_IDX);
        return .{ .allocator = allocator, .buckets = buckets, .mask = size - 1 };
    }

    /// 释放 IPv6 UDP 哈希表
    pub fn deinit(self: *UdpProtocolTableV6) void {
        self.allocator.free(self.buckets);
    }

    /// 计算 IPv6 UDP 连接的哈希值
    pub fn hashKey(self: *const UdpProtocolTableV6, key: types.PcbKeyV6, seed: [16]u8) u32 {
        var h = std.hash.Wyhash.init(0);
        h.update(std.mem.asBytes(&key.proto));
        h.update(&key.local_ip);
        h.update(std.mem.asBytes(&key.local_port));
        h.update(&key.remote_ip);
        h.update(std.mem.asBytes(&key.remote_port));
        h.update(&seed);
        return @as(u32, @intCast(h.final() & self.mask));
    }

    /// 绑定 IPv6 UDP 连接到哈希表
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

    /// 解绑 IPv6 UDP 连接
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

    /// 查找 IPv6 UDP 精确连接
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

    /// 查找 IPv6 UDP 通配符连接（仅匹配本地端口）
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

/// UDP 协议表包装
pub const UdpTable = struct {
    /// 内部的泛型协议表实例
    inner: common.ProtocolTable(.udp, UdpSessionEntry, UdpSession),

    /// 初始化 UDP 协议表
    pub fn init(allocator: std.mem.Allocator, size: u32, max_sessions: u32) !UdpTable {
        return UdpTable{
            .inner = try common.ProtocolTable(.udp, UdpSessionEntry, UdpSession).init(allocator, size, max_sessions),
        };
    }

        /// 释放 UDP 协议表占用的所有内存
    pub fn deinit(self: *UdpTable) void {
        self.inner.deinit();
    }

        /// 获取指定索引的 UDP 会话条目
    pub fn getEntry(self: *UdpTable, idx: u32) *UdpSessionEntry {
        return &self.inner.hot[idx];
    }

        /// 获取指定索引的 UDP 会话控制块
    pub fn getCtrl(self: *UdpTable, idx: u32) *UdpSession {
        return &self.inner.cold[idx];
    }

        /// 根据四元组键查找 UDP 会话
    pub fn find(self: *const UdpTable, key: types.PcbKey, seed: [16]u8) ?*UdpSessionEntry {
        return self.inner.find(key, seed);
    }

        /// 根据哈希值查找 UDP 会话（已知哈希值时的快速路径）
    pub fn findByHash(self: *const UdpTable, key: types.PcbKey, h1: u32) ?*UdpSessionEntry {
        return self.inner.findByHash(key, h1);
    }

        /// 分配新的 UDP 会话槽位
    pub fn alloc(self: *UdpTable) !u32 {
        return self.inner.alloc();
    }

        /// 释放指定索引的 UDP 会话槽位
    pub fn free(self: *UdpTable, idx: u32) void {
        self.inner.free(idx);
    }

        /// 绑定 UDP 会话到哈希表桶
    pub fn bind(self: *UdpTable, session: *UdpSessionEntry, h1: u32) void {
        self.inner.bind(session, h1);
    }

        /// 从哈希表桶中解绑 UDP 会话
    pub fn unbind(self: *UdpTable, session: *UdpSessionEntry, h1: u32) void {
        self.inner.unbind(session, h1);
    }

        /// 计算 UDP 会话键的哈希值
    pub fn hashKey(self: *const UdpTable, key: types.PcbKey, seed: [16]u8) u32 {
        return self.inner.hashKey(key, seed);
    }

        /// 根据连接句柄查找 UDP 会话（验证代数匹配）
    pub fn getByConnHandle(self: *const UdpTable, conn: types.ConnHandle, max_sessions: u32) ?*UdpSessionEntry {
        if (conn.slot <= max_sessions or conn.slot > max_sessions * 2) return null;
        const idx = conn.slot - max_sessions - 1;
        const s = &self.inner.hot[idx];
        if (s.in_use and s.conn_generation == conn.generation) return s;
        return null;
    }
};
