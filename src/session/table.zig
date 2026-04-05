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
const core = @import("../core/types.zig");
const types = @import("types.zig");
const tcp_state = @import("../tcp/state.zig");

/// 会话表配置
/// Session table configuration
pub const TABLE_SIZE = 65536;
pub const MAX_SESSIONS = 32768;

/// 会话状态
/// Session state
pub const SessionState = enum {
    closed,
    listening,
    connecting,
    established,
    closing,
};

/// 会话条目
/// Session entry
pub const Session = struct {
    /// 会话键
    key: types.PcbKey,
    /// 过渡期 Socket ID（当前实现仍在使用）
    socket_id: types.SocketId,
    /// 过渡期 PCB ID（当前实现仍在使用）
    pcb_id: types.PcbId,
    /// 稳定连接句柄代数
    conn_generation: types.HandleGeneration,
    /// 稳定监听器句柄代数
    listener_generation: types.HandleGeneration,
    /// 地址族
    addr_family: types.AddressFamily,
    /// 会话状态
    state: SessionState,
    /// TCP状态 (仅TCP使用)
    tcp_state: tcp_state.State,
    /// 是否在使用
    in_use: bool,
    /// 下一个条目 (精确 5-tuple 哈希冲突链)
    next: ?u32,
    /// 下一个监听器条目 (泛型 3-tuple 哈希冲突链)
    next_listener: ?u32,

    pub fn connHandle(self: *const Session) types.ConnHandle {
        return .{ .slot = self.socket_id, .generation = self.conn_generation };
    }

    pub fn listenerHandle(self: *const Session) types.ListenerHandle {
        return .{ .slot = self.socket_id, .generation = self.listener_generation };
    }
};

/// 会话表结构
/// Session table structure
pub const SessionTable = struct {
    /// 内存分配器
    allocator: std.mem.Allocator,
    /// 会话条目数组
    sessions: []Session,
    /// 哈希桶 (精确 5-tuple)
    buckets: []?u32,
    /// 监听器哈希桶 (泛型 3-tuple: proto, local_ip, local_port)
    listener_buckets: []?u32,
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
    /// 当前会话数
    count: u32,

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

        @memset(buckets, null);
        @memset(listener_buckets, null);

        for (sessions, 0..) |*session, i| {
            session.in_use = false;
            session.next = if (i < MAX_SESSIONS - 1) @as(u32, @intCast(i + 1)) else null;
            session.next_listener = null;
        }

        return SessionTable{
            .allocator = allocator,
            .sessions = sessions,
            .buckets = buckets,
            .listener_buckets = listener_buckets,
            .free_head = 0,
            .next_socket_id = 1,
            .next_pcb_id = 1,
            .next_conn_generation = 1,
            .next_listener_generation = 1,
            .count = 0,
        };
    }

    /// 释放会话表资源
    /// Deinitialize session table
    pub fn deinit(self: *SessionTable) void {
        self.allocator.free(self.sessions);
        self.allocator.free(self.buckets);
        self.allocator.free(self.listener_buckets);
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
                return session.pcb_id;
            }
            idx = session.next;
        }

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
                return session;
            }
            idx = session.next_listener;
        }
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
                return session;
            }
            idx = session.next_listener;
        }
        return null;
    }

    /// 根据本地端口查找TCP监听器
    /// Find TCP listener by local port
    pub fn findTcpListenerByLocalPort(self: *SessionTable, local_port: core.Port) ?*Session {
        return self.findTcpListenerByLocalPortFamily(local_port, .ipv4);
    }

    /// 根据本地端口和地址族查找已存在TCP连接 (遍历 exact_buckets 可能需要，但当前无精确 remote 信息，只能查 active 链或退化扫描。为减少扫描，我们应通过 exact matching 查询，但此函数是 wildcard)
    /// Find active TCP connection by local port and address family (Fallback scanner)
    pub fn findTcpConnByLocalPortFamily(self: *SessionTable, local_port: core.Port, family: types.AddressFamily) ?*Session {
        for (self.sessions) |*session| {
            if (session.in_use and session.key.proto == .tcp and session.state != .listening and session.key.local_port == local_port and session.addr_family == family) {
                return session;
            }
        }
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
    /// 返回: 过渡期 Socket ID（后续将收敛为稳定 ConnHandle）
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
        session.state = .established;
        session.tcp_state = .closed;
        session.in_use = true;

        const listener_hash = self.listenerHashKey(.udp, 0, local);
        session.next_listener = self.listener_buckets[listener_hash];
        self.listener_buckets[listener_hash] = idx;

        const exact_hash = self.hashKey(key);
        session.next = self.buckets[exact_hash];
        self.buckets[exact_hash] = idx;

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

    /// 创建TCP监听器
    /// Create TCP listener
    /// 参数 local: 本地端口
    /// 返回: 过渡期 Socket ID（后续将收敛为稳定 ListenerHandle）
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
        session.state = .listening;
        session.tcp_state = .listen;
        session.in_use = true;

        const listener_hash = self.listenerHashKey(.tcp, 0, local);
        session.next_listener = self.listener_buckets[listener_hash];
        self.listener_buckets[listener_hash] = idx;

        const exact_hash = self.hashKey(key);
        session.next = self.buckets[exact_hash];
        self.buckets[exact_hash] = idx;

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
        session.state = .established;
        session.tcp_state = .established;
        session.in_use = true;

        const hash = self.hashKey(key);
        session.next = self.buckets[hash];
        self.buckets[hash] = idx;

        self.count += 1;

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
    /// 返回: 过渡期 Socket ID（后续将收敛为稳定 ConnHandle）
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

        const key = types.PcbKey{
            .proto = .tcp,
            .local_ip = 0,
            .local_port = 0,
            .remote_ip = dst_ip,
            .remote_port = dst_port,
        };

        session.key = key;
        session.socket_id = socket_id;
        session.pcb_id = pcb_id;
        session.conn_generation = conn_generation;
        session.listener_generation = 0;
        session.addr_family = .ipv4;
        session.state = .connecting;
        session.tcp_state = .syn_sent;
        session.in_use = true;

        const hash = self.hashKey(key);
        session.next = self.buckets[hash];
        self.buckets[hash] = idx;

        self.count += 1;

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
    pub fn connectTcpV6(self: *SessionTable, dst_port: core.Port) core.Error!types.SocketId {
        const sock = try self.connectTcp(0, dst_port);
        const session = self.getBySocket(sock) orelse return core.Error.NotFound;
        session.addr_family = .ipv6;
        return sock;
    }

    /// 创建IPv6 TCP连接句柄
    /// Create IPv6 TCP connection handle
    pub fn connectTcpHandleV6(self: *SessionTable, dst_port: core.Port) core.Error!types.ConnHandle {
        const sock = try self.connectTcpV6(dst_port);
        const session = self.getBySocket(sock) orelse return core.Error.NotFound;
        return session.connHandle();
    }

    /// 关闭会话
    /// Close session
    /// 参数 sock: Socket ID
    pub fn close(self: *SessionTable, sock: types.SocketId) void {
        for (self.sessions, 0..) |*session, i| {
            if (session.in_use and session.socket_id == sock) {
                // Delete from exact_buckets
                const exact_hash = self.hashKey(session.key);
                var prev_exact: ?u32 = null;
                var idx_exact = self.buckets[exact_hash];
                while (idx_exact) |j| {
                    if (j == i) {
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

                // Delete from listener_buckets
                const listener_hash = self.listenerHashKey(session.key.proto, session.key.local_ip, session.key.local_port);
                var prev_listener: ?u32 = null;
                var idx_listener = self.listener_buckets[listener_hash];
                while (idx_listener) |j| {
                    if (j == i) {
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

                session.in_use = false;
                session.next = self.free_head;
                session.next_listener = null;
                self.free_head = @intCast(i);
                self.count -= 1;
                return;
            }
        }
    }

    /// 根据Socket ID获取会话
    /// Get session by socket ID
    /// 参数 sock: Socket ID
    /// 返回: 会话指针或null
    pub fn getBySocket(self: *SessionTable, sock: types.SocketId) ?*Session {
        for (self.sessions) |*session| {
            if (session.in_use and session.socket_id == sock) {
                return session;
            }
        }
        return null;
    }

    /// 根据连接句柄获取会话
    /// Get session by connection handle
    pub fn getByConnHandle(self: *SessionTable, handle: types.ConnHandle) ?*Session {
        if (!handle.isValid()) return null;
        const session = self.getBySocket(@intCast(handle.slot)) orelse return null;
        if (session.conn_generation != handle.generation) return null;
        return session;
    }

    /// 根据监听器句柄获取会话
    /// Get session by listener handle
    pub fn getByListenerHandle(self: *SessionTable, handle: types.ListenerHandle) ?*Session {
        if (!handle.isValid()) return null;
        const session = self.getBySocket(@intCast(handle.slot)) orelse return null;
        if (session.listener_generation != handle.generation) return null;
        return session;
    }

    /// 计算精确键哈希值 (5-tuple)
    /// Calculate exact key hash
    /// 参数 key: 会话键
    /// 返回: 哈希值
    fn hashKey(self: *const SessionTable, key: types.PcbKey) u32 {
        _ = self;
        var h: u32 = 0;
        h ^= @as(u32, @intFromEnum(key.proto));
        h ^= @as(u32, key.local_ip);
        h ^= @as(u32, key.local_port);
        h ^= key.remote_ip;
        h ^= @as(u32, key.remote_port);
        return h % TABLE_SIZE;
    }

    /// 计算监听器哈希值 (3-tuple)
    /// Calculate listener key hash
    /// 返回: 哈希值
    fn listenerHashKey(self: *const SessionTable, proto: core.Proto, local_ip: core.Ipv4Addr, local_port: core.Port) u32 {
        _ = self;
        var h: u32 = 0;
        h ^= @as(u32, @intFromEnum(proto));
        h ^= @as(u32, local_ip);
        h ^= @as(u32, local_port);
        return h % TABLE_SIZE;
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
