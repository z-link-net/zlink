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
    /// Socket ID
    socket_id: types.SocketId,
    /// PCB ID
    pcb_id: types.PcbId,
    /// 会话状态
    state: SessionState,
    /// TCP状态 (仅TCP使用)
    tcp_state: tcp_state.State,
    /// 是否在使用
    in_use: bool,
    /// 下一个条目 (哈希冲突链)
    next: ?u32,
};

/// 会话表结构
/// Session table structure
pub const SessionTable = struct {
    /// 内存分配器
    allocator: std.mem.Allocator,
    /// 会话条目数组
    sessions: []Session,
    /// 哈希桶
    buckets: []?u32,
    /// 空闲链表头
    free_head: ?u32,
    /// 下一个Socket ID
    next_socket_id: types.SocketId,
    /// 下一个PCB ID
    next_pcb_id: types.PcbId,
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

        @memset(buckets, null);

        for (sessions, 0..) |*session, i| {
            session.in_use = false;
            session.next = if (i < MAX_SESSIONS - 1) @as(u32, @intCast(i + 1)) else null;
        }

        return SessionTable{
            .allocator = allocator,
            .sessions = sessions,
            .buckets = buckets,
            .free_head = 0,
            .next_socket_id = 1,
            .next_pcb_id = 1,
            .count = 0,
        };
    }

    /// 释放会话表资源
    /// Deinitialize session table
    pub fn deinit(self: *SessionTable) void {
        self.allocator.free(self.sessions);
        self.allocator.free(self.buckets);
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
        session.state = .established;
        session.tcp_state = .closed;
        session.in_use = true;

        const hash = self.hashKey(key);
        session.next = self.buckets[hash];
        self.buckets[hash] = idx;

        self.count += 1;

        return socket_id;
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
        session.state = .listening;
        session.tcp_state = .listen;
        session.in_use = true;

        const hash = self.hashKey(key);
        session.next = self.buckets[hash];
        self.buckets[hash] = idx;

        self.count += 1;

        return socket_id;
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
        session.state = .connecting;
        session.tcp_state = .syn_sent;
        session.in_use = true;

        const hash = self.hashKey(key);
        session.next = self.buckets[hash];
        self.buckets[hash] = idx;

        self.count += 1;

        return socket_id;
    }

    /// 关闭会话
    /// Close session
    /// 参数 sock: Socket ID
    pub fn close(self: *SessionTable, sock: types.SocketId) void {
        for (self.sessions, 0..) |*session, i| {
            if (session.in_use and session.socket_id == sock) {
                const hash = self.hashKey(session.key);

                var prev: ?u32 = null;
                var idx = self.buckets[hash];

                while (idx) |j| {
                    if (j == i) {
                        if (prev) |p| {
                            self.sessions[p].next = session.next;
                        } else {
                            self.buckets[hash] = session.next;
                        }
                        break;
                    }
                    prev = j;
                    idx = self.sessions[j].next;
                }

                session.in_use = false;
                session.next = self.free_head;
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

    /// 计算键哈希值
    /// Calculate key hash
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
