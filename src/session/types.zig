/// 会话类型定义模块
/// Session type definitions module
///
/// 功能说明：
/// - 定义会话标识符类型
/// - 定义会话键类型
/// - 定义会话状态类型

const core = @import("../core/types.zig");

/// 套接字ID类型
/// Socket ID type
pub const SocketId = u32;

/// 协议控制块ID类型
/// Protocol Control Block ID type
pub const PcbId = u32;

/// 无效的套接字ID
/// Invalid socket ID
pub const SOCKET_ID_INVALID: SocketId = 0;

/// 无效的PCB ID
/// Invalid PCB ID
pub const PCB_ID_INVALID: PcbId = 0;

/// 会话键结构
/// Session key structure for lookup
pub const PcbKey = struct {
    /// 协议类型
    proto: core.Proto,
    /// 本地IP地址
    local_ip: core.Ipv4Addr,
    /// 本地端口
    local_port: core.Port,
    /// 远程IP地址
    remote_ip: core.Ipv4Addr,
    /// 远程端口
    remote_port: core.Port,
};

/// TCP连接状态
/// TCP connection states
pub const TcpState = enum(u8) {
    /// 关闭状态
    closed = 0,
    /// 监听状态
    listen = 1,
    /// SYN发送状态
    syn_sent = 2,
    /// SYN接收状态
    syn_received = 3,
    /// 已建立连接
    established = 4,
    /// 主动关闭，等待FIN
    fin_wait_1 = 5,
    /// 主动关闭，等待对方FIN
    fin_wait_2 = 6,
    /// 被动关闭，等待应用关闭
    close_wait = 7,
    /// 被动关闭，等待FIN确认
    closing = 8,
    /// 主动关闭，等待2MSL
    last_ack = 9,
    /// 被动关闭，等待2MSL
    time_wait = 10,
};

/// 会话状态
/// Session state
pub const SessionState = enum(u8) {
    /// 未使用
    unused = 0,
    /// 正在绑定
    binding = 1,
    /// 已绑定
    bound = 2,
    /// 正在连接
    connecting = 3,
    /// 已连接
    connected = 4,
    /// 正在关闭
    closing = 5,
    /// 已关闭
    closed = 6,
};

/// 会话条目
/// Session entry
pub const SessionEntry = struct {
    /// 会话ID
    id: SocketId,
    /// 会话键
    key: PcbKey,
    /// 会话状态
    state: SessionState,
    /// TCP状态 (仅TCP使用)
    tcp_state: TcpState,
    /// 下一个期望的序列号
    next_seq: u32,
    /// 下一个期望的确认号
    next_ack: u32,
    /// 接收窗口大小
    recv_window: u16,
    /// 发送窗口大小
    send_window: u16,
};

/// 套接字地址结构
/// Socket address structure
pub const SockAddr = struct {
    /// IP地址
    ip: core.Ipv4Addr,
    /// 端口号
    port: core.Port,
};

/// 套接字选项
/// Socket options
pub const SockOpt = struct {
    /// 接收缓冲区大小
    recv_buf_size: u32 = 65536,
    /// 发送缓冲区大小
    send_buf_size: u32 = 65536,
    /// 接收超时(毫秒)
    recv_timeout: u32 = 0,
    /// 发送超时(毫秒)
    send_timeout: u32 = 0,
    /// 是否启用TCP_NODELAY
    tcp_nodelay: bool = false,
    /// 是否启用SO_REUSEADDR
    reuse_addr: bool = false,
    /// 是否启用SO_REUSEPORT
    reuse_port: bool = false,
};

/// 计算会话键的哈希值
/// Calculate hash value for session key
pub fn hashKey(key: PcbKey) u32 {
    var h: u32 = 0;

    h ^= @as(u32, @intFromEnum(key.proto));
    h ^= key.local_ip;
    h ^= @as(u32, key.local_port);
    h ^= key.remote_ip;
    h ^= @as(u32, key.remote_port);

    h ^= h >> 16;
    h *%= 0x85ebca6b;
    h ^= h >> 13;
    h *%= 0xc2b2ae35;
    h ^= h >> 16;

    return h;
}

/// 比较两个会话键是否相等
/// Compare two session keys for equality
pub fn keyEqual(a: PcbKey, b: PcbKey) bool {
    return a.proto == b.proto and
        a.local_ip == b.local_ip and
        a.local_port == b.local_port and
        a.remote_ip == b.remote_ip and
        a.remote_port == b.remote_port;
}

test "session key hash" {
    const testing = @import("std").testing;

    const key1 = PcbKey{
        .proto = .tcp,
        .local_ip = 0xC0A80101,
        .local_port = 80,
        .remote_ip = 0xC0A80102,
        .remote_port = 12345,
    };

    const key2 = PcbKey{
        .proto = .tcp,
        .local_ip = 0xC0A80101,
        .local_port = 80,
        .remote_ip = 0xC0A80102,
        .remote_port = 12345,
    };

    const key3 = PcbKey{
        .proto = .udp,
        .local_ip = 0xC0A80101,
        .local_port = 80,
        .remote_ip = 0xC0A80102,
        .remote_port = 12345,
    };

    try testing.expect(keyEqual(key1, key2));
    try testing.expect(!keyEqual(key1, key3));
    try testing.expectEqual(hashKey(key1), hashKey(key2));
}
