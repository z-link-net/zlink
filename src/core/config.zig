/// 配置模块
/// Configuration module
///
/// 功能说明：
/// - 定义网络协议栈配置参数
/// - 支持多种后端类型
/// - 定义资源限制参数

const types = @import("types.zig");
const iface = @import("../l3/iface.zig");

/// 后端类型枚举
/// Backend type enumeration
pub const Backend = enum {
    /// AF_XDP后端 (Linux)
    af_xdp,
    /// DPDK后端
    dpdk,
    /// Raw Socket后端
    raw_socket,
    /// TUN/TAP后端
    tun_tap,
};

/// 内存配置
/// Memory configuration
pub const MemoryConfig = struct {
    /// 内存池大小
    pool_size: u32 = 4096,
    /// 缓冲区大小
    buffer_size: u16 = 2048,
    /// 最大缓冲区数量
    max_buffers: u32 = 65536,
    /// 启用大页内存
    huge_pages: bool = false,
};

/// 网络配置
/// Network configuration
pub const NetworkConfig = struct {
    /// 最大TCP连接数
    max_tcp_conn: u32 = 65536,
    /// 最大UDP会话数
    max_udp_sessions: u32 = 65536,
    /// 最大监听队列长度
    max_listen_backlog: u16 = 128,
    /// TCP最大段生存时间(MSL)
    tcp_msl_ms: u32 = 30000,
    /// TCP最大重传次数
    tcp_max_retrans: u8 = 5,
    /// TCP初始超时时间(毫秒)
    tcp_init_rto_ms: u32 = 200,
    /// ARP缓存过期时间(毫秒)
    arp_cache_timeout_ms: u32 = 60000,
    /// 最大ARP缓存条目数
    max_arp_entries: u32 = 1024,
};

/// 工作线程配置
/// Worker configuration
pub const WorkerConfig = struct {
    /// 工作线程数量
    count: u16 = 1,
    /// 每个线程的接收队列大小
    rx_queue_size: u16 = 256,
    /// 每个线程的发送队列大小
    tx_queue_size: u16 = 256,
    /// 轮询批次大小
    poll_batch_size: u16 = 64,
    /// 启用RSS
    rss_enabled: bool = true,
};

/// 日志配置
/// Log configuration
pub const LogConfig = struct {
    /// 日志级别
    level: LogLevel = .info,
    /// 启用时间戳
    timestamp: bool = true,
    /// 输出到文件
    file_path: ?[]const u8 = null,
};

/// 日志级别
/// Log level
pub const LogLevel = enum(u8) {
    debug = 0,
    info = 1,
    warn = 2,
    err = 3,
    off = 255,
};

/// 主配置结构
/// Main configuration structure
pub const Config = struct {
    /// 后端类型
    backend: Backend = .af_xdp,
    /// 工作线程数量
    worker_count: u16 = 1,
    /// 网络接口配置
    iface: iface.Iface,
    /// 内存配置
    memory: MemoryConfig = .{},
    /// 网络配置
    network: NetworkConfig = .{},
    /// 工作线程配置
    worker: WorkerConfig = .{},
    /// 日志配置
    log: LogConfig = .{},
    /// 最大待处理ARP请求
    max_pending_arp: u32 = 1024,
    /// 启用统计信息收集
    enable_stats: bool = true,
    /// 启用调试模式
    debug_mode: bool = false,
};

/// 默认配置
/// Default configuration
pub fn defaultConfig() Config {
    return Config{
        .backend = .af_xdp,
        .worker_count = 1,
        .iface = iface.Iface{
            .name = [_]u8{0} ** 16,
            .mac = [_]u8{0} ** 6,
            .ip = 0,
            .netmask = 0,
            .gateway = 0,
            .mtu = 1500,
        },
        .memory = .{},
        .network = .{},
        .worker = .{},
        .log = .{},
    };
}

/// 验证配置有效性
/// Validate configuration
pub fn validate(cfg: *const Config) types.Error!void {
    if (cfg.worker_count == 0) return types.Error.Invalid;
    if (cfg.memory.pool_size == 0) return types.Error.Invalid;
    if (cfg.memory.buffer_size < 64) return types.Error.Invalid;
    if (cfg.network.max_tcp_conn == 0) return types.Error.Invalid;
    if (cfg.iface.mtu < 64 or cfg.iface.mtu > 9000) return types.Error.Invalid;
}

/// 计算所需内存大小
/// Calculate required memory size
pub fn calculateMemorySize(cfg: *const Config) u64 {
    const buffer_mem = @as(u64, cfg.memory.buffer_size) * @as(u64, cfg.memory.max_buffers);
    const tcp_mem = @as(u64, cfg.network.max_tcp_conn) * 1024;
    const udp_mem = @as(u64, cfg.network.max_udp_sessions) * 512;
    const arp_mem = @as(u64, cfg.network.max_arp_entries) * 64;

    return buffer_mem + tcp_mem + udp_mem + arp_mem + 1048576;
}

test "config validation" {
    const testing = @import("std").testing;

    var cfg = defaultConfig();
    try validate(&cfg);

    cfg.worker_count = 0;
    try testing.expectError(types.Error.Invalid, validate(&cfg));

    cfg = defaultConfig();
    cfg.memory.buffer_size = 32;
    try testing.expectError(types.Error.Invalid, validate(&cfg));
}

test "memory calculation" {
    const testing = @import("std").testing;

    const cfg = defaultConfig();
    const mem_size = calculateMemorySize(&cfg);

    try testing.expect(mem_size > 0);
}
