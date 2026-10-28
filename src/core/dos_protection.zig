/// DoS 防护模块
/// DoS protection module
///
/// 提供 DoS 攻击防护功能。
///
/// 防护内容：
/// - 速率限制
/// - 连接超时
/// - 资源耗尽保护
/// - SYN Flood 防护
const std = @import("std");
const types = @import("types.zig");

/// 速率限制配置
pub const RateLimitConfig = struct {
    /// 每秒最大连接数
    max_connections_per_sec: u32 = 100_000,
    /// 每秒最大 SYN 包数
    max_syn_per_sec: u32 = 200_000,
    /// 每秒最大 UDP 包数
    max_udp_per_sec: u32 = 100_000,
    /// 每秒最大 ICMP 包数
    max_icmp_per_sec: u32 = 10_000,
    /// 时间窗口大小（毫秒）
    window_ms: u32 = 1000,
};

/// 连接超时配置
pub const TimeoutConfig = struct {
    /// TCP 连接超时（毫秒）
    tcp_connection_timeout_ms: u32 = 60000,
    /// TCP SYN 超时（毫秒）
    tcp_syn_timeout_ms: u32 = 30000,
    /// TCP FIN 超时（毫秒）
    tcp_fin_timeout_ms: u32 = 2000,
    /// TCP TIME_WAIT 超时（毫秒）
    tcp_time_wait_ms: u32 = 2000,
    /// UDP 会话超时（毫秒）
    udp_session_timeout_ms: u32 = 300000,
    /// 空闲连接超时（毫秒）
    idle_timeout_ms: u32 = 300000,
};

/// DoS 防护配置
pub const DosProtectionConfig = struct {
    /// 速率限制配置
    rate_limit: RateLimitConfig = .{},
    /// 超时配置
    timeout: TimeoutConfig = .{},
    /// 启用 SYN Cookie
    enable_syn_cookie: bool = true,
    /// 最大半开连接数
    max_half_open_connections: u32 = 1024,
    /// 最大每 IP 连接数
    max_connections_per_ip: u32 = 100,
};

/// 速率计数器
pub const RateCounter = struct {
    /// 当前时间窗口内的计数
    count: u32 = 0,
    /// 当前时间窗口的起始时间（纳秒），null 表示未初始化
    window_start_ns: ?u64 = null,

    /// 检查并更新速率
    pub fn checkAndUpdate(self: *RateCounter, now_ns: u64, limit: u32, window_ns: u64) bool {
        if (self.window_start_ns == null or now_ns -| self.window_start_ns.? >= window_ns) {
            self.count = 0;
            self.window_start_ns = now_ns;
        }

        if (self.count >= limit) {
            return false;
        }

        self.count += 1;
        return true;
    }

    /// 重置计数器
    pub fn reset(self: *RateCounter) void {
        self.count = 0;
        self.window_start_ns = null;
    }
};

/// DoS 防护管理器
pub const DosProtector = struct {
    /// DoS 防护配置
    config: DosProtectionConfig,
    /// 连接速率计数器
    connection_rate: RateCounter = .{},
    /// SYN 包速率计数器
    syn_rate: RateCounter = .{},
    /// UDP 包速率计数器
    udp_rate: RateCounter = .{},
    /// ICMP 包速率计数器
    icmp_rate: RateCounter = .{},
    /// 当前半开连接数（用于 SYN Flood 防护）
    half_open_count: u32 = 0,
    /// 上次半开连接衰减时间戳（纳秒）
    last_half_open_decay_ns: u64 = 0,

    /// 初始化 DoS 防护管理器
    pub fn init(config: DosProtectionConfig) DosProtector {
        return .{
            .config = config,
        };
    }

    /// 检查是否允许新连接
    pub fn allowConnection(self: *DosProtector, now_ns: u64) bool {
        const window_ns = @as(u64, self.config.rate_limit.window_ms) * 1_000_000;
        return self.connection_rate.checkAndUpdate(
            now_ns,
            self.config.rate_limit.max_connections_per_sec,
            window_ns,
        );
    }

    /// 检查是否允许 SYN 包
    pub fn allowSyn(self: *DosProtector, now_ns: u64) bool {
        const syn_timeout_ns = @as(u64, self.config.timeout.tcp_syn_timeout_ms) * 1_000_000;
        if (self.last_half_open_decay_ns > 0 and now_ns -| self.last_half_open_decay_ns >= syn_timeout_ns) {
            // 超时衰减：未完成三次握手的半开连接在超时后自然清零，防止无状态 SYN 攻击导致永久锁死
            self.half_open_count = 0;
            self.last_half_open_decay_ns = now_ns;
        } else if (self.last_half_open_decay_ns == 0 and now_ns > 0) {
            self.last_half_open_decay_ns = now_ns;
        }

        if (self.half_open_count >= self.config.max_half_open_connections) {
            return false;
        }

        const window_ns = @as(u64, self.config.rate_limit.window_ms) * 1_000_000;
        return self.syn_rate.checkAndUpdate(
            now_ns,
            self.config.rate_limit.max_syn_per_sec,
            window_ns,
        );
    }

    /// 检查是否允许 UDP 包
    pub fn allowUdp(self: *DosProtector, now_ns: u64) bool {
        const window_ns = @as(u64, self.config.rate_limit.window_ms) * 1_000_000;
        return self.udp_rate.checkAndUpdate(
            now_ns,
            self.config.rate_limit.max_udp_per_sec,
            window_ns,
        );
    }

    /// 检查是否允许 ICMP 包
    pub fn allowIcmp(self: *DosProtector, now_ns: u64) bool {
        const window_ns = @as(u64, self.config.rate_limit.window_ms) * 1_000_000;
        return self.icmp_rate.checkAndUpdate(
            now_ns,
            self.config.rate_limit.max_icmp_per_sec,
            window_ns,
        );
    }

    /// 记录半开连接创建
    pub fn incrementHalfOpen(self: *DosProtector) void {
        self.half_open_count += 1;
    }

    /// 记录半开连接完成
    pub fn decrementHalfOpen(self: *DosProtector) void {
        if (self.half_open_count > 0) {
            self.half_open_count -= 1;
        }
    }

    /// 检查是否接近资源耗尽
    pub fn isNearExhaustion(self: *const DosProtector) bool {
        const half_open_percent = @as(f32, @floatFromInt(self.half_open_count)) /
            @as(f32, @floatFromInt(self.config.max_half_open_connections)) * 100;
        return half_open_percent > 80.0;
    }

    /// 获取 TCP 连接超时（纳秒）
    pub fn getTcpConnectionTimeoutNs(self: *const DosProtector) u64 {
        return @as(u64, self.config.timeout.tcp_connection_timeout_ms) * 1_000_000;
    }

    /// 获取 TCP SYN 超时（纳秒）
    pub fn getTcpSynTimeoutNs(self: *const DosProtector) u64 {
        return @as(u64, self.config.timeout.tcp_syn_timeout_ms) * 1_000_000;
    }

    /// 获取 TCP TIME_WAIT 超时（纳秒）
    pub fn getTcpTimeWaitNs(self: *const DosProtector) u64 {
        return @as(u64, self.config.timeout.tcp_time_wait_ms) * 1_000_000;
    }

    /// 获取 UDP 会话超时（纳秒）
    pub fn getUdpSessionTimeoutNs(self: *const DosProtector) u64 {
        return @as(u64, self.config.timeout.udp_session_timeout_ms) * 1_000_000;
    }

    /// 获取空闲超时（纳秒）
    pub fn getIdleTimeoutNs(self: *const DosProtector) u64 {
        return @as(u64, self.config.timeout.idle_timeout_ms) * 1_000_000;
    }

    /// 重置所有计数器
    pub fn reset(self: *DosProtector) void {
        self.connection_rate.reset();
        self.syn_rate.reset();
        self.udp_rate.reset();
        self.icmp_rate.reset();
        self.half_open_count = 0;
    }
};

const testing = std.testing;

test "dos: rate limiting" {
    const config = DosProtectionConfig{
        .rate_limit = .{
            .max_connections_per_sec = 5,
            .window_ms = 1000,
        },
    };
    var protector = DosProtector.init(config);

    const now_ns: u64 = 0;
    var allowed: u32 = 0;
    var i: u32 = 0;
    while (i < 10) : (i += 1) {
        if (protector.allowConnection(now_ns)) {
            allowed += 1;
        }
    }

    try testing.expectEqual(@as(u32, 5), allowed);
}

test "dos: syn flood protection" {
    const config = DosProtectionConfig{
        .rate_limit = .{
            .max_syn_per_sec = 3,
            .window_ms = 1000,
        },
        .max_half_open_connections = 5,
    };
    var protector = DosProtector.init(config);

    const now_ns: u64 = 0;
    var allowed: u32 = 0;
    var i: u32 = 0;
    while (i < 10) : (i += 1) {
        if (protector.allowSyn(now_ns)) {
            allowed += 1;
            protector.incrementHalfOpen();
        }
    }

    try testing.expectEqual(@as(u32, 3), allowed);
}

test "dos: half open limit" {
    const config = DosProtectionConfig{
        .max_half_open_connections = 3,
    };
    var protector = DosProtector.init(config);

    protector.incrementHalfOpen();
    protector.incrementHalfOpen();
    protector.incrementHalfOpen();

    const now_ns: u64 = 0;
    const allowed = protector.allowSyn(now_ns);
    try testing.expectEqual(false, allowed);
}

test "dos: timeout values" {
    const config = DosProtectionConfig{
        .timeout = .{
            .tcp_connection_timeout_ms = 60000,
            .tcp_syn_timeout_ms = 30000,
            .tcp_time_wait_ms = 60000,
        },
    };
    var protector = DosProtector.init(config);

    try testing.expectEqual(@as(u64, 60_000_000_000), protector.getTcpConnectionTimeoutNs());
    try testing.expectEqual(@as(u64, 30_000_000_000), protector.getTcpSynTimeoutNs());
    try testing.expectEqual(@as(u64, 60_000_000_000), protector.getTcpTimeWaitNs());
}

test "dos: near exhaustion detection" {
    const config = DosProtectionConfig{
        .max_half_open_connections = 100,
    };
    var protector = DosProtector.init(config);

    try testing.expectEqual(false, protector.isNearExhaustion());

    var i: u32 = 0;
    while (i < 85) : (i += 1) {
        protector.incrementHalfOpen();
    }

    try testing.expectEqual(true, protector.isNearExhaustion());
}

test "dos: half open decay on timeout" {
    const config = DosProtectionConfig{
        .max_half_open_connections = 3,
        .timeout = .{ .tcp_syn_timeout_ms = 1000 },
    };
    var protector = DosProtector.init(config);

    protector.incrementHalfOpen();
    protector.incrementHalfOpen();
    protector.incrementHalfOpen();

    // 在时间窗口内，超过半开上限被拒绝
    try testing.expectEqual(false, protector.allowSyn(100_000_000));

    // 超过 SYN 超时时间 (1s = 1_000_000_000ns) 后，半开计数衰减重置，恢复允许
    try testing.expectEqual(true, protector.allowSyn(1_200_000_000));
}
