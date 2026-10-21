/// 资源限制模块
/// Resource limits module
///
/// 提供资源限制功能，防止资源耗尽。
///
/// 限制内容：
/// - 连接数限制
/// - 缓冲区大小限制
/// - 定时器数量限制
/// - 事件队列限制
const std = @import("std");
const types = @import("types.zig");

/// 资源限制配置
pub const LimitsConfig = struct {
    /// 最大 TCP 连接数
    max_tcp_connections: u32 = 65536,
    /// 最大 UDP 会话数
    max_udp_sessions: u32 = 65536,
    /// 最大监听器数量
    max_listeners: u32 = 1024,
    /// 最大定时器数量
    max_timers: u32 = 65536,
    /// 最大事件队列长度
    max_events: u32 = 4096,
    /// 最大缓冲区数量
    max_buffers: u32 = 65536,
    /// 最大待发送帧数量
    max_pending_tx: u32 = 4096,
};

/// 资源使用统计
pub const ResourceUsage = struct {
    tcp_connections: u32 = 0,
    udp_sessions: u32 = 0,
    listeners: u32 = 0,
    timers: u32 = 0,
    events: u32 = 0,
    buffers: u32 = 0,
    pending_tx: u32 = 0,
};

/// 资源限制检查结果
pub const LimitResult = struct {
    /// 是否允许通过限制检查
    allowed: bool,
    /// 检查失败时的错误信息（允许通过时为 null）
    err: ?types.Error = null,
    /// 当前资源使用量
    current: u32 = 0,
    /// 资源限制上限
    limit: u32 = 0,
};

/// 资源限制管理器
pub const ResourceManager = struct {
    config: LimitsConfig,
    usage: ResourceUsage = .{},

    /// 初始化资源管理器
    pub fn init(config: LimitsConfig) ResourceManager {
        return .{
            .config = config,
            .usage = .{},
        };
    }

    /// 检查是否可以创建 TCP 连接
    pub fn canCreateTcpConnection(self: *const ResourceManager) LimitResult {
        return .{
            .allowed = self.usage.tcp_connections < self.config.max_tcp_connections,
            .err = if (self.usage.tcp_connections >= self.config.max_tcp_connections) types.Error.NoMem else null,
            .current = self.usage.tcp_connections,
            .limit = self.config.max_tcp_connections,
        };
    }

    /// 检查是否可以创建 UDP 会话
    pub fn canCreateUdpSession(self: *const ResourceManager) LimitResult {
        return .{
            .allowed = self.usage.udp_sessions < self.config.max_udp_sessions,
            .err = if (self.usage.udp_sessions >= self.config.max_udp_sessions) types.Error.NoMem else null,
            .current = self.usage.udp_sessions,
            .limit = self.config.max_udp_sessions,
        };
    }

    /// 检查是否可以创建监听器
    pub fn canCreateListener(self: *const ResourceManager) LimitResult {
        return .{
            .allowed = self.usage.listeners < self.config.max_listeners,
            .err = if (self.usage.listeners >= self.config.max_listeners) types.Error.NoMem else null,
            .current = self.usage.listeners,
            .limit = self.config.max_listeners,
        };
    }

    /// 检查是否可以创建定时器
    pub fn canCreateTimer(self: *const ResourceManager) LimitResult {
        return .{
            .allowed = self.usage.timers < self.config.max_timers,
            .err = if (self.usage.timers >= self.config.max_timers) types.Error.NoMem else null,
            .current = self.usage.timers,
            .limit = self.config.max_timers,
        };
    }

    /// 检查是否可以分配缓冲区
    pub fn canAllocateBuffer(self: *const ResourceManager) LimitResult {
        return .{
            .allowed = self.usage.buffers < self.config.max_buffers,
            .err = if (self.usage.buffers >= self.config.max_buffers) types.Error.NoMem else null,
            .current = self.usage.buffers,
            .limit = self.config.max_buffers,
        };
    }

    /// 检查是否可以添加事件
    pub fn canAddEvent(self: *const ResourceManager) LimitResult {
        return .{
            .allowed = self.usage.events < self.config.max_events,
            .err = if (self.usage.events >= self.config.max_events) types.Error.NoMem else null,
            .current = self.usage.events,
            .limit = self.config.max_events,
        };
    }

    /// 检查是否可以添加待发送帧
    pub fn canAddPendingTx(self: *const ResourceManager) LimitResult {
        return .{
            .allowed = self.usage.pending_tx < self.config.max_pending_tx,
            .err = if (self.usage.pending_tx >= self.config.max_pending_tx) types.Error.NoMem else null,
            .current = self.usage.pending_tx,
            .limit = self.config.max_pending_tx,
        };
    }

    /// 记录 TCP 连接创建
    pub fn incrementTcpConnection(self: *ResourceManager) void {
        self.usage.tcp_connections += 1;
    }

    /// 记录 TCP 连接销毁
    pub fn decrementTcpConnection(self: *ResourceManager) void {
        if (self.usage.tcp_connections > 0) {
            self.usage.tcp_connections -= 1;
        }
    }

    /// 记录 UDP 会话创建
    pub fn incrementUdpSession(self: *ResourceManager) void {
        self.usage.udp_sessions += 1;
    }

    /// 记录 UDP 会话销毁
    pub fn decrementUdpSession(self: *ResourceManager) void {
        if (self.usage.udp_sessions > 0) {
            self.usage.udp_sessions -= 1;
        }
    }

    /// 记录监听器创建
    pub fn incrementListener(self: *ResourceManager) void {
        self.usage.listeners += 1;
    }

    /// 记录监听器销毁
    pub fn decrementListener(self: *ResourceManager) void {
        if (self.usage.listeners > 0) {
            self.usage.listeners -= 1;
        }
    }

    /// 记录定时器创建
    pub fn incrementTimer(self: *ResourceManager) void {
        self.usage.timers += 1;
    }

    /// 记录定时器销毁
    pub fn decrementTimer(self: *ResourceManager) void {
        if (self.usage.timers > 0) {
            self.usage.timers -= 1;
        }
    }

    /// 记录缓冲区分配
    pub fn incrementBuffer(self: *ResourceManager) void {
        self.usage.buffers += 1;
    }

    /// 记录缓冲区释放
    pub fn decrementBuffer(self: *ResourceManager) void {
        if (self.usage.buffers > 0) {
            self.usage.buffers -= 1;
        }
    }

    /// 记录事件添加
    pub fn incrementEvent(self: *ResourceManager) void {
        self.usage.events += 1;
    }

    /// 记录事件消费
    pub fn decrementEvent(self: *ResourceManager) void {
        if (self.usage.events > 0) {
            self.usage.events -= 1;
        }
    }

    /// 获取资源使用率
    pub fn getUsagePercent(self: *const ResourceManager, resource: enum {
        tcp_connections,
        udp_sessions,
        listeners,
        timers,
        buffers,
        events,
        pending_tx,
    }) f32 {
        return switch (resource) {
            .tcp_connections => @as(f32, @floatFromInt(self.usage.tcp_connections)) / @as(f32, @floatFromInt(self.config.max_tcp_connections)) * 100,
            .udp_sessions => @as(f32, @floatFromInt(self.usage.udp_sessions)) / @as(f32, @floatFromInt(self.config.max_udp_sessions)) * 100,
            .listeners => @as(f32, @floatFromInt(self.usage.listeners)) / @as(f32, @floatFromInt(self.config.max_listeners)) * 100,
            .timers => @as(f32, @floatFromInt(self.usage.timers)) / @as(f32, @floatFromInt(self.config.max_timers)) * 100,
            .buffers => @as(f32, @floatFromInt(self.usage.buffers)) / @as(f32, @floatFromInt(self.config.max_buffers)) * 100,
            .events => @as(f32, @floatFromInt(self.usage.events)) / @as(f32, @floatFromInt(self.config.max_events)) * 100,
            .pending_tx => @as(f32, @floatFromInt(self.usage.pending_tx)) / @as(f32, @floatFromInt(self.config.max_pending_tx)) * 100,
        };
    }

    /// 检查是否接近资源限制（超过 80%）
    pub fn isNearLimit(self: *const ResourceManager) bool {
        const thresholds = [_]f32{
            self.getUsagePercent(.tcp_connections),
            self.getUsagePercent(.udp_sessions),
            self.getUsagePercent(.listeners),
            self.getUsagePercent(.timers),
            self.getUsagePercent(.buffers),
            self.getUsagePercent(.events),
        };

        for (thresholds) |t| {
            if (t > 80.0) return true;
        }
        return false;
    }
};

const testing = std.testing;

test "resource: tcp connection limit" {
    const config = LimitsConfig{
        .max_tcp_connections = 10,
    };
    var rm = ResourceManager.init(config);

    const result = rm.canCreateTcpConnection();
    try testing.expectEqual(true, result.allowed);

    var i: u32 = 0;
    while (i < 10) : (i += 1) {
        rm.incrementTcpConnection();
    }

    const result2 = rm.canCreateTcpConnection();
    try testing.expectEqual(false, result2.allowed);
    try testing.expectEqual(types.Error.NoMem, result2.err.?);
}

test "resource: usage percent" {
    const config = LimitsConfig{
        .max_tcp_connections = 100,
    };
    var rm = ResourceManager.init(config);

    var i: u32 = 0;
    while (i < 50) : (i += 1) {
        rm.incrementTcpConnection();
    }

    const percent = rm.getUsagePercent(.tcp_connections);
    try testing.expectApproxEqAbs(@as(f32, 50.0), percent, 0.1);
}

test "resource: near limit detection" {
    const config = LimitsConfig{
        .max_tcp_connections = 100,
    };
    var rm = ResourceManager.init(config);

    try testing.expectEqual(false, rm.isNearLimit());

    var i: u32 = 0;
    while (i < 85) : (i += 1) {
        rm.incrementTcpConnection();
    }

    try testing.expectEqual(true, rm.isNearLimit());
}
