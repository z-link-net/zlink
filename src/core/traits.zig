/// 拥塞控制模块 —— 特征/接口定义
///
/// 本模块定义了拥塞控制与平台抽象的接口契约，采用"鸭子类型"风格：
/// - CongestionControl 通过函数指针表将拥塞控制策略注入协议引擎
/// - Platform 通过函数指针表将平台能力（随机数、时间、日志）注入协议引擎
///
/// 依赖边界：不依赖任何内部模块，仅依赖 Zig 标准库
/// 丢包原因
/// 用于区分不同类型的丢包事件，以便拥塞控制算法做出差异化响应
pub const LossReason = enum(u8) {
    /// 重复确认触发的丢包检测（快速重传）
    dup_ack,
    /// 超时触发的丢包检测（RTO 超时）
    timeout,
};

/// 拥塞控制算法标识
pub const AlgorithmId = enum(u8) {
    noop,
    newreno,
    bbr,
    /// BBRv2：在 BBRv1 的 BtlBw/MinRTT 模型上叠加丢包率/ECN/RTT 三类拥塞信号
    bbr2,
    /// CUBIC：RFC 8312 高性能三次函数拥塞控制算法
    cubic,
    custom,
};

/// ACK 交付富信息
///
/// 供高级拥塞控制与丢包恢复算法（PRR/TLP/BBRv2）消费：
/// - bytes_in_flight：本次 ACK 处理后仍在本地的在途字节（RFC 6675 Pipe），PRR 收敛所需
/// - lost_pkts / sacked_pkts：本次 ACK 判定为丢失 / 新 SACK 确认的段数，BBRv2 丢包率信号
/// - is_rtx：本次 ACK 确认的是否为重传段（Karn 算法下 RTT 采样应为 0）
/// - at_rto：本次确认来自 RTO 超时之后的重传（用于 BBRv2 进入 recover 的判定）
pub const AckInfo = struct {
    /// 平滑 RTT 采样（纳秒，0 表示本次无有效采样）
    rtt_ns: u64 = 0,
    /// 本次新确认的字节数
    bytes_acked: u32 = 0,
    /// 平台真实单调时间（纳秒）
    now_ns: u64 = 0,
    /// ACK 处理后估计的在途字节（Pipe / Packets In Flight * MSS 折算）
    bytes_in_flight: u32 = 0,
    /// 本次判定为丢失的段数
    lost_pkts: u32 = 0,
    /// 本次新增被 SACK 确认的段数
    sacked_pkts: u32 = 0,
    /// 本次确认覆盖的最后一个段是否为重传段
    is_rtx: bool = false,
    /// 本次 ACK 之前发生过 RTO 超时
    at_rto: bool = false,
};

/// 拥塞控制接口
///
/// 采用函数指针表（vtable）实现策略模式，允许外部注入不同的拥塞控制算法。
/// 所有方法均通过 `ctx: *anyopaque` 操作具体算法的状态对象。
pub const CongestionControl = struct {
    /// 注入的具体状态对象指针
    ctx: *anyopaque,
    /// 算法类型标识
    algo: AlgorithmId = .noop,

    /// 初始化/连接建立时调用，注入 cwnd 等初始状态
    init: *const fn (ctx: *anyopaque) void,

    /// ZLink 通知外部：收到确认 (bytes_acked 为新确认的字节数，now_ns 为平台真实单调时间)
    on_ack: *const fn (ctx: *anyopaque, rtt_ns: u64, bytes_acked: u32, now_ns: u64) void,

    /// ZLink 通知外部：发生丢包 (超时或 DupACK)
    on_loss: *const fn (ctx: *anyopaque) void,
    /// 可选扩展：带原因的丢包通知（未实现时回退到 on_loss）
    on_loss_ex: ?*const fn (ctx: *anyopaque, reason: LossReason) void = null,

    /// ZLink 查询外部：当前允许的发送窗口大小
    cwnd: *const fn (ctx: *anyopaque) u32,

    /// 可选扩展：检查当前发包节奏器是否允许发送（Pacer 速率控制）
    can_send: ?*const fn (ctx: *anyopaque, now_ns: u64) bool = null,
    /// 可选扩展：通知发包节奏器已发送一个报文，用于更新令牌桶
    on_packet_sent: ?*const fn (ctx: *anyopaque, pkt_len: u32, now_ns: u64) void = null,
    /// 可选扩展：收到 ECN 显式拥塞通知 (ECE 标志或 IP CE 标记)
    on_ecn: ?*const fn (ctx: *anyopaque, now_ns: u64) void = null,
    /// 可选扩展：携带交付富信息的 ACK 通知（PRR/BBRv2 用）；未实现时引擎仅调用 on_ack
    on_ack_info: ?*const fn (ctx: *anyopaque, info: *const AckInfo) void = null,

    pub inline fn canSend(self: CongestionControl, now_ns: u64) bool {
        if (self.can_send) |f| return f(self.ctx, now_ns);
        return true;
    }

    pub inline fn onPacketSent(self: CongestionControl, pkt_len: u32, now_ns: u64) void {
        if (self.on_packet_sent) |f| f(self.ctx, pkt_len, now_ns);
    }

    pub inline fn onEcn(self: CongestionControl, now_ns: u64) void {
        if (self.on_ecn) |f| f(self.ctx, now_ns);
    }

    /// 若算法实现了 on_ack_info 则调用富信息路径，否则回退到基础 on_ack
    pub inline fn onAckInfo(self: CongestionControl, info: *const AckInfo) void {
        if (self.on_ack_info) |f| {
            f(self.ctx, info);
        } else {
            self.on_ack(self.ctx, info.rtt_ns, info.bytes_acked, info.now_ns);
        }
    }
};

/// 空操作（noop）上下文，用于默认拥塞控制实现的占位
var noop_ctx: u8 = 0;

/// 空初始化：不执行任何操作，用于默认拥塞控制
fn noopInit(ctx: *anyopaque) void {
    _ = ctx;
}

/// 空 ACK 处理：不执行任何操作，忽略确认通知
fn noopOnAck(ctx: *anyopaque, rtt_ns: u64, bytes_acked: u32, now_ns: u64) void {
    _ = ctx;
    _ = rtt_ns;
    _ = bytes_acked;
    _ = now_ns;
}

/// 空丢包处理：不执行任何操作，忽略丢包通知
fn noopOnLoss(ctx: *anyopaque) void {
    _ = ctx;
}

/// 空带原因丢包处理：不执行任何操作，忽略丢包原因
fn noopOnLossEx(ctx: *anyopaque, reason: LossReason) void {
    _ = ctx;
    _ = reason;
}

/// 空拥塞窗口查询：始终返回 65535（无限制）
/// 当未注入真正的拥塞控制算法时使用此实现
fn noopCwnd(ctx: *anyopaque) u32 {
    _ = ctx;
    return 65535;
}

/// 创建一个空的拥塞控制实现
///
/// 在未配置具体拥塞控制算法时使用，所有操作均为空操作。
/// 返回的实例使用内部静态上下文，无需额外分配内存。
pub fn noop() CongestionControl {
    return .{
        .ctx = &noop_ctx,
        .init = noopInit,
        .on_ack = noopOnAck,
        .on_loss = noopOnLoss,
        .on_loss_ex = noopOnLossEx,
        .cwnd = noopCwnd,
    };
}

/// 平台抽象层 (Platform Abstraction Layer)
/// 用于解耦协议引擎与特定操作系统或运行环境
pub const Platform = struct {
    /// 平台上下文指针，由使用者传入的具体状态对象
    ctx: *anyopaque,
    /// 获取随机字节 (用于哈希种子、序列号生成等)
    random: *const fn (ctx: *anyopaque, buf: []u8) void,
    /// 获取当前单调时间 (纳秒)，用于 RTT 计算、超时判定等
    get_time_ns: *const fn (ctx: *anyopaque) u64,
    /// 日志输出，支持按级别输出调试/警告/错误信息
    log: *const fn (ctx: *anyopaque, level: std.log.Level, msg: []const u8) void,
};

/// 默认随机数实现：使用 Linux getrandom 系统调用填充缓冲区
fn defaultRandom(ctx: *anyopaque, buf: []u8) void {
    _ = ctx;
    _ = std.os.linux.getrandom(buf.ptr, buf.len, 0);
}

/// 默认时间实现：使用 libc clock_gettime(MONOTONIC) 获取单调时间
/// 单调时间不受系统时间调整影响，适合用于超时计算
/// 使用 vDSO 加速（std.c.clock_gettime），避免 raw syscall 的 entry/exit 开销
fn defaultGetTimeNs(ctx: *anyopaque) u64 {
    _ = ctx;
    var ts: std.c.timespec = .{ .sec = 0, .nsec = 0 };
    const rc = std.c.clock_gettime(std.c.CLOCK.MONOTONIC, &ts);
    if (rc != 0) return 0;
    return @as(u64, @intCast(ts.sec)) * 1_000_000_000 + @as(u64, @intCast(ts.nsec));
}

/// 默认日志实现：直接输出到 stderr 以避免在测试运行期间被 Zig 测试器捕获为错误日志
fn defaultLog(ctx: *anyopaque, level: std.log.Level, msg: []const u8) void {
    _ = ctx;
    std.debug.print("[zlink:{s}] {s}\n", .{ @tagName(level), msg }); // allow-debug-print: default logger
}

/// 默认平台上下文占位
var default_platform_ctx: u8 = 0;

/// 创建默认平台实现
///
/// 使用 Zig 标准库能力实现平台抽象，适用于开发和测试环境。
/// 生产环境应通过 Platform 接口注入自定义实现（如对接现有日志系统、使用特定时间源等）。
pub fn defaultPlatform() Platform {
    return .{
        .ctx = &default_platform_ctx,
        .random = defaultRandom,
        .get_time_ns = defaultGetTimeNs,
        .log = defaultLog,
    };
}

const std = @import("std");
