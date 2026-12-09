//! BBR (Bottleneck Bandwidth and Round-trip propagation time) 基础类型与常量定义。
//!
//! 依据 RFC draft-cardwell-iccrg-bbr-congestion-control-02 设计

const std = @import("std");

/// BBR 四阶段状态机
pub const BbrMode = enum(u8) {
    /// 启动阶段：指数级探测可用带宽，直到填满瓶颈链路管道
    startup,
    /// 排空阶段：降低发送速率，排空在 Startup 阶段在瓶颈路由器缓冲区积压的数据
    drain,
    /// 带宽探测阶段：周期性巡航，8 阶段轮换调整 Pacing Gain
    probe_bw,
    /// RTT 探测阶段：每 10s 降低 inflight 至 4 MSS 持续 200ms，以测量真实物理时延
    probe_rtt,
};

/// BBR 算法增益与控制常量
pub const BbrConstants = struct {
    /// 高增益系数 (2 / ln(2) ≈ 2.885)
    pub const HIGH_GAIN: f32 = 2.885390081777927;
    /// 排空增益系数 (1 / HIGH_GAIN ≈ 0.347)
    pub const DRAIN_GAIN: f32 = 0.34657359027997264;
    /// ProbeBW 阶段的 8 个周期的 Pacing Gain 标准轮换数组 (RFC 标准)
    pub const PROBE_BW_PACING_GAINS: [8]f32 = .{ 1.25, 0.75, 1.0, 1.0, 1.0, 1.0, 1.0, 1.0 };
    /// ProbeBW 阶段的 8 个周期的 Pacing Gain 平滑轮换数组 (方案 07C: 高并发小包抗抖动调优)
    pub const PROBE_BW_SMOOTH_GAINS: [8]f32 = .{ 1.15, 0.85, 1.0, 1.0, 1.0, 1.0, 1.0, 1.0 };
    /// ProbeBW 阶段的 CWND 增益 (通常为 2.0，允许预留一定缓冲区)
    pub const CWND_GAIN: f32 = 2.0;

    /// 最小 CWND 段数 (RFC 规定最小 4 个 MSS)
    pub const MIN_CWND_SEGMENTS: u32 = 4;
    /// 默认初始 CWND 段数 (RFC 6928: 10 个 MSS)
    pub const DEFAULT_INITIAL_CWND_SEGMENTS: u32 = 10;

    /// ProbeRTT 触发周期：10 秒未刷新 min_rtt 则进入 ProbeRTT
    pub const PROBE_RTT_INTERVAL_NS: u64 = 10 * std.time.ns_per_s;
    /// ProbeRTT 持续时间：200 毫秒
    pub const PROBE_RTT_DURATION_NS: u64 = 200 * std.time.ns_per_ms;

    /// Startup 阶段退出门限：连续 3 轮最大带宽增长低于 25% (1.25)
    pub const STARTUP_GROWTH_TARGET: f32 = 1.25;
    /// Startup 阶段连续未达到增长目标的轮数阈值
    pub const STARTUP_ROUNDS_THRESHOLD: u8 = 3;

    /// 物理链路最小保护延时 (防止除以 0，默认 50 微秒)
    pub const MIN_RTT_FLOOR_NS: u64 = 50 * std.time.ns_per_us;
    /// 带宽滤波器窗口轮数 (10 个 RTT 周期)
    pub const BTLBW_FILTER_LEN: usize = 10;
    /// ProbeBW 相位最小驻留时间 (抗抖动：至少 1 毫秒)
    pub const PROBE_BW_MIN_PHASE_DURATION_NS: u64 = 1 * std.time.ns_per_ms;

    /// 高 BDP 场景 RTT 阈值：超过此值时 Pacing Rate 引入 0.9 抗过冲系数
    /// 100ms 适用于跨机房广域网场景 (RTT > 100ms 典型为跨地域链路)
    pub const HIGH_BDP_RTT_THRESHOLD_NS: u64 = 100 * std.time.ns_per_ms;
    /// 高 BDP 场景 Pacing Rate 抗过冲系数 (BtlBw * gain * 0.9)
    pub const HIGH_BDP_PACING_DERATE: f32 = 0.9;
    /// MinRTT 过期后的渐进老化因子：每秒衰减 5%（10s 窗口内线性过渡到次小样本）
    pub const MIN_RTT_AGING_RATE_PER_S: f64 = 0.05;
};

/// 速率与交付采样结构
pub const RateSample = struct {
    /// 本次采样确认的字节数
    bytes_acked: u32 = 0,
    /// 交付耗时 (纳秒)
    rtt_ns: u64 = 0,
    /// 交付速率 (字节/秒，即 bytes/sec)
    delivery_rate_bps: u64 = 0,
    /// 本次采样期间是否发生了丢包
    is_loss: bool = false,
    /// 是否处于应用受限（发送缓冲区空导致未能打满带宽）
    is_app_limited: bool = false,
};
