//! BBR 链路核心状态估计器（Bandwidth & RTprop Estimator）。
//!
//! 包含：
//! - 10 轮 RTT 最大交付速率 (Max BtlBw) 窗口滤波器
//! - 10 秒物理最小延时 (Min RTprop) 滤波器
//! - RateSample 速率计算器

const std = @import("std");
const bbr_types = @import("bbr_types.zig");
const BbrConstants = bbr_types.BbrConstants;
const RateSample = bbr_types.RateSample;

/// 瓶颈带宽滤波器（10 轮 RTT 滑动窗口最大值滤波器）
pub const BtlBwFilter = struct {
    pub const Entry = struct {
        round: u64 = 0,
        bw: u64 = 0, // 字节/秒 (bytes/sec)
    };

    entries: [BbrConstants.BTLBW_FILTER_LEN]Entry = [_]Entry{.{}} ** BbrConstants.BTLBW_FILTER_LEN,
    count: usize = 0,

    /// 插入或更新指定轮次的带宽采样
    pub fn update(self: *BtlBwFilter, round: u64, bw: u64) void {
        if (bw == 0) return;

        // 如果当前已有该轮次的条目，更新该轮次的最大值
        for (0..self.count) |i| {
            if (self.entries[i].round == round) {
                if (bw > self.entries[i].bw) {
                    self.entries[i].bw = bw;
                }
                return;
            }
        }

        // 如果未满，追加
        if (self.count < BbrConstants.BTLBW_FILTER_LEN) {
            self.entries[self.count] = .{ .round = round, .bw = bw };
            self.count += 1;
            return;
        }

        // 找到轮次最小（最老）的索引进行替换
        var oldest_idx: usize = 0;
        var oldest_round: u64 = self.entries[0].round;
        for (1..self.count) |i| {
            if (self.entries[i].round < oldest_round) {
                oldest_round = self.entries[i].round;
                oldest_idx = i;
            }
        }
        self.entries[oldest_idx] = .{ .round = round, .bw = bw };
    }

    /// 获取窗口内的最大瓶颈带宽
    pub fn get(self: *const BtlBwFilter) u64 {
        var max_bw: u64 = 0;
        for (0..self.count) |i| {
            if (self.entries[i].bw > max_bw) {
                max_bw = self.entries[i].bw;
            }
        }
        return max_bw;
    }

    /// 重置滤波器
    pub fn reset(self: *BtlBwFilter) void {
        self.count = 0;
        self.entries = [_]Entry{.{}} ** BbrConstants.BTLBW_FILTER_LEN;
    }
};

/// 最小 RTT 滤波器 (10 秒滑动时间窗口物理最小延时跟踪，抗偶发微秒抖动)
pub const MinRttFilter = struct {
    pub const WindowSample = struct {
        rtt_ns: u64 = std.math.maxInt(u64),
        time_ns: u64 = 0,
    };

    /// 维护多阶滑动时间窗口采样（当前、次老、最老），实现平滑滚动
    samples: [3]WindowSample = [_]WindowSample{.{}} ** 3,
    min_rtt_ns: u64 = std.math.maxInt(u64),
    min_rtt_stamp_ns: u64 = 0,

    /// 用新的 RTT 采样更新 MinRTT
    /// now_ns: 当前单调时间
    pub fn update(self: *MinRttFilter, rtt_ns: u64, now_ns: u64) void {
        if (rtt_ns == 0) return;
        const bounded_rtt = @max(rtt_ns, BbrConstants.MIN_RTT_FLOOR_NS);

        // 1. 首次采样或遇到严格更小的物理 RTT：刷新当前全局最小值与 10s 计时基准
        if (self.min_rtt_stamp_ns == 0 or bounded_rtt < self.min_rtt_ns) {
            self.min_rtt_ns = bounded_rtt;
            self.min_rtt_stamp_ns = now_ns;
            self.samples[0] = .{ .rtt_ns = bounded_rtt, .time_ns = now_ns };
            self.samples[1] = .{ .rtt_ns = bounded_rtt, .time_ns = now_ns };
            self.samples[2] = .{ .rtt_ns = bounded_rtt, .time_ns = now_ns };
            return;
        }

        // 2. 维护多阶次小样本用于窗口过期时的平滑过渡（抗偶发微秒抖动）
        const window_ns = BbrConstants.PROBE_RTT_INTERVAL_NS;
        if (bounded_rtt <= self.samples[1].rtt_ns or now_ns >= self.samples[1].time_ns + (window_ns / 2)) {
            self.samples[1] = .{ .rtt_ns = bounded_rtt, .time_ns = now_ns };
            self.samples[2] = .{ .rtt_ns = bounded_rtt, .time_ns = now_ns };
        } else if (bounded_rtt <= self.samples[2].rtt_ns or now_ns >= self.samples[2].time_ns + (window_ns / 4)) {
            self.samples[2] = .{ .rtt_ns = bounded_rtt, .time_ns = now_ns };
        }
    }

    /// 判断 MinRTT 是否已过期（10 秒未更新出更小值，需进入 ProbeRTT）
    pub fn isExpired(self: *const MinRttFilter, now_ns: u64) bool {
        if (self.min_rtt_stamp_ns == 0) return false;
        return now_ns >= self.min_rtt_stamp_ns + BbrConstants.PROBE_RTT_INTERVAL_NS;
    }

    /// 获取当前物理链路最小延时，保底 MIN_RTT_FLOOR_NS
    /// 注意：此方法返回窗口内严格最小值，不做过期老化处理。
    /// 如需过期后的渐进老化值（用于 Pacing Rate 计算），请使用 getAged()
    pub fn get(self: *const MinRttFilter) u64 {
        if (self.min_rtt_ns == std.math.maxInt(u64)) {
            return BbrConstants.MIN_RTT_FLOOR_NS;
        }
        return self.min_rtt_ns;
    }

    /// 获取过期感知的 MinRTT（广域网调优：过期后渐进老化抗抖动）
    ///
    /// 当 MinRTT 在 10s 窗口内时，返回严格最小值（同 get()）。
    /// 当 MinRTT 过期后（超过 10s 未刷新更小值），不立即跳变到次小样本，
    /// 而是按每秒 5% 的速率从最小值向次小样本线性过渡，
    /// 避免 Pacing Rate 在 ProbeRTT 边界发生突跳。
    pub fn getAged(self: *const MinRttFilter, now_ns: u64) u64 {
        if (self.min_rtt_ns == std.math.maxInt(u64)) {
            return BbrConstants.MIN_RTT_FLOOR_NS;
        }

        const base_rtt = self.min_rtt_ns;

        // 未过期：返回严格最小值
        if (!self.isExpired(now_ns)) {
            return base_rtt;
        }

        // 过期后渐进老化：从 min_rtt 向次小样本平滑过渡
        const next_rtt = self.samples[1].rtt_ns;
        if (next_rtt == std.math.maxInt(u64) or next_rtt <= base_rtt) {
            return base_rtt;
        }

        // 计算过期时长（秒）
        const expired_ns = now_ns -| (self.min_rtt_stamp_ns + BbrConstants.PROBE_RTT_INTERVAL_NS);
        const expired_s: f64 = @as(f64, @floatFromInt(expired_ns)) / @as(f64, @floatFromInt(std.time.ns_per_s));

        // 线性插值： factor 从 0 线性增长到 1
        // factor = min(1.0, expired_s * MIN_RTT_AGING_RATE_PER_S)
        const factor = @min(1.0, expired_s * BbrConstants.MIN_RTT_AGING_RATE_PER_S);

        const base_f: f64 = @floatFromInt(base_rtt);
        const next_f: f64 = @floatFromInt(next_rtt);
        const aged_f = base_f + (next_f - base_f) * factor;

        const aged: u64 = @intFromFloat(@max(aged_f, @as(f64, @floatFromInt(BbrConstants.MIN_RTT_FLOOR_NS))));
        return aged;
    }

    /// 强制刷新采样时间戳（通常在完成 ProbeRTT 退出后调用）
    pub fn touch(self: *MinRttFilter, now_ns: u64) void {
        self.min_rtt_stamp_ns = now_ns;
        for (&self.samples) |*s| {
            s.time_ns = now_ns;
        }
    }

    /// 重置滤波器
    pub fn reset(self: *MinRttFilter) void {
        self.min_rtt_ns = std.math.maxInt(u64);
        self.min_rtt_stamp_ns = 0;
        self.samples = [_]WindowSample{.{}} ** 3;
    }
};

/// 交付速率采样计算器
pub const RateEstimator = struct {
    /// 计算一次 ACK 采样的瞬时交付速率
    pub fn computeSample(rtt_ns: u64, bytes_acked: u32) RateSample {
        var sample = RateSample{
            .bytes_acked = bytes_acked,
            .rtt_ns = rtt_ns,
            .delivery_rate_bps = 0,
            .is_loss = false,
            .is_app_limited = false,
        };

        if (rtt_ns > 0 and bytes_acked > 0) {
            // delivery_rate = (bytes_acked * 1e9) / rtt_ns
            const num: u128 = @as(u128, bytes_acked) * @as(u128, std.time.ns_per_s);
            sample.delivery_rate_bps = @as(u64, @intCast(num / @as(u128, rtt_ns)));
        }

        return sample;
    }
};
