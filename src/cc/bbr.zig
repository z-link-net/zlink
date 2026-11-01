//! BBR (Bottleneck Bandwidth and Round-trip propagation time) 拥塞控制算法实现
//!
//! 实现 RFC draft-cardwell-iccrg-bbr-congestion-control-02
//! 基于 BDP = BtlBw * RTprop 模型解耦丢包与拥塞判断，
//! 实现高吞吐、低排队时延的拥塞控制及微秒级 Packet Pacing。

const std = @import("std");
const traits = @import("../core/traits.zig");
const bbr_types = @import("bbr_types.zig");
const estimator = @import("estimator.zig");
const pacer_mod = @import("pacer.zig");

pub const BbrMode = bbr_types.BbrMode;
pub const BbrConstants = bbr_types.BbrConstants;
pub const RateSample = bbr_types.RateSample;
pub const BtlBwFilter = estimator.BtlBwFilter;
pub const MinRttFilter = estimator.MinRttFilter;
pub const RateEstimator = estimator.RateEstimator;
pub const Pacer = pacer_mod.Pacer;

pub const Bbr = struct {
    /// 每个 TCP 段的最大载荷大小 (bytes)
    mss: u32,
    /// 当前 BBR 运行状态
    mode: BbrMode = .startup,

    /// 当前 Pacing 增益
    pacing_gain: f32 = BbrConstants.HIGH_GAIN,
    /// 当前 CWND 增益
    cwnd_gain: f32 = BbrConstants.HIGH_GAIN,

    /// 瓶颈带宽滤波器 (10 轮最大值)
    btlbw_filter: BtlBwFilter = .{},
    /// 最小 RTT 滤波器 (10 秒最小值)
    min_rtt_filter: MinRttFilter = .{},
    /// 发包节奏器 (Token Bucket Pacer)
    pacer: Pacer,

    /// 内部拥塞窗口计算值 (bytes)
    cwnd_val: u32,
    /// 内部发包速率计算值 (bytes/sec)
    pacing_rate_bps: u64,

    /// 当前已确认的 RTT 轮次编号
    round_count: u64 = 0,
    /// 当前轮次结束的 ACK 触发计数
    round_ack_count: u32 = 0,

    /// ProbeBW 阶段的相位索引 (0..7)
    probe_bw_phase: usize = 0,
    /// 上次切换 ProbeBW 相位的时间 (ns)
    probe_bw_phase_stamp_ns: u64 = 0,

    /// ProbeRTT 阶段进入时间戳 (ns)
    probe_rtt_stamp_ns: u64 = 0,
    /// ProbeRTT 前保存的 cwnd，退出时恢复
    prior_cwnd: u32 = 0,

    /// Startup 阶段上一轮的最大带宽
    startup_last_bw: u64 = 0,
    /// Startup 阶段连续带宽增长不及预期的轮数
    startup_slow_grow_rounds: u8 = 0,
    /// 是否已填满瓶颈管道
    filled_pipe: bool = false,

    /// 模拟或外部注入的当前单调时间 (ns)
    now_ns: u64 = 0,

    /// 上次处理 ECN CE 拥塞信号的时间戳 (ns)
    last_ecn_stamp_ns: u64 = 0,
    /// 是否启用平滑 Pacing Gain 轮换模式 (方案 07C: 第一相位 1.15，第二相位 0.85，抗过冲抗抖动)
    smooth_pacing: bool = true,

    /// 初始拥塞窗口段数，由 `cfg.tcp.init_cwnd_segments` 注入（`init`/`initWithCwnd` 写入，`ccInit` 重置时复用）
    init_cwnd_segments: u32 = BbrConstants.DEFAULT_INITIAL_CWND_SEGMENTS,

    /// 初始化 BBR 实例（初始 cwnd 用算法内置默认段数）
    pub fn init(mss: u32, now_ns: u64) Bbr {
        return initWithCwnd(mss, BbrConstants.DEFAULT_INITIAL_CWND_SEGMENTS, now_ns);
    }

    /// 初始化 BBR 实例并指定初始 cwnd 段数；传 0 时回退到默认段数
    pub fn initWithCwnd(mss: u32, cwnd_segments: u32, now_ns: u64) Bbr {
        const segments = if (cwnd_segments == 0) BbrConstants.DEFAULT_INITIAL_CWND_SEGMENTS else cwnd_segments;
        const initial_cwnd = mss * segments;
        const initial_rate = @as(u64, initial_cwnd) * 1000; // 假定初始 1ms  交付一窗口
        const b = Bbr{
            .mss = mss,
            .init_cwnd_segments = segments,
            .mode = .startup,
            .pacing_gain = BbrConstants.HIGH_GAIN,
            .cwnd_gain = BbrConstants.HIGH_GAIN,
            .cwnd_val = initial_cwnd,
            .pacing_rate_bps = initial_rate,
            .pacer = Pacer.init(initial_rate, mss * 2, now_ns),
            .now_ns = now_ns,
            .last_ecn_stamp_ns = 0,
            .smooth_pacing = true,
        };
        return b;
    }

    /// 获取 CongestionControl trait 接口用于注入协议引擎
    pub fn interface(self: *Bbr) traits.CongestionControl {
        return .{
            .ctx = self,
            .algo = .bbr,
            .init = ccInit,
            .on_ack = ccOnAck,
            .on_loss = ccOnLoss,
            .on_loss_ex = ccOnLossEx,
            .cwnd = ccCwnd,
            .can_send = ccCanSend,
            .on_packet_sent = ccOnPacketSent,
            .on_ecn = ccOnEcn,
        };
    }

    /// 检查 Pacer 发包节奏器是否允许发送
    fn ccCanSend(ctx: *anyopaque, now_ns: u64) bool {
        const self: *Bbr = @ptrCast(@alignCast(ctx));
        const t = if (now_ns > 0) now_ns else self.now_ns;
        return self.pacer.canSend(t);
    }

    /// 发送完成通知 Pacer 扣除令牌桶额度
    fn ccOnPacketSent(ctx: *anyopaque, pkt_len: u32, now_ns: u64) void {
        const self: *Bbr = @ptrCast(@alignCast(ctx));
        const t = if (now_ns > 0) now_ns else self.now_ns;
        self.pacer.onPacketSent(pkt_len, t);
    }

    /// 收到 ECN 显式拥塞通知信号 (ECE 标志或 IP CE 标记)
    fn ccOnEcn(ctx: *anyopaque, now_ns: u64) void {
        const self: *Bbr = @ptrCast(@alignCast(ctx));
        self.onEcnCongestionMark(now_ns);
    }

    /// 重新初始化拥塞控制状态
    fn ccInit(ctx: *anyopaque) void {
        const self: *Bbr = @ptrCast(@alignCast(ctx));
        self.mode = .startup;
        self.pacing_gain = BbrConstants.HIGH_GAIN;
        self.cwnd_gain = BbrConstants.HIGH_GAIN;
        self.cwnd_val = self.mss * self.init_cwnd_segments;
        self.round_count = 0;
        self.round_ack_count = 0;
        self.probe_bw_phase = 0;
        self.probe_bw_phase_stamp_ns = 0;
        self.probe_rtt_stamp_ns = 0;
        self.startup_last_bw = 0;
        self.startup_slow_grow_rounds = 0;
        self.filled_pipe = false;
        self.btlbw_filter.reset();
        self.min_rtt_filter.reset();
        self.pacer.reset(self.now_ns);
    }

    /// 收到 ACK 时推进 BBR 状态机
    fn ccOnAck(ctx: *anyopaque, rtt_ns: u64, bytes_acked: u32, now_ns: u64) void {
        const self: *Bbr = @ptrCast(@alignCast(ctx));
        if (bytes_acked == 0 and rtt_ns == 0) return;

        // 优先使用平台真实单调时间戳；若外部未提供（如旧接口或离线单测），回退到累加推算
        if (now_ns > 0) {
            self.now_ns = now_ns;
        } else if (rtt_ns > 0) {
            self.now_ns +|= rtt_ns;
        }

        // 更新时间估算
        if (rtt_ns > 0) {
            self.min_rtt_filter.update(rtt_ns, self.now_ns);

            // 采样传输速率
            const sample = RateEstimator.computeSample(rtt_ns, bytes_acked);
            if (sample.delivery_rate_bps > 0) {
                self.btlbw_filter.update(self.round_count, sample.delivery_rate_bps);
            }
        }

        // 简易 RTT 轮次推算：当确认字节数累计达到当前 CWND 时，完成一轮 RTT
        self.round_ack_count +|= bytes_acked;
        var round_ended = false;
        if (self.round_ack_count >= self.cwnd_val) {
            self.round_count +|= 1;
            self.round_ack_count = 0;
            round_ended = true;
        }

        // 状态机流转
        self.updateState(round_ended);

        // 刷新 Target CWND 与 Pacing Rate
        self.updateTargetRates();
    }

    /// 丢包通知
    fn ccOnLoss(ctx: *anyopaque) void {
        ccOnLossEx(ctx, .dup_ack);
    }

    /// 详细丢包通知
    fn ccOnLossEx(ctx: *anyopaque, reason: traits.LossReason) void {
        const self: *Bbr = @ptrCast(@alignCast(ctx));
        switch (reason) {
            .dup_ack => {
                // BBR 不像 Reno 那样盲目折半 cwnd，
                // 但在 Startup 阶段若发生丢包，说明瓶颈队列已有溢出迹象，
                // 标记 filled_pipe 并提前转入 Drain 阶段，避免持续 2.88x 激进发包加剧丢包
                if (self.mode == .startup) {
                    self.filled_pipe = true;
                    self.enterDrain();
                }
                self.updateTargetRates();
            },
            .timeout => {
                // RTO 超时说明网络发生严重阻断或黑洞，收敛为保底窗口
                self.cwnd_val = @max(self.mss * BbrConstants.MIN_CWND_SEGMENTS, self.mss);
                self.pacer.setMaxBurst(self.mss);
                if (self.mode == .startup) {
                    self.filled_pipe = true;
                    self.enterDrain();
                }
            },
        }
    }

    /// 查询当前拥塞窗口
    fn ccCwnd(ctx: *anyopaque) u32 {
        const self: *const Bbr = @ptrCast(@alignCast(ctx));
        return self.cwnd_val;
    }

    /// BBR 状态机转换核心
    fn updateState(self: *Bbr, round_ended: bool) void {
        // 1. 检查是否触发 ProbeRTT
        if (self.mode != .probe_rtt and self.min_rtt_filter.isExpired(self.now_ns)) {
            self.enterProbeRtt();
            return;
        }

        switch (self.mode) {
            .startup => {
                if (round_ended) {
                    self.checkStartupFullPipe();
                }
            },
            .drain => {
                // 排空阶段：当飞行数据被排空到 BDP 以下时退出 Drain 进入 ProbeBW
                // 此处判断：经历至少 1 轮 Drain 即可进入 ProbeBW
                if (round_ended) {
                    self.enterProbeBw();
                }
            },
            .probe_bw => {
                // ProbeBW 阶段巡航：每个 RTT 轮次轮转一个 Pacing Gain 相位
                // 引入最小驻留窗口与抗抖动机制（min_rtt 与 PROBE_BW_MIN_PHASE_DURATION_NS 的较大值）
                const min_rtt = self.min_rtt_filter.get();
                const min_dwell = @max(min_rtt, BbrConstants.PROBE_BW_MIN_PHASE_DURATION_NS);
                if (round_ended and (self.now_ns >= self.probe_bw_phase_stamp_ns + min_dwell)) {
                    const gains = if (self.smooth_pacing) &BbrConstants.PROBE_BW_SMOOTH_GAINS else &BbrConstants.PROBE_BW_PACING_GAINS;
                    self.probe_bw_phase = (self.probe_bw_phase + 1) % gains.len;
                    self.probe_bw_phase_stamp_ns = self.now_ns;
                    self.pacing_gain = gains[self.probe_bw_phase];
                    self.cwnd_gain = BbrConstants.CWND_GAIN;
                }
            },
            .probe_rtt => {
                // 持续满 200ms 后退出 ProbeRTT
                if (self.now_ns >= self.probe_rtt_stamp_ns + BbrConstants.PROBE_RTT_DURATION_NS) {
                    self.min_rtt_filter.touch(self.now_ns);
                    if (self.filled_pipe) {
                        self.enterProbeBw();
                    } else {
                        self.enterStartup();
                    }
                }
            },
        }
    }

    /// 进入 Startup 阶段
    fn enterStartup(self: *Bbr) void {
        self.mode = .startup;
        self.pacing_gain = BbrConstants.HIGH_GAIN;
        self.cwnd_gain = BbrConstants.HIGH_GAIN;
    }

    /// 进入 Drain 阶段
    fn enterDrain(self: *Bbr) void {
        self.mode = .drain;
        self.pacing_gain = BbrConstants.DRAIN_GAIN;
        self.cwnd_gain = BbrConstants.HIGH_GAIN;
    }

    /// 进入 ProbeBW 阶段
    pub fn enterProbeBw(self: *Bbr) void {
        self.mode = .probe_bw;
        self.probe_bw_phase = 0;
        self.probe_bw_phase_stamp_ns = self.now_ns;
        const gains = if (self.smooth_pacing) &BbrConstants.PROBE_BW_SMOOTH_GAINS else &BbrConstants.PROBE_BW_PACING_GAINS;
        self.pacing_gain = gains[0];
        self.cwnd_gain = BbrConstants.CWND_GAIN;
    }

    /// 进入 ProbeRTT 阶段
    fn enterProbeRtt(self: *Bbr) void {
        self.mode = .probe_rtt;
        self.pacing_gain = 1.0;
        self.cwnd_gain = 1.0;
        self.prior_cwnd = self.cwnd_val;
        self.probe_rtt_stamp_ns = self.now_ns;
        // 将 cwnd 压降至最小段数 (4 MSS)
        self.cwnd_val = self.mss * BbrConstants.MIN_CWND_SEGMENTS;
    }

    /// 检查 Startup 阶段是否已经打满带宽管道
    fn checkStartupFullPipe(self: *Bbr) void {
        if (self.filled_pipe) return;

        const cur_max_bw = self.btlbw_filter.get();
        if (cur_max_bw == 0) return;

        // 判断当前带宽相比上一轮是否增长了至少 25% (1.25)
        const target = @as(u64, @intFromFloat(@as(f32, @floatFromInt(self.startup_last_bw)) * BbrConstants.STARTUP_GROWTH_TARGET));
        if (cur_max_bw >= target) {
            self.startup_last_bw = cur_max_bw;
            self.startup_slow_grow_rounds = 0;
            return;
        }

        self.startup_slow_grow_rounds += 1;
        if (self.startup_slow_grow_rounds >= BbrConstants.STARTUP_ROUNDS_THRESHOLD) {
            // 连续 3 轮带宽增长不及预期，管道已满
            self.filled_pipe = true;
            self.enterDrain();
        }
    }

    /// 重新计算 Target CWND 与 Pacing Rate
    pub fn updateTargetRates(self: *Bbr) void {
        const btlbw = self.btlbw_filter.get();
        // 广域网调优：使用 getAged 获取过期感知的 MinRTT，避免 ProbeRTT 边界突跳
        const min_rtt = self.min_rtt_filter.getAged(self.now_ns);

        if (btlbw == 0 or min_rtt == 0) {
            // 初始阶段无样本时保持保底设置
            return;
        }

        // 计算 BDP (字节) = (btlbw * min_rtt) / 1e9
        const bdp_128: u128 = (@as(u128, btlbw) * @as(u128, min_rtt)) / @as(u128, std.time.ns_per_s);
        const bdp: u64 = @as(u64, @intCast(@min(bdp_128, @as(u128, std.math.maxInt(u32)))));

        // Target CWND = BDP * cwnd_gain
        if (self.mode != .probe_rtt) {
            const float_bdp: f32 = @floatFromInt(bdp);
            var target_cwnd = @as(u32, @intFromFloat(float_bdp * self.cwnd_gain));
            const min_cwnd = self.mss * BbrConstants.MIN_CWND_SEGMENTS;
            if (target_cwnd < min_cwnd) target_cwnd = min_cwnd;
            self.cwnd_val = target_cwnd;
        }

        // Target Pacing Rate = BtlBw * pacing_gain
        // 广域网调优：高 BDP 场景 (RTT > 100ms) 引入 0.9 抗过冲系数
        // 避免跨机房链路中 BtlBw 估计偏高导致的排队堆积
        const float_bw: f32 = @floatFromInt(btlbw);
        var effective_gain = self.pacing_gain;
        if (min_rtt >= BbrConstants.HIGH_BDP_RTT_THRESHOLD_NS) {
            effective_gain *= BbrConstants.HIGH_BDP_PACING_DERATE;
        }
        const target_pacing_rate = @as(u64, @intFromFloat(float_bw * effective_gain));
        self.pacing_rate_bps = @max(target_pacing_rate, 1000); // 至少 1KB/s 保底
        self.pacer.setRate(self.pacing_rate_bps);
    }

    /// 处理 ECN 显式拥塞通知标记 (RFC 3168 / RFC draft-cardwell-iccrg-bbr-congestion-control-02)
    pub fn onEcnCongestionMark(self: *Bbr, now_ns: u64) void {
        const t = if (now_ns > 0) now_ns else self.now_ns;
        // 去抖机制：在半个最小 RTT 或 10ms 窗口内仅响应一次，防止连续 ACK 带来级联过度衰减
        const min_rtt = self.min_rtt_filter.get();
        const debounce_ns = @max(10 * std.time.ns_per_ms, min_rtt / 2);
        if (self.last_ecn_stamp_ns != 0 and t < self.last_ecn_stamp_ns + debounce_ns) {
            return;
        }
        self.last_ecn_stamp_ns = t;

        // 在 ProbeBW 状态下动态平滑下调 pacing_gain 15%（安全边界下限 0.75，禁止越界放大）
        const cut_factor: f32 = 0.85;
        if (self.mode == .probe_bw) {
            self.pacing_gain = @max(0.75, self.pacing_gain * cut_factor);
        }

        // 适度下调 inflight 拥塞窗口 (15%)，保底为 2 个 MSS
        const min_cwnd = self.mss * 2;
        const reduced_cwnd = @as(u32, @intFromFloat(@as(f32, @floatFromInt(self.cwnd_val)) * cut_factor));
        self.cwnd_val = @max(min_cwnd, reduced_cwnd);

        // 重新同步到 Pacer
        const btlbw = self.btlbw_filter.get();
        if (btlbw > 0) {
            const float_bw: f32 = @floatFromInt(btlbw);
            const target_rate = @as(u64, @intFromFloat(float_bw * self.pacing_gain));
            self.pacing_rate_bps = @max(target_rate, 1000);
            self.pacer.setRate(self.pacing_rate_bps);
        }
    }
};
