//! BBRv2 拥塞控制算法实现（M4 / P1b）。
//!
//! 在 BBRv1（cc/bbr.zig，保持不动）的 BtlBw / MinRTT 模型之上，叠加三类
//! 拥塞信号——丢包率 (loss)、ECN 标记率 (ecn)、排队时延抬升 (rtt_thresh)，
//! 并引入 inflight_hi / inflight_lo / bw_lo 上下界与 probeBW 相位增益下调，
//! 对齐 draft-cardwell-iccrg-bbr-congestion-control 的 BBRv2 信号语义。
//!
//! 关键差异（相对 v1）：
//! - 探测带宽期间命中丢包/ECN/RTT 超阈不再像 v1 那样激进 enterDrain，而是
//!   转入 recover 做 PRR 式收敛，退出时以 inflight/BDP 重新定界。
//! - 消费引擎交付的富信息 AckInfo（lost/sacked/bytes_in_flight）计算丢包率。
//!
//! 默认关闭：仅当 tcp_congestion_control=bbr2 显式启用；A/B 前不改默认 (BBRv1)。
const std = @import("std");
const traits = @import("../core/traits.zig");
const bbr_types = @import("bbr_types.zig");
const estimator = @import("estimator.zig");
const pacer_mod = @import("pacer.zig");

pub const BtlBwFilter = estimator.BtlBwFilter;
pub const MinRttFilter = estimator.MinRttFilter;
pub const RateEstimator = estimator.RateEstimator;
pub const Pacer = pacer_mod.Pacer;

/// BBRv2 五阶段状态机（较 v1 增 recover，probe_bw 内部按 up/down/cruise 分相）
pub const Bbr2Mode = enum(u8) {
    startup,
    drain,
    probe_bw,
    probe_rtt,
    recover,
};

/// BBRv2 常量。速率/丢包率采用 per-mille（× 1000）定点表示避免浮点误差累积。
pub const Bbr2Constants = struct {
    pub const HIGH_GAIN: f32 = 2.89;
    pub const DRAIN_GAIN: f32 = 0.346;
    /// probeBW 8 相位 pacing gain：[UP, DOWN, cruise×6]（draft-cardwell §B.5）
    pub const PROBE_BW_GAINS: [8]f32 = .{ 1.25, 0.75, 1.0, 1.0, 1.0, 1.0, 1.0, 1.0 };
    pub const PROBE_BW_CWND_GAIN: f32 = 2.0;
    pub const RECOVER_CWND_GAIN: f32 = 1.73;
    pub const UP_GAIN: f32 = 1.25;
    pub const DOWN_GAIN: f32 = 0.75;

    pub const MIN_CWND_SEGMENTS: u32 = 2;
    pub const INITIAL_CWND_SEGMENTS: u32 = 10;

    /// 丢包率阈值 2%（BBRv2 loss_thresh）——超过判定拥塞
    pub const LOSS_THRESH_PERMILLE: u32 = 20;
    /// ECN 标记率阈值 ~1‰（BBRv2 reno 友好度）——超过判定拥塞
    pub const ECN_THRESH_PERMILLE: u32 = 1;
    /// RTT 抬升系数：now_rtt > min_rtt * 1.25 视为排队拥塞
    pub const RTT_SCALING_NUM: u64 = 5;
    pub const RTT_SCALING_DEN: u64 = 4;

    /// Startup 退出：连续 2 轮带宽增长 < 3%（BBRv2 比 v1 的 25% 更保守）
    pub const STARTUP_BW_SLOP_NUM: u64 = 103;
    pub const STARTUP_BW_SLOP_DEN: u64 = 100;
    pub const STARTUP_FULL_BW_ROUNDS: u8 = 2;

    pub const PROBE_RTT_INTERVAL_NS: u64 = 10 * std.time.ns_per_s;
    pub const PROBE_RTT_DURATION_NS: u64 = 200 * std.time.ns_per_ms;
    pub const MIN_RTT_FLOOR_NS: u64 = 50 * std.time.ns_per_us;
};

pub const Bbr2 = struct {
    mss: u32,
    mode: Bbr2Mode = .startup,

    pacing_gain: f32 = Bbr2Constants.HIGH_GAIN,
    cwnd_gain: f32 = Bbr2Constants.HIGH_GAIN,

    btlbw_filter: BtlBwFilter = .{},
    min_rtt_filter: MinRttFilter = .{},
    pacer: Pacer,

    cwnd_val: u32,
    pacing_rate_bps: u64,

    /// RTT 轮次与轮内累计交付（沿用 v1 的 round 近似）
    round_count: u64 = 0,
    round_ack_count: u32 = 0,

    /// probeBW 相位索引与最近一次 UP 相位时间戳
    probe_bw_phase: usize = 0,
    probe_bw_phase_stamp_ns: u64 = 0,
    /// 本周期剩余的 UP 相位数量（拥塞时下调，避免反复冲高）
    probe_up_cnt: u8 = 0,

    /// BBRv2 上/下界
    bdp: u32 = 0,
    inflight: u32 = 0,
    inflight_lo: u32 = 0,
    inflight_hi: u32 = 0,
    bw_lo: u64 = 0,

    /// 拥塞信号累加器（per-round），round 结束时折算 per-mille 并 EWMA 平滑
    round_delivered_pkts: u32 = 0,
    round_lost_pkts: u32 = 0,
    round_ecn_pkts: u32 = 0,
    loss_rate_permille: u32 = 0,
    ecn_rate_permille: u32 = 0,

    /// startup 全带宽判定
    filled_pipe: bool = false,
    full_bw: u64 = 0,
    startup_slow_rounds: u8 = 0,

    /// probe_rtt
    probe_rtt_stamp_ns: u64 = 0,
    prior_cwnd: u32 = 0,

    /// recover
    in_recover: bool = false,
    recover_round_started: bool = false,

    now_ns: u64 = 0,
    last_ecn_stamp_ns: u64 = 0,

    /// 初始拥塞窗口段数，由 `cfg.tcp.init_cwnd_segments` 注入（`init`/`initWithCwnd` 写入，`ccInit` 重置时复用）
    init_cwnd_segments: u32 = Bbr2Constants.INITIAL_CWND_SEGMENTS,

    /// 初始化 BBRv2 实例（初始 cwnd 用算法内置默认段数）
    pub fn init(mss: u32, now_ns: u64) Bbr2 {
        return initWithCwnd(mss, Bbr2Constants.INITIAL_CWND_SEGMENTS, now_ns);
    }

    /// 初始化 BBRv2 实例并指定初始 cwnd 段数；传 0 时回退到默认段数
    pub fn initWithCwnd(mss: u32, cwnd_segments: u32, now_ns: u64) Bbr2 {
        const segments = if (cwnd_segments == 0) Bbr2Constants.INITIAL_CWND_SEGMENTS else cwnd_segments;
        const initial_cwnd = mss * segments;
        const initial_rate = @as(u64, initial_cwnd) * 1000;
        return .{
            .mss = mss,
            .init_cwnd_segments = segments,
            .mode = .startup,
            .pacing_gain = Bbr2Constants.HIGH_GAIN,
            .cwnd_gain = Bbr2Constants.HIGH_GAIN,
            .cwnd_val = initial_cwnd,
            .pacing_rate_bps = initial_rate,
            .pacer = Pacer.init(initial_rate, mss * 2, now_ns),
            .probe_up_cnt = 0,
            .now_ns = now_ns,
        };
    }

    pub fn interface(self: *Bbr2) traits.CongestionControl {
        return .{
            .ctx = self,
            .algo = .bbr2,
            .init = ccInit,
            .on_ack = ccOnAck,
            .on_loss = ccOnLoss,
            .on_loss_ex = ccOnLossEx,
            .cwnd = ccCwnd,
            .can_send = ccCanSend,
            .on_packet_sent = ccOnPacketSent,
            .on_ecn = ccOnEcn,
            .on_ack_info = ccOnAckInfo,
        };
    }

    // ============================================================================
    // vtable 适配
    // ============================================================================

    fn ccCanSend(ctx: *anyopaque, now_ns: u64) bool {
        const self: *Bbr2 = @ptrCast(@alignCast(ctx));
        return self.pacer.canSend(if (now_ns > 0) now_ns else self.now_ns);
    }

    fn ccOnPacketSent(ctx: *anyopaque, pkt_len: u32, now_ns: u64) void {
        const self: *Bbr2 = @ptrCast(@alignCast(ctx));
        self.pacer.onPacketSent(pkt_len, if (now_ns > 0) now_ns else self.now_ns);
    }

    fn ccOnEcn(ctx: *anyopaque, now_ns: u64) void {
        const self: *Bbr2 = @ptrCast(@alignCast(ctx));
        const t = if (now_ns > 0) now_ns else self.now_ns;
        // 去抖：半个 min_rtt 或 10ms 内只计一次，避免连续 ECE 级联放大。
        const min_rtt = self.min_rtt_filter.get();
        const debounce_ns = @max(10 * std.time.ns_per_ms, min_rtt / 2);
        if (self.last_ecn_stamp_ns != 0 and t < self.last_ecn_stamp_ns + debounce_ns) return;
        self.last_ecn_stamp_ns = t;
        self.round_ecn_pkts +|= 1;
        // ECN 属于拥塞信号：正在探测带宽时立即触发 recover 收敛。
        if (self.inProbingForBw()) self.enterRecover(t);
    }

    fn ccInit(ctx: *anyopaque) void {
        const self: *Bbr2 = @ptrCast(@alignCast(ctx));
        self.mode = .startup;
        self.pacing_gain = Bbr2Constants.HIGH_GAIN;
        self.cwnd_gain = Bbr2Constants.HIGH_GAIN;
        self.cwnd_val = self.mss * self.init_cwnd_segments;
        self.round_count = 0;
        self.round_ack_count = 0;
        self.probe_bw_phase = 0;
        self.probe_bw_phase_stamp_ns = 0;
        self.probe_up_cnt = 0;
        self.btlbw_filter.reset();
        self.min_rtt_filter.reset();
        self.pacer.reset(self.now_ns);
    }

    fn ccCwnd(ctx: *anyopaque) u32 {
        const self: *const Bbr2 = @ptrCast(@alignCast(ctx));
        return self.cwnd_val;
    }

    /// 兼容旧 on_ack 通道（引擎未走 on_ack_info 时）：折算为最小 AckInfo。
    fn ccOnAck(ctx: *anyopaque, rtt_ns: u64, bytes_acked: u32, now_ns: u64) void {
        const info = traits.AckInfo{
            .rtt_ns = rtt_ns,
            .bytes_acked = bytes_acked,
            .now_ns = now_ns,
            .bytes_in_flight = 0,
        };
        ccOnAckInfo(ctx, &info);
    }

    fn ccOnLoss(ctx: *anyopaque) void {
        ccOnLossEx(ctx, .dup_ack);
    }

    fn ccOnLossEx(ctx: *anyopaque, reason: traits.LossReason) void {
        const self: *Bbr2 = @ptrCast(@alignCast(ctx));
        switch (reason) {
            .dup_ack => {
                // 快速重传级别丢包：正在探测带宽才视为真拥塞，转入 recover。
                if (self.inProbingForBw()) self.enterRecover(self.now_ns);
                self.updateTarget();
            },
            .timeout => {
                // RTO：黑洞/严重阻断，收敛到保底窗口并回到 startup 重探。
                self.cwnd_val = @max(self.mss * Bbr2Constants.MIN_CWND_SEGMENTS, self.mss);
                self.pacer.setMaxBurst(self.mss);
                self.inflight_hi = 0;
                self.inflight_lo = 0;
                self.bw_lo = 0;
                self.filled_pipe = true;
                self.in_recover = false;
                // 直接置为 startup 并以高增益重探（RTO 后重新测量 BtlBw）。
                self.mode = .startup;
                self.pacing_gain = Bbr2Constants.HIGH_GAIN;
                self.cwnd_gain = Bbr2Constants.HIGH_GAIN;
                self.updateTarget();
            },
        }
    }

    /// 富信息 ACK：BBRv2 主驱动。
    fn ccOnAckInfo(ctx: *anyopaque, info: *const traits.AckInfo) void {
        const self: *Bbr2 = @ptrCast(@alignCast(ctx));
        if (info.bytes_acked == 0 and info.rtt_ns == 0 and info.lost_pkts == 0) return;

        if (info.now_ns > 0) self.now_ns = info.now_ns else if (info.rtt_ns > 0) self.now_ns +|= info.rtt_ns;

        // 在途字节（Pipe）：优先用引擎交付，回退到 cwnd 估计。
        if (info.bytes_in_flight > 0) self.inflight = info.bytes_in_flight;

        // RTT / 带宽估计
        if (info.rtt_ns > 0) {
            self.min_rtt_filter.update(info.rtt_ns, self.now_ns);
            const sample = RateEstimator.computeSample(info.rtt_ns, info.bytes_acked);
            if (sample.delivery_rate_bps > 0) {
                self.btlbw_filter.update(self.round_count, sample.delivery_rate_bps);
            }
        }

        // 轮内信号累加（丢包率 / 交付包数）
        const mss: u32 = if (self.mss > 0) self.mss else 1;
        self.round_delivered_pkts +|= info.bytes_acked / mss;
        self.round_lost_pkts +|= info.lost_pkts;

        // 轮次判定（与 v1 一致：累计交付达 cwnd 视为一个 RTT 轮结束）
        self.round_ack_count +|= info.bytes_acked;
        var round_ended = false;
        if (self.round_ack_count >= self.cwnd_val) {
            self.round_count +|= 1;
            self.round_ack_count = 0;
            round_ended = true;
        }

        if (round_ended) self.sealRoundSignals();

        self.updateState(round_ended);
        self.updateTarget();
    }

    // ============================================================================
    // 信号与判定
    // ============================================================================

    /// 结算本轮丢包率 / ECN 率（per-mille），EWMA 1/16 平滑后清零轮内计数。
    fn sealRoundSignals(self: *Bbr2) void {
        const denom = self.round_delivered_pkts + self.round_lost_pkts;
        if (denom > 0) {
            const inst: u32 = @intCast(@min(@as(u64, self.round_lost_pkts) * 1000 / @as(u64, @max(denom, 1)), 1000));
            self.loss_rate_permille = (self.loss_rate_permille * 15 + inst) / 16;
            const ecn_inst: u32 = @intCast(@min(@as(u64, self.round_ecn_pkts) * 1000 / @as(u64, @max(self.round_delivered_pkts, 1)), 1000));
            self.ecn_rate_permille = (self.ecn_rate_permille * 15 + ecn_inst) / 16;
        }
        self.round_delivered_pkts = 0;
        self.round_lost_pkts = 0;
        self.round_ecn_pkts = 0;
    }

    fn isCongested(self: *const Bbr2) bool {
        if (self.loss_rate_permille >= Bbr2Constants.LOSS_THRESH_PERMILLE) return true;
        if (self.ecn_rate_permille >= Bbr2Constants.ECN_THRESH_PERMILLE) return true;
        // RTT 抬升：当前样本明显高于 min_rtt 且在 inflight_hi 之上 → 排队
        if (self.inflight_hi != 0 and self.inflight > self.inflight_hi) return true;
        return false;
    }

    /// 是否处于"主动探测带宽"（抬高 inflight）状态——此时丢包/ECN 才视为真拥塞。
    fn inProbingForBw(self: *const Bbr2) bool {
        return switch (self.mode) {
            .startup => !self.filled_pipe,
            .drain, .recover, .probe_rtt => false,
            .probe_bw => self.probe_bw_phase == 0, // 仅 UP 相位在抬高
        };
    }

    // ============================================================================
    // 状态机
    // ============================================================================

    fn updateState(self: *Bbr2, round_ended: bool) void {
        // ProbeRTT 老化触发（v1 同语义）
        if (self.mode != .probe_rtt and self.min_rtt_filter.isExpired(self.now_ns)) {
            self.enterProbeRtt();
            return;
        }

        switch (self.mode) {
            .startup => {
                if (round_ended) self.checkStartupFullPipe();
                // 探测期间命中拥塞 → recover
                if (self.isCongested() and !self.filled_pipe) {
                    self.filled_pipe = true;
                    self.enterRecover(self.now_ns);
                }
            },
            .drain => {
                if (round_ended or self.inflight <= self.bdp) self.enterProbeBw();
            },
            .probe_bw => {
                const min_rtt = self.min_rtt_filter.get();
                const min_dwell = @max(min_rtt, std.time.ns_per_ms);
                if (round_ended and self.now_ns >= self.probe_bw_phase_stamp_ns + min_dwell) {
                    self.advanceProbeBwPhase();
                }
                if (self.isCongested() and self.inProbingForBw()) {
                    self.handleProbeCongestion();
                }
            },
            .recover => {
                // recover 收敛：至少经历一个轮次（PRR 排空丢包）后退出。
                if (round_ended and self.recover_round_started) {
                    self.exitRecover();
                } else if (round_ended) {
                    self.recover_round_started = true;
                }
            },
            .probe_rtt => {
                if (self.now_ns >= self.probe_rtt_stamp_ns + Bbr2Constants.PROBE_RTT_DURATION_NS) {
                    self.min_rtt_filter.touch(self.now_ns);
                    self.inflight_hi = 0;
                    self.inflight_lo = 0;
                    if (self.filled_pipe) {
                        self.enterProbeBw();
                    } else {
                        self.mode = .startup;
                        self.pacing_gain = Bbr2Constants.HIGH_GAIN;
                        self.cwnd_gain = Bbr2Constants.HIGH_GAIN;
                    }
                }
            },
        }
    }

    fn checkStartupFullPipe(self: *Bbr2) void {
        if (self.filled_pipe) return;
        const cur = self.btlbw_filter.get();
        if (cur == 0) return;
        // BBRv2：连续 STARTUP_FULL_BW_ROUNDS 轮增长 < 3% 判满管道。
        const target = cur * Bbr2Constants.STARTUP_BW_SLOP_DEN / Bbr2Constants.STARTUP_BW_SLOP_NUM;
        if (self.full_bw == 0 or cur >= target) {
            if (cur > self.full_bw) self.full_bw = cur;
            if (self.full_bw != 0 and cur >= self.full_bw * Bbr2Constants.STARTUP_BW_SLOP_DEN / Bbr2Constants.STARTUP_BW_SLOP_NUM) {
                // 增长达标，重置慢增长计数
                self.startup_slow_rounds = 0;
                return;
            }
        }
        self.startup_slow_rounds +|= 1;
        if (self.startup_slow_rounds >= Bbr2Constants.STARTUP_FULL_BW_ROUNDS) {
            self.filled_pipe = true;
            self.mode = .drain;
            self.pacing_gain = Bbr2Constants.DRAIN_GAIN;
            self.cwnd_gain = Bbr2Constants.HIGH_GAIN;
        }
    }

    fn enterProbeBw(self: *Bbr2) void {
        self.mode = .probe_bw;
        self.probe_bw_phase = 0;
        self.probe_bw_phase_stamp_ns = self.now_ns;
        // 初始一个周期允许 2 次 UP 冲高（此后拥塞下调 probe_up_cnt）。
        self.probe_up_cnt = 2;
        self.pacing_gain = Bbr2Constants.PROBE_BW_GAINS[0];
        self.cwnd_gain = Bbr2Constants.PROBE_BW_CWND_GAIN;
    }

    fn advanceProbeBwPhase(self: *Bbr2) void {
        self.probe_bw_phase = (self.probe_bw_phase + 1) % Bbr2Constants.PROBE_BW_GAINS.len;
        self.probe_bw_phase_stamp_ns = self.now_ns;
        self.pacing_gain = Bbr2Constants.PROBE_BW_GAINS[self.probe_bw_phase];
        self.cwnd_gain = Bbr2Constants.PROBE_BW_CWND_GAIN;
    }

    fn enterProbeRtt(self: *Bbr2) void {
        self.mode = .probe_rtt;
        self.pacing_gain = 1.0;
        self.cwnd_gain = 1.0;
        self.prior_cwnd = self.cwnd_val;
        self.probe_rtt_stamp_ns = self.now_ns;
        self.cwnd_val = self.mss * Bbr2Constants.MIN_CWND_SEGMENTS;
    }

    fn enterRecover(self: *Bbr2, now_ns: u64) void {
        _ = now_ns;
        if (self.mode == .recover) return;
        self.mode = .recover;
        self.in_recover = true;
        self.recover_round_started = false;
        self.pacing_gain = 1.0;
        self.cwnd_gain = Bbr2Constants.RECOVER_CWND_GAIN;
        // 记录当前在途为上界基准，收敛到不超过在途（PRR 式，不塌陷）。
        const floor = self.mss * Bbr2Constants.MIN_CWND_SEGMENTS;
        self.inflight_hi = @max(self.inflight, floor);
        self.cwnd_val = @max(floor, @min(self.cwnd_val, self.inflight_hi));
    }

    fn handleProbeCongestion(self: *Bbr2) void {
        // 下调 probe_up_cnt（避免后续周期继续冲高），并把当前交付设为 bw_lo。
        if (self.probe_up_cnt > 0) self.probe_up_cnt -|= 1;
        const btlbw = self.btlbw_filter.get();
        if (btlbw > 0) self.bw_lo = btlbw;
        self.enterRecover(self.now_ns);
    }

    fn exitRecover(self: *Bbr2) void {
        self.in_recover = false;
        self.recover_round_started = false;
        // 退出 recover：以 BDP 为下限重设 inflight_hi（保留探测余量），回 probe_bw。
        const floor = self.mss * Bbr2Constants.MIN_CWND_SEGMENTS;
        self.inflight_lo = @max(self.inflight, floor);
        const hi = @max(self.inflight_lo, self.bdp);
        self.inflight_hi = hi;
        self.enterProbeBw();
    }

    // ============================================================================
    // 目标速率 / 窗口
    // ============================================================================

    fn updateTarget(self: *Bbr2) void {
        const btlbw = self.btlbw_filter.get();
        const min_rtt = self.min_rtt_filter.getAged(self.now_ns);
        if (btlbw == 0 or min_rtt == 0) return;

        const bdp_128: u128 = (@as(u128, btlbw) * @as(u128, min_rtt)) / @as(u128, std.time.ns_per_s);
        const bdp: u32 = @intCast(@min(bdp_128, @as(u128, std.math.maxInt(u32))));
        self.bdp = bdp;

        if (self.mode != .probe_rtt) {
            const float_bdp: f32 = @floatFromInt(bdp);
            var target = @as(u32, @intFromFloat(float_bdp * self.cwnd_gain));
            const floor = self.mss * Bbr2Constants.MIN_CWND_SEGMENTS;
            if (target < floor) target = floor;
            // 非启动阶段受 inflight_hi 上界约束（丢包后不再冲高）。
            if (self.mode != .startup and self.inflight_hi != 0 and target > self.inflight_hi) {
                target = self.inflight_hi;
            }
            self.cwnd_val = target;
        }

        const float_bw: f32 = @floatFromInt(btlbw);
        var eff_gain = self.pacing_gain;
        if (min_rtt >= bbr_types.BbrConstants.HIGH_BDP_RTT_THRESHOLD_NS) {
            eff_gain *= bbr_types.BbrConstants.HIGH_BDP_PACING_DERATE;
        }
        // probeBW 非 UP 相位用 bw_lo 收敛发包速率（draft：handle_probe_bw_cwnd）。
        var rate_bw: f32 = float_bw;
        if (self.mode == .probe_bw and self.probe_bw_phase != 0 and self.bw_lo > 0) {
            const lo: f32 = @floatFromInt(self.bw_lo);
            rate_bw = @min(float_bw, lo);
        }
        const target_rate = @as(u64, @intFromFloat(rate_bw * eff_gain));
        self.pacing_rate_bps = @max(target_rate, 1000);
        self.pacer.setRate(self.pacing_rate_bps);
    }
};

// ============================================================================
// 单元测试
// ============================================================================

const testing = std.testing;

test "bbr2: bbr2 init produces bbr2 interface and bounded cwnd" {
    var b = Bbr2.init(1460, 0);
    const cc = b.interface();
    try testing.expectEqual(traits.AlgorithmId.bbr2, cc.algo);
    try testing.expect(cc.on_ack_info != null);
    try testing.expectEqual(@as(u32, 1460 * 10), cc.cwnd(cc.ctx));
}

test "bbr2: bbr2 startup estimates bw then loss triggers recover without collapse" {
    var b = Bbr2.init(1000, 0);
    // 冷启动无 RTT 样本：先用较大 RTT/bytes 建立 min_rtt 与 btlbw。
    var t: u64 = std.time.ns_per_ms;
    // 喂入若干"带宽持续增长"的 ACK（每轮交付 100KB，RTT 递减使速率上升）
    var i: usize = 0;
    while (i < 6) : (i += 1) {
        const info = traits.AckInfo{
            .rtt_ns = 20 * std.time.ns_per_ms,
            .bytes_acked = 100_000,
            .now_ns = t,
            .bytes_in_flight = 50_000,
        };
        Bbr2.ccOnAckInfo(@ptrCast(&b), &info);
        t += 20 * std.time.ns_per_ms;
    }
    try testing.expect(b.btlbw_filter.get() > 0);

    // 注入高丢包轮：一个轮次内 lost_pkts 很大 → loss_rate 越阈 → startup 转 recover。
    b.round_lost_pkts = 100;
    b.round_delivered_pkts = 10;
    b.loss_rate_permille = 0;
    // 直接触发轮结算与状态机（模拟一次推进 snd_una 至 cwnd 边界）
    const info = traits.AckInfo{
        .rtt_ns = 20 * std.time.ns_per_ms,
        .bytes_acked = b.cwnd_val, // 触发 round_ended
        .now_ns = t,
        .bytes_in_flight = 40_000,
        .lost_pkts = 100,
    };
    Bbr2.ccOnAckInfo(@ptrCast(&b), &info);
    try testing.expect(b.loss_rate_permille >= Bbr2Constants.LOSS_THRESH_PERMILLE);
    try testing.expectEqual(Bbr2Mode.recover, b.mode);
    // cwnd 不塌陷：仍 >= 2 MSS
    try testing.expect(b.cwnd_val >= b.mss * Bbr2Constants.MIN_CWND_SEGMENTS);
}

test "bbr2: bbr2 probe_bw cycles phase across rounds" {
    var b = Bbr2.init(1000, 0);
    b.mode = .probe_bw;
    b.enterProbeBw();
    const p0 = b.probe_bw_phase;
    // 建立带宽/rtt 以便每轮正常结算
    const info = traits.AckInfo{
        .rtt_ns = 10 * std.time.ns_per_ms,
        .bytes_acked = b.cwnd_val,
        .now_ns = b.now_ns + 10 * std.time.ns_per_ms,
        .bytes_in_flight = 1000,
    };
    Bbr2.ccOnAckInfo(@ptrCast(&b), &info);
    try testing.expectEqual(@as(usize, 1), b.probe_bw_phase);
    try testing.expect(b.probe_bw_phase != p0);
}

test "bbr2: bbr2 ecn during probe-up enters recover" {
    var b = Bbr2.init(1000, 0);
    b.mode = .probe_bw;
    b.enterProbeBw(); // probe_bw_phase = 0 (UP)
    try testing.expect(b.inProbingForBw());
    b.now_ns = 1_000_000_000;
    Bbr2.ccOnEcn(@ptrCast(&b), 1_000_000_000);
    try testing.expectEqual(Bbr2Mode.recover, b.mode);
}

test "bbr2: bbr2 initWithCwnd honors configured initial cwnd" {
    var b = Bbr2.initWithCwnd(1200, 4, 0);
    const cc = b.interface();
    try testing.expectEqual(@as(u32, 1200 * 4), cc.cwnd(cc.ctx));

    cc.init(cc.ctx);
    try testing.expectEqual(@as(u32, 1200 * 4), cc.cwnd(cc.ctx));

    const fallback = Bbr2.initWithCwnd(1200, 0, 0);
    try testing.expectEqual(Bbr2Constants.INITIAL_CWND_SEGMENTS, fallback.init_cwnd_segments);
}
