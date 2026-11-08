/// CUBIC 拥塞控制模块 (RFC 8312)
/// CUBIC congestion control module (RFC 8312 for TCP)
///
/// 功能说明：
/// - 实现 TCP CUBIC 拥塞控制算法 (Linux/主流现代内核默认拥塞控制)
/// - 慢启动 (Slow Start)：初始 cwnd = 10 * MSS，按 ACK 字节数指数推进
/// - 拥塞避免 (Congestion Avoidance)：利用三次函数 W_cubic(t) = C*(t - K)^3 + W_max
///   实现凹部快速靠近 W_max、平坦拐点探测、凸部三次方加速拓展
/// - TCP 友好区保障 (RFC 8312 §4.2)：保证在小 RTT/低带宽下吞吐不劣于标准 Reno
/// - 快速收敛 (Fast Convergence, RFC 8312 §4.6)：多流竞争时更积极让出带宽以保障流间公平
/// - 恢复期 PRR (RFC 6937 Proportional Rate Reduction) 精确发包限速
const std = @import("std");
const traits = @import("../../core/traits.zig");

/// RFC 6928 建议的初始拥塞窗口段数
pub const DEFAULT_INIT_CWND_SEGMENTS: u32 = 10;

/// CUBIC 拥塞控制状态结构体
pub const Cubic = struct {
    /// 拥塞窗口大小 (bytes)
    cwnd: u32,
    /// 慢启动阈值 (bytes)
    ssthresh: u32,
    /// 最大段大小 (bytes)
    mss: u32,

    /// 是否处于快速恢复阶段
    in_recovery: bool,
    /// 快速恢复开始时的发送序列号
    recover_seq: u32,

    /// PRR (RFC 6937)：恢复期累计已交付字节
    prr_delivered: u32 = 0,
    /// PRR：进入恢复时的在途字节 (RecoverFS)
    recover_fs: u32 = 0,

    /// 初始拥塞窗口段数
    init_cwnd_segments: u32 = DEFAULT_INIT_CWND_SEGMENTS,

    // CUBIC 状态量 (RFC 8312)
    epoch_start_ns: u64 = 0,
    w_max: u32 = 0,
    w_last_max: u32 = 0,
    k_sec: f64 = 0.0,
    w_max_pkts: f64 = 10.0,
    c: f64 = 0.4, // RFC 8312 §5.1 C = 0.4
    beta: f64 = 0.7, // RFC 8312 §4.5 beta = 0.7
    fast_convergence: bool = true,

    /// 初始化 CUBIC 状态
    pub fn init(mss: u32) Cubic {
        return initWithCwnd(mss, DEFAULT_INIT_CWND_SEGMENTS);
    }

    /// 初始化 CUBIC 状态并指定初始 cwnd 段数
    pub fn initWithCwnd(mss: u32, cwnd_segments: u32) Cubic {
        const segments = if (cwnd_segments == 0) DEFAULT_INIT_CWND_SEGMENTS else cwnd_segments;
        const initial_cwnd = mss * segments;
        return .{
            .cwnd = initial_cwnd,
            .ssthresh = 65535,
            .mss = mss,
            .init_cwnd_segments = segments,
            .in_recovery = false,
            .recover_seq = 0,
            .w_max = initial_cwnd,
            .w_max_pkts = @as(f64, @floatFromInt(segments)),
        };
    }

    /// 创建拥塞控制接口（注入引擎）
    pub fn interface(self: *Cubic) traits.CongestionControl {
        return .{
            .ctx = self,
            .algo = .cubic,
            .init = ccInit,
            .on_ack = ccOnAck,
            .on_ack_info = ccOnAckInfo,
            .on_loss = ccOnLoss,
            .on_loss_ex = ccOnLossEx,
            .cwnd = ccCwnd,
        };
    }

    /// 重新初始化状态
    fn ccInit(ctx: *anyopaque) void {
        const self: *Cubic = @ptrCast(@alignCast(ctx));
        self.cwnd = self.mss * self.init_cwnd_segments;
        self.ssthresh = 65535;
        self.in_recovery = false;
        self.recover_seq = 0;
        self.prr_delivered = 0;
        self.recover_fs = 0;
        self.epoch_start_ns = 0;
        self.w_max = self.cwnd;
        self.w_max_pkts = @as(f64, @floatFromInt(self.init_cwnd_segments));
        self.k_sec = 0.0;
    }

    /// 收到 ACK 时推进窗口
    fn ccOnAck(ctx: *anyopaque, rtt_ns: u64, bytes_acked: u32, now_ns: u64) void {
        const self: *Cubic = @ptrCast(@alignCast(ctx));
        if (bytes_acked == 0) return;

        if (self.in_recovery) {
            if (self.cwnd > bytes_acked) {
                self.cwnd -= bytes_acked;
            } else {
                self.cwnd = self.mss;
            }
            self.cwnd +|= self.mss;
            return;
        }

        if (self.cwnd < self.ssthresh) {
            // 慢启动
            self.cwnd +|= @min(bytes_acked, self.mss);
            if (self.cwnd >= self.ssthresh) {
                self.epoch_start_ns = now_ns;
            }
            return;
        }

        // CUBIC 拥塞避免阶段
        if (self.epoch_start_ns == 0) {
            self.epoch_start_ns = now_ns;
        }

        const dt_s: f64 = @as(f64, @floatFromInt(now_ns -| self.epoch_start_ns)) / 1e9;
        const diff = dt_s - self.k_sec;
        const w_cubic_pkts = self.c * (diff * diff * diff) + self.w_max_pkts;

        // TCP-Friendly 区域保障 (RFC 8312 §4.2)
        const rtt_s = @max(0.001, @as(f64, @floatFromInt(rtt_ns)) / 1e9);
        const w_est_pkts = self.w_max_pkts * self.beta + (0.529 * dt_s / rtt_s);

        const target_pkts = @max(w_cubic_pkts, w_est_pkts);
        const min_w = 2 * self.mss;
        const target_bytes: u32 = @intFromFloat(@max(
            @as(f64, @floatFromInt(min_w)),
            target_pkts * @as(f64, @floatFromInt(self.mss)),
        ));

        if (target_bytes > self.cwnd) {
            const cwnd_f = @as(f64, @floatFromInt(self.cwnd));
            const inc_f = (@as(f64, @floatFromInt(target_bytes - self.cwnd)) * @as(f64, @floatFromInt(bytes_acked))) / cwnd_f;
            self.cwnd +|= @max(1, @as(u32, @intFromFloat(inc_f)));
        } else {
            const inc = (self.mss * bytes_acked) / self.cwnd;
            self.cwnd +|= @max(1, inc);
        }
    }

    /// 富信息 ACK 回调（恢复期使用 PRR-Algorithm）
    fn ccOnAckInfo(ctx: *anyopaque, info: *const traits.AckInfo) void {
        const self: *Cubic = @ptrCast(@alignCast(ctx));
        if (!self.in_recovery) {
            ccOnAck(ctx, info.rtt_ns, info.bytes_acked, info.now_ns);
            return;
        }

        const mss = self.mss;
        const ssthresh = self.ssthresh;
        const pipe = info.bytes_in_flight;
        const delivered = info.bytes_acked;
        self.prr_delivered +|= delivered;
        const rf: u32 = if (self.recover_fs > 0) self.recover_fs else @max(mss, 1);
        const sum = self.prr_delivered +% pipe;
        const prr_out: u32 = if (sum > rf) sum - rf else 0;

        var sndcnt: u32 = 0;
        if (pipe > ssthresh) {
            const num: u64 = @as(u64, self.prr_delivered) * @as(u64, ssthresh);
            const ceilv: u64 = (num + @as(u64, rf) - 1) / @as(u64, rf);
            sndcnt = if (ceilv > prr_out) @intCast(@min(ceilv - prr_out, @as(u64, 0xFFFF_FFFF))) else 0;
        } else {
            const dr: u32 = if (self.prr_delivered > prr_out) self.prr_delivered - prr_out else 0;
            const limit = @max(dr, delivered) +| mss;
            const room: u32 = if (ssthresh > pipe) ssthresh - pipe else 0;
            sndcnt = @min(room, limit);
        }
        var c = pipe +% sndcnt;
        if (c < mss) c = mss;
        self.cwnd = c;
    }

    /// 丢包默认通知
    fn ccOnLoss(ctx: *anyopaque) void {
        ccOnLossEx(ctx, .dup_ack);
    }

    /// 丢包扩展通知
    fn ccOnLossEx(ctx: *anyopaque, reason: traits.LossReason) void {
        const self: *Cubic = @ptrCast(@alignCast(ctx));
        self.epoch_start_ns = 0;

        switch (reason) {
            .dup_ack => {
                if (!self.in_recovery) {
                    self.in_recovery = true;

                    // 快速收敛 Fast Convergence (RFC 8312 §4.6)
                    if (self.fast_convergence and self.cwnd < self.w_last_max) {
                        self.w_last_max = self.cwnd;
                        self.w_max = (self.cwnd * 17) / 20; // 0.85
                    } else {
                        self.w_last_max = self.cwnd;
                        self.w_max = self.cwnd;
                    }

                    const pkts = @as(f64, @floatFromInt(self.w_max / self.mss));
                    self.w_max_pkts = @max(1.0, pkts);
                    self.k_sec = std.math.cbrt((self.w_max_pkts * (1.0 - self.beta)) / self.c);

                    const ssthresh_f = @as(f64, @floatFromInt(self.cwnd)) * self.beta;
                    self.ssthresh = @max(@as(u32, @intFromFloat(ssthresh_f)), 2 * self.mss);
                    self.cwnd = self.ssthresh;

                    self.prr_delivered = 0;
                    self.recover_fs = 0;
                } else {
                    self.cwnd = self.ssthresh;
                }
            },
            .timeout => {
                self.w_last_max = self.cwnd;
                self.w_max = self.cwnd;
                const pkts = @as(f64, @floatFromInt(self.w_max / self.mss));
                self.w_max_pkts = @max(1.0, pkts);
                self.k_sec = std.math.cbrt((self.w_max_pkts * (1.0 - self.beta)) / self.c);

                self.ssthresh = @max(@as(u32, @intFromFloat(@as(f64, @floatFromInt(self.cwnd)) * self.beta)), 2 * self.mss);
                self.cwnd = self.mss;
                self.in_recovery = false;
                self.recover_seq = 0;
                self.prr_delivered = 0;
                self.recover_fs = 0;
            },
        }
    }

    /// 获取当前窗口
    fn ccCwnd(ctx: *anyopaque) u32 {
        const self: *const Cubic = @ptrCast(@alignCast(ctx));
        return self.cwnd;
    }
};

test "cc_cubic: Cubic TCP congestion control slow start, cubic expansion and loss recovery" {
    const testing = std.testing;
    var cc = Cubic.init(1460);
    const iface = cc.interface();

    try testing.expectEqual(@as(u32, 14600), iface.cwnd(iface.ctx));
    try testing.expectEqual(traits.AlgorithmId.cubic, iface.algo);

    // 1. 慢启动增长
    iface.on_ack(iface.ctx, 10_000_000, 1460, 1_000_000);
    try testing.expectEqual(@as(u32, 16060), iface.cwnd(iface.ctx));

    // 2. 丢包触发拥塞事件 (W_max = 16060, ssthresh = 16060 * 0.7 = 11242)
    iface.on_loss_ex.?(iface.ctx, .dup_ack);
    try testing.expect(cc.in_recovery);
    try testing.expectEqual(@as(u32, 11242), iface.cwnd(iface.ctx));
    try testing.expectEqual(@as(u32, 11242), cc.ssthresh);
    try testing.expect(cc.k_sec > 0.0);

    // 3. 退出恢复期
    cc.in_recovery = false;

    // 4. 拥塞避免期经过 1 秒后推进窗口
    iface.on_ack(iface.ctx, 20_000_000, 1460, 2_000_000_000);
    try testing.expect(iface.cwnd(iface.ctx) >= 11242);
}
