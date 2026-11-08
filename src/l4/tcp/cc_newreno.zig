/// NewReno 拥塞控制模块
/// NewReno congestion control module
///
/// 功能说明：
/// - 实现 TCP NewReno 拥塞控制算法
/// - 慢启动 (Slow Start)：初始 cwnd = 10 * MSS，每收到一个 ACK 增加一个 MSS
/// - 拥塞避免 (Congestion Avoidance)：每 RTT 增加约一个 MSS
/// - 快速恢复 (Fast Recovery)：收到 3 个 DupACK 后进入恢复阶段
/// - 超时处理 (Timeout)：重置 cwnd 为 1 * MSS
///
/// 算法细节：
/// - 使用标准 NewReno 算法 (RFC 5681)
/// - 进入恢复时设置 ssthresh = cwnd / 2，cwnd = ssthresh + 3 * MSS
/// - 每个部分 ACK 递减 cwnd，直到恢复结束
const std = @import("std");
const traits = @import("../../core/traits.zig");

/// RFC 6928 建议的初始拥塞窗口段数（当 `cfg.tcp.init_cwnd_segments` 未注入时使用）
pub const DEFAULT_INIT_CWND_SEGMENTS: u32 = 10;

/// NewReno 拥塞控制状态
pub const NewReno = struct {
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
    /// PRR：进入恢复时的 Packet In Flight (RecoverFS)
    recover_fs: u32 = 0,

    /// 初始拥塞窗口段数，由 `cfg.tcp.init_cwnd_segments` 注入（`init`/`initWithCwnd` 写入，`ccInit` 重置时复用）
    init_cwnd_segments: u32 = DEFAULT_INIT_CWND_SEGMENTS,

    /// 初始化拥塞控制状态
    /// cwnd 初始为 10 * MSS (RFC 6928)，ssthresh 初始为 65535
    pub fn init(mss: u32) NewReno {
        return initWithCwnd(mss, DEFAULT_INIT_CWND_SEGMENTS);
    }

    /// 初始化拥塞控制状态并指定初始 cwnd 段数；传 0 时回退到默认段数
    pub fn initWithCwnd(mss: u32, cwnd_segments: u32) NewReno {
        const segments = if (cwnd_segments == 0) DEFAULT_INIT_CWND_SEGMENTS else cwnd_segments;
        return .{
            .cwnd = mss * segments,
            .ssthresh = 65535,
            .mss = mss,
            .init_cwnd_segments = segments,
            .in_recovery = false,
            .recover_seq = 0,
        };
    }

    /// 创建拥塞控制接口（用于注入引擎使用）
    pub fn interface(self: *NewReno) traits.CongestionControl {
        return .{
            .ctx = self,
            .algo = .newreno,
            .init = ccInit,
            .on_ack = ccOnAck,
            .on_ack_info = ccOnAckInfo,
            .on_loss = ccOnLoss,
            .on_loss_ex = ccOnLossEx,
            .cwnd = ccCwnd,
        };
    }

    /// 重新初始化拥塞控制状态
    fn ccInit(ctx: *anyopaque) void {
        const self: *NewReno = @ptrCast(@alignCast(ctx));
        self.cwnd = self.mss * self.init_cwnd_segments;
        self.ssthresh = 65535;
        self.in_recovery = false;
        self.recover_seq = 0;
        self.prr_delivered = 0;
        self.recover_fs = 0;
    }

    /// 收到 ACK 时更新拥塞窗口
    /// 慢启动阶段：每个 ACK 增加 min(bytes_acked, MSS)
    /// 拥塞避免阶段：每个 RTT 增加约 MSS^2 / cwnd
    /// 快速恢复阶段：每个 DupACK 增加 MSS，每个部分 ACK 递减 cwnd
    fn ccOnAck(ctx: *anyopaque, rtt_ns: u64, bytes_acked: u32, now_ns: u64) void {
        _ = rtt_ns;
        _ = now_ns;
        const self: *NewReno = @ptrCast(@alignCast(ctx));
        if (bytes_acked == 0) {
            if (self.in_recovery) {
                self.cwnd +|= self.mss;
            }
            return;
        }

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
            self.cwnd +|= @min(bytes_acked, self.mss);
        } else {
            const inc = (self.mss * self.mss) / self.cwnd;
            self.cwnd +|= if (inc > 0) inc else 1;
        }
    }

    /// 富信息 ACK 回调（仅当引擎 enable_prr 且本算法处于恢复期时驱动 PRR）。
    /// 非恢复期：回退为标准慢启动/拥塞避免（与 ccOnAck 语义一致）。
    /// 恢复期：按 RFC 6937 §3 PRR-Algorithm 计算本 ACK 许可发送量 sndcnt，
    /// 并以 cwnd = pipe + sndcnt 约束发送器（cwnd 驱动型集成）。
    fn ccOnAckInfo(ctx: *anyopaque, info: *const traits.AckInfo) void {
        const self: *NewReno = @ptrCast(@alignCast(ctx));
        if (!self.in_recovery) {
            const bytes_acked = info.bytes_acked;
            if (bytes_acked == 0) return;
            if (self.cwnd < self.ssthresh) {
                self.cwnd +|= @min(bytes_acked, self.mss);
            } else {
                const inc = (self.mss * self.mss) / self.cwnd;
                self.cwnd +|= if (inc > 0) inc else 1;
            }
            return;
        }

        const mss = self.mss;
        const ssthresh = self.ssthresh;
        const pipe = info.bytes_in_flight;
        const delivered = info.bytes_acked;
        self.prr_delivered +|= delivered;
        const rf: u32 = if (self.recover_fs > 0) self.recover_fs else @max(mss, 1);
        // prr_out 由包守恒估算：自恢复开始已发 = prr_delivered + pipe - RecoverFS
        const sum = self.prr_delivered +% pipe;
        const prr_out: u32 = if (sum > rf) sum - rf else 0;

        var sndcnt: u32 = 0;
        if (pipe > ssthresh) {
            // 比例速率下调：sndcnt = CEIL(prr_delivered * ssthresh / RecoverFS) - prr_out
            const num: u64 = @as(u64, self.prr_delivered) * @as(u64, ssthresh);
            const ceilv: u64 = (num + @as(u64, rf) - 1) / @as(u64, rf);
            sndcnt = if (ceilv > prr_out) @intCast(@min(ceilv - prr_out, @as(u64, 0xFFFF_FFFF))) else 0;
        } else {
            // PRR-SSRB：limit = max(prr_delivered - prr_out, delivered) + MSS
            const dr: u32 = if (self.prr_delivered > prr_out) self.prr_delivered - prr_out else 0;
            const limit = @max(dr, delivered) +| mss;
            const room: u32 = if (ssthresh > pipe) ssthresh - pipe else 0;
            sndcnt = @min(room, limit);
        }
        var c = pipe +% sndcnt;
        if (c < mss) c = mss;
        self.cwnd = c;
    }

    /// 检测到丢包时调用（默认为 DupACK 触发）
    fn ccOnLoss(ctx: *anyopaque) void {
        ccOnLossEx(ctx, .dup_ack);
    }

    /// 检测到丢包时调用（支持指定丢包原因）
    /// DupACK：进入快速恢复，ssthresh = cwnd/2，cwnd = ssthresh + 3*MSS
    /// Timeout：重置为慢启动，cwnd = MSS
    fn ccOnLossEx(ctx: *anyopaque, reason: traits.LossReason) void {
        const self: *NewReno = @ptrCast(@alignCast(ctx));
        self.ssthresh = @max(self.cwnd / 2, self.mss * 2);

        switch (reason) {
            .dup_ack => {
                if (!self.in_recovery) {
                    self.in_recovery = true;
                    self.cwnd = self.ssthresh +| 3 * self.mss;
                    // PRR：初始化恢复期状态（RecoverFS 由引擎在快速重传时按 pipe 填入）
                    self.prr_delivered = 0;
                    self.recover_fs = 0;
                } else {
                    self.cwnd = self.ssthresh;
                }
            },
            .timeout => {
                self.cwnd = self.mss;
                self.in_recovery = false;
                self.recover_seq = 0;
                self.prr_delivered = 0;
                self.recover_fs = 0;
            },
        }
    }

    /// 获取当前拥塞窗口大小
    fn ccCwnd(ctx: *anyopaque) u32 {
        const self: *const NewReno = @ptrCast(@alignCast(ctx));
        return self.cwnd;
    }
};

test "cc_newreno: NewReno slow start and congestion avoidance" {
    const testing = std.testing;
    var cc = NewReno.init(1460);
    var iface = cc.interface();

    iface.init(iface.ctx);
    try testing.expectEqual(@as(u32, 14600), iface.cwnd(iface.ctx));

    iface.on_ack(iface.ctx, 0, 1460, 0);
    try testing.expectEqual(@as(u32, 16060), iface.cwnd(iface.ctx));

    iface.on_loss(iface.ctx);
    try testing.expectEqual(@as(u32, 8030), cc.ssthresh);
    try testing.expectEqual(@as(u32, 12410), iface.cwnd(iface.ctx));

    cc.recover_seq = 1460;
    iface.on_ack(iface.ctx, 0, 1460, 0);
    try testing.expectEqual(true, cc.in_recovery);
    try testing.expectEqual(@as(u32, 12410), iface.cwnd(iface.ctx));
}

test "cc_newreno: NewReno timeout loss resets to slow start" {
    const testing = std.testing;
    var cc = NewReno.init(1200);
    var iface = cc.interface();

    iface.init(iface.ctx);
    try testing.expect(iface.on_loss_ex != null);
    iface.on_loss_ex.?(iface.ctx, .timeout);
    try testing.expectEqual(@as(u32, 1200), iface.cwnd(iface.ctx));
    try testing.expectEqual(false, cc.in_recovery);
}

test "cc_newreno: NewReno PRR proportional bound (pipe > ssthresh)" {
    const testing = std.testing;
    var cc = NewReno.init(1000);
    var iface = cc.interface();
    iface.init(iface.ctx);

    // 进入恢复：ssthresh = 10000/2 = 5000
    iface.on_loss_ex.?(iface.ctx, .dup_ack);
    try testing.expectEqual(true, cc.in_recovery);
    cc.recover_fs = 10000; // 引擎在快速重传时快照

    // pipe 6000 > ssthresh 5000 → 比例下调：
    // prr_delivered=2000, prr_out=max(0, 2000+6000-10000)=0,
    // sndcnt=CEIL(2000*5000/10000)-0=1000, cwnd=6000+1000=7000
    const info = traits.AckInfo{ .bytes_acked = 2000, .bytes_in_flight = 6000 };
    try testing.expect(iface.on_ack_info != null);
    iface.on_ack_info.?(iface.ctx, &info);
    try testing.expectEqual(@as(u32, 7000), cc.cwnd);
}

test "cc_newreno: NewReno PRR SSRB caps cwnd at ssthresh and never collapses below mss" {
    const testing = std.testing;
    var cc = NewReno.init(1000);
    var iface = cc.interface();
    iface.init(iface.ctx);

    iface.on_loss_ex.?(iface.ctx, .dup_ack); // ssthresh=5000
    cc.recover_fs = 10000;

    // pipe 4000 < ssthresh 5000 → PRR-SSRB：
    // limit=max(1000-0,1000)+1000=2000, room=5000-4000=1000, sndcnt=1000 → cwnd=5000
    const info = traits.AckInfo{ .bytes_acked = 1000, .bytes_in_flight = 4000 };
    iface.on_ack_info.?(iface.ctx, &info);
    try testing.expectEqual(@as(u32, 5000), cc.cwnd);

    // pipe 跌至 0（全部确认）仍不低于 mss：不塔陷
    const info2 = traits.AckInfo{ .bytes_acked = 500, .bytes_in_flight = 0 };
    iface.on_ack_info.?(iface.ctx, &info2);
    try testing.expect(cc.cwnd >= cc.mss);
}

test "cc_newreno: NewReno initWithCwnd honors configured initial cwnd" {
    const testing = std.testing;

    var cc = NewReno.initWithCwnd(1460, 3);
    var iface = cc.interface();
    try testing.expectEqual(@as(u32, 1460 * 3), iface.cwnd(iface.ctx));

    // ccInit 重置复用注入值，不退回 10 段
    iface.init(iface.ctx);
    try testing.expectEqual(@as(u32, 1460 * 3), iface.cwnd(iface.ctx));

    const fallback = NewReno.initWithCwnd(1460, 0);
    try testing.expectEqual(DEFAULT_INIT_CWND_SEGMENTS, fallback.init_cwnd_segments);
    try testing.expectEqual(@as(u32, 1460 * 10), fallback.cwnd);
}
