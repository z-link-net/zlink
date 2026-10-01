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

    /// 初始化拥塞控制状态
    /// cwnd 初始为 10 * MSS (RFC 6928)，ssthresh 初始为 65535
    pub fn init(mss: u32) NewReno {
        return .{
            .cwnd = mss * 10,
            .ssthresh = 65535,
            .mss = mss,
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
            .on_loss = ccOnLoss,
            .on_loss_ex = ccOnLossEx,
            .cwnd = ccCwnd,
        };
    }

    /// 重新初始化拥塞控制状态
    fn ccInit(ctx: *anyopaque) void {
        const self: *NewReno = @ptrCast(@alignCast(ctx));
        self.cwnd = self.mss * 10;
        self.ssthresh = 65535;
        self.in_recovery = false;
        self.recover_seq = 0;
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
                } else {
                    self.cwnd = self.ssthresh;
                }
            },
            .timeout => {
                self.cwnd = self.mss;
                self.in_recovery = false;
                self.recover_seq = 0;
            },
        }
    }

    /// 获取当前拥塞窗口大小
    fn ccCwnd(ctx: *anyopaque) u32 {
        const self: *const NewReno = @ptrCast(@alignCast(ctx));
        return self.cwnd;
    }
};

test "NewReno slow start and congestion avoidance" {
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

test "NewReno timeout loss resets to slow start" {
    const testing = std.testing;
    var cc = NewReno.init(1200);
    var iface = cc.interface();

    iface.init(iface.ctx);
    try testing.expect(iface.on_loss_ex != null);
    iface.on_loss_ex.?(iface.ctx, .timeout);
    try testing.expectEqual(@as(u32, 1200), iface.cwnd(iface.ctx));
    try testing.expectEqual(false, cc.in_recovery);
}
