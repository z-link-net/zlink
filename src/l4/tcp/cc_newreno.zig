const std = @import("std");
const traits = @import("../../core/traits.zig");

pub const NewReno = struct {
    cwnd: u32,
    ssthresh: u32,
    mss: u32,

    // 恢复状态
    in_recovery: bool,
    // 兼容字段名：实际语义为“恢复阶段剩余待确认字节数”
    recover_seq: u32,

    pub fn init(mss: u32) NewReno {
        return .{
            .cwnd = mss * 10, // 初始窗口为 10 MSS
            .ssthresh = 65535, // 初始 ssthresh 足够大
            .mss = mss,
            .in_recovery = false,
            .recover_seq = 0,
        };
    }

    pub fn interface(self: *NewReno) traits.CongestionControl {
        return .{
            .ctx = self,
            .init = ccInit,
            .on_ack = ccOnAck,
            .on_loss = ccOnLoss,
            .on_loss_ex = ccOnLossEx,
            .cwnd = ccCwnd,
        };
    }

    fn ccInit(ctx: *anyopaque) void {
        const self: *NewReno = @ptrCast(@alignCast(ctx));
        self.cwnd = self.mss * 10;
        self.ssthresh = 65535;
        self.in_recovery = false;
        self.recover_seq = 0;
    }

    fn ccOnAck(ctx: *anyopaque, rtt_ns: u64, bytes_acked: u32) void {
        _ = rtt_ns;
        const self: *NewReno = @ptrCast(@alignCast(ctx));
        if (bytes_acked == 0) {
            if (self.in_recovery) {
                // DupACK during recovery: inflate cwnd
                self.cwnd +|= self.mss;
            }
            return;
        }

        if (self.in_recovery) {
            if (self.recover_seq > bytes_acked) {
                self.recover_seq -= bytes_acked;
                // Partial ACK: deflate cwnd by bytes acknowledged, then add one MSS
                // This is a simplified partial ACK handling
                if (self.cwnd > bytes_acked) {
                    self.cwnd -= bytes_acked;
                } else {
                    self.cwnd = self.mss;
                }
                self.cwnd +|= self.mss;
                return;
            } else {
                // Full ACK: exit recovery
                self.in_recovery = false;
                self.recover_seq = 0;
                self.cwnd = self.ssthresh;
                return;
            }
        }

        if (self.cwnd < self.ssthresh) {
            // 慢启动阶段
            self.cwnd +|= @min(bytes_acked, self.mss);
        } else {
            // 拥塞避免阶段
            const inc = (self.mss * self.mss) / self.cwnd;
            self.cwnd +|= if (inc > 0) inc else 1;
        }
    }

    fn ccOnLoss(ctx: *anyopaque) void {
        ccOnLossEx(ctx, .dup_ack);
    }

    fn ccOnLossEx(ctx: *anyopaque, reason: traits.LossReason) void {
        const self: *NewReno = @ptrCast(@alignCast(ctx));
        // 发生丢包，减半 ssthresh
        self.ssthresh = @max(self.cwnd / 2, self.mss * 2);

        switch (reason) {
            .dup_ack => {
                if (!self.in_recovery) {
                    self.in_recovery = true;
                    // Fast Recovery: cwnd = ssthresh + 3 * MSS
                    self.cwnd = self.ssthresh +| 3 * self.mss;
                } else {
                    self.cwnd = self.ssthresh;
                }
            },
            .timeout => {
                // RTO: 退出恢复并回到慢启动
                self.cwnd = self.mss;
                self.in_recovery = false;
                self.recover_seq = 0;
            },
        }
    }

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

    // Slow start
    iface.on_ack(iface.ctx, 0, 1460);
    try testing.expectEqual(@as(u32, 16060), iface.cwnd(iface.ctx));

    // Fast retransmit loss (DupACK)
    iface.on_loss(iface.ctx);
    try testing.expectEqual(@as(u32, 8030), cc.ssthresh);
    try testing.expectEqual(@as(u32, 12410), iface.cwnd(iface.ctx));

    // Recovery exit (full ACK)
    cc.recover_seq = 1460;
    iface.on_ack(iface.ctx, 0, 1460);
    try testing.expectEqual(false, cc.in_recovery);
    try testing.expectEqual(@as(u32, 8030), iface.cwnd(iface.ctx));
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
