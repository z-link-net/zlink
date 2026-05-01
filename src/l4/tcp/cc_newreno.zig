const std = @import("std");
const traits = @import("../../core/traits.zig");

pub const NewReno = struct {
    cwnd: u32,
    ssthresh: u32,
    mss: u32,

    in_recovery: bool,
    recover_seq: u32,

    pub fn init(mss: u32) NewReno {
        return .{
            .cwnd = mss * 10,
            .ssthresh = 65535,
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

    fn ccOnLoss(ctx: *anyopaque) void {
        ccOnLossEx(ctx, .dup_ack);
    }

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

    iface.on_ack(iface.ctx, 0, 1460);
    try testing.expectEqual(@as(u32, 16060), iface.cwnd(iface.ctx));

    iface.on_loss(iface.ctx);
    try testing.expectEqual(@as(u32, 8030), cc.ssthresh);
    try testing.expectEqual(@as(u32, 12410), iface.cwnd(iface.ctx));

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
