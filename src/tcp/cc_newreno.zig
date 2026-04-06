const std = @import("std");
const traits = @import("../core/traits.zig");

pub const NewReno = struct {
    cwnd: u32,
    ssthresh: u32,
    mss: u32,
    
    // 恢复状态
    in_recovery: bool,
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
        if (bytes_acked == 0) return;

        if (self.in_recovery) {
            // 收到部分确认 (Partial ACK) 或完全确认
            // 简单实现：完全退出恢复，恢复 cwnd
            self.in_recovery = false;
            self.cwnd = self.ssthresh;
            return;
        }

        if (self.cwnd < self.ssthresh) {
            // 慢启动阶段：每确认一个 MSS，cwnd 增加一个 MSS
            self.cwnd += @min(bytes_acked, self.mss);
        } else {
            // 拥塞避免阶段：每个 RTT 增加一个 MSS
            // 简化计算：cwnd += mss * mss / cwnd
            const inc = (self.mss * self.mss) / self.cwnd;
            self.cwnd += if (inc > 0) inc else 1;
        }
    }

    fn ccOnLoss(ctx: *anyopaque) void {
        const self: *NewReno = @ptrCast(@alignCast(ctx));
        if (self.in_recovery) return;

        // 发生丢包（超时或 DupACK），减半 ssthresh
        self.ssthresh = @max(self.cwnd / 2, self.mss * 2);
        self.cwnd = self.ssthresh; // 这里简单化，跳过了 fast recovery 中的 cwnd 膨胀
        self.in_recovery = true;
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
    
    // Loss
    iface.on_loss(iface.ctx);
    try testing.expectEqual(@as(u32, 8030), cc.ssthresh);
    try testing.expectEqual(@as(u32, 8030), iface.cwnd(iface.ctx));
    
    // Recovery exit
    iface.on_ack(iface.ctx, 0, 1460);
    try testing.expectEqual(false, cc.in_recovery);
}
