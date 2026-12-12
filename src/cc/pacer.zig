//! 微秒级令牌桶发包节奏器（Token Bucket Packet Pacer）。
//!
//! 用于消解 TCP 微突发 (Micro-burst)，平滑数据包发送间隔。
//! 基于纳秒单调时钟更新令牌桶，支持发包透支与微突发上限保护。

const std = @import("std");

pub const Pacer = struct {
    /// 发送速率：字节/秒 (bytes/sec)
    pacing_rate_bps: u64,
    /// 令牌桶当前令牌数（字节），允许短期为负（支持透支发包）
    tokens: i64,
    /// 令牌桶容量上限（最大允许突发量，字节）
    max_burst: u32,
    /// 上次令牌填充的时间戳 (纳秒)
    last_update_ns: u64,

    /// 初始化 Pacer
    pub fn init(pacing_rate_bps: u64, max_burst: u32, now_ns: u64) Pacer {
        return .{
            .pacing_rate_bps = pacing_rate_bps,
            .tokens = @as(i64, @intCast(max_burst)),
            .max_burst = max_burst,
            .last_update_ns = now_ns,
        };
    }

    /// 设置新的发包速率
    pub fn setRate(self: *Pacer, rate_bps: u64) void {
        self.pacing_rate_bps = rate_bps;
    }

    /// 设置最大突发量
    pub fn setMaxBurst(self: *Pacer, max_burst: u32) void {
        self.max_burst = max_burst;
        if (self.tokens > @as(i64, @intCast(max_burst))) {
            self.tokens = @as(i64, @intCast(max_burst));
        }
    }

    /// 按流逝的纳秒时间补充令牌
    pub fn refill(self: *Pacer, now_ns: u64) void {
        if (now_ns <= self.last_update_ns) return;
        const elapsed_ns = now_ns - self.last_update_ns;
        self.last_update_ns = now_ns;

        if (self.pacing_rate_bps == 0) return;

        // tokens_added = (elapsed_ns * pacing_rate_bps) / 1e9
        const added: u128 = (@as(u128, elapsed_ns) * @as(u128, self.pacing_rate_bps)) / @as(u128, std.time.ns_per_s);
        const new_tokens = self.tokens + @as(i64, @intCast(@min(added, @as(u128, std.math.maxInt(i64) / 2))));
        self.tokens = @min(new_tokens, @as(i64, @intCast(self.max_burst)));
    }

    /// 检查当前是否允许发送指定字节大小的数据包
    /// 策略：只要令牌数 >= 0，即允许发送一包（允许透支该包长度）
    pub fn canSend(self: *Pacer, now_ns: u64) bool {
        self.refill(now_ns);
        return self.tokens >= 0;
    }

    /// 发包成功后扣减令牌
    pub fn onPacketSent(self: *Pacer, pkt_len: u32, now_ns: u64) void {
        self.refill(now_ns);
        self.tokens -= @as(i64, @intCast(pkt_len));
    }

    /// 计算直到可以发送下一包还需等待的纳秒数
    /// 若当前令牌 >= 0 则返回 0
    pub fn timeUntilNextPacketNs(self: *Pacer, now_ns: u64) u64 {
        self.refill(now_ns);
        if (self.tokens >= 0) return 0;
        if (self.pacing_rate_bps == 0) return 0;

        const debt: u64 = @as(u64, @intCast(-self.tokens));
        // wait_ns = (debt * 1e9 + pacing_rate_bps - 1) / pacing_rate_bps
        const wait_ns: u128 = (@as(u128, debt) * @as(u128, std.time.ns_per_s) + @as(u128, self.pacing_rate_bps - 1)) / @as(u128, self.pacing_rate_bps);
        return @as(u64, @intCast(wait_ns));
    }

    /// 重置节奏器状态
    pub fn reset(self: *Pacer, now_ns: u64) void {
        self.tokens = @as(i64, @intCast(self.max_burst));
        self.last_update_ns = now_ns;
    }
};
