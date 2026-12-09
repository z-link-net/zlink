//! BBR 拥塞控制与 Packet Pacing 单元测试套件。

const std = @import("std");
const testing = std.testing;
const traits = @import("../core/traits.zig");
const bbr_mod = @import("bbr.zig");
const bbr_types = @import("bbr_types.zig");
const estimator_mod = @import("estimator.zig");
const pacer_mod = @import("pacer.zig");

const Bbr = bbr_mod.Bbr;
const BbrMode = bbr_types.BbrMode;
const BbrConstants = bbr_types.BbrConstants;
const BtlBwFilter = estimator_mod.BtlBwFilter;
const MinRttFilter = estimator_mod.MinRttFilter;
const RateEstimator = estimator_mod.RateEstimator;
const Pacer = pacer_mod.Pacer;

test "BtlBwFilter: 10-round max window filter" {
    var filter = BtlBwFilter{};

    // 初始应为 0
    try testing.expectEqual(@as(u64, 0), filter.get());

    // 在同轮次插入多个采样，应取最大值
    filter.update(1, 1000);
    filter.update(1, 2500);
    filter.update(1, 1500);
    try testing.expectEqual(@as(u64, 2500), filter.get());

    // 插入更多轮次直到填满 10 个条目
    var r: u64 = 2;
    while (r <= 10) : (r += 1) {
        filter.update(r, r * 1000);
    }
    // 当前最大值应为轮次 10 的 10000
    try testing.expectEqual(@as(u64, 10000), filter.get());

    // 插入第 11 轮，轮次 1 应该被淘汰
    filter.update(11, 8000);
    try testing.expectEqual(@as(u64, 10000), filter.get());

    // 连续插入淘汰掉之前的最大值 10000
    r = 12;
    while (r <= 21) : (r += 1) {
        filter.update(r, 5000);
    }
    try testing.expectEqual(@as(u64, 5000), filter.get());

    // 重置后归零
    filter.reset();
    try testing.expectEqual(@as(u64, 0), filter.get());
}

test "MinRttFilter: 10-second min RTT tracking and expiration" {
    var filter = MinRttFilter{};

    // 未采样时返回保底 MIN_RTT_FLOOR_NS
    try testing.expectEqual(BbrConstants.MIN_RTT_FLOOR_NS, filter.get());

    // 首次采样 (10ms)
    const t0: u64 = 1_000_000_000;
    const rtt1: u64 = 10 * std.time.ns_per_ms;
    filter.update(rtt1, t0);
    try testing.expectEqual(rtt1, filter.get());
    try testing.expect(!filter.isExpired(t0 + 5 * std.time.ns_per_s));

    // 采样更小值 (5ms)
    const rtt2: u64 = 5 * std.time.ns_per_ms;
    filter.update(rtt2, t0 + 1 * std.time.ns_per_s);
    try testing.expectEqual(rtt2, filter.get());

    // 采样较大值 (20ms)，不应覆盖最小值
    const rtt3: u64 = 20 * std.time.ns_per_ms;
    filter.update(rtt3, t0 + 2 * std.time.ns_per_s);
    try testing.expectEqual(rtt2, filter.get());

    // 超过 10 秒未更新，判断过期
    const t_expired = t0 + 1 * std.time.ns_per_s + BbrConstants.PROBE_RTT_INTERVAL_NS + 10;
    try testing.expect(filter.isExpired(t_expired));

    // 调用 touch 显式刷新时间戳（模拟 ProbeRTT 结束）
    filter.touch(t_expired);
    try testing.expect(!filter.isExpired(t_expired));
}

test "RateEstimator: compute delivery rate" {
    // 1460 字节，耗时 1ms (1,000,000ns)
    // 速率应为 1460 * 1000 = 1,460,000 bytes/sec
    const sample = RateEstimator.computeSample(1 * std.time.ns_per_ms, 1460);
    try testing.expectEqual(@as(u32, 1460), sample.bytes_acked);
    try testing.expectEqual(@as(u64, 1_460_000), sample.delivery_rate_bps);

    // 边界：0 耗时或 0 字节
    const zero_sample = RateEstimator.computeSample(0, 1460);
    try testing.expectEqual(@as(u64, 0), zero_sample.delivery_rate_bps);
}

test "Pacer: microsecond token bucket rate control and burst limiting" {
    const t0: u64 = 1_000_000_000;
    const rate_bps: u64 = 1_000_000; // 1 MB/s
    const max_burst: u32 = 3000;

    var pacer = Pacer.init(rate_bps, max_burst, t0);

    // 初始令牌为 max_burst，可以立即发送
    try testing.expect(pacer.canSend(t0));
    try testing.expectEqual(@as(u64, 0), pacer.timeUntilNextPacketNs(t0));

    // 发送一包 1500 字节
    pacer.onPacketSent(1500, t0);
    try testing.expectEqual(@as(i64, 1500), pacer.tokens);

    // 发送第二包 1500 字节，剩余令牌归 0
    pacer.onPacketSent(1500, t0);
    try testing.expectEqual(@as(i64, 0), pacer.tokens);

    // 发送第三包 1500 字节，允许透支，令牌变 -1500
    pacer.onPacketSent(1500, t0);
    try testing.expectEqual(@as(i64, -1500), pacer.tokens);

    // 此时不可再发，需要等待
    try testing.expect(!pacer.canSend(t0));
    // 欠 1500 字节，按 1MB/s 速率需要等待 1.5ms = 1,500,000ns
    const wait_ns = pacer.timeUntilNextPacketNs(t0);
    try testing.expectEqual(@as(u64, 1_500_000), wait_ns);

    // 时间推进 1.5ms，令牌补齐至 0，可再次发包
    const t1 = t0 + wait_ns;
    try testing.expect(pacer.canSend(t1));

    // 时间大幅推进 10s，突发不应超过 max_burst
    const t2 = t1 + 10 * std.time.ns_per_s;
    pacer.refill(t2);
    try testing.expectEqual(@as(i64, @intCast(max_burst)), pacer.tokens);
}

test "BBR: state machine transitions and trait integration" {
    const mss: u32 = 1460;
    var now_ns: u64 = 1_000_000_000;
    var bbr = Bbr.init(mss, now_ns);
    var cc = bbr.interface();

    // 验证 Trait 属性
    try testing.expectEqual(traits.AlgorithmId.bbr, cc.algo);

    // 初始状态：Startup，初始 cwnd = 10 MSS
    try testing.expectEqual(BbrMode.startup, bbr.mode);
    try testing.expectEqual(mss * 10, cc.cwnd(cc.ctx));

    // 模拟持续稳定的带宽交付，直到连续 3 轮未达 25% 增长
    // 假设瓶颈带宽稳定在 10MB/s，RTT 为 10ms
    const rtt_10ms = 10 * std.time.ns_per_ms;
    const packet_size: u32 = 1460;

    // 注入持续 ACK，驱动 round_count 推进并填满管道
    var i: usize = 0;
    while (i < 300) : (i += 1) {
        now_ns += 1 * std.time.ns_per_ms;
        cc.on_ack(cc.ctx, rtt_10ms, packet_size, now_ns);
    }

    // 管道已满，应当已经退出 Startup 进入 Drain 甚至 ProbeBW
    try testing.expect(bbr.filled_pipe);
    try testing.expect(bbr.mode == .drain or bbr.mode == .probe_bw);

    // 继续注入 ACK，确保平稳进入 ProbeBW
    while (bbr.mode == .drain) {
        now_ns += 1 * std.time.ns_per_ms;
        cc.on_ack(cc.ctx, rtt_10ms, packet_size, now_ns);
    }
    try testing.expectEqual(BbrMode.probe_bw, bbr.mode);

    // 验证 ProbeBW 巡航阶段：CWND 依据 BDP 计算且大于最小保底 (4 MSS)
    const cwnd_in_probe_bw = cc.cwnd(cc.ctx);
    try testing.expect(cwnd_in_probe_bw >= mss * BbrConstants.MIN_CWND_SEGMENTS);

    // 验证 Pacer 接口接入有效
    try testing.expect(cc.can_send != null);
    try testing.expect(cc.on_packet_sent != null);
    try testing.expect(cc.can_send.?(cc.ctx, now_ns));
    cc.on_packet_sent.?(cc.ctx, packet_size, now_ns);

    // 模拟 10 秒内无更小的 RTT 刷新，触发 ProbeRTT
    now_ns += BbrConstants.PROBE_RTT_INTERVAL_NS + 10;
    cc.on_ack(cc.ctx, rtt_10ms, packet_size, now_ns);

    try testing.expectEqual(BbrMode.probe_rtt, bbr.mode);
    // ProbeRTT 阶段 CWND 必须被压降至 4 MSS
    try testing.expectEqual(mss * BbrConstants.MIN_CWND_SEGMENTS, cc.cwnd(cc.ctx));

    // 持续满 200ms 后退出 ProbeRTT 恢复到 ProbeBW
    now_ns += BbrConstants.PROBE_RTT_DURATION_NS + 100;
    cc.on_ack(cc.ctx, rtt_10ms, packet_size, now_ns);

    try testing.expectEqual(BbrMode.probe_bw, bbr.mode);

    // 验证丢包处理：DupACK 不会像 Reno 那样盲目折半，Timeout 会保底
    cc.on_loss(cc.ctx);
    try testing.expect(cc.cwnd(cc.ctx) >= mss * BbrConstants.MIN_CWND_SEGMENTS);

    if (cc.on_loss_ex) |loss_ex| {
        loss_ex(cc.ctx, .timeout);
        try testing.expectEqual(mss * BbrConstants.MIN_CWND_SEGMENTS, cc.cwnd(cc.ctx));
    }
}

test "Bbr: ECN congestion mark in ProbeBW smoothly scales pacing_gain and respects debounce" {
    const mss: u32 = 1460;
    var now_ns: u64 = 1_000_000_000;
    var bbr = Bbr.init(mss, now_ns);
    var cc = bbr.interface();

    // 驱动状态机进入 ProbeBW 阶段
    const rtt = 20 * std.time.ns_per_ms;
    var round: usize = 0;
    while (round < 15) : (round += 1) {
        now_ns += rtt;
        cc.on_ack(cc.ctx, rtt, mss * 10, now_ns);
    }
    try testing.expectEqual(BbrMode.probe_bw, bbr.mode);

    bbr.pacing_gain = 1.0;
    const initial_gain = bbr.pacing_gain;
    const initial_cwnd = bbr.cwnd_val;

    // 1. 注入 ECN 拥塞通知 (调用 onEcn)
    now_ns += rtt;
    cc.onEcn(now_ns);

    // 验证 pacing_gain 与 cwnd 平滑下调约 15%
    try testing.expect(bbr.pacing_gain < initial_gain);
    try testing.expect(bbr.pacing_gain >= 0.75); // 不得低于安全底线 0.75
    try testing.expect(bbr.cwnd_val < initial_cwnd);

    const reduced_gain = bbr.pacing_gain;

    // 2. 紧接着在去抖窗口内 (1ms 之后) 再次收到 ECN 信号，应当去抖忽略
    cc.onEcn(now_ns + 1 * std.time.ns_per_ms);
    try testing.expectEqual(reduced_gain, bbr.pacing_gain);

    // 3. 超过去抖窗口后多次注入，允许进一步平滑下调，但绝不低于 0.75
    var i: usize = 0;
    while (i < 10) : (i += 1) {
        now_ns += 50 * std.time.ns_per_ms;
        cc.onEcn(now_ns);
    }
    try testing.expect(bbr.pacing_gain >= 0.75);
}

test "MinRttFilter: windowed anti-jitter with multi-stage sliding window" {
    var filter = MinRttFilter{};
    var t: u64 = 10_000_000_000;

    // 初始基线 RTT 10ms
    filter.update(10 * std.time.ns_per_ms, t);
    try testing.expectEqual(10 * std.time.ns_per_ms, filter.get());

    // 注入微秒级突发小抖动 (8ms)
    t += 1 * std.time.ns_per_s;
    filter.update(8 * std.time.ns_per_ms, t);
    try testing.expectEqual(8 * std.time.ns_per_ms, filter.get());

    // 随后的采样为常规抖动 (12ms)，由于 8ms 仍在 10s 窗口内，filter 保持 8ms
    t += 2 * std.time.ns_per_s;
    filter.update(12 * std.time.ns_per_ms, t);
    try testing.expectEqual(8 * std.time.ns_per_ms, filter.get());

    // 推进时间越过 10s 窗口，验证多阶窗口的平滑淘汰过渡
    t += 11 * std.time.ns_per_s;
    filter.update(11 * std.time.ns_per_ms, t);
    // 此时原 8ms 超期，滤波器由次优采样平滑晋升
    try testing.expect(filter.get() >= 8 * std.time.ns_per_ms);
}

test "Bbr: smooth pacing gains vs standard pacing gains A/B control" {
    const mss: u32 = 1460;
    const now_ns: u64 = 1_000_000_000;

    // 1. 默认平滑模式 (smooth_pacing = true)
    var bbr_smooth = Bbr.init(mss, now_ns);
    bbr_smooth.enterProbeBw();
    try testing.expectEqual(@as(f32, 1.15), bbr_smooth.pacing_gain);

    // 2. 标准 RFC 模式 (smooth_pacing = false)
    var bbr_std = Bbr.init(mss, now_ns);
    bbr_std.smooth_pacing = false;
    bbr_std.enterProbeBw();
    try testing.expectEqual(@as(f32, 1.25), bbr_std.pacing_gain);
}

test "MinRttFilter: getAged gradual aging after window expiry (广域网抗抖动)" {
    var filter = MinRttFilter{};
    var t: u64 = 10_000_000_000;

    // 基线 RTT = 5ms (最小值，所有 samples 初始化为 5ms)
    filter.update(5 * std.time.ns_per_ms, t);
    try testing.expectEqual(5 * std.time.ns_per_ms, filter.get());
    try testing.expectEqual(5 * std.time.ns_per_ms, filter.getAged(t));

    // 推进 6s（超过 window/2=5s），注入 15ms → 更新 samples[1] 和 samples[2] 为 15ms
    t += 6 * std.time.ns_per_s;
    filter.update(15 * std.time.ns_per_ms, t);

    // 窗口内：get() 和 getAged() 都返回 5ms (min_rtt 仍为 5ms)
    try testing.expectEqual(5 * std.time.ns_per_ms, filter.get());
    try testing.expectEqual(5 * std.time.ns_per_ms, filter.getAged(t));

    // min_rtt_stamp_ns = t0 (10s)，窗口过期时间 = t0 + 10s = 20_000_000_000
    // 当前 t = t0 + 6s = 16_000_000_000，还未过期
    try testing.expect(!filter.isExpired(t));

    // 推进到过期边界：t = t0 + 10s + 1 = 20_000_000_001
    const t_expiry = 10_000_000_000 + BbrConstants.PROBE_RTT_INTERVAL_NS + 1;
    try testing.expect(filter.isExpired(t_expiry));

    // 刚过期：getAged 返回 5ms (factor≈0)
    const aged_0 = filter.getAged(t_expiry);
    try testing.expectEqual(5 * std.time.ns_per_ms, aged_0);

    // 过期 1s 后：factor = 0.05，aged 应在 5ms 和 15ms 之间
    const t_1s = t_expiry + 1 * std.time.ns_per_s;
    const aged_1s = filter.getAged(t_1s);
    try testing.expect(aged_1s > 5 * std.time.ns_per_ms);
    try testing.expect(aged_1s < 15 * std.time.ns_per_ms);

    // 过期 10s 后：factor = 0.5，逐步接近次小
    const t_10s = t_expiry + 10 * std.time.ns_per_s;
    const aged_10s = filter.getAged(t_10s);
    try testing.expect(aged_10s > aged_1s); // 单调增长
    try testing.expect(aged_10s < 15 * std.time.ns_per_ms); // 不超过次小

    // 过期 20s 后：factor = 1.0（capped），aged 等于次小样本
    const t_20s = t_expiry + 20 * std.time.ns_per_s;
    const aged_20s = filter.getAged(t_20s);
    try testing.expectEqual(15 * std.time.ns_per_ms, aged_20s);
}

test "Bbr: high BDP pacing derate for RTT > 100ms (广域网抗过冲)" {
    const mss: u32 = 1460;
    var now_ns: u64 = 1_000_000_000;
    var bbr = Bbr.init(mss, now_ns);
    var cc = bbr.interface();

    // 使用 150ms RTT 模拟跨机房广域网链路
    const rtt_wan = 150 * std.time.ns_per_ms;
    const batch_size: u32 = mss * 10;

    // 驱动状态机进入 ProbeBW
    var round: usize = 0;
    while (round < 20) : (round += 1) {
        now_ns += rtt_wan;
        cc.on_ack(cc.ctx, rtt_wan, batch_size, now_ns);
    }
    try testing.expectEqual(BbrMode.probe_bw, bbr.mode);

    // 记录 BtlBw 和 pacing_rate
    const btlbw = bbr.btlbw_filter.get();
    try testing.expect(btlbw > 0);

    // 验证 pacing_rate 被施加了 0.9 derate
    // expected_rate = btlbw * pacing_gain * 0.9
    const min_rtt = bbr.min_rtt_filter.getAged(now_ns);
    try testing.expect(min_rtt >= BbrConstants.HIGH_BDP_RTT_THRESHOLD_NS);

    const expected_gain = bbr.pacing_gain * BbrConstants.HIGH_BDP_PACING_DERATE;
    const expected_rate = @as(u64, @intFromFloat(@as(f32, @floatFromInt(btlbw)) * expected_gain));
    const tolerance = @max(expected_rate / 100, 1); // 1% 容差

    try testing.expect(bbr.pacing_rate_bps >= expected_rate -| tolerance);
    try testing.expect(bbr.pacing_rate_bps <= expected_rate +| tolerance);
}

test "Bbr: low BDP no derate for RTT < 100ms (局域网无降级)" {
    const mss: u32 = 1460;
    var now_ns: u64 = 1_000_000_000;
    var bbr = Bbr.init(mss, now_ns);
    var cc = bbr.interface();

    // 使用 10ms RTT 模拟局域网链路
    const rtt_lan = 10 * std.time.ns_per_ms;
    const batch_size: u32 = mss * 10;

    // 驱动状态机进入 ProbeBW
    var round: usize = 0;
    while (round < 20) : (round += 1) {
        now_ns += rtt_lan;
        cc.on_ack(cc.ctx, rtt_lan, batch_size, now_ns);
    }
    try testing.expectEqual(BbrMode.probe_bw, bbr.mode);

    const btlbw = bbr.btlbw_filter.get();
    try testing.expect(btlbw > 0);

    const min_rtt = bbr.min_rtt_filter.getAged(now_ns);
    try testing.expect(min_rtt < BbrConstants.HIGH_BDP_RTT_THRESHOLD_NS);

    // 低 BDP：pacing_rate = btlbw * pacing_gain (无 derate)
    const expected_rate = @as(u64, @intFromFloat(@as(f32, @floatFromInt(btlbw)) * bbr.pacing_gain));
    const tolerance = @max(expected_rate / 100, 1);

    try testing.expect(bbr.pacing_rate_bps >= expected_rate -| tolerance);
    try testing.expect(bbr.pacing_rate_bps <= expected_rate +| tolerance);
}

test "Bbr: initWithCwnd 按配置注入初始拥塞窗口并在 ccInit 重置时复用" {
    var bbr = Bbr.initWithCwnd(1460, 3, 0);
    var cc = bbr.interface();
    try testing.expectEqual(@as(u32, 1460 * 3), cc.cwnd(cc.ctx));

    // 重置走 ccInit，不能退回算法内置的 10 段
    cc.init(cc.ctx);
    try testing.expectEqual(@as(u32, 1460 * 3), cc.cwnd(cc.ctx));

    // 传 0 回退到默认 10 段
    const fallback = Bbr.initWithCwnd(1460, 0, 0);
    try testing.expectEqual(BbrConstants.DEFAULT_INITIAL_CWND_SEGMENTS, fallback.init_cwnd_segments);
    try testing.expectEqual(@as(u32, 1460 * 10), fallback.cwnd_val);
}
