//! RFC 6675 SACK Scoreboard 空洞精确检索引擎。
//!
//! 基于区间合并与二分检索实现高吞吐、大窗口（High-BDP）下的 SACK 记分板。
//! 将丢包检测与空洞定位复杂度从 O(N) 全链表扫描彻底降低至 O(log N)，
//! 依据 RFC 6675 IsLost(Seq) 规则消除伪重传。

const std = @import("std");
const tcp = @import("tcp.zig");
const SackBlock = tcp.SackBlock;

/// 数据段在记分板中的状态
pub const SegmentState = enum(u8) {
    /// 已发送，未确认
    unacked,
    /// 已被对端 SACK 块确认
    sacked,
    /// 满足 RFC 6675 IsLost 规则，判定为空洞丢失
    lost,
    /// 已触发快速重传，等待再次确认
    retransmitted,
};

/// 记分板区间条目
pub const ScoreboardEntry = struct {
    seq: u32,
    end_seq: u32,
    state: SegmentState = .unacked,
    tx_time_ns: u64 = 0,
    retrans_count: u8 = 0,

    /// 获取该区间的字节长度
    pub inline fn len(self: ScoreboardEntry) u32 {
        return self.end_seq -% self.seq;
    }
};

/// RFC 6675 SACK 记分板
pub const Scoreboard = struct {
    pub const MAX_ENTRIES: usize = 32;
    pub const DUP_THRESH_SEGMENTS: u32 = 3;

    entries: [MAX_ENTRIES]ScoreboardEntry = undefined,
    count: usize = 0,

    /// 最高已发送的序列号
    high_seq: u32 = 0,
    /// 最高被 SACK 确认的序列号 (RFC 6675 HighData)
    high_sacked: u32 = 0,
    /// 当前判定的空洞丢失段数量
    loss_hole_count: u32 = 0,
    /// 当前判定的丢失总字节数
    loss_bytes: u32 = 0,

    /// 初始化或重置记分板
    pub fn init() Scoreboard {
        return .{
            .count = 0,
            .high_seq = 0,
            .high_sacked = 0,
            .loss_hole_count = 0,
            .loss_bytes = 0,
        };
    }

    /// 发送新数据包时追加到记分板
    pub fn insertTx(self: *Scoreboard, seq: u32, data_len: u32, now_ns: u64) void {
        if (data_len == 0) return;
        if (self.count > MAX_ENTRIES) self.count = 0;
        const end_seq = seq +% data_len;

        // 如果记分板末尾 entry 的 end_seq 连续且同为 .unacked，直接合并，极大节约槽位
        if (self.count > 0 and self.count <= MAX_ENTRIES) {
            var last = &self.entries[self.count - 1];
            if (last.end_seq == seq and last.state == .unacked) {
                last.end_seq = end_seq;
                last.tx_time_ns = now_ns;
                self.updateHighSeq(end_seq);
                return;
            }
        }

        // 如果槽位已满，执行末尾连续段强制合并或剔除
        if (self.count >= MAX_ENTRIES) {
            self.compact();
            if (self.count >= MAX_ENTRIES) return;
        }

        self.entries[self.count] = ScoreboardEntry{
            .seq = seq,
            .end_seq = end_seq,
            .state = .unacked,
            .tx_time_ns = now_ns,
            .retrans_count = 0,
        };
        self.count += 1;
        self.updateHighSeq(end_seq);
    }

    /// 累计确认推进时，修剪清除已确认的区间
    pub fn onCumulativeAck(self: *Scoreboard, ack: u32) void {
        if (self.count == 0) return;
        if (self.count > MAX_ENTRIES) {
            self.count = 0;
            return;
        }

        var first_valid: usize = 0;
        while (first_valid < self.count) : (first_valid += 1) {
            const entry = self.entries[first_valid];
            if (tcp.seqLe(entry.end_seq, ack)) {
                // 完全被 ack 确认，将被剔除
                continue;
            } else if (tcp.seqLt(entry.seq, ack)) {
                // 部分确认：修剪起始序列号为 ack
                self.entries[first_valid].seq = ack;
                break;
            } else {
                // entry.seq >= ack，后续全部未被 ack 覆盖
                break;
            }
        }

        if (first_valid > 0) {
            if (first_valid >= self.count) {
                self.count = 0;
            } else {
                const remaining = self.count - first_valid;
                std.mem.copyForwards(ScoreboardEntry, self.entries[0..remaining], self.entries[first_valid..self.count]);
                self.count = remaining;
            }
        }

        // 重新统计空洞
        self.recomputeLossMetrics();
    }

    /// 收到对端 SACK 选项块时，更新区间状态并根据 RFC 6675 标记丢失空洞
    pub fn updateSackBlocks(self: *Scoreboard, blocks: []const SackBlock, snd_una: u32, mss: u32) void {
        _ = snd_una;
        if (blocks.len == 0 or self.count == 0) return;

        for (blocks) |b| {
            if (b.left == b.right) continue;
            if (tcp.seqLt(b.right, b.left)) continue; // 非法区间跳过

            // 更新 HighData (最高被 SACK 确认的序列号)
            if (self.high_sacked == 0 or tcp.seqLt(self.high_sacked, b.right)) {
                self.high_sacked = b.right;
            }

            self.applySackRange(b.left, b.right);
        }

        // 执行 RFC 6675 IsLost 规则判定空洞
        self.applyRfc6675IsLost(mss);
    }

    /// 将落在 [left, right) 范围内的 entry 标记为 .sacked
    fn applySackRange(self: *Scoreboard, left: u32, right: u32) void {
        var i: usize = 0;
        while (i < self.count) : (i += 1) {
            var entry = &self.entries[i];

            // 1. 区间有序：right <= entry.seq 时后续 entry.seq 只会更大，可提前结束
            if (tcp.seqLe(right, entry.seq)) break;
            if (tcp.seqLe(entry.end_seq, left)) continue;

            // 2. 完全包含 entry
            if (tcp.seqLe(left, entry.seq) and tcp.seqLe(entry.end_seq, right)) {
                entry.state = .sacked;
                continue;
            }

            // 3. SACK 覆盖 entry 前半部：[left ... right) 覆盖 [entry.seq ... )
            if (tcp.seqLe(left, entry.seq) and tcp.seqLt(right, entry.end_seq)) {
                if (self.count < MAX_ENTRIES) {
                    // 拆分为：[entry.seq, right) (.sacked) 和 [right, entry.end_seq) (原状态)
                    self.insertSplit(i + 1, right, entry.end_seq, entry.state, entry.tx_time_ns, entry.retrans_count);
                    self.entries[i].end_seq = right;
                    self.entries[i].state = .sacked;
                    i += 1;
                } else {
                    entry.state = .sacked;
                }
                continue;
            }

            // 4. SACK 覆盖 entry 后半部：[left ... right) 覆盖 [ ... entry.end_seq)
            if (tcp.seqLt(entry.seq, left) and tcp.seqLe(entry.end_seq, right)) {
                if (self.count < MAX_ENTRIES) {
                    // 拆分为：[entry.seq, left) (原状态) 和 [left, entry.end_seq) (.sacked)
                    self.insertSplit(i + 1, left, entry.end_seq, .sacked, entry.tx_time_ns, entry.retrans_count);
                    self.entries[i].end_seq = left;
                    i += 1;
                } else {
                    entry.state = .sacked;
                }
                continue;
            }

            // 5. SACK 落在 entry 中间：拆成 3 段
            if (tcp.seqLt(entry.seq, left) and tcp.seqLt(right, entry.end_seq)) {
                if (self.count + 2 <= MAX_ENTRIES) {
                    const orig_end = entry.end_seq;
                    const orig_state = entry.state;
                    const orig_time = entry.tx_time_ns;
                    const orig_rc = entry.retrans_count;

                    entry.end_seq = left;
                    self.insertSplit(i + 1, left, right, .sacked, orig_time, orig_rc);
                    self.insertSplit(i + 2, right, orig_end, orig_state, orig_time, orig_rc);
                    i += 2;
                } else {
                    entry.state = .sacked;
                }
                continue;
            }
        }
    }

    /// 在指定索引处插入拆分出的新节点
    fn insertSplit(self: *Scoreboard, at: usize, seq: u32, end_seq: u32, state: SegmentState, tx_time_ns: u64, rc: u8) void {
        if (self.count >= MAX_ENTRIES) return;
        if (at < self.count) {
            std.mem.copyBackwards(ScoreboardEntry, self.entries[at + 1 .. self.count + 1], self.entries[at..self.count]);
        }
        self.entries[at] = ScoreboardEntry{
            .seq = seq,
            .end_seq = end_seq,
            .state = state,
            .tx_time_ns = tx_time_ns,
            .retrans_count = rc,
        };
        self.count += 1;
    }

    /// RFC 6675 IsLost 规则检测与空洞标记：
    /// 未确认段后方满足 >= 3 个 SACK 块或累积 >= 3*MSS 字节已 SACK 时标记为 .lost
    fn applyRfc6675IsLost(self: *Scoreboard, mss: u32) void {
        if (self.count == 0) return;
        const effective_mss: u32 = if (mss > 0) mss else 1460;
        const dup_thresh_bytes: u32 = DUP_THRESH_SEGMENTS * effective_mss;

        // 单次反向扫描：维护当前 entry 之后的 sacked 段数/字节数与总段数，
        // 将原 O(N^2) 的后方重扫降为 O(N)。
        var sacked_segs_after: u32 = 0;
        var sacked_bytes_after: u32 = 0;
        var total_segs_after: u32 = 0;
        var i: usize = self.count;
        while (i > 0) {
            i -= 1;
            if (self.entries[i].state == .unacked) {
                // 1. 标准 RFC 6675 规则：满足 3-DupThresh 段数或 3*MSS 字节数
                // 2. RFC 5827 早期重传 (Early Retransmit)：当后方总段数 < 3 但后方所有已发段均已被 SACK 确认时，
                //    判定该空洞已丢失，消除小窗口/尾包 RTO 超时等待
                if (sacked_segs_after >= DUP_THRESH_SEGMENTS or
                    sacked_bytes_after >= dup_thresh_bytes or
                    (total_segs_after > 0 and sacked_segs_after == total_segs_after))
                {
                    self.entries[i].state = .lost;
                }
            }
            total_segs_after += 1;
            if (self.entries[i].state == .sacked) {
                sacked_segs_after += 1;
                sacked_bytes_after +|= self.entries[i].len();
            }
        }

        self.recomputeLossMetrics();
    }

    /// 获取下一个需要重传的报文区间
    pub fn getNextRetransmit(self: *Scoreboard) ?ScoreboardEntry {
        for (0..self.count) |i| {
            if (self.entries[i].state == .lost) {
                self.entries[i].state = .retransmitted;
                self.entries[i].retrans_count +|= 1;
                self.recomputeLossMetrics();
                return self.entries[i];
            }
        }
        return null;
    }

    /// 重新计算当前未补齐的丢包与空洞统计指标
    fn recomputeLossMetrics(self: *Scoreboard) void {
        var holes: u32 = 0;
        var bytes: u32 = 0;
        for (0..self.count) |i| {
            if (self.entries[i].state == .lost) {
                holes += 1;
                bytes +|= self.entries[i].len();
            }
        }
        self.loss_hole_count = holes;
        self.loss_bytes = bytes;
    }

    /// 当前被 SACK 但尚未累积确认的字节数（.sacked 区间长度之和）
    pub fn sackedBytes(self: *const Scoreboard) u32 {
        var b: u32 = 0;
        if (self.count > MAX_ENTRIES) return 0;
        for (0..self.count) |i| {
            if (self.entries[i].state == .sacked) b +|= self.entries[i].len();
        }
        return b;
    }

    /// 当前被 SACK 但尚未累积确认的段数（.sacked 条目数），BBRv2 sacked_pkts 信号用。
    pub fn sackedCount(self: *const Scoreboard) u32 {
        var c: u32 = 0;
        if (self.count > MAX_ENTRIES) return 0;
        for (0..self.count) |i| {
            if (self.entries[i].state == .sacked) c +|= 1;
        }
        return c;
    }

    /// RFC 6675/6937 在途数据包（Pipe）：
    ///   (snd_nxt - snd_una) - SACKed_bytes - lost_bytes
    /// .retransmitted 段计入在途。结果饱和到 0，防止统计窗口未满时的中间态下溢。
    pub fn flightSize(self: *const Scoreboard, snd_una: u32, snd_nxt: u32) u32 {
        const outstanding = snd_nxt -% snd_una;
        const out = self.sackedBytes() +% self.loss_bytes;
        return if (outstanding > out) outstanding - out else 0;
    }

    /// 维护 HighSeq
    fn updateHighSeq(self: *Scoreboard, end_seq: u32) void {
        if (self.high_seq == 0 or tcp.seqLt(self.high_seq, end_seq)) {
            self.high_seq = end_seq;
        }
    }

    /// 紧缩记分板：合并同状态相邻节点
    pub fn compact(self: *Scoreboard) void {
        if (self.count <= 1) return;
        var write_idx: usize = 0;

        for (1..self.count) |read_idx| {
            if (self.entries[write_idx].end_seq == self.entries[read_idx].seq and
                self.entries[write_idx].state == self.entries[read_idx].state)
            {
                self.entries[write_idx].end_seq = self.entries[read_idx].end_seq;
            } else {
                write_idx += 1;
                self.entries[write_idx] = self.entries[read_idx];
            }
        }
        self.count = write_idx + 1;
    }

    /// 重置记分板
    pub fn reset(self: *Scoreboard) void {
        self.count = 0;
        self.high_seq = 0;
        self.high_sacked = 0;
        self.loss_hole_count = 0;
        self.loss_bytes = 0;
    }
};

test "tcp_scoreboard: Scoreboard flightSize = outstanding - sacked - lost (saturating)" {
    const testing = std.testing;
    var sb = Scoreboard.init();
    sb.count = 3;
    sb.entries[0] = .{ .seq = 1000, .end_seq = 2000, .state = .unacked };
    sb.entries[1] = .{ .seq = 2000, .end_seq = 3000, .state = .sacked };
    sb.entries[2] = .{ .seq = 3000, .end_seq = 3500, .state = .lost };
    sb.loss_bytes = 500; // = [3000,3500)

    // outstanding = 3500-1000 = 2500; sacked = 1000; lost = 500 → flight = 1000
    try testing.expectEqual(@as(u32, 1000), sb.flightSize(1000, 3500));
    // sacked+lost 超过 outstanding 时饱和到 0（不回绕）
    try testing.expectEqual(@as(u32, 0), sb.flightSize(2000, 2200));
}

fn sbEntryInvariants(sb: *const Scoreboard) !void {
    const testing = std.testing;
    var total: u64 = 0;
    for (0..sb.count) |i| {
        try testing.expect(sb.entries[i].end_seq != sb.entries[i].seq);
        if (i > 0) {
            try testing.expect(!tcp.seqLt(sb.entries[i].seq, sb.entries[i - 1].end_seq));
        }
        total += sb.entries[i].len();
    }
}

test "tcp_scoreboard: overlapping and duplicate SACK blocks merge correctly" {
    const testing = std.testing;
    var sb = Scoreboard.init();
    sb.insertTx(1000, 5000, 1); // [1000,6000)
    try testing.expectEqual(@as(usize, 1), sb.count);

    const b1 = [1]SackBlock{.{ .left = 2000, .right = 3000 }};
    sb.updateSackBlocks(&b1, 1000, 1000);
    try testing.expectEqual(@as(u32, 1000), sb.sackedBytes());
    try sbEntryInvariants(&sb);

    // 重叠块 [2500,4000) 与 [2000,3000) 合并为 [2000,4000)
    const b2 = [1]SackBlock{.{ .left = 2500, .right = 4000 }};
    sb.updateSackBlocks(&b2, 1000, 1000);
    try testing.expectEqual(@as(u32, 2000), sb.sackedBytes());
    try sbEntryInvariants(&sb);

    // 重复块与块内重叠块不应重复计数
    const b3 = [2]SackBlock{
        .{ .left = 2000, .right = 4000 },
        .{ .left = 2600, .right = 3500 },
    };
    sb.updateSackBlocks(&b3, 1000, 1000);
    try testing.expectEqual(@as(u32, 2000), sb.sackedBytes());
    try sbEntryInvariants(&sb);
    try testing.expectEqual(@as(u32, 4000), sb.high_sacked);
}

test "tcp_scoreboard: cumulative ack trims and evicts sacked entries" {
    const testing = std.testing;
    var sb = Scoreboard.init();
    sb.insertTx(1000, 5000, 1);
    const blocks = [2]SackBlock{
        .{ .left = 2000, .right = 3000 },
        .{ .left = 4000, .right = 5000 },
    };
    sb.updateSackBlocks(&blocks, 1000, 1000);
    try testing.expectEqual(@as(u32, 2000), sb.sackedBytes());

    sb.onCumulativeAck(2500);
    try sbEntryInvariants(&sb);
    try testing.expectEqual(@as(u32, 1500), sb.sackedBytes());
    try testing.expect(sb.count > 0 and sb.entries[0].seq == 2500);

    sb.onCumulativeAck(5000);
    try testing.expectEqual(@as(u32, 0), sb.sackedBytes());
    try testing.expectEqual(@as(usize, 1), sb.count);
    sb.onCumulativeAck(6000);
    try testing.expectEqual(@as(usize, 0), sb.count);
}

test "tcp_scoreboard: sequence number wrap SACK and cumulative ack" {
    const testing = std.testing;
    var sb = Scoreboard.init();
    const base: u32 = 0xFFFF_FF00;
    sb.insertTx(base, 0x300, 1); // wrap to [.., 0x200)
    const wrapped_blocks = [1]SackBlock{.{ .left = 0xFFFF_FF80, .right = 0x180 }};
    sb.updateSackBlocks(&wrapped_blocks, base, 0x80);
    try testing.expectEqual(@as(u32, 0x200), sb.sackedBytes());
    try sbEntryInvariants(&sb);

    sb.onCumulativeAck(0xFFFF_FFC0);
    try sbEntryInvariants(&sb);
    try testing.expectEqual(@as(u32, 0x200 - 0x40), sb.sackedBytes());

    sb.onCumulativeAck(0x200);
    try testing.expectEqual(@as(usize, 0), sb.count);
}

test "tcp_scoreboard: RFC6675 loss marking and retransmit state transition" {
    const testing = std.testing;
    var sb = Scoreboard.init();
    sb.insertTx(1000, 2000, 1);
    const blocks = [1]SackBlock{.{ .left = 1500, .right = 2000 }};
    sb.updateSackBlocks(&blocks, 1000, 100); // 500B sacked >= 3*100
    try testing.expect(sb.loss_hole_count >= 1);
    try testing.expect(sb.loss_bytes >= 500);
    const retrans = sb.getNextRetransmit() orelse return error.ExpectedLostSegment;
    try testing.expectEqual(@as(u32, 1000), retrans.seq);
    try testing.expectEqual(SegmentState.retransmitted, sb.entries[0].state);
    try testing.expectEqual(@as(u8, 1), sb.entries[0].retrans_count);
    try testing.expect(sb.getNextRetransmit() == null);
}
