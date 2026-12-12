//! RFC 6675 SACK Scoreboard 与 RFC 2883 DSACK 单元测试套件。

const std = @import("std");
const testing = std.testing;
const tcp = @import("tcp.zig");
const scoreboard_mod = @import("tcp_scoreboard.zig");
const dsack_mod = @import("tcp_dsack.zig");

const Scoreboard = scoreboard_mod.Scoreboard;
const ScoreboardEntry = scoreboard_mod.ScoreboardEntry;
const SegmentState = scoreboard_mod.SegmentState;
const DsackDetector = dsack_mod.DsackDetector;
const SackBlock = tcp.SackBlock;

test "Scoreboard: insert and automatic contiguous entry merge" {
    var sb = Scoreboard.init();

    // 连续发送 3 个 1000 字节的段
    sb.insertTx(1000, 1000, 100);
    sb.insertTx(2000, 1000, 200);
    sb.insertTx(3000, 1000, 300);

    // 连续段应自动合并为单个区间 [1000, 4000)
    try testing.expectEqual(@as(usize, 1), sb.count);
    try testing.expectEqual(@as(u32, 1000), sb.entries[0].seq);
    try testing.expectEqual(@as(u32, 4000), sb.entries[0].end_seq);
    try testing.expectEqual(@as(u32, 4000), sb.high_seq);
}

test "Scoreboard: cumulative ACK trimming and partial truncation" {
    var sb = Scoreboard.init();

    sb.insertTx(1000, 1000, 100);
    sb.insertTx(2500, 1000, 200); // 存在空洞 [2000, 2500)
    try testing.expectEqual(@as(usize, 2), sb.count);

    // 累计 ACK 确认到 1500 (部分确认第一个段)
    sb.onCumulativeAck(1500);
    try testing.expectEqual(@as(usize, 2), sb.count);
    try testing.expectEqual(@as(u32, 1500), sb.entries[0].seq);
    try testing.expectEqual(@as(u32, 2000), sb.entries[0].end_seq);

    // 累计 ACK 确认到 2000 (完全确认第一个段)
    sb.onCumulativeAck(2000);
    try testing.expectEqual(@as(usize, 1), sb.count);
    try testing.expectEqual(@as(u32, 2500), sb.entries[0].seq);
    try testing.expectEqual(@as(u32, 3500), sb.entries[0].end_seq);
}

test "Scoreboard: RFC 6675 IsLost detection and fast retransmit hole retrieval" {
    var sb = Scoreboard.init();
    const mss: u32 = 1000;

    // 模拟发送 5 个段：
    // 段 1: [1000, 2000)
    // 段 2: [2000, 3000)
    // 段 3: [3000, 4000)
    // 段 4: [4000, 5000)
    // 段 5: [5000, 6000)
    sb.insertTx(1000, 1000, 10);
    sb.insertTx(2000, 1000, 20);
    sb.insertTx(3000, 1000, 30);
    sb.insertTx(4000, 1000, 40);
    sb.insertTx(5000, 1000, 50);

    // 假设段 1 [1000, 2000) 丢失，对端收到段 2、段 3
    // 此时后方仅有 2 个段被 SACK，未达 3-DupThresh 门限，不应判定丢失
    var blocks = [_]SackBlock{
        .{ .left = 2000, .right = 4000 },
    };
    sb.updateSackBlocks(&blocks, 1000, mss);

    // 丢失统计应为 0
    try testing.expectEqual(@as(u32, 0), sb.loss_hole_count);
    try testing.expect(sb.getNextRetransmit() == null);

    // 对端又收到段 4 [4000, 5000) 与段 5 [5000, 6000)
    // 此时段 1 后方累计超过 3 个已 SACK 段 / 超过 3*MSS 字节
    blocks = [_]SackBlock{
        .{ .left = 2000, .right = 6000 },
    };
    sb.updateSackBlocks(&blocks, 1000, mss);

    // 段 1 [1000, 2000) 应精准被断定为 .lost 空洞！
    try testing.expectEqual(@as(u32, 1), sb.loss_hole_count);
    try testing.expectEqual(@as(u32, 1000), sb.loss_bytes);

    // 获取下一个重传段
    const rtx = sb.getNextRetransmit();
    try testing.expect(rtx != null);
    try testing.expectEqual(@as(u32, 1000), rtx.?.seq);
    try testing.expectEqual(@as(u32, 2000), rtx.?.end_seq);
    try testing.expectEqual(SegmentState.retransmitted, rtx.?.state);

    // 重传后再次查询，无多余未处理丢失段
    try testing.expect(sb.getNextRetransmit() == null);
}

test "Scoreboard: 32-bit sequence wrap-around handling" {
    var sb = Scoreboard.init();

    // 接近 32 位边界：[0xFFFF_FFF0, 0x0000_0020)
    const seq_near_max: u32 = 0xFFFF_FFF0;
    const len: u32 = 48; // 跨越 0 -> end_seq = 0x20
    sb.insertTx(seq_near_max, len, 100);

    try testing.expectEqual(@as(usize, 1), sb.count);
    try testing.expectEqual(seq_near_max, sb.entries[0].seq);
    try testing.expectEqual(@as(u32, 0x0000_0020), sb.entries[0].end_seq);

    // 累计 ACK 跨过 0 到达 0x10
    sb.onCumulativeAck(0x0000_0010);
    try testing.expectEqual(@as(usize, 1), sb.count);
    try testing.expectEqual(@as(u32, 0x0000_0010), sb.entries[0].seq);

    // 累计 ACK 确认全部到 0x20
    sb.onCumulativeAck(0x0000_0020);
    try testing.expectEqual(@as(usize, 0), sb.count);
}

test "DSACK: detect duplicate SACK and recommend undo" {
    // 规则 1: 块右边界 <= snd_una (已确认数据重复到达)
    const blocks1 = [_]SackBlock{
        .{ .left = 1000, .right = 2000 },
    };
    const v1 = DsackDetector.checkDsack(&blocks1, 2000);
    try testing.expect(v1.is_dsack);
    try testing.expect(v1.suggest_undo);
    try testing.expectEqual(@as(u32, 1000), v1.dsack_left);

    // 规则 2: Block 0 被 Block 1 覆盖 (例如乱序到达后的重复片段)
    const blocks2 = [_]SackBlock{
        .{ .left = 3000, .right = 4000 },
        .{ .left = 2500, .right = 5000 },
    };
    const v2 = DsackDetector.checkDsack(&blocks2, 1000);
    try testing.expect(v2.is_dsack);
    try testing.expect(v2.suggest_undo);

    // 正常 SACK (非 DSACK)
    const blocks3 = [_]SackBlock{
        .{ .left = 3000, .right = 4000 },
        .{ .left = 5000, .right = 6000 },
    };
    const v3 = DsackDetector.checkDsack(&blocks3, 2000);
    try testing.expect(!v3.is_dsack);
    try testing.expect(!v3.suggest_undo);
}
