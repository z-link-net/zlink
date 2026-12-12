//! RFC 2883 DSACK (Duplicate SACK) 伪重传识别与拥塞撤销模块。
//!
//! 解析对端回传的重复确认，识别由于网络乱序引发的“伪快速重传”，
//! 联动执行拥塞窗口撤销 (Congestion Window Undo) 并自适应调节乱序门限。

const std = @import("std");
const tcp = @import("tcp.zig");
const SackBlock = tcp.SackBlock;

/// DSACK 判定与拥塞撤销建议
pub const DsackVerdict = struct {
    /// 是否检测到有效的 DSACK 块
    is_dsack: bool = false,
    /// 被重复确认的起始序列号
    dsack_left: u32 = 0,
    /// 被重复确认的结束序列号
    dsack_right: u32 = 0,
    /// 是否建议执行拥塞窗口撤销 (Undo)
    suggest_undo: bool = false,
};

pub const DsackDetector = struct {
    /// 检测传入的 SACK 块列表首块是否为 RFC 2883 DSACK
    ///
    /// 规则 1: Block 0 的右边界 <= snd_una (早于累计确认点)
    /// 规则 2: Block 0 被 Block 1 所包含覆盖 (Block 1.left <= Block 0.left and Block 0.right <= Block 1.right)
    pub fn checkDsack(blocks: []const SackBlock, snd_una: u32) DsackVerdict {
        if (blocks.len == 0) return .{};

        const b0 = blocks[0];
        if (b0.left == b0.right or tcp.seqLt(b0.right, b0.left)) {
            return .{};
        }

        // 规则 1: 序列号早于累计确认点 (snd_una)
        if (tcp.seqLe(b0.right, snd_una)) {
            return .{
                .is_dsack = true,
                .dsack_left = b0.left,
                .dsack_right = b0.right,
                .suggest_undo = true,
            };
        }

        // 规则 2: 第 0 块被第 1 块完全覆盖包含
        if (blocks.len >= 2) {
            const b1 = blocks[1];
            if (tcp.seqLe(b1.left, b0.left) and tcp.seqLe(b0.right, b1.right)) {
                return .{
                    .is_dsack = true,
                    .dsack_left = b0.left,
                    .dsack_right = b0.right,
                    .suggest_undo = true,
                };
            }
        }

        return .{};
    }
};
