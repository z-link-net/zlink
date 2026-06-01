/// 数据结构大小检查工具
///
/// 打印关键数据结构（SessionHeader、TcpSessionEntry、PcbKey）的内存大小，
/// 用于验证结构体布局和内存对齐是否符合预期。
const std = @import("std");
const core = @import("src/core/types.zig");
const types = @import("src/session/types.zig");
const table = @import("src/session/table.zig");

pub fn main() void {
    std.debug.print("SessionHeader: {}\n", .{@sizeOf(table.SessionHeader)});
    std.debug.print("TcpSessionEntry: {}\n", .{@sizeOf(table.TcpSessionEntry)});
    std.debug.print("PcbKey: {}\n", .{@sizeOf(types.PcbKey)});
}
