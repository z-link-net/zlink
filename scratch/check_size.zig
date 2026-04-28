const std = @import("std");
const core = @import("src/core/types.zig");
const types = @import("src/session/types.zig");
const table = @import("src/session/table.zig");

pub fn main() void {
    std.debug.print("SessionHeader: {}\n", .{@sizeOf(table.SessionHeader)});
    std.debug.print("TcpSessionEntry: {}\n", .{@sizeOf(table.TcpSessionEntry)});
    std.debug.print("PcbKey: {}\n", .{@sizeOf(types.PcbKey)});
}
