const std = @import("std");
const zlink = @import("lib.zig");

pub fn main() !void {
    _ = zlink;
    std.debug.print("ZLink skeleton generated.\n", .{});
}
