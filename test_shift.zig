const std = @import("std");
pub fn main() void {
    const shift: u8 = 32;
    const base: u32 = 0;
    std.debug.print("{}\n", .{base >> @as(u5, @intCast(shift))});
}
