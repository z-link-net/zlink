const std = @import("std");
pub fn main() void {
    var mask_len: u8 = 0;
    _ = &mask_len;
    const shift = 32 - mask_len;
    const base: u32 = 0;
    std.debug.print("{}\n", .{base >> @as(u5, @intCast(shift))});
}
