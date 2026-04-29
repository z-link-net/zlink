const std = @import("std"); const S = struct { a: u8 align(64) }; pub fn main() void { std.debug.print("{}", .{@alignOf(S)}); }
