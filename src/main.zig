const std = @import("std");
const zlink = @import("lib.zig");

pub fn main() !void {
    _ = zlink;

    std.debug.print(
        "ZLink is a protocol core library.\n" ++
            "This executable is only a placeholder entrypoint, not a user-space netstack runtime.\n" ++
            "Use the library API and tests to validate protocol behavior.\n",
        .{},
    );
}
