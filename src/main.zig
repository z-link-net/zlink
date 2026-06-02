/// ZLink 协议核心库入口占位程序
///
/// 此可执行文件仅为占位入口点，并非用户态网络协议栈运行时。
/// ZLink 是一个协议核心库，应通过库 API 和测试来验证协议行为。
/// 请使用库导入（`const zlink = @import("zlink")`）和测试来使用本库。
const std = @import("std");
const zlink = @import("lib.zig");

/// 程序入口点（仅占位，非核心运行时）
pub fn main() !void {
    _ = zlink;

    std.debug.print(
        "ZLink is a protocol core library.\n" ++
            "This executable is only a placeholder entrypoint, not a user-space netstack runtime.\n" ++
            "Use the library API and tests to validate protocol behavior.\n",
        .{},
    );
}
