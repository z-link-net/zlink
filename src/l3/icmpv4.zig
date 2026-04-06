const std = @import("std");
const core = @import("../core/types.zig");
const mem = @import("../mem/buffer.zig");

pub const ICMPV4_ECHO_REPLY: u8 = 0;
pub const ICMPV4_ECHO_REQUEST: u8 = 8;

pub const Icmpv4Hdr = packed struct {
    msg_type: u8,
    code: u8,
    checksum: u16,
};

pub const EchoMsg = struct {
    hdr: Icmpv4Hdr,
    identifier: u16,
    sequence: u16,
};

pub fn parseEcho(buf: *mem.Buffer) core.Error!EchoMsg {
    const data = mem.slice(buf);
    if (data.len < 8) return core.Error.Invalid;

    const hdr = Icmpv4Hdr{
        .msg_type = data[0],
        .code = data[1],
        .checksum = std.mem.readInt(u16, data[2..4], .big),
    };

    const identifier = std.mem.readInt(u16, data[4..6], .big);
    const sequence = std.mem.readInt(u16, data[6..8], .big);

    return EchoMsg{
        .hdr = hdr,
        .identifier = identifier,
        .sequence = sequence,
    };
}

pub fn writeEcho(buf: *mem.Buffer, msg: EchoMsg, payload: []const u8) core.Error!void {
    const len = 8 + payload.len;
    const out = try mem.prepend(buf, @intCast(len));

    out[0] = msg.hdr.msg_type;
    out[1] = msg.hdr.code;
    out[2] = 0; // checksum initially 0
    out[3] = 0;
    std.mem.writeInt(u16, out[4..6], msg.identifier, .big);
    std.mem.writeInt(u16, out[6..8], msg.sequence, .big);

    @memcpy(out[8..], payload);

    var sum: u32 = 0;
    var i: usize = 0;
    while (i + 1 < len) : (i += 2) {
        sum += @as(u32, out[i]) << 8 | @as(u32, out[i + 1]);
    }
    if (len % 2 == 1) {
        sum += @as(u32, out[len - 1]) << 8;
    }
    sum = (sum >> 16) + (sum & 0xFFFF);
    sum += (sum >> 16);
    const checksum = ~@as(u16, @truncate(sum));

    std.mem.writeInt(u16, out[2..4], checksum, .big);
}
