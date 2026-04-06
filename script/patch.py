import re

with open('tests/perf_test.zig', 'r') as f:
    code = f.read()

# We need to swap the order of zlink.tcp.write and zlink.ipv4.write, then zlink.ethernet.buildFrame
# Actually, the logic is wrong, we need to construct it backwards.
old_str = """        try zlink.buffer.copyFrom(&buf, &payload);
        try zlink.tcp.write(&buf, .{
            .src_port = 12345,
            .dst_port = 8080,
            .seq_num = seq,
            .ack_num = 1,
            .data_offset_flags = zlink.tcp.buildOffsetFlags(5, zlink.tcp.TCP_FLAG_ACK),
            .window = 65535,
            .checksum = 0,
            .urgent_ptr = 0,
        });
        try zlink.ipv4.write(&buf, zlink.ipv4.buildHeader(
            0xC0A80101, 0xC0A80102, @intFromEnum(zlink.Proto.tcp),
            zlink.tcp.TCP_HDR_MIN_SIZE + @as(u16, @intCast(payload.len)),
        ));
        try zlink.ethernet.buildFrame(&buf, 
            .{ 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb }, 
            .{ 0x00, 0x11, 0x22, 0x33, 0x44, 0x55 }, 
            zlink.ethernet.ETHER_TYPE_IPV4);"""

new_str = """        try zlink.buffer.copyFrom(&buf, &payload);
        try zlink.tcp.write(&buf, .{
            .src_port = 12345,
            .dst_port = 8080,
            .seq_num = seq,
            .ack_num = 1,
            .data_offset_flags = zlink.tcp.buildOffsetFlags(5, zlink.tcp.TCP_FLAG_ACK),
            .window = 65535,
            .checksum = 0,
            .urgent_ptr = 0,
        });
        try zlink.ipv4.write(&buf, zlink.ipv4.buildHeader(
            0xC0A80101, 0xC0A80102, @intFromEnum(zlink.Proto.tcp),
            zlink.tcp.TCP_HDR_MIN_SIZE + @as(u16, @intCast(payload.len)),
        ));
        try zlink.ethernet.buildFrame(&buf, 
            .{ 0x00, 0x11, 0x22, 0x33, 0x44, 0x55 }, 
            .{ 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb }, 
            zlink.ethernet.ETHER_TYPE_IPV4);"""

if old_str in code:
    with open('tests/perf_test.zig', 'w') as f:
        f.write(code.replace(old_str, new_str))
    print("Patched successfully")
else:
    print("Could not find old_str")
