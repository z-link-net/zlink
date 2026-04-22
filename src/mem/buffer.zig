/// 缓冲区模块
/// Buffer module for network packet data management
///
/// 功能说明：
/// - 管理网络数据包的内存缓冲区
/// - 支持高效的头部添加和数据裁剪
/// - 支持引用计数实现零拷贝
const core = @import("../core/types.zig");

pub const PacketBuf = struct {
    buf_addr: [*]u8, // 预分配的底层物理内存起始指针 (如 2048 字节)
    buf_len: u16, // 缓冲区总大小

    data_off: u16, // 真实有效数据的偏移量 (发包预留 128 字节 headroom)
    data_len: u16, // 真实有效数据长度

    owner_core: core.CoreId, // 保留为了兼容旧的 core id 概念
    refcnt: u16, // 引用计数。当 = 0 时，由 pool 回收
    ol_flags: u64, // 硬件卸载标志 (TX_CSUM, TSO 等)

    next: ?*PacketBuf, // 链表指针，用于处理超过 MTU 的大包 (Scatter/Gather) 或队列

    // L2-L4 头部偏移辅助字段，解析时填充
    l2_len: u8,
    l3_len: u8,
    l4_len: u8,

    // TCP/UDP 辅助状态，用于传输层队列管理
    seq: u32,

    // 发送时间戳，用于 RTT 估算
    tx_time_ns: u64,

    /// 释放回调 (用于零拷贝对接)
    free_cb: ?*const fn (*PacketBuf) void = null,
    /// 释放回调上下文
    free_ctx: ?*anyopaque = null,

    pub fn head(self: *PacketBuf) []u8 {
        return self.buf_addr[self.data_off .. self.data_off + self.data_len];
    }

    pub fn prepend(self: *PacketBuf, len: u16) ![]u8 {
        if (self.data_off < len) return error.NoHeadroom;
        self.data_off -= len;
        self.data_len += len;
        return self.head()[0..len];
    }
};

pub const OL_RX_CSUM_OK: u64 = 1 << 0;
pub const OL_TX_CSUM: u64 = 1 << 1;
pub const OL_TX_TSO: u64 = 1 << 2;

pub const OL_META_TCP_PAYLOAD_LEN_SHIFT: u6 = 16;
pub const OL_META_TCP_PAYLOAD_LEN_MASK: u64 = @as(u64, 0xFFFF) << OL_META_TCP_PAYLOAD_LEN_SHIFT;

// 兼容别名
pub const Buffer = PacketBuf;

/// 获取缓冲区数据切片
pub fn slice(buf: *Buffer) []u8 {
    return buf.buf_addr[buf.data_off .. buf.data_off + buf.data_len];
}

/// 获取缓冲区数据只读切片
pub fn sliceConst(buf: *const Buffer) []const u8 {
    return buf.buf_addr[buf.data_off .. buf.data_off + buf.data_len];
}

/// 在头部添加数据
pub fn prepend(buf: *Buffer, n: u16) core.Error![]u8 {
    if (n > buf.data_off) return core.Error.Invalid;
    buf.data_off -= n;
    buf.data_len += n;
    return buf.buf_addr[buf.data_off .. buf.data_off + n];
}

/// 从尾部移除数据
pub fn trim(buf: *Buffer, n: u16) core.Error!void {
    if (n > buf.data_len) return core.Error.Invalid;
    buf.data_len -= n;
}

/// 从头部移除数据
pub fn pull(buf: *Buffer, n: u16) core.Error!void {
    if (n > buf.data_len) return core.Error.Invalid;
    buf.data_off += n;
    buf.data_len -= n;
}

/// 在尾部添加数据
pub fn append(buf: *Buffer, data: []const u8) core.Error!void {
    const tail = buf.data_off + buf.data_len;
    const end = tail + @as(u16, @intCast(data.len));
    if (end > buf.buf_len) return core.Error.Invalid;

    const tail_slice = buf.buf_addr[tail..end];
    @memcpy(tail_slice, data);
    buf.data_len += @as(u16, @intCast(data.len));
}

/// 清空缓冲区
pub fn clear(buf: *Buffer) void {
    buf.data_off = buf.buf_len;
    buf.data_len = 0;
}

pub fn setTcpPayloadLenFlag(buf: *Buffer, payload_len: u16) void {
    buf.ol_flags &= ~OL_META_TCP_PAYLOAD_LEN_MASK;
    buf.ol_flags |= (@as(u64, payload_len) << OL_META_TCP_PAYLOAD_LEN_SHIFT);
}

pub fn getTcpPayloadLenFlag(buf: *const Buffer) u16 {
    return @intCast((buf.ol_flags & OL_META_TCP_PAYLOAD_LEN_MASK) >> OL_META_TCP_PAYLOAD_LEN_SHIFT);
}

/// 复制数据到缓冲区
pub fn copyFrom(buf: *Buffer, data: []const u8) core.Error!void {
    if (data.len > buf.buf_len) return core.Error.Invalid;
    buf.data_off = @intCast(buf.buf_len - @as(u16, @intCast(data.len)));
    buf.data_len = @intCast(data.len);
    @memcpy(buf.buf_addr[buf.data_off..buf.buf_len], data);
}

/// 获取头部可用空间
pub fn headroom(buf: *const Buffer) u16 {
    return buf.data_off;
}

/// 获取尾部可用空间
pub fn tailroom(buf: *const Buffer) u16 {
    return buf.buf_len - buf.data_off - buf.data_len;
}

test "buffer prepend and trim" {
    const testing = @import("std").testing;

    var data: [64]u8 = undefined;
    var buf = Buffer{
        .buf_addr = &data,
        .data_off = 32,
        .data_len = 0,
        .buf_len = 64,
        .owner_core = 0,
        .refcnt = 1,
        .ol_flags = 0,
        .next = null,
        .l2_len = 0,
        .l3_len = 0,
        .l4_len = 0,
        .seq = 0,
    };

    _ = try prepend(&buf, 14);
    try testing.expectEqual(@as(u16, 18), buf.data_off);
    try testing.expectEqual(@as(u16, 14), buf.data_len);

    try trim(&buf, 4);
    try testing.expectEqual(@as(u16, 10), buf.data_len);
}

test "buffer append and pull" {
    const testing = @import("std").testing;

    var data: [64]u8 = undefined;
    var buf = Buffer{
        .buf_addr = &data,
        .data_off = 32,
        .data_len = 0,
        .buf_len = 64,
        .owner_core = 0,
        .refcnt = 1,
        .ol_flags = 0,
        .next = null,
        .l2_len = 0,
        .l3_len = 0,
        .l4_len = 0,
        .seq = 0,
    };

    try append(&buf, "hello");
    try testing.expectEqual(@as(u16, 5), buf.data_len);

    try pull(&buf, 2);
    try testing.expectEqual(@as(u16, 3), buf.data_len);
    try testing.expectEqualSlices(u8, "llo", slice(&buf));
}

test "buffer copy and slice" {
    const testing = @import("std").testing;

    var data: [64]u8 = undefined;
    var buf = Buffer{
        .buf_addr = &data,
        .data_off = 64,
        .data_len = 0,
        .buf_len = 64,
        .owner_core = 0,
        .refcnt = 1,
        .ol_flags = 0,
        .next = null,
        .l2_len = 0,
        .l3_len = 0,
        .l4_len = 0,
        .seq = 0,
    };

    try copyFrom(&buf, "test data");
    try testing.expectEqual(@as(u16, 9), buf.data_len);
    try testing.expectEqualSlices(u8, "test data", slice(&buf));
}

test "buffer ol_flags keeps offload and tcp payload metadata separated" {
    const testing = @import("std").testing;

    var data: [64]u8 = undefined;
    var buf = Buffer{
        .buf_addr = &data,
        .data_off = 64,
        .data_len = 0,
        .buf_len = 64,
        .owner_core = 0,
        .refcnt = 1,
        .ol_flags = 0,
        .next = null,
        .l2_len = 0,
        .l3_len = 0,
        .l4_len = 0,
        .seq = 0,
    };

    buf.ol_flags = OL_RX_CSUM_OK | OL_TX_CSUM | OL_TX_TSO;
    setTcpPayloadLenFlag(&buf, 1460);

    try testing.expectEqual(@as(u16, 1460), getTcpPayloadLenFlag(&buf));
    try testing.expect((buf.ol_flags & OL_RX_CSUM_OK) != 0);
    try testing.expect((buf.ol_flags & OL_TX_CSUM) != 0);
    try testing.expect((buf.ol_flags & OL_TX_TSO) != 0);
}
