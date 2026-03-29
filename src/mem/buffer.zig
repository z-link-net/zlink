/// 缓冲区模块
/// Buffer module for network packet data management
///
/// 功能说明：
/// - 管理网络数据包的内存缓冲区
/// - 支持高效的头部添加和数据裁剪
/// - 支持引用计数实现零拷贝
///
/// 设计特点：
/// - head指针从后向前增长，便于添加协议头
/// - 支持校验和卸载标记
const core = @import("../core/types.zig");

/// 缓冲区结构
/// Buffer structure for packet data
pub const Buffer = struct {
    /// 数据指针
    data: [*]u8,
    /// 数据起始偏移 (从后向前增长)
    head: u16,
    /// 数据长度
    len: u16,
    /// 缓冲区容量
    capacity: u16,
    /// 所属核心ID
    owner_core: core.CoreId,
    /// 引用计数
    refcnt: u16,
    /// 标志位
    flags: packed struct {
        /// 校验和已验证
        checksum_verified: bool = false,
        /// 校验和卸载使能
        checksum_offloaded: bool = false,
        _pad: u14 = 0,
    },
};

/// 获取缓冲区数据切片
/// Get data slice from buffer
/// 参数 buf: 缓冲区指针
/// 返回: 数据切片
pub fn slice(buf: *Buffer) []u8 {
    return buf.data[buf.head .. buf.head + buf.len];
}

/// 获取缓冲区数据只读切片
/// Get const data slice from buffer
/// 参数 buf: 缓冲区常量指针
/// 返回: 只读数据切片
pub fn sliceConst(buf: *const Buffer) []const u8 {
    return buf.data[buf.head .. buf.head + buf.len];
}

/// 在头部添加数据
/// Prepend data to buffer head
/// 参数 buf: 缓冲区指针
/// 参数 n: 要添加的字节数
/// 返回: 新增的数据切片
/// 错误: 如果head空间不足返回Invalid
pub fn prepend(buf: *Buffer, n: u16) core.Error![]u8 {
    if (n > buf.head) return core.Error.Invalid;
    buf.head -= n;
    buf.len += n;
    return buf.data[buf.head .. buf.head + n];
}

/// 从尾部移除数据
/// Trim data from buffer tail
/// 参数 buf: 缓冲区指针
/// 参数 n: 要移除的字节数
/// 错误: 如果n超过数据长度返回Invalid
pub fn trim(buf: *Buffer, n: u16) core.Error!void {
    if (n > buf.len) return core.Error.Invalid;
    buf.len -= n;
}

/// 从头部移除数据
/// Remove data from buffer head
/// 参数 buf: 缓冲区指针
/// 参数 n: 要移除的字节数
/// 错误: 如果n超过数据长度返回Invalid
pub fn pull(buf: *Buffer, n: u16) core.Error!void {
    if (n > buf.len) return core.Error.Invalid;
    buf.head += n;
    buf.len -= n;
}

/// 在尾部添加数据
/// Append data to buffer tail
/// 参数 buf: 缓冲区指针
/// 参数 data: 要添加的数据
/// 错误: 如果空间不足返回Invalid
pub fn append(buf: *Buffer, data: []const u8) core.Error!void {
    const tail = buf.head + buf.len;
    const end = tail + @as(u16, @intCast(data.len));
    if (end > buf.capacity) return core.Error.Invalid;

    const tail_slice = buf.data[tail..end];
    @memcpy(tail_slice, data);
    buf.len += @as(u16, @intCast(data.len));
}

/// 清空缓冲区
/// Clear buffer
/// 参数 buf: 缓冲区指针
pub fn clear(buf: *Buffer) void {
    buf.head = buf.capacity;
    buf.len = 0;
}

/// 复制数据到缓冲区
/// Copy data into buffer
/// 参数 buf: 缓冲区指针
/// 参数 data: 要复制的数据
/// 错误: 如果空间不足返回Invalid
pub fn copyFrom(buf: *Buffer, data: []const u8) core.Error!void {
    if (data.len > buf.capacity) return core.Error.Invalid;
    buf.head = @intCast(buf.capacity - @as(u16, @intCast(data.len)));
    buf.len = @intCast(data.len);
    @memcpy(buf.data[buf.head..buf.capacity], data);
}

/// 获取头部可用空间
/// Get available headroom
/// 参数 buf: 缓冲区常量指针
/// 返回: 头部可用字节数
pub fn headroom(buf: *const Buffer) u16 {
    return buf.head;
}

/// 获取尾部可用空间
/// Get available tailroom
/// 参数 buf: 缓冲区常量指针
/// 返回: 尾部可用字节数
pub fn tailroom(buf: *const Buffer) u16 {
    return buf.capacity - buf.head - buf.len;
}

test "buffer prepend and trim" {
    const testing = @import("std").testing;

    var data: [64]u8 = undefined;
    var buf = Buffer{
        .data = &data,
        .head = 32,
        .len = 0,
        .capacity = 64,
        .owner_core = 0,
        .refcnt = 1,
        .flags = .{},
    };

    _ = try prepend(&buf, 14);
    try testing.expectEqual(@as(u16, 18), buf.head);
    try testing.expectEqual(@as(u16, 14), buf.len);

    try trim(&buf, 4);
    try testing.expectEqual(@as(u16, 10), buf.len);
}

test "buffer append and pull" {
    const testing = @import("std").testing;

    var data: [64]u8 = undefined;
    var buf = Buffer{
        .data = &data,
        .head = 32,
        .len = 0,
        .capacity = 64,
        .owner_core = 0,
        .refcnt = 1,
        .flags = .{},
    };

    try append(&buf, "hello");
    try testing.expectEqual(@as(u16, 5), buf.len);

    try pull(&buf, 2);
    try testing.expectEqual(@as(u16, 3), buf.len);
    try testing.expectEqualSlices(u8, "llo", slice(&buf));
}

test "buffer copy and slice" {
    const testing = @import("std").testing;

    var data: [64]u8 = undefined;
    var buf = Buffer{
        .data = &data,
        .head = 64,
        .len = 0,
        .capacity = 64,
        .owner_core = 0,
        .refcnt = 1,
        .flags = .{},
    };

    try copyFrom(&buf, "test data");
    try testing.expectEqual(@as(u16, 9), buf.len);
    try testing.expectEqualSlices(u8, "test data", slice(&buf));
}
