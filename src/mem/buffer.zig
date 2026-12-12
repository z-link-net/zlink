//! 网络数据包缓冲区模块。
///
/// 功能说明：
/// - 管理网络数据包的内存缓冲区
/// - 支持高效的头部添加和数据裁剪
/// - 支持引用计数实现零拷贝
///
/// 性能优化：
/// - Hot/Cold 数据分离，Hot 数据严格对齐到 64 字节 Cache Line
/// - 减少 Cache Miss，提升包处理性能
const std = @import("std");
const core = @import("../core/types.zig");

/// Cache Line 大小（x86_64 典型值）
const CACHE_LINE_SIZE = 64;

/// Hot 数据：包处理快速路径频繁访问的字段
/// 严格对齐到 64 字节 Cache Line，避免伪共享
pub const PacketBufHot = extern struct {
    // 8 + 8 + 2 + 2 + 2 + 2 + 2 + 1 + 1 + 1 + 3 + 8 + 4 + 20 = 64 字节
    buf_addr: [*]u8, // 8 bytes - 数据指针
    ol_flags: u64, // 8 bytes - 硬件卸载标志
    data_off: u16, // 2 bytes - 有效数据偏移
    data_len: u16, // 2 bytes - 有效数据长度
    buf_len: u16, // 2 bytes - 缓冲区总大小
    refcnt: u16, // 2 bytes - 引用计数
    owner_core: core.CoreId, // 2 bytes - 核心 ID
    l2_len: u8, // 1 byte
    l3_len: u8, // 1 byte
    l4_len: u8, // 1 byte
    _pad0: [3]u8 = [_]u8{0} ** 3, // 3 bytes - 对齐到 8 字节边界
    next: ?*PacketBuf = null, // 8 bytes - 链表指针（移入 Hot 避免链表遍历跨 Cache Line）
    seq: u32 = 0, // 4 bytes - TCP 序列号（移入 Hot 避免 TCP 排序跨 Cache Line）
    // 填充到 64 字节 Cache Line
    _padding: [20]u8 = [_]u8{0} ** 20,

    comptime {
        if (@sizeOf(PacketBufHot) != CACHE_LINE_SIZE) {
            @compileError("PacketBufHot must be exactly 64 bytes (one cache line)");
        }
    }
};

/// Cold 数据：包处理慢路径或控制路径访问的字段
pub const PacketBufCold = struct {
    tx_time_ns: u64, // 发送时间戳
    free_cb: ?*const fn (*PacketBuf) void = null, // 释放回调
    free_ctx: ?*anyopaque = null, // 释放上下文
    lease_queue: u16 = 0,
    lease_generation: u32 = 0,
    lease_id: u64 = 0,
    completion_cb: ?*const fn (*PacketBuf) void = null,
};

/// 完整的包缓冲区：Hot + Cold 分离
/// Hot 字段在前，严格对齐到 64 字节 Cache Line
/// Cold 字段在后，用于慢路径访问
/// 保持字段直接暴露以兼容现有代码
/// 使用 extern struct 防止 Zig 编译器重排字段
pub const PacketBuf = extern struct {
    // Hot 数据：包处理快速路径频繁访问的字段 (64 bytes)
    buf_addr: [*]u8, // 8 bytes - 数据指针
    ol_flags: u64, // 8 bytes - 硬件卸载标志
    data_off: u16, // 2 bytes - 有效数据偏移
    data_len: u16, // 2 bytes - 有效数据长度
    buf_len: u16, // 2 bytes - 缓冲区总大小
    refcnt: u16, // 2 bytes - 引用计数
    owner_core: core.CoreId, // 2 bytes - 核心 ID
    l2_len: u8, // 1 byte
    l3_len: u8, // 1 byte
    l4_len: u8, // 1 byte
    _pad0: [3]u8 = [_]u8{0} ** 3, // 3 bytes - 对齐到 8 字节边界
    next: ?*PacketBuf = null, // 8 bytes - 链表指针
    seq: u32 = 0, // 4 bytes - TCP 序列号
    _padding: [20]u8 = [_]u8{0} ** 20, // 20 bytes - 填充到 64 字节 Cache Line

    // Cold 数据：包处理慢路径或控制路径访问的字段
    tx_time_ns: u64 = 0, // 发送时间戳
    free_cb: ?*const fn (*PacketBuf) void = null, // 释放回调
    free_ctx: ?*anyopaque = null, // 释放上下文
    lease_queue: u16 = 0,
    lease_generation: u32 = 0,
    lease_id: u64 = 0,
    completion_cb: ?*const fn (*PacketBuf) void = null,

    comptime {
        // 验证 Hot 数据大小正好为一整个 Cache Line (64 字节)
        if (@offsetOf(PacketBuf, "tx_time_ns") != CACHE_LINE_SIZE) {
            @compileError("Hot data must be exactly 64 bytes (one cache line)");
        }
    }

    /// 初始化 Buffer
    pub fn init(addr: [*]u8) PacketBuf {
        return PacketBuf{
            .buf_addr = addr,
            .ol_flags = 0,
            .data_off = 0,
            .data_len = 0,
            .buf_len = 0,
            .refcnt = 1,
            .owner_core = 0,
            .l2_len = 0,
            .l3_len = 0,
            .l4_len = 0,
            ._pad0 = [_]u8{0} ** 3,
            .next = null,
            .seq = 0,
            ._padding = [_]u8{0} ** 20,
            .tx_time_ns = 0,
            .free_cb = null,
            .free_ctx = null,
            .lease_queue = 0,
            .lease_generation = 0,
            .lease_id = 0,
            .completion_cb = null,
        };
    }

    /// 重置 Buffer 用于复用（仅重置 Hot/Cold 关键字段，保留 buf_addr 和 buf_len）
    pub fn reset(self: *PacketBuf, owner: core.CoreId) void {
        self.owner_core = owner;
        self.ol_flags = 0;
        self.data_off = 0;
        self.data_len = 0;
        self.refcnt = 1;
        self.l2_len = 0;
        self.l3_len = 0;
        self.l4_len = 0;
        self.next = null;
        self.seq = 0;
        self.tx_time_ns = 0;
        self.free_cb = null;
        self.free_ctx = null;
        self.lease_queue = 0;
        self.lease_generation = 0;
        self.lease_id = 0;
        self.completion_cb = null;
    }

    // ============================================================================
    // 便捷方法
    // ============================================================================
    /// 获取数据包头部写入位置（返回 data_off 前的可用空间）
    pub fn head(self: *PacketBuf) []u8 {
        return self.buf_addr[self.data_off .. self.data_off + self.data_len];
    }

    /// 在数据包头部预留指定字节空间（向前移动 data_off），返回写入位置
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
pub const OL_TX_IP_CSUM: u64 = 1 << 3;
pub const OL_TX_TCP_CSUM: u64 = 1 << 4;
pub const OL_TX_UDP_CSUM: u64 = 1 << 5;
/// RX 包为 ARP 协议（由接收路径或分发路径设置，避免重复解析以太网头部）
pub const OL_RX_ARP: u64 = 1 << 6;
/// RX 包为网卡 RSC/GRO 硬件聚合产出的大段（阶段 A：由 backend 依 ol_flags 标记；
/// core/rx 对聚合大段走单段交付、单次 ACK/CC 快路径）。默认由 offload.rx_gro 门控。
pub const OL_RX_GRO: u64 = 1 << 7;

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

/// 设置 TCP 载荷长度标志位
pub fn setTcpPayloadLenFlag(buf: *Buffer, payload_len: u16) void {
    buf.ol_flags &= ~OL_META_TCP_PAYLOAD_LEN_MASK;
    buf.ol_flags |= (@as(u64, payload_len) << OL_META_TCP_PAYLOAD_LEN_SHIFT);
}

/// 获取 TCP 载荷长度标志位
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

test "buffer: buffer prepend and trim" {
    const testing = @import("std").testing;

    var data: [64]u8 = undefined;
    var buf = Buffer.init(&data);
    buf.data_off = 32;
    buf.buf_len = 64;

    _ = try prepend(&buf, 14);
    try testing.expectEqual(@as(u16, 18), buf.data_off);
    try testing.expectEqual(@as(u16, 14), buf.data_len);

    try trim(&buf, 4);
    try testing.expectEqual(@as(u16, 10), buf.data_len);
}

test "buffer: buffer append and pull" {
    const testing = @import("std").testing;

    var data: [64]u8 = undefined;
    var buf = Buffer.init(&data);
    buf.data_off = 32;
    buf.buf_len = 64;

    try append(&buf, "hello");
    try testing.expectEqual(@as(u16, 5), buf.data_len);

    try pull(&buf, 2);
    try testing.expectEqual(@as(u16, 3), buf.data_len);
    try testing.expectEqualSlices(u8, "llo", slice(&buf));
}

test "buffer: buffer copy and slice" {
    const testing = @import("std").testing;

    var data: [64]u8 = undefined;
    var buf = Buffer.init(&data);
    buf.data_off = 64;
    buf.buf_len = 64;

    try copyFrom(&buf, "test data");
    try testing.expectEqual(@as(u16, 9), buf.data_len);
    try testing.expectEqualSlices(u8, "test data", slice(&buf));
}

test "buffer: buffer ol_flags keeps offload and tcp payload metadata separated" {
    const testing = @import("std").testing;

    var data: [64]u8 = undefined;
    var buf = Buffer.init(&data);
    buf.data_off = 64;
    buf.buf_len = 64;

    buf.ol_flags = OL_RX_CSUM_OK | OL_TX_CSUM | OL_TX_TSO;
    setTcpPayloadLenFlag(&buf, 1460);

    try testing.expectEqual(@as(u16, 1460), getTcpPayloadLenFlag(&buf));
    try testing.expect((buf.ol_flags & OL_RX_CSUM_OK) != 0);
    try testing.expect((buf.ol_flags & OL_TX_CSUM) != 0);
    try testing.expect((buf.ol_flags & OL_TX_TSO) != 0);
}
