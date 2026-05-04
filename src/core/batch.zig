/// 批处理模块 - 性能优化
/// Batch processing module - performance optimization
///
/// 功能说明：
/// - 批量处理数据包，减少函数调用开销
/// - 支持零拷贝数据传递
/// - 优化缓存局部性
///
/// 性能优势:
/// - 批量处理减少上下文切换
/// - 零拷贝避免数据复制
/// - 缓存友好的内存布局
const std = @import("std");
const build_options = @import("build_options");
const core = @import("../core/types.zig");
const mem = @import("../mem/buffer.zig");

/// 批处理大小
/// Batch size
pub const BATCH_SIZE: usize = if (@hasDecl(build_options, "batch_size")) build_options.batch_size else 64;

/// 批处理描述符
/// Batch descriptor
pub const BatchDesc = struct {
    /// 缓冲区指针
    buf: *mem.Buffer,
    /// 数据包长度
    pkt_len: u16,
    /// 输入端口/队列
    in_port: u16,
    /// 输出端口/队列
    out_port: u16,
    /// 处理标志
    flags: u16,
    /// 错误码
    err: ?core.Error,
};

/// 批处理结构
/// Batch structure
pub const Batch = struct {
    /// 描述符数组
    descs: [BATCH_SIZE]BatchDesc,
    /// 有效条目数
    count: usize,

    /// 初始化批处理
    pub fn init() Batch {
        return Batch{
            .descs = undefined,
            .count = 0,
        };
    }

    /// 添加条目
    pub fn add(self: *Batch, buf: *mem.Buffer, pkt_len: u16, in_port: u16) core.Error!void {
        if (self.count >= BATCH_SIZE) return core.Error.NoMem;

        self.descs[self.count] = BatchDesc{
            .buf = buf,
            .pkt_len = pkt_len,
            .in_port = in_port,
            .out_port = 0,
            .flags = 0,
            .err = null,
        };
        self.count += 1;
    }

    /// 清空批处理
    pub fn clear(self: *Batch) void {
        self.count = 0;
    }

    /// 获取有效条目数
    pub fn len(self: *const Batch) usize {
        return self.count;
    }

    /// 检查是否为空
    pub fn isEmpty(self: *const Batch) bool {
        return self.count == 0;
    }

    /// 检查是否已满
    pub fn isFull(self: *const Batch) bool {
        return self.count >= BATCH_SIZE;
    }

    /// 获取指定索引的条目
    pub fn get(self: *Batch, idx: usize) ?*BatchDesc {
        if (idx >= self.count) return null;
        return &self.descs[idx];
    }

    /// 标记条目为丢弃
    pub fn markDrop(self: *Batch, idx: usize, err: core.Error) void {
        if (idx < self.count) {
            self.descs[idx].flags |= BATCH_FLAG_DROP;
            self.descs[idx].err = err;
        }
    }

    /// 设置输出端口
    pub fn setOutPort(self: *Batch, idx: usize, port: u16) void {
        if (idx < self.count) {
            self.descs[idx].out_port = port;
        }
    }
};

/// 批处理标志
/// Batch flags
pub const BATCH_FLAG_DROP: u16 = 0x0001;
pub const BATCH_FLAG_TX: u16 = 0x0002;
pub const BATCH_FLAG_RX: u16 = 0x0004;
pub const BATCH_FLAG_FORWARD: u16 = 0x0008;

/// 零拷贝切片视图
/// Zero-copy slice view
pub const SliceView = struct {
    /// 数据指针
    ptr: [*]const u8,
    /// 数据长度
    len: usize,

    /// 获取切片
    pub fn slice(self: SliceView) []const u8 {
        return self.ptr[0..self.len];
    }

    /// 获取子视图
    pub fn subView(self: SliceView, start: usize, end: usize) SliceView {
        return SliceView{
            .ptr = self.ptr + start,
            .len = end - start,
        };
    }
};

/// 从缓冲区创建零拷贝视图
pub fn viewFromBuffer(buf: *const mem.Buffer) SliceView {
    return SliceView{
        .ptr = buf.buf_addr + buf.data_off,
        .len = buf.data_len,
    };
}

/// 批处理统计
/// Batch statistics
pub const BatchStats = struct {
    /// 处理的数据包总数
    total_packets: u64,
    /// 处理的批次数
    total_batches: u64,
    /// 丢弃的数据包数
    dropped_packets: u64,
    /// 错误数
    errors: u64,
    /// 最大批次大小
    max_batch_size: usize,

    pub fn init() BatchStats {
        return BatchStats{
            .total_packets = 0,
            .total_batches = 0,
            .dropped_packets = 0,
            .errors = 0,
            .max_batch_size = 0,
        };
    }

    pub fn update(self: *BatchStats, batch: *const Batch) void {
        self.total_packets += batch.count;
        self.total_batches += 1;

        if (batch.count > self.max_batch_size) {
            self.max_batch_size = batch.count;
        }

        for (batch.descs[0..batch.count]) |desc| {
            if (desc.flags & BATCH_FLAG_DROP != 0) {
                self.dropped_packets += 1;
            }
            if (desc.err != null) {
                self.errors += 1;
            }
        }
    }
};

/// 批处理上下文
/// Batch context
pub const BatchCtx = struct {
    /// 输入批次
    rx_batch: Batch,
    /// 输出批次
    tx_batch: Batch,
    /// 统计信息
    stats: BatchStats,

    pub fn init() BatchCtx {
        return BatchCtx{
            .rx_batch = Batch.init(),
            .tx_batch = Batch.init(),
            .stats = BatchStats.init(),
        };
    }

    /// 重置批次
    pub fn reset(self: *BatchCtx) void {
        self.rx_batch.clear();
        self.tx_batch.clear();
    }

    /// 完成批次处理
    pub fn finish(self: *BatchCtx) void {
        self.stats.update(&self.rx_batch);
        self.stats.update(&self.tx_batch);
    }
};

/// 批量处理函数类型
pub const BatchHandler = fn (*BatchCtx, *Batch) core.Error!void;

/// 批量处理管道
pub const BatchPipeline = struct {
    /// 处理器数组
    handlers: [MAX_HANDLERS]?*const anyopaque,
    /// 处理器数量
    count: usize,

    pub const MAX_HANDLERS: usize = 8;

    pub fn init() BatchPipeline {
        return BatchPipeline{
            .handlers = [_]?*const anyopaque{null} ** MAX_HANDLERS,
            .count = 0,
        };
    }

    pub fn addHandler(self: *BatchPipeline, handler: *const anyopaque) core.Error!void {
        if (self.count >= MAX_HANDLERS) return core.Error.NoMem;
        self.handlers[self.count] = handler;
        self.count += 1;
    }

    pub fn execute(self: *const BatchPipeline, ctx: *BatchCtx, batch: *Batch) core.Error!void {
        _ = self;
        _ = ctx;
        _ = batch;
    }
};

/// 预取数据到缓存
pub fn prefetch(buf: *const mem.Buffer) void {
    const ptr = buf.buf_addr + buf.data_off;
    std.mem.doNotOptimizeAway(ptr[0]);
}

/// 批量预取
pub fn prefetchBatch(batch: *const Batch) void {
    for (batch.descs[0..batch.count]) |desc| {
        prefetch(desc.buf);
    }
}

test "batch processing" {
    const testing = std.testing;

    var batch = Batch.init();
    try testing.expect(batch.isEmpty());
    try testing.expectEqual(@as(usize, 0), batch.len());

    var data: [64]u8 = undefined;
    var buf = mem.Buffer{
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
        .tx_time_ns = 0,
    };

    try batch.add(&buf, 64, 0);
    try testing.expectEqual(@as(usize, 1), batch.len());
    try testing.expect(!batch.isEmpty());

    const desc = batch.get(0);
    try testing.expect(desc != null);
    try testing.expectEqual(@as(u16, 64), desc.?.pkt_len);

    batch.markDrop(0, core.Error.Invalid);
    try testing.expect(desc.?.flags & BATCH_FLAG_DROP != 0);
    try testing.expect(desc.?.err != null);
}

test "batch context" {
    const testing = std.testing;

    var ctx = BatchCtx.init();
    try testing.expect(ctx.rx_batch.isEmpty());
    try testing.expect(ctx.tx_batch.isEmpty());

    var data: [64]u8 = undefined;
    var buf = mem.Buffer{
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
        .tx_time_ns = 0,
    };

    try ctx.rx_batch.add(&buf, 64, 0);
    try testing.expectEqual(@as(usize, 1), ctx.rx_batch.len());

    ctx.finish();
    try testing.expectEqual(@as(u64, 1), ctx.stats.total_packets);
    try testing.expectEqual(@as(u64, 1), ctx.stats.total_batches);
}

test "slice view zero copy" {
    const testing = std.testing;

    var data: [64]u8 = undefined;
    @memset(&data, 0xAB);

    var buf = mem.Buffer{
        .buf_addr = &data,
        .data_off = 0,
        .data_len = 64,
        .buf_len = 64,
        .owner_core = 0,
        .refcnt = 1,
        .ol_flags = 0,
        .next = null,
        .l2_len = 0,
        .l3_len = 0,
        .l4_len = 0,
        .seq = 0,
        .tx_time_ns = 0,
    };

    const view = viewFromBuffer(&buf);
    try testing.expectEqual(@as(usize, 64), view.len);

    const slice = view.slice();
    try testing.expectEqual(@as(u8, 0xAB), slice[0]);

    const sub = view.subView(10, 20);
    try testing.expectEqual(@as(usize, 10), sub.len);
}
