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

/// 批处理大小（`ingestBatch` 的组批深度，可用 `-Dbatch_size` 覆盖）
/// Batch size
pub const BATCH_SIZE: usize = if (@hasDecl(build_options, "batch_size")) build_options.batch_size else 64;

/// 批量 RX 单次交付的段宽上限（`processFrameBatch` 的向量化批宽）
/// Batch RX segment width
///
/// 与 `BATCH_SIZE` 是两件事：`BATCH_SIZE` 只影响 `ingestBatch` 一次能组多深的批，
/// 而 `processFrameBatch` 每次只处理最多这么多帧，且其栈上分阶段数组
/// （`metas`/`tcp_ptrs`/`udp_ptrs`/`is_udp`/`l3_offs`）尺寸必须与它一致。
pub const BATCH_SEGMENT_LIMIT: usize = 64;

/// 批处理描述符
/// Batch descriptor
///
/// 描述单个数据包的元信息，包括缓冲区引用、端口信息和处理状态。
/// 在批处理生命周期中，每个条目对应一个待处理的数据包。
pub const BatchDesc = struct {
    /// 缓冲区指针（引用计数缓冲区，零拷贝传递）
    buf: *mem.Buffer,
    /// 数据包有效载荷长度（字节）
    pkt_len: u16,
    /// 输入端口号 / 入向队列标识
    in_port: u16,
    /// 输出端口号 / 出向队列标识
    out_port: u16,
    /// 批处理标志位（如 BATCH_FLAG_DROP / TX / RX / FORWARD）
    flags: u16,
    /// 可选错误码，处理过程中出错时设置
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

    /// 清空批处理，重置条目计数为 0（不释放缓冲区引用）
    pub fn clear(self: *Batch) void {
        self.count = 0;
    }

    /// 获取当前有效条目数
    pub fn len(self: *const Batch) usize {
        return self.count;
    }

    /// 检查批处理是否为空（无待处理条目）
    pub fn isEmpty(self: *const Batch) bool {
        return self.count == 0;
    }

    /// 检查批处理是否已满（达到 BATCH_SIZE 上限）
    pub fn isFull(self: *const Batch) bool {
        return self.count >= BATCH_SIZE;
    }

    /// 获取指定索引的条目描述符指针，越界时返回 null
    pub fn get(self: *Batch, idx: usize) ?*BatchDesc {
        if (idx >= self.count) return null;
        return &self.descs[idx];
    }

    /// 标记指定索引的条目为丢弃，并记录错误原因
    pub fn markDrop(self: *Batch, idx: usize, err: core.Error) void {
        if (idx < self.count) {
            self.descs[idx].flags |= BATCH_FLAG_DROP;
            self.descs[idx].err = err;
        }
    }

    /// 设置指定索引条目的输出端口号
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
///
/// 提供对数据包缓冲区的零拷贝只读访问。
/// 通过指针+长度对避免数据复制，支持高效的子视图切片操作。
pub const SliceView = struct {
    /// 数据指针（指向缓冲区有效数据起始位置）
    ptr: [*]const u8,
    /// 数据长度（字节数）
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

/// 从缓冲区创建零拷贝切片视图
///
/// 根据 Buffer 的数据偏移和有效数据长度，构造 SliceView 以提供只读访问。
/// 调用方需保证 Buffer 在视图生命周期内有效。
pub fn viewFromBuffer(buf: *const mem.Buffer) SliceView {
    return SliceView{
        .ptr = buf.buf_addr + buf.data_off,
        .len = buf.data_len,
    };
}

/// 批处理统计信息
/// Batch processing statistics
///
/// 追踪批处理管道的性能指标，包括吞吐量、丢弃率和错误计数。
/// 每次 finish() 调用时自动更新统计值。
pub const BatchStats = struct {
    /// 处理的数据包总数
    total_packets: u64,
    /// 处理的批次数
    total_batches: u64,
    /// 丢弃的数据包数
    dropped_packets: u64,
    /// 错误数
    errors: u64,
    /// 最大批次大小（峰值）
    max_batch_size: usize,

    /// 初始化批处理统计，所有计数器置零
    pub fn init() BatchStats {
        return BatchStats{
            .total_packets = 0,
            .total_batches = 0,
            .dropped_packets = 0,
            .errors = 0,
            .max_batch_size = 0,
        };
    }

    /// 用一批已完成处理的数据更新统计信息
    /// 累加总包数、批次数，更新峰值批次大小，并统计丢弃和错误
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

    /// 初始化批处理上下文，创建空的 RX/TX 批次和初始统计信息
    pub fn init() BatchCtx {
        return BatchCtx{
            .rx_batch = Batch.init(),
            .tx_batch = Batch.init(),
            .stats = BatchStats.init(),
        };
    }

    /// 重置批次，清空 RX 和 TX 批次（为下一轮处理做准备）
    pub fn reset(self: *BatchCtx) void {
        self.rx_batch.clear();
        self.tx_batch.clear();
    }

    /// 完成本轮批次处理，更新统计信息
    pub fn finish(self: *BatchCtx) void {
        self.stats.update(&self.rx_batch);
        self.stats.update(&self.tx_batch);
    }
};

/// 批量处理函数类型
///
/// 每个处理阶段通过此函数签名处理一个 Batch 的数据包。
/// - ctx:  批处理上下文，包含 RX/TX 批次和统计信息
/// - batch: 当前待处理的输入/输出批次
/// - 返回:  成功返回 void，失败返回 core.Error
pub const BatchHandler = fn (*BatchCtx, *Batch) core.Error!void;

/// 批量处理管道
///
/// 将多个 BatchHandler 串联为处理管线，按注册顺序依次执行。
/// 每个处理器接收上一阶段的输出作为输入，形成流水线处理模型。
pub const BatchPipeline = struct {
    /// 处理器函数指针数组（最多 MAX_HANDLERS 个）
    handlers: [MAX_HANDLERS]?*const anyopaque,
    /// 当前已注册的处理器数量
    count: usize,

    /// 最大处理器数量（限制管道深度，防止栈溢出）
    pub const MAX_HANDLERS: usize = 8;

    /// 初始化空管道，所有槽位置为 null
    pub fn init() BatchPipeline {
        return BatchPipeline{
            .handlers = [_]?*const anyopaque{null} ** MAX_HANDLERS,
            .count = 0,
        };
    }

    /// 注册处理器到管道末尾
    /// 当管道已满（count >= MAX_HANDLERS）时返回 NoMem 错误
    pub fn addHandler(self: *BatchPipeline, handler: *const anyopaque) core.Error!void {
        if (self.count >= MAX_HANDLERS) return core.Error.NoMem;
        self.handlers[self.count] = handler;
        self.count += 1;
    }

    /// 执行管道中的所有处理器（当前为桩函数，待实现）
    pub fn execute(self: *const BatchPipeline, ctx: *BatchCtx, batch: *Batch) core.Error!void {
        _ = self;
        _ = ctx;
        _ = batch;
    }
};

/// 预取缓冲区数据到 CPU 缓存
///
/// 通过读取缓冲区的第一个字节触发硬件预取，减少后续访问的缓存缺失。
/// 应在处理数据包前调用以隐藏内存访问延迟。
pub fn prefetch(buf: *const mem.Buffer) void {
    const ptr = buf.buf_addr + buf.data_off;
    std.mem.doNotOptimizeAway(ptr[0]);
}

/// 批量预取整个批次的缓冲区数据
///
/// 遍历批次中的所有描述符，依次预取各自的缓冲区数据。
/// 适用于批处理开始阶段，提前将数据加载到缓存中。
pub fn prefetchBatch(batch: *const Batch) void {
    for (batch.descs[0..batch.count]) |desc| {
        prefetch(desc.buf);
    }
}

test "batch: batch processing" {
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

test "batch: batch context" {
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
    try testing.expectEqual(@as(u64, 2), ctx.stats.total_batches);
}

test "batch: slice view zero copy" {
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

// ZL-15：段宽必须是显式符号，文档与栈上分阶段数组都引用它
test "batch: BATCH_SEGMENT_LIMIT is the vectorized batch width" {
    const testing = @import("std").testing;
    try testing.expectEqual(@as(usize, 64), BATCH_SEGMENT_LIMIT);
    // 批深与段宽是两个概念：-Dbatch_size 只改 BATCH_SIZE
    try testing.expect(BATCH_SIZE >= 1);
}
