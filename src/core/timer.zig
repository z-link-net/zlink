/// 核心定时器接口 —— 环形时间轮
///
/// 提供基于时间轮的定时任务调度能力，用于协议引擎内部的各种超时管理：
/// - TCP 重传超时
/// - TCP 保活探测
/// - TCP TIME_WAIT 状态管理
/// - 会话清理
///
/// 设计约束：
/// - 单线程使用，无需加锁
/// - 每个 Tick 代表 10ms，精度满足网络协议需求
/// - 1024 个槽位，约 10.24 秒一个完整循环
///
/// 依赖边界：
/// - 依赖 core.types 模块
/// - 依赖 Zig 标准库分配器
const std = @import("std");
const core = @import("types.zig");

/// 任务类型
pub const TimerTask = union(enum) {
    /// TCP 重传任务，payload 为 pcb_id
    tcp_retransmit: u32,
    /// TCP 保活探测任务，payload 为 pcb_id
    tcp_keepalive: u32,
    /// TCP TIME_WAIT 状态到期任务，payload 为 pcb_id
    tcp_time_wait: u32,
    /// 会话清理任务，payload 为会话 ID
    session_cleanup: u32,
};

/// 简单的环形时间轮 (Single-level for now, optimized for latency)
/// 每个 Tick 代表 10ms，总共 1024 个槽位（约 10s 循环）
pub const TimingWheel = struct {
    /// 时间轮槽位数量
    const SLOT_COUNT = 1024;
    /// 每个 Tick 的毫秒数
    const TICK_MS = 10;

    /// 内存分配器，用于管理槽位中的任务列表
    allocator: std.mem.Allocator,
    /// 时间轮槽位数组，每个槽位存放该时刻到期的任务列表
    slots: [SLOT_COUNT]std.ArrayListUnmanaged(TimerTask),
    /// 当前 tick 计数，单调递增
    current_tick: u64 = 0,
    /// 上次处理时间（纳秒），用于计算需推进的 tick 数
    last_process_ns: u64 = 0,

    /// 初始化时间轮
    ///
    /// 参数：
    ///   allocator - 用于分配槽位任务列表的内存分配器
    ///
    /// 返回：指向已初始化时间轮的指针（堆分配）
    pub fn init(allocator: std.mem.Allocator) !*TimingWheel {
        const self = try allocator.create(TimingWheel);
        self.* = .{
            .allocator = allocator,
            .slots = [_]std.ArrayListUnmanaged(TimerTask){.{}} ** SLOT_COUNT,
            .current_tick = 0,
            .last_process_ns = 0,
        };
        return self;
    }

    /// 销毁时间轮，释放所有槽位中的任务列表和自身内存
    pub fn deinit(self: *TimingWheel) void {
        for (&self.slots) |*slot| {
            slot.deinit(self.allocator);
        }
        self.allocator.destroy(self);
    }

    /// 调度一个任务，在 delay_ms 后执行
    ///
    /// 参数：
    ///   delay_ms - 延迟毫秒数
    ///   task - 待调度的定时任务
    pub fn schedule(self: *TimingWheel, delay_ms: u64, task: TimerTask) !void {
        const ticks = delay_ms / TICK_MS;
        const target_slot = (self.current_tick + ticks) % SLOT_COUNT;
        try self.slots[target_slot].append(self.allocator, task);
    }

    /// 驱动时间轮，处理到期的任务
    ///
    /// 根据当前时间与上次处理时间的差值，计算出需要推进的 tick 数，
    /// 逐一处理每个到期槽位中的所有任务。
    ///
    /// 参数：
    ///   now_ns - 当前单调时间（纳秒）
    ///   context - 处理器回调的上下文参数
    ///   handler - 任务处理回调函数
    pub fn tick(self: *TimingWheel, now_ns: u64, context: anytype, handler: fn (@TypeOf(context), TimerTask) void) void {
        if (self.last_process_ns == 0) {
            self.last_process_ns = now_ns;
            return;
        }

        const elapsed_ms = (now_ns - self.last_process_ns) / 1_000_000;
        const ticks_to_process = elapsed_ms / TICK_MS;

        var i: u64 = 0;
        while (i < ticks_to_process) : (i += 1) {
            const slot_idx = self.current_tick % SLOT_COUNT;
            var slot = &self.slots[slot_idx];

            if (slot.items.len > 0) {
                for (slot.items) |task| {
                    handler(context, task);
                }
                slot.clearRetainingCapacity();
            }

            self.current_tick += 1;
        }

        self.last_process_ns += ticks_to_process * TICK_MS * 1_000_000;
    }
};