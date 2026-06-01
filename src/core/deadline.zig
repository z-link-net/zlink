/// Deadline 管理模块 —— 时间推进边界
/// Deadline and time-advance boundary
///
/// 说明：
/// - 协议核心库应被外部时间驱动，而不是自带 runtime loop
/// - `Deadline` 用于表达下一次需要推进协议时间的时刻
/// - 值为 null 表示当前无待处理的定时事件
/// - 外部驱动循环应据此决定下一次 poll 的等待时间
/// 协议 deadline
/// Protocol deadline
///
/// `null` 表示无需调度（当前无待处理的定时事件）；
/// 非 `null` 值表示外部驱动应在此时间点前再次调用协议推进接口。
pub const Deadline = ?u64;