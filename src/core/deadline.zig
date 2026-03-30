/// deadline 与时间推进边界
/// Deadline and time-advance boundary
///
/// 说明：
/// - 协议核心库应被外部时间驱动，而不是自带 runtime loop
/// - `Deadline` 用于表达下一次需要推进协议时间的时刻

/// 协议 deadline
/// Protocol deadline
pub const Deadline = ?u64;
