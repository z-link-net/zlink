/// 引擎事件边界
/// Engine event boundary
///
/// 说明：
/// - 对外暴露协议核心库事件类型
/// - 当前复用 `session/types.zig` 中的事件定义
/// - 后续事件队列实现应收敛到 core 层

const session = @import("../session/types.zig");

pub const EventType = session.EventType;
pub const EventL3Proto = session.EventL3Proto;
pub const EventL4Proto = session.EventL4Proto;
pub const Event = session.Event;
pub const TxFrameMeta = session.TxFrameMeta;
pub const Stats = session.Stats;
