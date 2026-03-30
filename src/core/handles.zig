/// 稳定句柄边界
/// Stable handle boundary
///
/// 说明：
/// - 对外暴露连接句柄与监听器句柄
/// - 当前复用 `session/types.zig` 中已经引入的稳定句柄定义
/// - 后续可将完整 handle 逻辑进一步从 session 层抽离到 core 层

const session = @import("../session/types.zig");

pub const HandleIndex = session.HandleIndex;
pub const HandleGeneration = session.HandleGeneration;
pub const ConnHandle = session.ConnHandle;
pub const ListenerHandle = session.ListenerHandle;
