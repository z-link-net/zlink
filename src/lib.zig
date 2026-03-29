/// ZLink - 高性能网络协议栈框架
/// High-performance network stack framework
/// API层 - 用户接口
/// API layer - user interface
pub const api = @import("api/api.zig");

/// 核心模块
/// Core modules
pub const types = @import("core/types.zig");
pub const config = @import("core/config.zig");
pub const loop = @import("core/loop.zig");
pub const worker_ctx = @import("core/worker_ctx.zig");
pub const batch = @import("core/batch.zig");

/// 数据链路层 (L2)
/// Data link layer
pub const ethernet = @import("l2/ethernet.zig");
pub const arp = @import("l2/arp.zig");

/// 网络层 (L3)
/// Network layer
pub const ipv4 = @import("l3/ipv4.zig");
pub const ipv6 = @import("l3/ipv6.zig");
pub const icmpv6 = @import("l3/icmpv6.zig");
pub const iface = @import("l3/iface.zig");

/// 传输层 (L4)
/// Transport layer
pub const tcp = @import("tcp/tcp.zig");
pub const tcp_state = @import("tcp/state.zig");
pub const udp = @import("udp/udp.zig");

/// 会话管理
/// Session management
pub const session = @import("session/types.zig");
pub const session_table = @import("session/table.zig");
pub const deliver = @import("session/deliver.zig");

/// 内存管理
/// Memory management
pub const mem_pool = @import("mem/pool.zig");
pub const buffer = @import("mem/buffer.zig");

/// 网络接口
/// Network interface
pub const netif = @import("netif/netif.zig");

/// 定时器
/// Timer
pub const timer = @import("timer/timer.zig");
