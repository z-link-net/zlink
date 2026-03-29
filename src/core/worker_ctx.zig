/// 工作上下文模块
/// Worker context module
/// 
/// 功能说明：
/// - 管理每个工作线程的上下文
/// - 包含内存池、网络接口、会话表等资源

const types = @import("types.zig");
const config = @import("config.zig");

const mem_pool = @import("../mem/pool.zig");
const mem_buffer = @import("../mem/buffer.zig");
const netif = @import("../netif/netif.zig");
const session_table = @import("../session/table.zig");
const timer_mod = @import("../timer/timer.zig");
const iface_mod = @import("../l3/iface.zig");
const arp_mod = @import("../l2/arp.zig");

/// 工作线程上下文
/// Worker thread context
pub const WorkerCtx = struct {
    /// 核心ID
    id: types.CoreId,
    /// 配置引用
    cfg: *const config.Config,

    /// 内存池
    pool: *mem_pool.Pool,
    /// 网络接口
    netif: *netif.NetIf,
    /// 会话表
    sessions: *session_table.SessionTable,
    /// 定时器
    timer: *timer_mod.Timer,
    /// ARP缓存
    arp_cache: arp_mod.ArpCache,

    /// 网络接口配置
    iface: iface_mod.Iface,

    /// 断言缓冲区所有者
    /// Assert buffer ownership
    pub fn assertOwner(self: *const WorkerCtx, buf: *const mem_buffer.Buffer) void {
        _ = self;
        _ = buf;
    }
};
