/// 过渡期 runtime 上下文模块
/// Transitional runtime context module
///
/// 功能说明：
/// - 该模块属于当前仓库中的历史 runtime 方向残留
/// - 它聚合了轮询循环、网络后端、会话表等运行时资源
/// - 不是协议核心库推荐的稳定 public boundary
/// - 长期应由第 2 步用户态高性能协议栈项目接管

const types = @import("types.zig");
const config = @import("config.zig");

const mem_pool = @import("../mem/pool.zig");
const mem_buffer = @import("../mem/buffer.zig");
const netif = @import("../netif/netif.zig");
const session_table = @import("../session/table.zig");
const timer_mod = @import("../timer/timer.zig");
const iface_mod = @import("../l3/iface.zig");
const arp_mod = @import("../l2/arp.zig");

/// 过渡期工作线程上下文
/// Transitional worker runtime context
///
/// 注意：
/// - 当前很多协议代码仍通过 `WorkerCtx` 传递运行时资源
/// - 后续应被更窄的 Engine / protocol context 边界替代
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
    ///
    /// 当前为占位逻辑。
    /// This remains a placeholder in the transitional runtime path.
    pub fn assertOwner(self: *const WorkerCtx, buf: *const mem_buffer.Buffer) void {
        _ = self;
        _ = buf;
    }
};
