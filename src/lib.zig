/// ZLink - 轻量化协议栈核心库
/// Lightweight protocol stack core library
/// ═══════════════════════════════════════════════════════════
/// 稳定主边界 (FROZEN)
/// 接口稳定性清单:
/// - 已冻结，禁止重命名或修改基本借用生命周期契约
/// ═══════════════════════════════════════════════════════════
pub const engine = @import("core/engine.zig");
pub const handles = @import("core/handles.zig");
pub const event = @import("core/event.zig");
pub const deadline = @import("core/deadline.zig");

pub const Engine = engine.Engine;
pub const PacketView = engine.PacketView;
pub const ConnHandle = handles.ConnHandle;
pub const ListenerHandle = handles.ListenerHandle;
pub const Event = event.Event;
pub const EventType = event.EventType;
pub const EventL3Proto = event.EventL3Proto;
pub const EventL4Proto = event.EventL4Proto;
pub const TxFrameMeta = event.TxFrameMeta;
pub const Stats = event.Stats;
pub const Deadline = deadline.Deadline;

/// ═══════════════════════════════════════════════════════════
/// 配置边界 (STABLE)
/// 配置相关 API 保持稳定
/// ═══════════════════════════════════════════════════════════
pub const config = @import("core/config.zig");
pub const Config = config.Config;
pub const defaultConfig = config.defaultConfig;
pub const validateConfig = config.validate;
pub const calculateMemorySize = config.calculateMemorySize;

/// ═══════════════════════════════════════════════════════════
/// 协议模块 (STABLE - 字段语义可能微调)
/// L2-L4 协议解析/构建模块
/// ═══════════════════════════════════════════════════════════
pub const types = @import("core/types.zig");
pub const Error = types.Error;
pub const Proto = types.Proto;
pub const MacAddr = types.MacAddr;
pub const Ipv4Addr = types.Ipv4Addr;
pub const Ipv6Addr = types.Ipv6Addr;
pub const Port = types.Port;

pub const ethernet = @import("l2/ethernet.zig");
pub const arp = @import("l2/arp.zig");
pub const ipv4 = @import("l3/ipv4.zig");
pub const ipv6 = @import("l3/ipv6.zig");
pub const icmpv6 = @import("l3/icmpv6.zig");
pub const iface = @import("l3/iface.zig");

pub const udp = @import("udp/udp.zig");
pub const tcp = @import("tcp/tcp.zig");
pub const tcp_state = @import("tcp/tcp_state.zig");

pub const buffer = @import("mem/buffer.zig");
pub const timer = @import("timer/timer.zig");

/// ═══════════════════════════════════════════════════════════
/// 验证模块 (STABLE)
/// 输入验证功能
/// ═══════════════════════════════════════════════════════════
pub const validation = @import("core/validation.zig");

/// ═══════════════════════════════════════════════════════════
/// 资源限制模块 (STABLE)
/// 资源限制功能
/// ═══════════════════════════════════════════════════════════
pub const resource = @import("core/resource.zig");

/// ═══════════════════════════════════════════════════════════
/// DoS 防护模块 (STABLE)
/// DoS 攻击防护功能
/// ═══════════════════════════════════════════════════════════
pub const dos_protection = @import("core/dos_protection.zig");

/// ═══════════════════════════════════════════════════════════
/// 过渡期导出 (DEPRECATED - 后续将移除)
/// 内部实现细节，不应被外部直接使用
/// ═══════════════════════════════════════════════════════════
/// @deprecated 将迁入 Engine 内部或移除
pub const session = @import("session/types.zig");
/// @deprecated 将迁入 Engine 内部或移除
pub const session_table = @import("session/table.zig");
/// @deprecated 将迁入 Engine 内部或移除
pub const deliver = @import("session/deliver.zig");

/// ═══════════════════════════════════════════════════════════
/// Internal-only (不应被文档推荐)
/// 仅供内部使用，接口可能随时变更
/// ═══════════════════════════════════════════════════════════
/// @internal
pub const batch = @import("core/batch.zig");
/// @internal
pub const mem_pool = @import("mem/pool.zig");
