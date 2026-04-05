/// ZLink - 轻量化协议栈核心库
/// Lightweight protocol stack core library

/// 核心基础类型
/// Core public types
pub const types = @import("core/types.zig");
pub const Error = types.Error;
pub const Proto = types.Proto;
pub const MacAddr = types.MacAddr;
pub const Ipv4Addr = types.Ipv4Addr;
pub const Ipv6Addr = types.Ipv6Addr;
pub const Port = types.Port;

/// 新的 Engine 边界 (协议核心库主外立面)
/// New Engine boundary (Main facade of the protocol core)
///
/// 接口稳定性清单 (Stability Manifest):
/// - [FROZEN] 以下名称及其语义已冻结，禁止重命名或修改其基本借用生命周期契约：
///   `Engine`, `PacketView`, `ConnHandle`, `ListenerHandle`, `Event`, `Deadline`
/// - [STABLE] Engine 的接收与推进路径（`ingestFrame`, `advance`, `pollEvent`）参数与返回值签名保持稳定。
/// - [UNSTABLE] `TxFrameMeta` 等面向占位的发送参数（`writeNextTx` / `peekTx`）在 L4 协议补完后可能发生字段增删。
/// - [UNSTABLE] `Stats` 计数器种类可自由扩展，但不支持移除已有计数项。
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

/// 配置边界
/// Configuration boundary
pub const config = @import("core/config.zig");
pub const Config = config.Config;
pub const defaultConfig = config.defaultConfig;
pub const validateConfig = config.validate;
pub const calculateMemorySize = config.calculateMemorySize;

/// 协议相关内部结构，后续将继续收敛为稳定 handle / event / engine 边界
/// Protocol-facing structures that will be further consolidated into stable handle/event/engine APIs
pub const session = @import("session/types.zig");
pub const session_table = @import("session/table.zig");
pub const deliver = @import("session/deliver.zig");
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
pub const udp = @import("udp/udp.zig");
pub const tcp = @import("tcp/tcp.zig");
pub const tcp_state = @import("tcp/state.zig");

/// 内存管理
/// Memory management
pub const mem_pool = @import("mem/pool.zig");
pub const buffer = @import("mem/buffer.zig");

/// 定时器
/// Timer
pub const timer = @import("timer/timer.zig");
