/// ZLink - 轻量化协议栈核心库
/// Lightweight protocol stack core library
/// ═══════════════════════════════════════════════════════════
/// 项目定位：
///   zlink 是一个事件驱动的 L2-L4 协议处理引擎，负责：
///   - 以太网帧解析与构建（L2）
///   - ARP、IPv4、IPv6 协议处理（L3）
///   - TCP、UDP 传输层协议处理（L4）
///   - 会话管理与事件分发
///
/// 设计原则：
///   - 后端无关：不依赖 AF_XDP/TUN/TAP/DPDK 等具体 I/O 后端
///   - 外部驱动：无内置事件循环，由调用方控制时间推进
///   - 零拷贝：引用计数缓冲区，避免数据包拷贝
///   - O(1) 查找：三层哈希索引的会话表
///
/// 稳定主边界 (FROZEN)
/// 接口稳定性清单:
/// - 已冻结，禁止重命名或修改基本借用生命周期契约
/// ═══════════════════════════════════════════════════════════
pub const engine = @import("core/engine.zig");
pub const handles = @import("core/handles.zig");
pub const event = @import("core/event.zig");
pub const deadline = @import("core/deadline.zig");
pub const traits = @import("core/traits.zig");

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
pub const CongestionControl = traits.CongestionControl;

pub const flow_ctrl = @import("core/flow_ctrl.zig");
pub const FlowCtrlState = flow_ctrl.FlowCtrlState;
pub const dos_protection = @import("core/dos_protection.zig");
pub const resource = @import("core/resource.zig");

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
pub const ndp = @import("l3/ndp.zig");
pub const iface = @import("l3/iface.zig");
pub const route = @import("l3/route.zig");
pub const ipv4_reassembly = @import("l3/ipv4_reassembly.zig");
pub const ipv6_reassembly = @import("l3/ipv6_reassembly.zig");

pub const udp = @import("l4/udp/udp.zig");
pub const tcp = @import("l4/tcp/tcp.zig");
pub const tcp_state = @import("l4/tcp/tcp_state.zig");
pub const cc_newreno = @import("l4/tcp/cc_newreno.zig");
pub const tcp_scoreboard = @import("l4/tcp/tcp_scoreboard.zig");
pub const tcp_dsack = @import("l4/tcp/tcp_dsack.zig");
pub const bbr = @import("cc/bbr.zig");
pub const bbr2 = @import("cc/bbr2.zig");
pub const bbr_types = @import("cc/bbr_types.zig");
pub const estimator = @import("cc/estimator.zig");
pub const pacer = @import("cc/pacer.zig");

pub const buffer = @import("mem/buffer.zig");
pub const timer = @import("timer/timer.zig");

/// ═══════════════════════════════════════════════════════════
/// 会话类型 (STABLE)
/// Session types
/// ═══════════════════════════════════════════════════════════
pub const session_types = @import("session/types.zig");
pub const TcpState = session_types.TcpState;

/// ═══════════════════════════════════════════════════════════
/// 验证模块 (STABLE)
/// 输入验证功能
/// ═══════════════════════════════════════════════════════════
pub const validation = @import("core/validation.zig");

/// ═══════════════════════════════════════════════════════════
/// Internal-only (不应被文档推荐)
/// 仅供内部使用，接口可能随时变更
/// ═══════════════════════════════════════════════════════════
/// @internal
pub const batch = @import("core/batch.zig");
/// @internal
pub const mem_pool = @import("mem/pool.zig");
/// @internal
pub const tcp_rtx = @import("l4/tcp/tcp_rtx.zig");
/// @internal
pub const session_table = @import("session/table.zig");
/// @internal
pub const tcp_table = @import("session/tcp_table.zig");
/// @internal
pub const udp_table = @import("session/udp_table.zig");
/// @internal
pub const engine_tcp = @import("core/tcp/engine_tcp.zig");
/// @internal
pub const engine_session_api = @import("core/engine_session_api.zig");

/// 顶层收口入口：下游（zlstack 等）需要排队待发 TX 帧时使用本符号。
/// 不要按 core 模块名 engine_session_api 引用，否则内部文件重命名会破坏跨仓契约。
pub const setPendingTx = engine_session_api.setPendingTx;

// ─── 共享引擎类型 (Phase 2+) — 由 zlstack 共享引擎使用 ─────────────────
/// 共享流缓存查找结果，包含连接句柄及其所属 shard
pub const SharedFlowResult = engine.SharedFlowResult;
/// 跨 shard 流缓存查找回调
pub const SharedFlowLookupFn = engine.SharedFlowLookupFn;
/// 跨 shard 会话查找回调
pub const SharedSessionLookupFn = engine.SharedSessionLookupFn;

test "critical close event is preserved when queue is full" {
    const testing = @import("std").testing;
    const session_api = @import("core/engine_session_api.zig");

    var cfg = defaultConfig();
    cfg.tables.max_events = 1;

    var eng = try Engine.init(testing.allocator, cfg);
    defer eng.deinit();

    const conn = ConnHandle{ .slot = 1, .generation = 1 };
    try session_api.pushEvent(&eng, .{
        .typ = .recv_ready,
        .conn = conn,
        .l3_proto = .ipv4,
        .l4_proto = .tcp,
        .readable_bytes = 32,
    });
    try session_api.pushEvent(&eng, .{
        .typ = .closed,
        .conn = conn,
        .l3_proto = .ipv4,
        .l4_proto = .tcp,
    });

    const ev = eng.pollEvent() orelse return error.TestUnexpectedResult;
    try testing.expectEqual(EventType.closed, ev.typ);
}

test {
    @import("std").testing.refAllDecls(@This());
}

test {
    @import("std").testing.refAllDecls(flow_ctrl);
}

test {
    _ = @import("cc/bbr_test.zig");
}

test {
    _ = @import("l4/tcp/tcp_scoreboard_test.zig");
}

test {
    _ = @import("l3/ndp_test.zig");
}
