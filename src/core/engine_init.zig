//! Engine 运行时状态分配与初始化逻辑。
/// 引擎运行时状态分配与初始化逻辑
const std = @import("std");
const builtin = @import("builtin");
const types = @import("types.zig");
const config_mod = @import("config.zig");
const session_table_mod = @import("../session/table.zig");
const deliver_mod = @import("../session/deliver.zig");
const spsc_ring_mod = @import("../mem/spsc_ring.zig");
const pool_mod = @import("../mem/pool.zig");
const buffer_mod = @import("../mem/buffer.zig");
const route_mod = @import("../l3/route.zig");
const arp_mod = @import("../l2/arp.zig");
const icmpv6_mod = @import("../l3/icmpv6.zig");
const traits_mod = @import("traits.zig");
const timer_mod = @import("../timer/timer.zig");
const event_mod = @import("event.zig");
const ipv4_reassembly = @import("../l3/ipv4_reassembly.zig");
const ipv6_reassembly = @import("../l3/ipv6_reassembly.zig");
const flow_ctrl_mod = @import("flow_ctrl.zig");
const helpers = @import("engine_helpers.zig");
const flow_cache = @import("engine_flow_cache.zig");
const dos_protection = @import("dos_protection.zig");

pub const Config = config_mod.Config;
pub const Event = event_mod.Event;
pub const Timer = timer_mod.Timer;
pub const TcpRxFlowCache = flow_cache.TcpRxFlowCache;
pub const UdpRxFlowCache = flow_cache.UdpRxFlowCache;
pub const RECV_READY_EVENT_IDX_INVALID = std.math.maxInt(u32);
pub const SEND_READY_EVENT_IDX_INVALID = std.math.maxInt(u32);

pub const InitRuntimeState = struct {
    conn_rx_queues: []deliver_mod.ConnRxQueue,
    rx_rings: []?*spsc_ring_mod.SpscRing,
    rx_ring_storage: []spsc_ring_mod.SpscRing,
    partial_rx: []anyopaque,
    recv_ready_event_idx: []u32,
    send_ready_event_idx: []u32,
    tcp_rx_flow_cache: TcpRxFlowCache,
    udp_rx_flow_cache: UdpRxFlowCache,
    pending_events: []Event,
};

pub inline fn prefaultSlice(bytes: []u8) void {
    var i: usize = 0;
    while (i < bytes.len) : (i += 4096) {
        bytes[i] = 0;
    }
}

pub fn allocRuntimeState(allocator: std.mem.Allocator, cfg: Config, sessions: *session_table_mod.SessionTable, comptime PartialRxState: type) types.Error!struct {
    conn_rx_queues: []deliver_mod.ConnRxQueue,
    rx_rings: []?*spsc_ring_mod.SpscRing,
    rx_ring_storage: []spsc_ring_mod.SpscRing,
    partial_rx: []PartialRxState,
    recv_ready_event_idx: []u32,
    send_ready_event_idx: []u32,
    tcp_rx_flow_cache: TcpRxFlowCache,
    udp_rx_flow_cache: UdpRxFlowCache,
    pending_events: []Event,
} {
    const handle_slots = sessions.totalHandleSlots();

    const conn_rx_queues = allocator.alloc(deliver_mod.ConnRxQueue, handle_slots) catch return types.Error.NoMem;
    errdefer allocator.free(conn_rx_queues);
    for (conn_rx_queues) |*queue| queue.* = try deliver_mod.ConnRxQueue.initWithAllocator(allocator, @intCast(cfg.tables.max_rx_frames_per_conn));
    errdefer {
        deliver_mod.deinitAllQueues(conn_rx_queues);
    }

    const rx_rings = allocator.alloc(?*spsc_ring_mod.SpscRing, handle_slots) catch return types.Error.NoMem;
    errdefer allocator.free(rx_rings);
    @memset(rx_rings, null);

    const rx_ring_storage = allocator.alloc(spsc_ring_mod.SpscRing, handle_slots) catch return types.Error.NoMem;
    errdefer allocator.free(rx_ring_storage);

    const partial_rx = allocator.alloc(PartialRxState, handle_slots) catch return types.Error.NoMem;
    errdefer allocator.free(partial_rx);
    @memset(partial_rx, .{ .pkt = null, .offset = 0 });

    const recv_ready_event_idx = allocator.alloc(u32, handle_slots) catch return types.Error.NoMem;
    errdefer allocator.free(recv_ready_event_idx);
    @memset(recv_ready_event_idx, RECV_READY_EVENT_IDX_INVALID);

    const send_ready_event_idx = allocator.alloc(u32, handle_slots) catch return types.Error.NoMem;
    errdefer allocator.free(send_ready_event_idx);
    @memset(send_ready_event_idx, SEND_READY_EVENT_IDX_INVALID);

    const pending_events = allocator.alloc(Event, helpers.eventCapacity(cfg)) catch return types.Error.NoMem;
    errdefer allocator.free(pending_events);

    var tcp_rx_flow_cache = try TcpRxFlowCache.init(allocator, if (cfg.tables.enable_rx_flow_cache) cfg.tables.max_tcp_conn else 0, handle_slots);
    errdefer tcp_rx_flow_cache.deinit();
    var udp_rx_flow_cache = try UdpRxFlowCache.init(allocator, if (cfg.tables.enable_rx_flow_cache) cfg.tables.max_udp_sessions else 0, handle_slots);
    errdefer udp_rx_flow_cache.deinit();

    return .{
        .conn_rx_queues = conn_rx_queues,
        .rx_rings = rx_rings,
        .rx_ring_storage = rx_ring_storage,
        .partial_rx = partial_rx,
        .recv_ready_event_idx = recv_ready_event_idx,
        .send_ready_event_idx = send_ready_event_idx,
        .tcp_rx_flow_cache = tcp_rx_flow_cache,
        .udp_rx_flow_cache = udp_rx_flow_cache,
        .pending_events = pending_events,
    };
}

pub fn deinitCachesAndPool(self: anytype) void {
    self.rx.tcp_rx_flow_cache.deinit();
    self.rx.udp_rx_flow_cache.deinit();
    if (self.tx.tx_buf_cache_count > 0) {
        self.pool.freeBatch(self.tx.tx_buf_cache[0..self.tx.tx_buf_cache_count]);
        self.tx.tx_buf_cache_count = 0;
    }
    self.pool.deinit();
}

pub fn initWithFullInto(
    comptime EngineType: type,
    comptime PartialRxStateType: type,
    out: *EngineType,
    allocator: std.mem.Allocator,
    cfg: Config,
    cc: traits_mod.CongestionControl,
    platform: traits_mod.Platform,
) types.Error!void {
    try config_mod.validate(&cfg);
    var sessions = try session_table_mod.SessionTable.initWithPlatform(allocator, cfg, platform);
    errdefer sessions.deinit();
    sessions.setLookupStatsEnabled(cfg.debug_mode);
    var timer = try Timer.initWithCapacity(allocator, cfg.tables.timer_capacity);
    errdefer timer.deinit();
    const runtime_state = try allocRuntimeState(allocator, cfg, &sessions, PartialRxStateType);
    prefaultSlice(std.mem.sliceAsBytes(runtime_state.pending_events));
    var tx_ring = try spsc_ring_mod.SpscRing.initWithOpt(allocator, helpers.ringCapacity(cfg), !cfg.single_threaded);
    errdefer tx_ring.deinit(allocator);
    var pool = try pool_mod.Pool.initWithConfig(allocator, 0, cfg.memory);
    errdefer pool.deinit();
    var routes = route_mod.RouteTable.init(allocator) catch return types.Error.NoMem;
    errdefer routes.deinit();
    var arp_cache = try arp_mod.ArpCache.init(allocator, cfg.tables.max_arp_entries);
    errdefer arp_cache.deinit();
    arp_cache.setTimeoutNs(@as(u64, cfg.timers.arp_cache_timeout_ms) * std.time.ns_per_ms);
    var ndp_cache = try icmpv6_mod.NeighborCache.init(allocator, cfg.tables.max_ndp_entries);
    errdefer ndp_cache.deinit();
    ndp_cache.setReachableTimeNs(@as(u64, cfg.timers.ndp_cache_timeout_ms) * std.time.ns_per_ms);
    var syn_cookie_key: [16]u8 = undefined;
    if (builtin.is_test) {
        @memcpy(&syn_cookie_key, "ZLinkSecretKey12");
    } else {
        platform.random(platform.ctx, &syn_cookie_key);
    }
    out.allocator = allocator;
    out.cfg = cfg;
    out.platform = platform;
    out.sessions = sessions;
    out.routes = routes;
    out.arp_cache = arp_cache;
    out.ndp_cache = ndp_cache;
    out.timer = timer;
    out.cc = cc;
    out.rx = .{
        .conn_rx_queues = runtime_state.conn_rx_queues,
        .rx_rings = runtime_state.rx_rings,
        .partial_rx = runtime_state.partial_rx,
        .tcp_rx_flow_cache = runtime_state.tcp_rx_flow_cache,
        .udp_rx_flow_cache = runtime_state.udp_rx_flow_cache,
        .reassembly = ipv4_reassembly.ReassemblyBuffer.init(allocator, cfg.reassembly.ipv4_max_entries, cfg.reassembly.ipv4_timeout_ns),
        .ipv6_reassembly = ipv6_reassembly.ReassemblyBuffer.init(allocator, cfg.reassembly.ipv6_max_entries, cfg.reassembly.ipv6_timeout_ns),
        .rx_ring_storage = runtime_state.rx_ring_storage,
    };
    out.stats = .{};
    out.perf_probe = .{};
    out.events = .{
        .pending_events = runtime_state.pending_events,
        .pending_event_head = 0,
        .pending_event_count = 0,
        .recv_ready_event_idx = runtime_state.recv_ready_event_idx,
        .send_ready_event_idx = runtime_state.send_ready_event_idx,
    };
    out.tx = .{
        .pending_tx = null,
        .pending_tx_data = undefined,
        .tx_ring = tx_ring,
        .tx_buf_cache = undefined,
        .tx_buf_cache_count = 0,
    };
    out.mem = .{};
    out.pool = pool;
    // P0-1: 注入 pending_queue 释放回调，ARP 条目驱逐/过期/删除时释放挂起的 PacketBuf
    arp_cache.setPendingFreeFn(@ptrCast(&out.pool), arpPendingFreeThunk);
    out.arp_cache = arp_cache;
    out.deadline = null;
    out.last_now_ns = 0;
    out.session_diag_enabled = false;
    if (std.c.getenv("ZLSTACK_TCP_SESSION_TRACE")) |v| {
        const span = std.mem.span(v);
        out.session_diag_enabled = span.len > 0 and !std.mem.eql(u8, span, "0");
    }
    out.arp_probe_next_ns = 0;
    out.syn_cookie_key = syn_cookie_key;
    out.gc_udp_index = 0;
    out.last_udp_gc_ns = 0;
    out.flow_ctrl = &flow_ctrl_mod.default_state;
    out.dos_protector = dos_protection.DosProtector.init(cfg.dos);
    out.shared_net_view = null;
    out.shared_flow_view = null;
    out.shared_session_view = null;
    out.shard_idx = 0;
    out.shared_flow_lookup_fn = null;
    out.shared_flow_lookup_ctx = null;
    out.shared_session_lookup_fn = null;
    out.shared_session_lookup_ctx = null;
}

pub fn initWithFullIntoFromShared(
    comptime EngineType: type,
    comptime PartialRxStateType: type,
    out: *EngineType,
    allocator: std.mem.Allocator,
    cfg: Config,
    cc: traits_mod.CongestionControl,
    platform: traits_mod.Platform,
    shared_net_view: ?*anyopaque,
    shared_flow_view: ?*anyopaque,
    shared_session_view: ?*anyopaque,
    shard_idx: usize,
    shared_flow_lookup_fn: ?EngineType.SharedFlowLookupFn,
    shared_flow_lookup_ctx: ?*anyopaque,
    shared_session_lookup_fn: ?EngineType.SharedSessionLookupFn,
    shared_session_lookup_ctx: ?*anyopaque,
) types.Error!void {
    try initWithFullInto(EngineType, PartialRxStateType, out, allocator, cfg, cc, platform);
    out.shared_net_view = shared_net_view;
    out.shared_flow_view = shared_flow_view;
    out.shared_session_view = shared_session_view;
    out.shard_idx = shard_idx;
    out.shared_flow_lookup_fn = shared_flow_lookup_fn;
    out.shared_flow_lookup_ctx = shared_flow_lookup_ctx;
    out.shared_session_lookup_fn = shared_session_lookup_fn;
    out.shared_session_lookup_ctx = shared_session_lookup_ctx;
}

/// ARP pending_queue 释放回调 thunk，适配 Pool.free 签名（P0-1）
fn arpPendingFreeThunk(ctx: *anyopaque, pkt: *buffer_mod.PacketBuf) void {
    const pool: *pool_mod.Pool = @ptrCast(@alignCast(ctx));
    pool.free(pkt);
}
