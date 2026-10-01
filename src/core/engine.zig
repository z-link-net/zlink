/// 协议核心引擎边界
/// Protocol core engine boundary
///
/// 说明：
/// - 这是当前仓库收边界后的目标 public API 入口
/// - 当前仅提供最小可编译骨架，不实现完整协议逻辑
/// - 后续协议模块应逐步围绕该边界收敛
///
/// 子模块职责分工（内部组织，不暴露为 public 边界）：
/// - engine_rx.zig   — 接收路径：帧解析、L3/L4 分发、会话匹配
/// - engine_tx.zig   — 发送路径：帧序列化、头构建
/// - engine_time.zig — 时间管理：定时器轮询、deadline 推进
/// - （事件与会话管理逻辑保留在本文件，因需要访问 Engine 字段）
///
/// ═══════════════════════════════════════════════════════════
/// 接口稳定性清单 (Stability Manifest)
/// ═══════════════════════════════════════════════════════════
///
/// [FROZEN] 已冻结接口
/// - 以下名称及其语义已冻结，禁止重命名或修改基本借用生命周期契约：
///   `Engine`, `PacketView`, `ConnHandle`, `ListenerHandle`, `Event`, `Deadline`
/// - Engine 的核心方法签名保持稳定：
///   `init(allocator, cfg)`, `deinit()`, `ingestBatch(frames, now)`, `advance(now)`, `pollEvent()`
///
/// [STABLE] 稳定接口
/// - Engine 的接收与推进路径参数与返回值签名保持稳定
/// - `Config` 结构体字段语义稳定，可扩展新字段
/// - `Stats` 计数器种类可自由扩展，但不支持移除已有计数项
///
/// [UNSTABLE] 不稳定接口
/// - `TxFrameMeta` 等发送参数在 L4 协议补完后可能发生字段增删
/// - `pending_tx`, `pending_tx_data` 等内部字段可能重构
/// - `handleUdpRx`, `handleTcpRx` 等内部处理方法可能继续重构
///
/// [INTERNAL] 内部接口
/// - `engine_rx.zig`, `engine_tx.zig`, `engine_time.zig` 为内部实现
/// - 不应被外部直接引用
/// - 接口可能随时变更
///
/// ═══════════════════════════════════════════════════════════
const std = @import("std");
const builtin = @import("builtin");
const types = @import("types.zig");
const config_mod = @import("config.zig");
const handles = @import("handles.zig");
const event_mod = @import("event.zig");
const deadline_mod = @import("deadline.zig");
const timer_mod = @import("../timer/timer.zig");
const traits_mod = @import("traits.zig");
const session_table_mod = @import("../session/table.zig");
const tcp_syn_cookie = @import("../l4/tcp/tcp_syn_cookie.zig");
const deliver_mod = @import("../session/deliver.zig");
const buffer_mod = @import("../mem/buffer.zig");
const ethernet = @import("../l2/ethernet.zig");
const ipv4_mod = @import("../l3/ipv4.zig");
const ipv6_mod = @import("../l3/ipv6.zig");
const udp_mod = @import("../l4/udp/udp.zig");
const icmpv6_mod = @import("../l3/icmpv6.zig");
const batch_mod = @import("batch.zig");
const route_mod = @import("../l3/route.zig");
const arp_mod = @import("../l2/arp.zig");
const tcp_mod = @import("../l4/tcp/tcp.zig");
const ipv4_reassembly = @import("../l3/ipv4_reassembly.zig");
const flow_ctrl_mod = @import("flow_ctrl.zig");

// ─── 内部子模块（私有，不通过 lib.zig 暴露） ──────────────────────────────────
const rx_impl = @import("engine_rx.zig");
const time_impl = @import("engine_time.zig");
const tcp_impl = @import("engine_tcp.zig");
const icmp_impl = @import("engine_icmp.zig");
const helpers = @import("engine_helpers.zig");
const event_api = @import("engine_event.zig");
const session_types = @import("../session/types.zig");
const session_api = @import("engine_session_api.zig");
const tx_compat = @import("engine_tx_compat.zig");

pub const Config = config_mod.Config;
pub const ConnHandle = handles.ConnHandle;
pub const ListenerHandle = handles.ListenerHandle;
pub const Event = event_mod.Event;
pub const EventType = event_mod.EventType;
pub const EventL3Proto = event_mod.EventL3Proto;
pub const EventL4Proto = event_mod.EventL4Proto;
pub const TxFrameMeta = event_mod.TxFrameMeta;
pub const Stats = event_mod.Stats;
pub const Deadline = deadline_mod.Deadline;
pub const SessionTable = session_table_mod.SessionTable;
pub const Timer = timer_mod.Timer;

// ─── 共享流缓存回调 (Phase 2+) ──────────────────────────────────────────────
/// 共享流缓存查找结果 (Phase 2+ 增强)
/// 包含连接句柄及其所属 shard，用于跨 shard 安全读取
pub const SharedFlowResult = struct {
    conn: ConnHandle,
    shard_idx: usize,
};

/// 跨 shard 流缓存查找回调 (Phase 2+)
/// 当本地 TcpRxFlowCache/UdpRxFlowCache miss 时调用，
/// 由 zlstack 运行时提供 SharedFlowCache 实现。
/// 回调返回 ?SharedFlowResult: null 表示共享缓存也 miss。
pub const SharedFlowLookupFn = *const fn (
    ctx: *anyopaque,
    src_ip: u32,
    dst_ip: u32,
    src_port: types.Port,
    dst_port: types.Port,
) ?SharedFlowResult;

/// 跨 shard 会话查找回调 (Phase 3+)
/// 当本地 SessionTable lookup miss 且 flow cache 也 miss 时调用，
/// 由 zlstack 运行时遍历所有 shard 的 zlink Engine session table。
/// 返回 ?SharedFlowResult: null 表示所有 shard 都 miss。
pub const SharedSessionLookupFn = *const fn (
    ctx: *anyopaque,
    dst_ip: u32,
    dst_port: types.Port,
    src_ip: u32,
    src_port: types.Port,
    proto: u8,
    flow_hash: u32,
) ?SharedFlowResult;

pub const PerfProbe = struct {
    process_frame_batch_ns: u64 = 0,
    process_frame_ns: u64 = 0,
    l2_parse_ns: u64 = 0,
    l3_parse_ns: u64 = 0,
    tcp_dispatch_ns: u64 = 0,
    tcp_dispatch_fast_path_ns: u64 = 0,
    tcp_dispatch_fast_path_calls: u64 = 0,
    tcp_dispatch_generic_path_ns: u64 = 0,
    tcp_dispatch_generic_path_calls: u64 = 0,
    tcp_dispatch_ctrl_path_ns: u64 = 0,
    tcp_dispatch_ctrl_path_calls: u64 = 0,
    tcp_parse_ns: u64 = 0,
    session_lookup_ns: u64 = 0,
    session_lookup_cache_hit_ns: u64 = 0,
    session_lookup_cache_hit_calls: u64 = 0,
    session_lookup_cache_miss_ns: u64 = 0,
    session_lookup_cache_miss_calls: u64 = 0,
    session_lookup_table_probe_ns: u64 = 0,
    session_lookup_table_probe_calls: u64 = 0,
    session_lookup_cache_key_build_ns: u64 = 0,
    session_lookup_cache_key_build_calls: u64 = 0,
    session_lookup_cache_hash_probe_ns: u64 = 0,
    session_lookup_cache_hash_probe_calls: u64 = 0,
    session_lookup_last_flow_hit_ns: u64 = 0,
    session_lookup_last_flow_hit_calls: u64 = 0,
    tcp_session_lookup_flow_cache_ns: u64 = 0,
    tcp_session_lookup_flow_cache_calls: u64 = 0,
    tcp_session_lookup_unified_ns: u64 = 0,
    tcp_session_lookup_unified_calls: u64 = 0,
    tcp_session_lookup_tuple_ns: u64 = 0,
    tcp_session_lookup_tuple_calls: u64 = 0,
    tcp_session_lookup_pending_ns: u64 = 0,
    tcp_session_lookup_pending_calls: u64 = 0,
    tcp_session_lookup_wildcard_ns: u64 = 0,
    tcp_session_lookup_wildcard_calls: u64 = 0,
    tcp_session_lookup_ipv6_tuple_ns: u64 = 0,
    tcp_session_lookup_ipv6_tuple_calls: u64 = 0,
    tcp_ctrl_syn_ns: u64 = 0,
    tcp_ctrl_syn_calls: u64 = 0,
    tcp_ctrl_ack_ns: u64 = 0,
    tcp_ctrl_ack_calls: u64 = 0,
    tcp_ctrl_fin_ns: u64 = 0,
    tcp_ctrl_fin_calls: u64 = 0,
    tcp_ctrl_rst_ns: u64 = 0,
    tcp_ctrl_rst_calls: u64 = 0,
    tcp_syn_cookie_verify_ns: u64 = 0,
    tcp_syn_cookie_verify_calls: u64 = 0,
    tcp_accept_enqueue_ns: u64 = 0,
    tcp_accept_enqueue_calls: u64 = 0,
    tcp_synack_build_ns: u64 = 0,
    tcp_synack_build_calls: u64 = 0,
    tcp_synack_tx_ring_push_ns: u64 = 0,
    tcp_synack_tx_ring_push_calls: u64 = 0,
    tcp_syn_listener_lookup_ns: u64 = 0,
    tcp_syn_listener_lookup_calls: u64 = 0,
    tcp_syn_rx_classify_ns: u64 = 0,
    tcp_syn_rx_classify_calls: u64 = 0,
    tcp_syn_rx_exact_match_ns: u64 = 0,
    tcp_syn_rx_exact_match_calls: u64 = 0,
    tcp_syn_rx_listener_lookup_ns: u64 = 0,
    tcp_syn_rx_listener_lookup_calls: u64 = 0,
    tcp_syn_rx_tx_meta_build_ns: u64 = 0,
    tcp_syn_rx_tx_meta_build_calls: u64 = 0,
    tcp_syn_accept_ready_total_ns: u64 = 0,
    tcp_syn_accept_ready_total_calls: u64 = 0,
    tcp_syn_accept_enqueue_branch_ns: u64 = 0,
    tcp_syn_accept_enqueue_branch_calls: u64 = 0,
    tcp_syn_synack_branch_total_ns: u64 = 0,
    tcp_syn_synack_branch_total_calls: u64 = 0,
    tcp_syn_listener_syn_cookie_branch_total_ns: u64 = 0,
    tcp_syn_listener_syn_cookie_branch_total_calls: u64 = 0,
    tcp_syn_accept_event_emit_ns: u64 = 0,
    tcp_syn_accept_event_emit_calls: u64 = 0,
    tcp_state_path_ns: u64 = 0,
    ring_ops_ns: u64 = 0,
    packets: u64 = 0,
    engine_send_calls: u64 = 0,
    queue_tx_frame_calls: u64 = 0,
    push_event_recv_ready_calls: u64 = 0,
    push_event_send_ready_calls: u64 = 0,
    push_event_connected_calls: u64 = 0,
    poll_event_connected_calls: u64 = 0,
    last_flow_hash: u32 = 0,
    last_conn_handle: ConnHandle = ConnHandle.invalid(),
};

const TcpRxFlowCacheEntry = struct {
    src_ip: u32 = 0,
    dst_ip: u32 = 0,
    src_port: types.Port = 0,
    dst_port: types.Port = 0,
    conn: ConnHandle = ConnHandle.invalid(),
};

const UdpRxFlowCacheEntry = struct {
    dst_ip: u32 = 0,
    dst_port: types.Port = 0,
    src_ip: u32 = 0,
    src_port: types.Port = 0,
    conn: ConnHandle = ConnHandle.invalid(),
};

const FLOW_CACHE_WAYS = 8;

// A PacketBuf whose protocol view was already advanced must never be sent
// through the L2 fallback. Keep the observation bounded so a corrupted or
// replayed RX item cannot flood the Debug log.
var mutated_rx_fallback_diag = std.atomic.Value(u32).init(0);
var ingest_tcp_diag = std.atomic.Value(u32).init(0);

const TcpRxFlowCacheSet = struct {
    entries: [FLOW_CACHE_WAYS]TcpRxFlowCacheEntry = [_]TcpRxFlowCacheEntry{.{}} ** FLOW_CACHE_WAYS,
};

const TcpRxFlowCache = struct {
    allocator: std.mem.Allocator,
    sets: []TcpRxFlowCacheSet,
    conn_to_index: []usize,
    invalid_index: usize,
    mask: usize,

    /// 初始化流缓存条目
    pub fn init(allocator: std.mem.Allocator, entry_count: usize, handle_slots: usize) !TcpRxFlowCache {
        var set_count: usize = 1;
        if (entry_count >= 8) {
            set_count = entry_count / 8;
            if ((set_count & (set_count - 1)) != 0) {
                var p: usize = 1;
                while (p < set_count) : (p <<= 1) {}
                set_count = p;
            }
        }
        const sets = allocator.alloc(TcpRxFlowCacheSet, set_count) catch return types.Error.NoMem;
        errdefer allocator.free(sets);
        for (sets) |*set| {
            set.* = .{};
        }
        const conn_to_index = allocator.alloc(usize, handle_slots) catch return types.Error.NoMem;
        errdefer allocator.free(conn_to_index);
        const invalid_index = set_count * FLOW_CACHE_WAYS;
        @memset(conn_to_index, invalid_index);
        return .{
            .allocator = allocator,
            .sets = sets,
            .conn_to_index = conn_to_index,
            .invalid_index = invalid_index,
            .mask = set_count - 1,
        };
    }

    /// 释放流缓存条目资源
    pub fn deinit(self: *TcpRxFlowCache) void {
        self.allocator.free(self.sets);
        self.allocator.free(self.conn_to_index);
    }

    /// 计算流哈希（内联优化）
    /// Calculate flow hash (inline optimization)
    pub inline fn flowHash(src_ip: u32, dst_ip: u32, src_port: types.Port, dst_port: types.Port, mask: usize) usize {
        var h: usize = @as(usize, src_ip) *% 2654435761;
        h ^= @as(usize, dst_ip) *% 2246822519;
        h ^= @as(usize, src_port) *% 3266489917;
        h ^= @as(usize, dst_port) *% 668265263;
        return h & mask;
    }

    /// 查找流缓存条目
    /// Lookup flow cache entry
    pub fn lookup(self: *TcpRxFlowCache, src_ip: u32, dst_ip: u32, src_port: types.Port, dst_port: types.Port) ?ConnHandle {
        if (self.sets.len == 0) return null;
        const set_idx = flowHash(src_ip, dst_ip, src_port, dst_port, self.mask);
        const set = &self.sets[set_idx];
        inline for (0..FLOW_CACHE_WAYS) |way| {
            const entry = &set.entries[way];
            if (entry.src_ip == src_ip and entry.dst_ip == dst_ip and entry.src_port == src_port and entry.dst_port == dst_port) {
                return entry.conn;
            }
        }
        return null;
    }

    /// 插入流缓存条目
    pub fn insert(self: *TcpRxFlowCache, src_ip: u32, dst_ip: u32, src_port: types.Port, dst_port: types.Port, conn: ConnHandle) void {
        if (self.sets.len == 0) return;
        const set_idx = flowHash(src_ip, dst_ip, src_port, dst_port, self.mask);
        const set = &self.sets[set_idx];

        inline for (0..FLOW_CACHE_WAYS) |way| {
            const entry = &set.entries[way];
            if (entry.src_ip == src_ip and entry.dst_ip == dst_ip and entry.src_port == src_port and entry.dst_port == dst_port) {
                entry.conn = conn;
                if (conn.slot < self.conn_to_index.len) {
                    self.conn_to_index[conn.slot] = set_idx * FLOW_CACHE_WAYS + way;
                }
                return;
            }
        }

        var target_way: ?usize = null;
        inline for (0..FLOW_CACHE_WAYS) |way| {
            if (!set.entries[way].conn.isValid()) {
                target_way = way;
            }
        }

        const final_way = target_way orelse blk: {
            const evict_way = (src_ip ^ dst_ip ^ src_port ^ dst_port) % FLOW_CACHE_WAYS;
            const evicted_entry = &set.entries[evict_way];
            if (evicted_entry.conn.slot < self.conn_to_index.len) {
                self.conn_to_index[evicted_entry.conn.slot] = self.invalid_index;
            }
            break :blk evict_way;
        };

        const entry = &set.entries[final_way];
        entry.* = .{
            .src_ip = src_ip,
            .dst_ip = dst_ip,
            .src_port = src_port,
            .dst_port = dst_port,
            .conn = conn,
        };
        if (conn.slot < self.conn_to_index.len) {
            self.conn_to_index[conn.slot] = set_idx * FLOW_CACHE_WAYS + final_way;
        }
    }

    /// 使指定连接的缓存条目失效（O(1) 时间复杂度）
    /// Invalidate cache entries for a given connection in O(1) time
    pub fn invalidate(self: *TcpRxFlowCache, conn: ConnHandle) void {
        if (self.sets.len == 0) return;
        if (conn.slot >= self.conn_to_index.len) return;
        const idx = self.conn_to_index[conn.slot];
        if (idx < self.invalid_index) {
            const set_idx = idx / FLOW_CACHE_WAYS;
            const way_idx = idx % FLOW_CACHE_WAYS;
            const entry = &self.sets[set_idx].entries[way_idx];
            if (entry.conn.slot == conn.slot) {
                entry.* = .{};
                self.conn_to_index[conn.slot] = self.invalid_index;
            }
        }
    }
};

const UdpRxFlowCacheSet = struct {
    entries: [FLOW_CACHE_WAYS]UdpRxFlowCacheEntry = [_]UdpRxFlowCacheEntry{.{}} ** FLOW_CACHE_WAYS,
};

const UdpRxFlowCache = struct {
    allocator: std.mem.Allocator,
    sets: []UdpRxFlowCacheSet,
    conn_to_index: []usize,
    invalid_index: usize,
    mask: usize,

    /// 初始化 Engine 实例（分配所有内部资源）
    pub fn init(allocator: std.mem.Allocator, entry_count: usize, handle_slots: usize) !UdpRxFlowCache {
        var set_count: usize = 1;
        if (entry_count >= 4) {
            set_count = entry_count / 4;
            if ((set_count & (set_count - 1)) != 0) {
                var p: usize = 1;
                while (p < set_count) : (p <<= 1) {}
                set_count = p;
            }
        }
        const sets = allocator.alloc(UdpRxFlowCacheSet, set_count) catch return types.Error.NoMem;
        errdefer allocator.free(sets);
        for (sets) |*set| {
            set.* = .{};
        }
        const conn_to_index = allocator.alloc(usize, handle_slots) catch return types.Error.NoMem;
        errdefer allocator.free(conn_to_index);
        const invalid_index = set_count * FLOW_CACHE_WAYS;
        @memset(conn_to_index, invalid_index);
        return .{
            .allocator = allocator,
            .sets = sets,
            .conn_to_index = conn_to_index,
            .invalid_index = invalid_index,
            .mask = set_count - 1,
        };
    }

    /// 释放 Engine 占用的所有资源
    pub fn deinit(self: *UdpRxFlowCache) void {
        self.allocator.free(self.sets);
        self.allocator.free(self.conn_to_index);
    }

    inline fn flowHash(dst_ip: u32, dst_port: types.Port, src_ip: u32, src_port: types.Port, mask: usize) usize {
        var h: usize = @as(usize, dst_ip) *% 2654435761;
        h ^= @as(usize, dst_port) *% 2246822519;
        h ^= @as(usize, src_ip) *% 3266489917;
        h ^= @as(usize, src_port) *% 668265263;
        return h & mask;
    }

    /// 查找流缓存中的 TCP 连接
    pub fn lookup(self: *UdpRxFlowCache, dst_ip: u32, dst_port: types.Port, src_ip: u32, src_port: types.Port) ?ConnHandle {
        if (self.sets.len == 0) return null;
        const set_idx = flowHash(dst_ip, dst_port, src_ip, src_port, self.mask);
        const set = &self.sets[set_idx];
        inline for (0..FLOW_CACHE_WAYS) |way| {
            const entry = &set.entries[way];
            if (entry.dst_ip == dst_ip and entry.dst_port == dst_port and entry.src_ip == src_ip and entry.src_port == src_port) {
                return entry.conn;
            }
        }
        return null;
    }

    /// 插入流缓存条目
    pub fn insert(self: *UdpRxFlowCache, dst_ip: u32, dst_port: types.Port, src_ip: u32, src_port: types.Port, conn: ConnHandle) void {
        if (self.sets.len == 0) return;
        const set_idx = flowHash(dst_ip, dst_port, src_ip, src_port, self.mask);
        const set = &self.sets[set_idx];

        inline for (0..FLOW_CACHE_WAYS) |way| {
            const entry = &set.entries[way];
            if (entry.dst_ip == dst_ip and entry.dst_port == dst_port and entry.src_ip == src_ip and entry.src_port == src_port) {
                entry.conn = conn;
                if (conn.slot < self.conn_to_index.len) {
                    self.conn_to_index[conn.slot] = set_idx * FLOW_CACHE_WAYS + way;
                }
                return;
            }
        }

        var target_way: ?usize = null;
        inline for (0..FLOW_CACHE_WAYS) |way| {
            if (!set.entries[way].conn.isValid()) {
                target_way = way;
            }
        }

        const final_way = target_way orelse blk: {
            const evict_way = (dst_ip ^ dst_port ^ src_ip ^ src_port) % FLOW_CACHE_WAYS;
            const evicted_entry = &set.entries[evict_way];
            if (evicted_entry.conn.slot < self.conn_to_index.len) {
                self.conn_to_index[evicted_entry.conn.slot] = self.invalid_index;
            }
            break :blk evict_way;
        };

        const entry = &set.entries[final_way];
        entry.* = .{
            .dst_ip = dst_ip,
            .dst_port = dst_port,
            .src_ip = src_ip,
            .src_port = src_port,
            .conn = conn,
        };
        if (conn.slot < self.conn_to_index.len) {
            self.conn_to_index[conn.slot] = set_idx * FLOW_CACHE_WAYS + final_way;
        }
    }

    /// 作废流缓存条目
    pub fn invalidate(self: *UdpRxFlowCache, conn: ConnHandle) void {
        if (self.sets.len == 0) return;
        if (conn.slot >= self.conn_to_index.len) return;
        const idx = self.conn_to_index[conn.slot];
        if (idx < self.invalid_index) {
            const set_idx = idx / FLOW_CACHE_WAYS;
            const way_idx = idx % FLOW_CACHE_WAYS;
            const entry = &self.sets[set_idx].entries[way_idx];
            if (entry.conn.slot == conn.slot) {
                entry.* = .{};
                self.conn_to_index[conn.slot] = self.invalid_index;
            }
        }
    }
};

/// 借用的输入帧视图
/// Borrowed input frame view
///
/// 所有权说明：
/// - `data` 由调用方拥有
/// - Engine 只在 `ingestBatch()` 调用期间读取
/// - 调用返回后，Engine 不得继续持有该切片
const spsc_ring_mod = @import("../mem/spsc_ring.zig");

const pool_mod = @import("../mem/pool.zig");

pub const PacketView = struct {
    data: []const u8,
};

const RECV_READY_EVENT_IDX_INVALID = std.math.maxInt(u32);
const SEND_READY_EVENT_IDX_INVALID = std.math.maxInt(u32);
/// 协议核心引擎
/// Protocol core engine
pub const Engine = struct {
    const PartialRxState = struct {
        pkt: ?*buffer_mod.PacketBuf = null,
        offset: u16 = 0,
    };

    const EventRuntime = struct {
        pending_events: []Event,
        pending_event_head: usize = 0,
        pending_event_count: usize = 0,
        recv_ready_event_idx: []u32,
        send_ready_event_idx: []u32,
    };

    const TxRuntime = struct {
        pending_tx: ?TxFrameMeta = null,
        pending_tx_data: [1500]u8 = undefined,
        tx_ring: spsc_ring_mod.SpscRing,
        tx_buf_cache: [128]*buffer_mod.PacketBuf = undefined,
        tx_buf_cache_count: u32 = 0,
    };

    const RxRuntime = struct {
        conn_rx_queues: []deliver_mod.ConnRxQueue,
        rx_rings: []?*spsc_ring_mod.SpscRing,
        partial_rx: []PartialRxState,
        tcp_rx_flow_cache: TcpRxFlowCache,
        udp_rx_flow_cache: UdpRxFlowCache,
        reassembly: ipv4_reassembly.ReassemblyBuffer,
        rx_ring_storage: []spsc_ring_mod.SpscRing,

        last_flow_src_ip: u32 = 0,
        last_flow_dst_ip: u32 = 0,
        last_flow_src_port: types.Port = 0,
        last_flow_dst_port: types.Port = 0,
        last_flow_conn: ConnHandle = ConnHandle.invalid(),
    };

    const MemoryRuntime = struct {};

    allocator: std.mem.Allocator,
    cfg: Config,
    platform: traits_mod.Platform,
    sessions: SessionTable,
    routes: *route_mod.RouteTable,
    arp_cache: arp_mod.ArpCache,
    ndp_cache: icmpv6_mod.NeighborCache,

    // ─── 共享模式字段 (由 zlstack 运行时注入，Engine 不拥有生命周期) ──────────
    /// 共享网络状态视图 (Phase 1+) — 指向 zlstack 的 SharedNetCache
    shared_net_view: ?*anyopaque = null,
    /// 共享流缓存视图 (Phase 2+) — 指向 zlstack 的 SharedFlowCache
    shared_flow_view: ?*anyopaque = null,
    /// 共享会话表视图 (Phase 3+) — 指向 zlstack 的 SharedSessionTable
    shared_session_view: ?*anyopaque = null,
    /// 当前 shard 索引 (共享模式, 用于跨 shard 路由决策)
    shard_idx: usize = 0,
    /// 当前 ingest 包的来源 AF_XDP queue id，由 zlstack 在 fan-out 后设置，
    /// 用于 SYN 路径记录 session.rx_queue_id。
    current_rx_queue_id: u16 = 0,

    // ─── 共享回调 (由 zlstack 注入，用于跨 shard 数据访问) ──────────────────
    /// 跨 shard 流缓存查找回调 (Phase 2+)
    shared_flow_lookup_fn: ?SharedFlowLookupFn = null,
    /// 跨 shard 流缓存查找上下文
    shared_flow_lookup_ctx: ?*anyopaque = null,
    /// 跨 shard 会话查找回调 (Phase 3+)
    shared_session_lookup_fn: ?SharedSessionLookupFn = null,
    /// 跨 shard 会话查找上下文
    shared_session_lookup_ctx: ?*anyopaque = null,

    timer: Timer,
    cc: traits_mod.CongestionControl,
    rx: RxRuntime,
    stats: Stats = .{},
    perf_probe: PerfProbe = .{},
    events: EventRuntime,
    tx: TxRuntime,
    mem: MemoryRuntime,
    pool: pool_mod.Pool,
    deadline: Deadline = null,
    last_now_ns: u64 = 0,
    syn_cookie_key: [16]u8 = undefined,
    gc_udp_index: u32 = 0,
    /// P0-PERF 2026-08-01: UDP 增量 GC 扫描节流时间戳（100ms）。
    last_udp_gc_ns: u64 = 0,
    flow_ctrl: *const flow_ctrl_mod.FlowCtrlState = &flow_ctrl_mod.default_state,

    /// 设置流控状态参数
    pub fn setFlowCtrl(self: *Engine, ctrl: *const flow_ctrl_mod.FlowCtrlState) void {
        self.flow_ctrl = ctrl;
    }

    /// 跨 shard 会话查找：按 TCP 五元组在本引擎内查找连接 (Phase 3)
    /// 返回 SharedFlowResult (含 ConnHandle + shard_idx)，用于回调场景
    /// 仅在本地 SessionTable miss 后调用，作为兜底
    pub fn findSessionByTuple(self: *const Engine, dst_ip: u32, dst_port: types.Port, src_ip: u32, src_port: types.Port, flow_hash: u32) ?SharedFlowResult {
        if (self.sessions.findTcpConnForPacketFamily(dst_ip, dst_port, src_ip, src_port, .ipv4, flow_hash)) |entry| {
            return .{ .conn = entry.connHandle(), .shard_idx = self.shard_idx };
        }
        return null;
    }

    /// 返回指定 TCP 连接的 rx_queue_id（收到 SYN 的 AF_XDP queue）。
    /// 用于 TX aggregation 路由。
    pub fn getTcpRxQueueId(self: *const Engine, conn: ConnHandle) ?u16 {
        const s = self.sessions.getByConnHandle(conn) orelse return null;
        const ctrl = self.sessions.getTcpCtrlConst(s);
        return ctrl.rx_queue_id;
    }

    /// 预触内存页：强制内核在初始化时分配物理页，消除热路径中的 page fault
    /// 每 4096 字节（一页）读写一次，触发 page fault 提前发生
    inline fn prefaultSlice(bytes: []u8) void {
        var i: usize = 0;
        while (i < bytes.len) : (i += 4096) {
            bytes[i] = 0; // 仅写入，避免读取未初始化内存
        }
    }

    /// 初始化协议引擎
    /// Initialize protocol engine
    pub fn init(allocator: std.mem.Allocator, cfg: Config) types.Error!Engine {
        if (!builtin.is_test) @compileError("Engine.init requires CongestionControl and Platform injection in non-test builds. Use initWithFull().");
        var engine: Engine = undefined;
        try initWithFullInto(&engine, allocator, cfg, traits_mod.noop(), traits_mod.defaultPlatform());
        return engine;
    }

    /// 初始化 Engine 并设置拥塞控制算法
    pub fn initWithCc(allocator: std.mem.Allocator, cfg: Config, cc: traits_mod.CongestionControl) types.Error!Engine {
        var engine: Engine = undefined;
        try initWithFullInto(&engine, allocator, cfg, cc, traits_mod.defaultPlatform());
        return engine;
    }

    /// 将 Engine 初始化到指定内存区域
    pub fn initInto(out: *Engine, allocator: std.mem.Allocator, cfg: Config) types.Error!void {
        if (!builtin.is_test) @compileError("Engine.initInto requires CongestionControl and Platform injection in non-test builds. Use initWithFullInto().");
        try initWithFullInto(out, allocator, cfg, traits_mod.noop(), traits_mod.defaultPlatform());
    }

    /// 使用完整配置初始化 Engine
    pub fn initWithFull(allocator: std.mem.Allocator, cfg: Config, cc: traits_mod.CongestionControl, platform: traits_mod.Platform) types.Error!Engine {
        var engine: Engine = undefined;
        try initWithFullInto(&engine, allocator, cfg, cc, platform);
        return engine;
    }

    const InitRuntimeState = struct {
        conn_rx_queues: []deliver_mod.ConnRxQueue,
        rx_rings: []?*spsc_ring_mod.SpscRing,
        rx_ring_storage: []spsc_ring_mod.SpscRing,
        partial_rx: []PartialRxState,
        recv_ready_event_idx: []u32,
        send_ready_event_idx: []u32,
        tcp_rx_flow_cache: TcpRxFlowCache,
        udp_rx_flow_cache: UdpRxFlowCache,
        pending_events: []Event,
    };

    fn allocRuntimeState(allocator: std.mem.Allocator, cfg: Config, sessions: *session_table_mod.SessionTable) types.Error!InitRuntimeState {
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

    fn prefaultRuntimeState(state: *const InitRuntimeState) void {
        // Only prefault actively cycled event rings; connection slot tables are demand-paged
        prefaultSlice(std.mem.sliceAsBytes(state.pending_events));
    }

    fn clonePayloadToStableBuffer(pool: *pool_mod.Pool, pkt: *buffer_mod.PacketBuf) !*buffer_mod.PacketBuf {
        const payload = pkt.buf_addr[pkt.data_off .. pkt.data_off + pkt.data_len];
        // 使用 pool.owner_core 而非 0，确保克隆缓冲区的 owner_core 与所属 shard 一致。
        // 若使用 0，releaseZcBuffer 会错误路由到 shard 0 的 pool 释放，导致 free out of bounds。
        const stable = try pool.alloc(pool.owner_core, pkt.data_len);
        errdefer pool.free(stable);
        try buffer_mod.copyFrom(stable, payload);
        stable.l2_len = pkt.l2_len;
        stable.l3_len = pkt.l3_len;
        stable.l4_len = pkt.l4_len;
        stable.seq = pkt.seq;
        return stable;
    }

    fn populateEngine(
        out: *Engine,
        allocator: std.mem.Allocator,
        cfg: Config,
        platform: traits_mod.Platform,
        sessions: session_table_mod.SessionTable,
        routes: *route_mod.RouteTable,
        arp_cache: arp_mod.ArpCache,
        ndp_cache: icmpv6_mod.NeighborCache,
        timer: Timer,
        cc: traits_mod.CongestionControl,
        runtime_state: InitRuntimeState,
        tx_ring: spsc_ring_mod.SpscRing,
        pool: pool_mod.Pool,
        syn_cookie_key: [16]u8,
    ) void {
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
        out.deadline = null;
        out.last_now_ns = 0;
        out.syn_cookie_key = syn_cookie_key;
        out.gc_udp_index = 0;
        out.last_udp_gc_ns = 0;
        out.flow_ctrl = &flow_ctrl_mod.default_state;
        out.shared_net_view = null;
        out.shared_flow_view = null;
        out.shared_session_view = null;
        out.shard_idx = 0;
        out.shared_flow_lookup_fn = null;
        out.shared_flow_lookup_ctx = null;
        out.shared_session_lookup_fn = null;
        out.shared_session_lookup_ctx = null;
    }

    fn deinitCachesAndPool(self: *Engine) void {
        self.rx.tcp_rx_flow_cache.deinit();
        self.rx.udp_rx_flow_cache.deinit();
        if (self.tx.tx_buf_cache_count > 0) {
            self.pool.freeBatch(self.tx.tx_buf_cache[0..self.tx.tx_buf_cache_count]);
            self.tx.tx_buf_cache_count = 0;
        }
        self.pool.deinit();
    }

    /// 将 Engine 初始化到指定内存区域（完整配置）
    pub fn initWithFullInto(out: *Engine, allocator: std.mem.Allocator, cfg: Config, cc: traits_mod.CongestionControl, platform: traits_mod.Platform) types.Error!void {
        try config_mod.validate(&cfg);
        var sessions = try session_table_mod.SessionTable.initWithPlatform(allocator, cfg, platform);
        errdefer sessions.deinit();
        sessions.setLookupStatsEnabled(cfg.debug_mode);

        var timer = try Timer.initWithCapacity(allocator, cfg.tables.timer_capacity);
        errdefer timer.deinit();

        const runtime_state = try allocRuntimeState(allocator, cfg, &sessions);
        prefaultRuntimeState(&runtime_state);

        var tx_ring = try spsc_ring_mod.SpscRing.initWithOpt(allocator, ringCapacity(cfg), !cfg.single_threaded);
        errdefer tx_ring.deinit(allocator);

        var pool = try pool_mod.Pool.initWithConfig(allocator, 0, cfg.memory);
        errdefer pool.deinit();

        var routes = route_mod.RouteTable.init(allocator) catch return types.Error.NoMem;
        errdefer routes.deinit();

        var arp_cache = try arp_mod.ArpCache.init(allocator, cfg.tables.max_arp_entries);
        errdefer arp_cache.deinit();
        var ndp_cache = try icmpv6_mod.NeighborCache.init(allocator, cfg.tables.max_ndp_entries);
        errdefer ndp_cache.deinit();

        var syn_cookie_key: [16]u8 = undefined;
        if (builtin.is_test) {
            @memcpy(&syn_cookie_key, "ZLinkSecretKey12");
        } else {
            platform.random(platform.ctx, &syn_cookie_key);
        }

        populateEngine(out, allocator, cfg, platform, sessions, routes, arp_cache, ndp_cache, timer, cc, runtime_state, tx_ring, pool, syn_cookie_key);
    }

    /// 使用共享视图初始化 Engine（共享模式 — 由 zlstack 运行时调用）
    ///
    /// 在标准初始化的基础上注入共享视图，Engine 不拥有这些视图的生命周期。
    /// 共享视图用于 Phase 1-3 的跨 shard 数据访问。
    ///
    /// - `shared_net_view`    : 指向 zlstack 的 SharedNetCache (Phase 1)
    /// - `shared_flow_view`   : 指向 zlstack 的 SharedFlowCache (Phase 2)
    /// - `shared_session_view`: 指向 zlstack 的 SharedSessionTable (Phase 3)
    /// - `shard_idx`          : 当前 shard 索引
    pub fn initWithFullIntoFromShared(
        out: *Engine,
        allocator: std.mem.Allocator,
        cfg: Config,
        cc: traits_mod.CongestionControl,
        platform: traits_mod.Platform,
        shared_net_view: ?*anyopaque,
        shared_flow_view: ?*anyopaque,
        shared_session_view: ?*anyopaque,
        shard_idx: usize,
        /// Phase 2: 共享流缓存查找回调 (null 表示不启用)
        shared_flow_lookup_fn: ?SharedFlowLookupFn,
        /// Phase 2: 共享流缓存查找上下文
        shared_flow_lookup_ctx: ?*anyopaque,
        /// Phase 3: 共享会话查找回调 (null 表示不启用)
        shared_session_lookup_fn: ?SharedSessionLookupFn,
        /// Phase 3: 共享会话查找上下文
        shared_session_lookup_ctx: ?*anyopaque,
    ) types.Error!void {
        try initWithFullInto(out, allocator, cfg, cc, platform);
        out.shared_net_view = shared_net_view;
        out.shared_flow_view = shared_flow_view;
        out.shared_session_view = shared_session_view;
        out.shard_idx = shard_idx;
        out.shared_flow_lookup_fn = shared_flow_lookup_fn;
        out.shared_flow_lookup_ctx = shared_flow_lookup_ctx;
        out.shared_session_lookup_fn = shared_session_lookup_fn;
        out.shared_session_lookup_ctx = shared_session_lookup_ctx;
    }

    /// 释放协议引擎资源
    /// Deinitialize protocol engine
    pub fn deinit(self: *Engine) void {
        self.rx.reassembly.deinit(&self.pool);
        self.arp_cache.deinit();
        self.ndp_cache.deinit();
        session_api.deinitEngine(self);
        deinitCachesAndPool(self);
    }

    /// 重置性能探测器
    pub fn resetPerfProbe(self: *Engine) void {
        self.perf_probe = .{};
    }

    /// 获取性能探测器
    pub fn getPerfProbe(self: *const Engine) PerfProbe {
        return self.perf_probe;
    }

    /// 获取当前单调时钟时间戳（纳秒）
    /// Get current monotonic clock timestamp in nanoseconds
    pub fn perfNowNs(self: *const Engine) u64 {
        return self.platform.get_time_ns(self.platform.ctx);
    }

    inline fn probeEnabled() bool {
        return true;
    }

    inline fn probeNow(self: *const Engine, debug_mode: bool) u64 {
        return if (probeEnabled() and debug_mode) self.perfNowNs() else 0;
    }

    inline fn probeAdd(self: *const Engine, debug_mode: bool, bucket: *u64, started_ns: u64) void {
        if (probeEnabled() and debug_mode) {
            bucket.* += self.perfNowNs() - started_ns;
        }
    }

    // ═══════════════════════════════════════════════════════════════════════════
    // MARK: - RX 路径（接收 / 帧解析 / 会话分发）
    // 实现逻辑在 engine_rx.zig；本节仅为薄包装 + 事件推送
    // ═══════════════════════════════════════════════════════════════════════════

    /// Release only entries whose ownership has not been completed.
    ///
    /// A batch may contain the same PacketBuf pointer more than once.  The
    /// first occurrence is the sole input ownership, so cleanup must not free
    /// a later duplicate (including a duplicate of an entry already handled).
    fn cleanupUnprocessedBatch(self: *Engine, frames: []const *buffer_mod.PacketBuf, processed_count: usize) void {
        const start = @min(processed_count, frames.len);
        var i = start;
        while (i < frames.len) : (i += 1) {
            var first_occurrence = true;
            var previous: usize = 0;
            while (previous < i) : (previous += 1) {
                if (frames[previous] == frames[i]) {
                    first_occurrence = false;
                    break;
                }
            }
            if (first_occurrence) self.pool.free(frames[i]);
        }
    }

    /// 批量输入多帧数据 (批处理语义)
    /// Ingest multiple frames in batch
    pub fn ingestBatch(self: *Engine, frames: []const *buffer_mod.PacketBuf, now_ns: u64) void {
        // Keep protocol time consistent across SYN-cookie generation and the
        // ACK that validates it.  AppRuntime supplies one timestamp per RX
        // batch; dropping it leaves last_now_ns at zero until advance() runs,
        // so a SYN-ACK can be generated with slot 0 and its ACK validated
        // against the current slot.
        self.last_now_ns = now_ns;
        var valid_frames: [batch_mod.BATCH_SIZE]*buffer_mod.PacketBuf = undefined;
        var valid_count: usize = 0;

        for (frames, 0..) |pkt, i| {
            // 软件预取优化：提前将下下一帧的首部读入 L1 Cache
            if (i + 2 < frames.len) {
                @prefetch(frames[i + 2].buf_addr, .{ .cache = .data, .rw = .read, .locality = 3 });
            }

            // 基础防御：微小包攻击防御 (Tiny Fragment/Packet Attack)
            // 最小以太网帧为 64 字节，去除 FCS(4) 后应 >= 60 字节
            // 如果只有以太网头 (14 字节) 和 IP 头 (20 字节) 至少 34 字节。这里做最宽容的硬限。
            if (pkt.data_off > pkt.buf_len or pkt.data_len > pkt.buf_len - pkt.data_off) {
                self.stats.rx_dropped_invalid_frame += 1;
                const sample = mutated_rx_fallback_diag.fetchAdd(1, .monotonic);
                if (pkt.data_len != 0 and sample < 8) {
                    std.log.warn("DIAG ingestBatch: invalid PacketBuf bounds data_off={} data_len={} buf_len={} refcnt={} owner_core={} lease_queue={} lease_generation={} lease_id={} free_cb={} free_ctx=0x{x} bytes={x}", .{
                        pkt.data_off,
                        pkt.data_len,
                        pkt.buf_len,
                        pkt.refcnt,
                        pkt.owner_core,
                        pkt.lease_queue,
                        pkt.lease_generation,
                        pkt.lease_id,
                        pkt.free_cb != null,
                        if (pkt.free_ctx) |ctx| @intFromPtr(ctx) else 0,
                        pkt.buf_addr[0..@min(@as(usize, 16), @as(usize, pkt.buf_len))],
                    });
                }
                self.pool.free(pkt);
                continue;
            }

            if (pkt.data_len < 14 + 20) {
                self.stats.rx_dropped_invalid_frame += 1;
                const sample = mutated_rx_fallback_diag.fetchAdd(1, .monotonic);
                if (pkt.data_len != 0 and sample < 8) {
                    std.log.warn("DIAG ingestBatch: short PacketBuf before L2 fallback data_off={} data_len={} buf_len={} refcnt={} owner_core={} lease_queue={} lease_generation={} lease_id={} free_cb={} free_ctx=0x{x} bytes={x}", .{
                        pkt.data_off,
                        pkt.data_len,
                        pkt.buf_len,
                        pkt.refcnt,
                        pkt.owner_core,
                        pkt.lease_queue,
                        pkt.lease_generation,
                        pkt.lease_id,
                        pkt.free_cb != null,
                        if (pkt.free_ctx) |ctx| @intFromPtr(ctx) else 0,
                        pkt.buf_addr[pkt.data_off .. pkt.data_off + @min(@as(usize, 16), @as(usize, pkt.data_len))],
                    });
                }
                self.pool.free(pkt);
                continue;
            }

            valid_frames[valid_count] = pkt;
            valid_count += 1;

            if (valid_count == batch_mod.BATCH_SIZE) {
                var processed_count: usize = 0;
                self.processFrameBatch(valid_frames[0..valid_count], &processed_count) catch |err| {
                    self.cleanupUnprocessedBatch(valid_frames[0..valid_count], processed_count);
                    std.log.warn("ingestBatch: processFrameBatch failed (batch full), err={s}, processed={d}, dropping suffix={d} frames", .{ @errorName(err), processed_count, valid_count - @min(processed_count, valid_count) });
                    self.stats.dropped_frames += 1;
                    self.stats.rx_dropped_batch_fail += 1;
                };
                valid_count = 0;
            }
        }

        if (valid_count > 0) {
            var processed_count: usize = 0;
            self.processFrameBatch(valid_frames[0..valid_count], &processed_count) catch |err| {
                self.cleanupUnprocessedBatch(valid_frames[0..valid_count], processed_count);
                std.log.warn("ingestBatch: processFrameBatch failed (tail), err={s}, processed={d}, dropping suffix={d} frames", .{ @errorName(err), processed_count, valid_count - @min(processed_count, valid_count) });
                self.stats.dropped_frames += 1;
                self.stats.rx_dropped_batch_fail += 1;
            };
        }
    }

    inline fn filterActiveTcpSession(entry: ?*session_table_mod.TcpSessionEntry) ?*session_table_mod.TcpSessionEntry {
        if (entry) |s| {
            if (s.tcp_state == .time_wait or s.tcp_state == .closed) return null;
            return s;
        }
        return null;
    }

    /// 批量处理帧（向量化处理语义 - 64 报文流水线）
    fn processFrameBatch(self: *Engine, frames: []const *buffer_mod.PacketBuf, processed_count: *usize) types.Error!void {
        processed_count.* = 0;
        const debug_mode = self.cfg.debug_mode;
        const batch_t0 = self.probeNow(debug_mode);
        const count = @min(frames.len, 64);

        // 1. 数据预取阶段 (Stage 1: Data Prefetch)
        for (frames[0..count]) |pkt| {
            @prefetch(pkt.buf_addr + pkt.data_off, .{ .cache = .data, .rw = .read, .locality = 3 });
        }

        // 暂存解析元数据
        var metas: [64]FastParser.TcpParseResult = undefined;
        var valid_mask: u64 = 0;
        var tcp_ptrs: [64]?*session_table_mod.TcpSessionEntry = undefined;
        var udp_ptrs: [64]?*session_table_mod.UdpSessionEntry = undefined;
        var is_udp: [64]bool = undefined;
        var l3_offs: [64]u8 = undefined;

        // 2a. 批量解析阶段 (Stage 2a: Batch Parse)
        for (frames[0..count], 0..) |pkt, i| {
            const data = pkt.buf_addr + pkt.data_off;
            if (pkt.data_len >= 34) {
                var eth_type = std.mem.readInt(u16, data[12..14], .big);
                var l3_off: usize = 14;

                if (eth_type == 0x8100) {
                    if (pkt.data_len >= 38) {
                        eth_type = std.mem.readInt(u16, data[16..18], .big);
                        l3_off = 18;
                    }
                }

                if (eth_type == 0x0800) {
                    const ip_data = data[l3_off..];
                    const proto = ip_data[9];

                    const tcp_diag_sample = if (debug_mode and proto == 6) ingest_tcp_diag.fetchAdd(1, .monotonic) else 16;
                    if (debug_mode and proto == 6 and tcp_diag_sample < 16) {
                        std.log.warn("INGEST_TCP_DIAG preparse self=0x{x} idx={} off={} len={} eth=0x{x} ip=0x{x} proto={} bytes={x}", .{
                            @intFromPtr(self),                                       i, pkt.data_off, pkt.data_len, eth_type, ip_data[0], proto,
                            data[0..@min(@as(usize, pkt.data_len), @as(usize, 64))],
                        });
                    }

                    if (!self.cfg.offload.rx_checksum or (pkt.ol_flags & buffer_mod.OL_RX_CSUM_OK) == 0) {
                        const original_data_len = pkt.data_len;
                        if (l3_off > original_data_len) {
                            self.stats.rx_dropped_invalid_frame += 1;
                            continue;
                        }
                        const saved_off = pkt.data_off;
                        const saved_len = pkt.data_len;
                        pkt.data_off = saved_off + @as(u16, @intCast(l3_off));
                        pkt.data_len = @intCast(original_data_len - l3_off);
                        const cs_ok = ipv4_mod.verifyChecksum(pkt);
                        pkt.data_off = saved_off;
                        pkt.data_len = saved_len;
                        if (!cs_ok) {
                            if (tcp_diag_sample < 16) std.log.warn("INGEST_TCP_DIAG ip_checksum_fail self=0x{x} idx={} len={}", .{ @intFromPtr(self), i, pkt.data_len });
                            self.stats.rx_dropped_invalid_frame += 1;
                            continue;
                        }
                        if (proto == 6 or proto == 17) {
                            const src_ip_v4 = std.mem.readInt(u32, ip_data[12..16], .big);
                            const dst_ip_v4 = std.mem.readInt(u32, ip_data[16..20], .big);
                            const l4_off: u16 = @intCast(l3_off + @as(u16, (ip_data[0] & 0x0F)) * 4);
                            if (l4_off > original_data_len) {
                                self.stats.rx_dropped_invalid_frame += 1;
                                continue;
                            }
                            const saved_off2 = pkt.data_off;
                            const saved_len2 = pkt.data_len;
                            pkt.data_off = saved_off2 + l4_off;
                            pkt.data_len = @intCast(original_data_len - l4_off);
                            const l4_cs_ok = if (proto == 6)
                                tcp_mod.verifyChecksumIpv4(pkt, src_ip_v4, dst_ip_v4)
                            else
                                udp_mod.verifyChecksumIpv4(pkt, src_ip_v4, dst_ip_v4);
                            pkt.data_off = saved_off2;
                            pkt.data_len = saved_len2;
                            if (!l4_cs_ok) {
                                if (tcp_diag_sample < 16) std.log.warn("INGEST_TCP_DIAG tcp_checksum_fail self=0x{x} idx={} len={}", .{ @intFromPtr(self), i, pkt.data_len });
                                self.stats.rx_dropped_checksum_fail += 1;
                                continue;
                            }
                        }
                    }

                    if (proto == 6) {
                        const tcp_parse_t0 = self.probeNow(debug_mode);
                        if (FastParser.parseTcpIpv4AVX512(data + (l3_off - 14), self.sessions.hash_seed)) |res| {
                            self.probeAdd(debug_mode, &self.perf_probe.tcp_parse_ns, tcp_parse_t0);
                            metas[i] = res;
                            valid_mask |= (@as(u64, 1) << @as(u6, @intCast(i)));
                            is_udp[i] = false;
                            l3_offs[i] = @intCast(l3_off);
                        } else if (FastParser.parseTcpIpv4Generic(data, pkt.data_len, self.sessions.hash_seed)) |res| {
                            self.probeAdd(debug_mode, &self.perf_probe.tcp_parse_ns, tcp_parse_t0);
                            metas[i] = res;
                            valid_mask |= (@as(u64, 1) << @as(u6, @intCast(i)));
                            is_udp[i] = false;
                            l3_offs[i] = @intCast(l3_off);
                        } else if (tcp_diag_sample < 16) {
                            const tcp_raw = if (pkt.data_len >= 48) std.mem.readInt(u16, data[46..48], .big) else 0;
                            std.log.warn("INGEST_TCP_DIAG parser_miss self=0x{x} idx={} len={} tcp_raw=0x{x}", .{ @intFromPtr(self), i, pkt.data_len, tcp_raw });
                        }
                    } else if (proto == 17) {
                        const src_ip = std.mem.readInt(u32, ip_data[12..16], .big);
                        const dst_ip = std.mem.readInt(u32, ip_data[16..20], .big);
                        const src_port = std.mem.readInt(u16, ip_data[20..22], .big);
                        const dst_port = std.mem.readInt(u16, ip_data[22..24], .big);
                        valid_mask |= (@as(u64, 1) << @as(u6, @intCast(i)));
                        is_udp[i] = true;
                        l3_offs[i] = @intCast(l3_off);
                        metas[i] = .{
                            .src_ip = src_ip,
                            .dst_ip = dst_ip,
                            .meta = .{
                                .src_port = src_port,
                                .dst_port = dst_port,
                                .seq_num = 0,
                                .ack_num = 0,
                                .window = 0,
                                .flags = 0,
                                .hlen = 8,
                                .payload_len = 0,
                                .flow_hash = 0,
                            },
                            .peer_mac = [_]u8{0} ** 6,
                        };
                    }
                }
            }
        }

        // 2b. 会话表预取阶段 (Stage 2b: Hash Table Prefetch)
        {
            var pf_mask = valid_mask;
            while (pf_mask != 0) {
                const idx = @ctz(pf_mask);
                pf_mask &= pf_mask - 1;
                if (is_udp[idx]) continue;
                if (self.rx.tcp_rx_flow_cache.sets.len > 0) {
                    const m = &metas[idx];
                    const set_idx = TcpRxFlowCache.flowHash(m.src_ip, m.dst_ip, m.meta.src_port, m.meta.dst_port, self.rx.tcp_rx_flow_cache.mask);
                    const set_ptr = &self.rx.tcp_rx_flow_cache.sets[set_idx];
                    @prefetch(set_ptr, .{ .cache = .data, .rw = .read, .locality = 2 });
                } else {
                    const pf_hash = metas[idx].meta.flow_hash;
                    if (pf_hash != 0) {
                        const pf_shard = self.sessions.tcp.getShard(pf_hash);
                        @prefetch(pf_shard, .{ .cache = .data, .rw = .read, .locality = 2 });
                        const pf_h1 = pf_hash & pf_shard.mask;
                        @prefetch(&pf_shard.buckets[pf_h1 & ~@as(u32, 3)], .{ .cache = .data, .rw = .read, .locality = 2 });
                        const pf_g1_idx = (pf_h1 / 8) % pf_shard.level1_groups.len;
                        @prefetch(&pf_shard.level1_groups[pf_g1_idx], .{ .cache = .data, .rw = .read, .locality = 2 });
                    }
                }
            }
        }

        // 2c. 会话查找阶段 (Stage 2c: Session Lookup)
        {
            var lk_mask = valid_mask;
            while (lk_mask != 0) {
                const idx = @ctz(lk_mask);
                lk_mask &= lk_mask - 1;
                const m = &metas[idx];
                if (is_udp[idx]) {
                    udp_ptrs[idx] = if (self.rx.udp_rx_flow_cache.lookup(m.dst_ip, m.meta.dst_port, m.src_ip, m.meta.src_port)) |cached_conn| blk: {
                        self.stats.udp_flow_cache_hits += 1;
                        break :blk self.sessions.getByUdpConnHandle(cached_conn);
                    } else blk: {
                        // 本地 miss → 尝试共享流缓存 (Phase 2+)
                        const shared_result = if (self.shared_flow_lookup_fn) |fn_ptr|
                            fn_ptr(self.shared_flow_lookup_ctx.?, m.src_ip, m.dst_ip, m.meta.src_port, m.meta.dst_port)
                        else
                            null;

                        if (shared_result) |res| {
                            if (res.shard_idx == self.shard_idx) {
                                // 同 shard 命中 — 可直接使用 ConnHandle
                                self.stats.udp_flow_cache_hits += 1;
                                self.rx.udp_rx_flow_cache.insert(m.dst_ip, m.meta.dst_port, m.src_ip, m.meta.src_port, res.conn);
                                break :blk self.sessions.getByUdpConnHandle(res.conn);
                            } else {
                                // 异 shard 命中 — 不能直接使用 ConnHandle, 回退本地 session 查找
                                self.stats.udp_flow_cache_misses += 1;
                                break :blk self.sessions.findUdpByTupleFamily(m.dst_ip, m.meta.dst_port, m.src_ip, m.meta.src_port, .ipv4);
                            }
                        } else {
                            self.stats.udp_flow_cache_misses += 1;
                            break :blk self.sessions.findUdpByTupleFamily(m.dst_ip, m.meta.dst_port, m.src_ip, m.meta.src_port, .ipv4);
                        }
                    };
                } else {
                    udp_ptrs[idx] = null;
                    const lookup_t0 = self.probeNow(debug_mode);
                    if (self.rx.last_flow_conn.isValid() and
                        self.rx.last_flow_src_ip == m.src_ip and
                        self.rx.last_flow_dst_ip == m.dst_ip and
                        self.rx.last_flow_src_port == m.meta.src_port and
                        self.rx.last_flow_dst_port == m.meta.dst_port)
                    {
                        self.stats.tcp_last_flow_hits += 1;
                        tcp_ptrs[idx] = filterActiveTcpSession(self.sessions.getByConnHandle(self.rx.last_flow_conn));
                        self.probeAdd(debug_mode, &self.perf_probe.session_lookup_last_flow_hit_ns, lookup_t0);
                        if (probeEnabled() and debug_mode) self.perf_probe.session_lookup_last_flow_hit_calls += 1;
                    } else {
                        const lookup_key_t0 = self.probeNow(debug_mode);
                        const cached_conn_opt = self.rx.tcp_rx_flow_cache.lookup(m.src_ip, m.dst_ip, m.meta.src_port, m.meta.dst_port);
                        self.probeAdd(debug_mode, &self.perf_probe.session_lookup_cache_key_build_ns, lookup_key_t0);
                        if (probeEnabled() and debug_mode) self.perf_probe.session_lookup_cache_key_build_calls += 1;
                        const cache_lookup_t0 = self.probeNow(debug_mode);
                        if (cached_conn_opt) |cached_conn| {
                            self.rx.last_flow_conn = cached_conn;
                            self.rx.last_flow_src_ip = m.src_ip;
                            self.rx.last_flow_dst_ip = m.dst_ip;
                            self.rx.last_flow_src_port = m.meta.src_port;
                            self.rx.last_flow_dst_port = m.meta.dst_port;
                            self.stats.tcp_flow_cache_hits += 1;
                            tcp_ptrs[idx] = filterActiveTcpSession(self.sessions.getByConnHandle(cached_conn));
                            self.probeAdd(debug_mode, &self.perf_probe.session_lookup_cache_hit_ns, cache_lookup_t0);
                            if (probeEnabled() and debug_mode) self.perf_probe.session_lookup_cache_hit_calls += 1;
                            self.probeAdd(debug_mode, &self.perf_probe.session_lookup_cache_hash_probe_ns, cache_lookup_t0);
                            if (probeEnabled() and debug_mode) self.perf_probe.session_lookup_cache_hash_probe_calls += 1;
                        } else {
                            // 本地 miss → 尝试共享流缓存 (Phase 2+)
                            const shared_result = if (self.shared_flow_lookup_fn) |fn_ptr|
                                fn_ptr(self.shared_flow_lookup_ctx.?, m.src_ip, m.dst_ip, m.meta.src_port, m.meta.dst_port)
                            else
                                null;

                            if (shared_result) |res| {
                                if (res.shard_idx == self.shard_idx) {
                                    // 同 shard 命中 — 可直接使用 ConnHandle
                                    self.stats.tcp_flow_cache_hits += 1;
                                    self.rx.tcp_rx_flow_cache.insert(m.src_ip, m.dst_ip, m.meta.src_port, m.meta.dst_port, res.conn);
                                    self.rx.last_flow_conn = res.conn;
                                    self.rx.last_flow_src_ip = m.src_ip;
                                    self.rx.last_flow_dst_ip = m.dst_ip;
                                    self.rx.last_flow_src_port = m.meta.src_port;
                                    self.rx.last_flow_dst_port = m.meta.dst_port;
                                    tcp_ptrs[idx] = self.sessions.getByConnHandle(res.conn);
                                    self.probeAdd(debug_mode, &self.perf_probe.session_lookup_cache_hit_ns, cache_lookup_t0);
                                    if (probeEnabled() and debug_mode) self.perf_probe.session_lookup_cache_hit_calls += 1;
                                    self.probeAdd(debug_mode, &self.perf_probe.session_lookup_cache_hash_probe_ns, cache_lookup_t0);
                                    if (probeEnabled() and debug_mode) self.perf_probe.session_lookup_cache_hash_probe_calls += 1;
                                } else {
                                    // 异 shard 命中 — 不能直接使用 ConnHandle，回退本地 session 查找
                                    self.stats.tcp_flow_cache_misses += 1;
                                    const table_probe_t0 = self.probeNow(debug_mode);
                                    tcp_ptrs[idx] = blk3: {
                                        const local = self.sessions.findTcpConnForPacketFamily(m.dst_ip, m.meta.dst_port, m.src_ip, m.meta.src_port, .ipv4, m.meta.flow_hash);
                                        if (local) |s| {
                                            if (filterActiveTcpSession(s)) |act| {
                                                const conn = act.connHandle();
                                                self.rx.tcp_rx_flow_cache.insert(m.src_ip, m.dst_ip, m.meta.src_port, m.meta.dst_port, conn);
                                                self.rx.last_flow_conn = conn;
                                                self.rx.last_flow_src_ip = m.src_ip;
                                                self.rx.last_flow_dst_ip = m.dst_ip;
                                                self.rx.last_flow_src_port = m.meta.src_port;
                                                self.rx.last_flow_dst_port = m.meta.dst_port;
                                                break :blk3 act;
                                            }
                                        }
                                        // Phase 3: 共享会话查找兜底
                                        if (self.shared_session_lookup_fn) |fn_ptr| {
                                            if (fn_ptr(self.shared_session_lookup_ctx.?, m.dst_ip, m.meta.dst_port, m.src_ip, m.meta.src_port, 6, m.meta.flow_hash)) |ss_result| {
                                                if (ss_result.shard_idx == self.shard_idx) {
                                                    self.stats.tcp_flow_cache_hits += 1;
                                                    self.rx.tcp_rx_flow_cache.insert(m.src_ip, m.dst_ip, m.meta.src_port, m.meta.dst_port, ss_result.conn);
                                                    self.rx.last_flow_conn = ss_result.conn;
                                                    self.rx.last_flow_src_ip = m.src_ip;
                                                    self.rx.last_flow_dst_ip = m.dst_ip;
                                                    self.rx.last_flow_src_port = m.meta.src_port;
                                                    self.rx.last_flow_dst_port = m.meta.dst_port;
                                                    if (self.sessions.getByConnHandle(ss_result.conn)) |s| break :blk3 filterActiveTcpSession(s);
                                                }
                                                self.stats.tcp_flow_cache_misses += 1;
                                            }
                                        }
                                        break :blk3 null;
                                    };
                                    self.probeAdd(debug_mode, &self.perf_probe.session_lookup_table_probe_ns, table_probe_t0);
                                    if (probeEnabled() and debug_mode) self.perf_probe.session_lookup_table_probe_calls += 1;
                                    self.probeAdd(debug_mode, &self.perf_probe.session_lookup_cache_miss_ns, cache_lookup_t0);
                                    if (probeEnabled() and debug_mode) self.perf_probe.session_lookup_cache_miss_calls += 1;
                                    self.probeAdd(debug_mode, &self.perf_probe.session_lookup_cache_hash_probe_ns, cache_lookup_t0);
                                    if (probeEnabled() and debug_mode) self.perf_probe.session_lookup_cache_hash_probe_calls += 1;
                                }
                            } else {
                                // 共享也 miss → 回退到 session table
                                self.stats.tcp_flow_cache_misses += 1;
                                const table_probe_t0 = self.probeNow(debug_mode);
                                tcp_ptrs[idx] = blk4: {
                                    const local = self.sessions.findTcpConnForPacketFamily(m.dst_ip, m.meta.dst_port, m.src_ip, m.meta.src_port, .ipv4, m.meta.flow_hash);
                                    if (local) |s| {
                                        if (filterActiveTcpSession(s)) |act| {
                                            const conn = act.connHandle();
                                            self.rx.tcp_rx_flow_cache.insert(m.src_ip, m.dst_ip, m.meta.src_port, m.meta.dst_port, conn);
                                            self.rx.last_flow_conn = conn;
                                            self.rx.last_flow_src_ip = m.src_ip;
                                            self.rx.last_flow_dst_ip = m.dst_ip;
                                            self.rx.last_flow_src_port = m.meta.src_port;
                                            self.rx.last_flow_dst_port = m.meta.dst_port;
                                            break :blk4 act;
                                        }
                                    }
                                    // Phase 3: 共享会话查找兜底
                                    if (self.shared_session_lookup_fn) |fn_ptr| {
                                        if (fn_ptr(self.shared_session_lookup_ctx.?, m.dst_ip, m.meta.dst_port, m.src_ip, m.meta.src_port, 6, m.meta.flow_hash)) |ss_result| {
                                            if (ss_result.shard_idx == self.shard_idx) {
                                                self.stats.tcp_flow_cache_hits += 1;
                                                self.rx.tcp_rx_flow_cache.insert(m.src_ip, m.dst_ip, m.meta.src_port, m.meta.dst_port, ss_result.conn);
                                                self.rx.last_flow_conn = ss_result.conn;
                                                self.rx.last_flow_src_ip = m.src_ip;
                                                self.rx.last_flow_dst_ip = m.dst_ip;
                                                self.rx.last_flow_src_port = m.meta.src_port;
                                                self.rx.last_flow_dst_port = m.meta.dst_port;
                                                if (self.sessions.getByConnHandle(ss_result.conn)) |s| break :blk4 filterActiveTcpSession(s);
                                            }
                                            self.stats.tcp_flow_cache_misses += 1;
                                        }
                                    }
                                    break :blk4 null;
                                };
                                self.probeAdd(debug_mode, &self.perf_probe.session_lookup_table_probe_ns, table_probe_t0);
                                if (probeEnabled() and debug_mode) self.perf_probe.session_lookup_table_probe_calls += 1;
                                self.probeAdd(debug_mode, &self.perf_probe.session_lookup_cache_miss_ns, cache_lookup_t0);
                                if (probeEnabled() and debug_mode) self.perf_probe.session_lookup_cache_miss_calls += 1;
                                self.probeAdd(debug_mode, &self.perf_probe.session_lookup_cache_hash_probe_ns, cache_lookup_t0);
                                if (probeEnabled() and debug_mode) self.perf_probe.session_lookup_cache_hash_probe_calls += 1;
                            }
                        }
                    }
                }
            }
        }

        // 3. TcpSession 预取阶段 (Stage 3: Session Prefetch)
        var j: usize = 0;
        while (j < count) : (j += 1) {
            if ((valid_mask >> @as(u6, @intCast(j))) & 1 != 0) {
                const m = &metas[j];
                if (is_udp[j]) {
                    if (udp_ptrs[j] == null) {
                        udp_ptrs[j] = self.sessions.findUdpByLocalPortFamily(m.meta.dst_port, .ipv4);
                    }
                    tcp_ptrs[j] = null;
                } else {
                    udp_ptrs[j] = null;
                }

                if (tcp_ptrs[j]) |s| {
                    @prefetch(self.sessions.getTcpCtrl(s), .{ .cache = .data, .rw = .read, .locality = 3 });
                }
            }
        }

        // 4. 批量执行阶段 (Stage 4: Execution & State Machine)
        // 去重检测: 仅在 debug_mode 开启时进行校验，生产/压测路径零开销
        var skip_mask: u64 = 0;
        if (debug_mode) {
            var di: usize = 0;
            while (di < count) : (di += 1) {
                var dj: usize = di + 1;
                while (dj < count) : (dj += 1) {
                    if (frames[di] == frames[dj]) {
                        skip_mask |= (@as(u64, 1) << @intCast(dj));
                    }
                }
            }
        }
        j = 0;
        while (j < count) : (j += 1) {
            const pkt = frames[j];
            if ((skip_mask >> @as(u6, @intCast(j))) & 1 != 0) {
                // 重复指针: 跳过，不处理（第一个引用已经处理了该 PacketBuf）
                processed_count.* = j + 1;
                continue;
            }
            if ((valid_mask >> @as(u6, @intCast(j))) & 1 != 0) {
                self.stats.rx_frames += 1;
                if (probeEnabled() and debug_mode) self.perf_probe.packets += 1;

                if (is_udp[j]) {
                    const data = pkt.buf_addr + pkt.data_off;
                    const ip_total_len = std.mem.readInt(u16, data[16..18], .big);
                    const udp_payload_len = if (ip_total_len >= 28) ip_total_len - 28 else 0;

                    if (udp_ptrs[j]) |s| {
                        s.last_rx_ns = self.last_now_ns;
                        if (self.rx.udp_rx_flow_cache.lookup(metas[j].dst_ip, metas[j].meta.dst_port, metas[j].src_ip, metas[j].meta.src_port) == null) {
                            self.rx.udp_rx_flow_cache.insert(metas[j].dst_ip, metas[j].meta.dst_port, metas[j].src_ip, metas[j].meta.src_port, s.connHandle());
                        }
                        const ip_header_len = (@as(u16, (pkt.buf_addr + pkt.data_off + l3_offs[j])[0]) & 0x0F) * 4;
                        pkt.data_off += l3_offs[j] + ip_header_len + 8;
                        pkt.data_len = udp_payload_len;

                        if (self.cfg.zero_copy) {
                            self.pool.ref(pkt);
                            deliver_mod.enqueuePacketToConn(self.rx.conn_rx_queues, s.connHandle(), pkt) catch |err| {
                                std.log.warn("processFrameBatch: enqueuePacketToConn (udp zc) failed, err={s}, conn_slot={d}", .{ @errorName(err), s.connHandle().slot });
                                self.stats.dropped_frames += 1;
                                self.stats.rx_dropped_udp_deliver += 1;
                                // Drop both the delivery reference and the engine's
                                // original RX reference when enqueue fails.
                                self.pool.free(pkt);
                                self.pool.free(pkt);
                                processed_count.* = j + 1;
                                continue;
                            };
                            // The connection queue now owns the extra reference;
                            // release the engine's original RX ownership here.
                            self.pool.free(pkt);
                        } else {
                            const stable_pkt = clonePayloadToStableBuffer(self.getPool(), pkt) catch |err| {
                                std.log.warn("processFrameBatch: clonePayloadToStableBuffer (udp) failed, err={s}", .{@errorName(err)});
                                self.stats.dropped_frames += 1;
                                self.stats.rx_dropped_udp_deliver += 1;
                                self.pool.free(pkt);
                                processed_count.* = j + 1;
                                continue;
                            };
                            deliver_mod.enqueuePacketToConn(self.rx.conn_rx_queues, s.connHandle(), stable_pkt) catch |err| {
                                std.log.warn("processFrameBatch: enqueuePacketToConn (udp copy) failed, err={s}, conn_slot={d}", .{ @errorName(err), s.connHandle().slot });
                                self.stats.dropped_frames += 1;
                                self.stats.rx_dropped_udp_deliver += 1;
                                self.pool.free(stable_pkt);
                                self.pool.free(pkt);
                                processed_count.* = j + 1;
                                continue;
                            };
                            self.pool.free(pkt);
                        }

                        session_api.pushEvent(self, .{
                            .typ = .recv_ready,
                            .conn = s.connHandle(),
                            .listener = null,
                            .l3_proto = .ipv4,
                            .l4_proto = .udp,
                            .readable_bytes = udp_payload_len,
                        }) catch |err| {
                            // The PacketBuf has already been transferred to the
                            // connection queue; a full event queue must not
                            // abort processing of the remaining batch entries.
                            std.log.warn("processFrameBatch: pushEvent recv_ready failed, err={s}", .{@errorName(err)});
                        };
                    } else {
                        if (self.cfg.offload.rx_checksum or true) {
                            const pkt_data = pkt.buf_addr + pkt.data_off;
                            const src_ip = std.mem.readInt(u32, pkt_data[l3_offs[j] + 12 .. l3_offs[j] + 16][0..4], .big);
                            const dst_ip = std.mem.readInt(u32, pkt_data[l3_offs[j] + 16 .. l3_offs[j] + 20][0..4], .big);
                            const src_mac = @as(*const [6]u8, @ptrCast(pkt_data + 6)).*;
                            self.sendIcmpUnreachable(src_ip, dst_ip, src_mac, pkt);
                        }
                        self.pool.free(pkt);
                    }
                } else {
                    const m = &metas[j];
                    tcp_impl.handleTcpRx(self, .ipv4, m.src_ip, m.dst_ip, m.peer_mac, pkt, m.meta, tcp_ptrs[j], null, null) catch |err| {
                        // The handler must not have transferred ownership when it
                        // returns an error.  Leave the current entry unprocessed;
                        // ingestBatch will release it together with the suffix.
                        std.log.warn("processFrameBatch: handleTcpRx (batch tcp) failed, err={s}, dst_port={d}, index={d}", .{ @errorName(err), m.meta.dst_port, j });
                        return err;
                    };
                }
            } else {
                if (pkt.data_off > pkt.buf_len or pkt.data_len > pkt.buf_len - pkt.data_off or pkt.data_len < 34) {
                    const sample = mutated_rx_fallback_diag.fetchAdd(1, .monotonic);
                    if (sample < 8) {
                        std.log.warn("DIAG processFrameBatch: reject non-L2 fallback item j={} data_len={} data_off={} buf_len={} refcnt={} owner_core={} lease_queue={} lease_generation={} lease_id={} free_cb={} free_ctx=0x{x} valid_mask=0x{x} bytes={x}", .{
                            j,
                            pkt.data_len,
                            pkt.data_off,
                            pkt.buf_len,
                            pkt.refcnt,
                            pkt.owner_core,
                            pkt.lease_queue,
                            pkt.lease_generation,
                            pkt.lease_id,
                            pkt.free_cb != null,
                            if (pkt.free_ctx) |ctx| @intFromPtr(ctx) else 0,
                            valid_mask,
                            if (pkt.data_off <= pkt.buf_len)
                                pkt.buf_addr[pkt.data_off .. pkt.data_off + @min(@as(usize, 16), @as(usize, pkt.buf_len - pkt.data_off))]
                            else
                                pkt.buf_addr[0..@min(@as(usize, 16), @as(usize, pkt.buf_len))],
                        });
                    }
                    self.stats.rx_dropped_invalid_frame += 1;
                    self.pool.free(pkt);
                } else {
                    const fallback_data_off = pkt.data_off;
                    const fallback_data_len = pkt.data_len;
                    const fallback_buf_len = pkt.buf_len;
                    const fallback_ol_flags = pkt.ol_flags;
                    var fallback_header: [64]u8 = [_]u8{0} ** 64;
                    const fallback_header_len = @min(@as(usize, fallback_data_len), fallback_header.len);
                    if (fallback_data_off <= fallback_buf_len and fallback_header_len <= fallback_buf_len - fallback_data_off) {
                        @memcpy(fallback_header[0..fallback_header_len], pkt.buf_addr[fallback_data_off .. fallback_data_off + fallback_header_len]);
                    }
                    self.processFrame(pkt) catch |err| {
                        const sample = mutated_rx_fallback_diag.fetchAdd(1, .monotonic);
                        if (sample < 16 and fallback_data_off <= fallback_buf_len and fallback_header_len >= @min(@as(usize, 14), @as(usize, fallback_data_len))) {
                            const eth_type: u16 = if (fallback_data_len >= 14) std.mem.readInt(u16, fallback_header[12..14], .big) else 0;
                            const ip_proto: u8 = if (eth_type == 0x0800 and fallback_data_len >= 24) fallback_header[23] else 0;
                            const ip_total_len: u16 = if (eth_type == 0x0800 and fallback_data_len >= 18) std.mem.readInt(u16, fallback_header[16..18], .big) else 0;
                            const tcp_hlen: u8 = if (eth_type == 0x0800 and ip_proto == 6 and fallback_data_len >= 48)
                                @as(u8, @intCast((std.mem.readInt(u16, fallback_header[46..48], .big) >> 12) * 4))
                            else
                                0;
                            const tcp_flags: u8 = if (eth_type == 0x0800 and ip_proto == 6 and fallback_data_len >= 48)
                                @as(u8, @intCast(std.mem.readInt(u16, fallback_header[46..48], .big) & 0x3F))
                            else
                                0;
                            std.log.warn("DIAG processFrameBatch: fallback failed err={s} data_off={} data_len={} buf_len={} eth_type=0x{x} ip_proto={} ip_total_len={} tcp_hlen={} tcp_flags=0x{x} ol_flags=0x{x} bytes={x}", .{
                                @errorName(err),
                                fallback_data_off,
                                fallback_data_len,
                                fallback_buf_len,
                                eth_type,
                                ip_proto,
                                ip_total_len,
                                tcp_hlen,
                                tcp_flags,
                                fallback_ol_flags,
                                fallback_header[0..fallback_header_len],
                            });
                        } else {
                            std.log.warn("processFrameBatch: processFrame fallback failed, err={s}", .{@errorName(err)});
                        }
                        self.stats.dropped_frames += 1;
                        self.stats.rx_dropped_frame_fail += 1;
                    };
                }
            }
            // Every path above either released/transferred this entry or
            // explicitly left it for the error cleanup path.
            processed_count.* = j + 1;
        }

        if (frames.len > count) {
            var tail_processed: usize = 0;
            self.processFrameBatch(frames[count..], &tail_processed) catch |err| {
                processed_count.* = count + tail_processed;
                return err;
            };
            processed_count.* = frames.len;
        } else {
            processed_count.* = count;
        }

        self.probeAdd(debug_mode, &self.perf_probe.process_frame_batch_ns, batch_t0);
    }

    /// 高级硬件加速解析器
    const FastParser = struct {
        pub const TcpParseResult = struct {
            meta: tcp_impl.TcpParsedMeta,
            src_ip: u32,
            dst_ip: u32,
            peer_mac: types.MacAddr,
        };

        const ParsedTcpOptions = struct {
            sack_permitted: bool = false,
            sack_blocks: [4]tcp_mod.SackBlock = [_]tcp_mod.SackBlock{.{ .left = 0, .right = 0 }} ** 4,
            sack_blocks_len: u8 = 0,
            tsval: ?u32 = null,
            tsecr: ?u32 = null,
        };

        inline fn readU32(data: [*]const u8, offset: usize) u32 {
            return (@as(u32, data[offset]) << 24) |
                (@as(u32, data[offset + 1]) << 16) |
                (@as(u32, data[offset + 2]) << 8) |
                @as(u32, data[offset + 3]);
        }

        inline fn parseTcpOptions(data: [*]const u8, tcp_off: usize, tcp_hlen: u8) ParsedTcpOptions {
            var parsed = ParsedTcpOptions{};
            if (tcp_hlen <= tcp_mod.TCP_HDR_MIN_SIZE) return parsed;

            var i = tcp_off + tcp_mod.TCP_HDR_MIN_SIZE;
            const end = tcp_off + @as(usize, tcp_hlen);
            while (i < end) {
                const kind = data[i];
                if (kind == tcp_mod.OPT_EOL) break;
                if (kind == tcp_mod.OPT_NOP) {
                    i += 1;
                    continue;
                }
                if (i + 1 >= end) break;
                const len = data[i + 1];
                if (len < 2 or i + @as(usize, len) > end) break;

                switch (kind) {
                    tcp_mod.OPT_SACK_PERM => {
                        if (len == 2) parsed.sack_permitted = true;
                    },
                    tcp_mod.OPT_SACK => {
                        const block_count = @min(@as(usize, 4), (@as(usize, len) - 2) / 8);
                        parsed.sack_blocks_len = @intCast(block_count);
                        for (0..block_count) |block_idx| {
                            const offset = i + 2 + block_idx * 8;
                            parsed.sack_blocks[block_idx] = .{
                                .left = readU32(data, offset),
                                .right = readU32(data, offset + 4),
                            };
                        }
                    },
                    tcp_mod.OPT_TIMESTAMP => {
                        if (len == 10) {
                            parsed.tsval = readU32(data, i + 2);
                            parsed.tsecr = readU32(data, i + 6);
                        }
                    },
                    else => {},
                }
                i += len;
            }
            return parsed;
        }

        inline fn parseTcpIpv4Generic(data: [*]const u8, data_len: usize, seed: [16]u8) ?TcpParseResult {
            if (data_len < 54) return null;
            const eth_type = std.mem.readInt(u16, data[12..14], .big);
            if (eth_type != 0x0800) return null;
            const ip_ver_ihl = data[14];
            const ip_proto = data[23];
            if (ip_ver_ihl != 0x45 or ip_proto != 6) return null;

            const ip_total_len = std.mem.readInt(u16, data[16..18], .big);
            const tcp_off = 14 + 20;
            const tcp_flags_raw = std.mem.readInt(u16, data[tcp_off + 12 .. tcp_off + 14], .big);
            const tcp_hlen = @as(u8, @intCast((tcp_flags_raw >> 12) & 0xF)) * 4;
            const tcp_flags = @as(u8, @intCast(tcp_flags_raw & 0x3F));
            if (tcp_hlen < 20 or tcp_hlen > 60) return null;
            const ip_hlen = @as(usize, ip_ver_ihl & 0x0F) * 4;
            if (ip_hlen != 20 or 14 + ip_hlen + tcp_hlen > data_len) return null;

            const src_ip = std.mem.readInt(u32, data[26..30], .big);
            const dst_ip = std.mem.readInt(u32, data[30..34], .big);
            var peer_mac: types.MacAddr = undefined;
            @memcpy(&peer_mac, data[6..12]);

            _ = seed;
            const options = if (tcp_hlen > 20) parseTcpOptions(data, tcp_off, tcp_hlen) else ParsedTcpOptions{};
            return .{
                .src_ip = src_ip,
                .dst_ip = dst_ip,
                .peer_mac = peer_mac,
                .meta = .{
                    .src_port = std.mem.readInt(u16, data[tcp_off .. tcp_off + 2], .big),
                    .dst_port = std.mem.readInt(u16, data[tcp_off + 2 .. tcp_off + 4], .big),
                    .seq_num = std.mem.readInt(u32, data[tcp_off + 4 .. tcp_off + 8], .big),
                    .ack_num = std.mem.readInt(u32, data[tcp_off + 8 .. tcp_off + 12], .big),
                    .window = std.mem.readInt(u16, data[tcp_off + 14 .. tcp_off + 16], .big),
                    .flags = tcp_flags,
                    .hlen = tcp_hlen,
                    .payload_len = if (ip_total_len > ip_hlen + tcp_hlen) ip_total_len - @as(u16, @intCast(ip_hlen + tcp_hlen)) else 0,
                    .flow_hash = 0,
                    .sack_permitted = options.sack_permitted,
                    .sack_blocks = options.sack_blocks,
                    .sack_blocks_len = options.sack_blocks_len,
                    .tsval = options.tsval,
                    .tsecr = options.tsecr,
                },
            };
        }

        /// 使用 AVX-512 指令集的一键式报文解析
        inline fn parseTcpIpv4AVX512(data: [*]const u8, seed: [16]u8) ?TcpParseResult {

            // 编译时/运行时检查 CPU 特性
            if (!builtin.cpu.arch.isX86() or !std.Target.x86.featureSetHas(builtin.cpu.features, .avx512f)) return null;

            // 一次性装载 64 字节到 ZMM 寄存器
            const header = @as(@Vector(64, u8), data[0..64].*);

            // 协议特征比对 (使用 @shuffle 在寄存器内并行移动数据)
            const eth_v = @shuffle(u8, header, undefined, @Vector(2, i32){ 12, 13 });
            const eth_type = @as(u16, @bitCast(eth_v));
            if (eth_type != 0x0008) return null;

            if (header[14] != 0x45) return null;
            if (header[23] != 0x06) return null;

            const tcp_off_v = @shuffle(u8, header, undefined, @Vector(2, i32){ 46, 47 });
            const tcp_off_raw = @as(u16, @bitCast(tcp_off_v));
            const tcp_hlen = @as(u8, @intCast((@byteSwap(tcp_off_raw) >> 12) & 0xF)) * 4;
            if (tcp_hlen < 20 or tcp_hlen > 60) return null;
            if (14 + 20 + tcp_hlen > 64) return null;

            const tcp_flags = @as(u8, @intCast(@byteSwap(tcp_off_raw) & 0x3F));
            if ((tcp_flags & (tcp_mod.TCP_FLAG_SYN | tcp_mod.TCP_FLAG_FIN | tcp_mod.TCP_FLAG_RST)) != 0) return null;

            // 提取 5 元组相关字段
            const src_ip = std.mem.readInt(u32, data[26..30], .big);
            const dst_ip = std.mem.readInt(u32, data[30..34], .big);
            const src_port = std.mem.readInt(u16, data[34..36], .big);
            const dst_port = std.mem.readInt(u16, data[36..38], .big);

            const seq_num = std.mem.readInt(u32, data[38..42], .big);
            const ack_num = std.mem.readInt(u32, data[42..46], .big);
            const ip_total_len = std.mem.readInt(u16, data[16..18], .big);

            var peer_mac: types.MacAddr = undefined;
            @memcpy(&peer_mac, data[6..12]);

            const options = parseTcpOptions(data, 14 + 20, tcp_hlen);
            return .{
                .src_ip = src_ip,
                .dst_ip = dst_ip,
                .peer_mac = peer_mac,
                .meta = tcp_impl.TcpParsedMeta{
                    .src_port = src_port,
                    .dst_port = dst_port,
                    .seq_num = seq_num,
                    .ack_num = ack_num,
                    .window = std.mem.readInt(u16, data[48..50], .big),
                    .flags = tcp_flags,
                    .hlen = tcp_hlen,
                    .payload_len = if (ip_total_len > 40 + tcp_hlen) ip_total_len - @as(u16, 40 + tcp_hlen) else 0,
                    .flow_hash = @import("../session/types.zig").hashKeyWithSeed(.{
                        .proto = .tcp,
                        .local_ip = dst_ip,
                        .local_port = dst_port,
                        .remote_ip = src_ip,
                        .remote_port = src_port,
                    }, seed),
                    .sack_permitted = options.sack_permitted,
                    .sack_blocks = options.sack_blocks,
                    .sack_blocks_len = options.sack_blocks_len,
                    .tsval = options.tsval,
                    .tsecr = options.tsecr,
                },
            };
        }
    };

    /// 处理单帧（内部）
    fn processFrame(self: *Engine, l2_buf: *buffer_mod.PacketBuf) types.Error!void {
        const debug_mode = self.cfg.debug_mode;
        const frame_t0 = self.probeNow(debug_mode);
        defer self.probeAdd(debug_mode, &self.perf_probe.process_frame_ns, frame_t0);
        self.stats.rx_frames += 1;
        if (probeEnabled() and debug_mode) self.perf_probe.packets += 1;

        const data_ptr = l2_buf.buf_addr + l2_buf.data_off;

        // Stage 0: AVX-512 Hardware Fast Path (Optional)
        if (l2_buf.data_len >= 64) {
            if (FastParser.parseTcpIpv4AVX512(data_ptr, self.sessions.hash_seed)) |res| {
                const l3_t0 = self.probeNow(debug_mode);
                tcp_impl.handleTcpRx(self, .ipv4, res.src_ip, res.dst_ip, res.peer_mac, l2_buf, res.meta, null, null, null) catch |err| {
                    std.log.warn("processFrame: handleTcpRx (avx512 fast) failed, err={s}", .{@errorName(err)});
                    self.pool.free(l2_buf);
                    return err;
                };
                self.probeAdd(debug_mode, &self.perf_probe.l3_parse_ns, l3_t0);
                return;
            }
        }

        if (l2_buf.data_len >= 54) {
            // Stage 1: Generic Unified Fast Path
            const eth_type = std.mem.readInt(u16, data_ptr[12..14], .big);
            if (eth_type == 0x0800) { // IPv4
                const ip_ver_ihl = data_ptr[14];
                const ip_proto = data_ptr[23];
                if (ip_ver_ihl == 0x45 and ip_proto == 6) { // IPv4 (No Options) + TCP
                    const ip_total_len = std.mem.readInt(u16, data_ptr[16..18], .big);
                    if (14 + ip_total_len <= l2_buf.data_len) {
                        const tcp_off = 14 + 20;
                        const tcp_flags_raw = std.mem.readInt(u16, data_ptr[tcp_off + 12 .. tcp_off + 14], .big);
                        const tcp_hlen = @as(u8, @intCast((tcp_flags_raw >> 12) & 0xF)) * 4;
                        const tcp_flags = @as(u8, @intCast(tcp_flags_raw & 0x3F));
                        const has_ctrl = (tcp_flags & (tcp_mod.TCP_FLAG_SYN | tcp_mod.TCP_FLAG_FIN | tcp_mod.TCP_FLAG_RST)) != 0;

                        if (!has_ctrl and tcp_hlen == 20) {
                            const src_ip = std.mem.readInt(u32, data_ptr[26..30], .big);
                            const dst_ip = std.mem.readInt(u32, data_ptr[30..34], .big);
                            const src_port = std.mem.readInt(u16, data_ptr[tcp_off .. tcp_off + 2], .big);
                            const dst_port = std.mem.readInt(u16, data_ptr[tcp_off + 2 .. tcp_off + 4], .big);
                            const seq_num = std.mem.readInt(u32, data_ptr[tcp_off + 4 .. tcp_off + 8], .big);
                            const ack_num = std.mem.readInt(u32, data_ptr[tcp_off + 8 .. tcp_off + 12], .big);

                            var peer_mac: types.MacAddr = undefined;
                            @memcpy(&peer_mac, data_ptr[6..12]);

                            const flow_hash = @import("../session/types.zig").hashKeyWithSeed(.{
                                .proto = .tcp,
                                .local_ip = dst_ip,
                                .local_port = dst_port,
                                .remote_ip = src_ip,
                                .remote_port = src_port,
                            }, self.sessions.hash_seed);
                            self.sessions.prefetchByHash(flow_hash);

                            const l3_t0 = self.probeNow(debug_mode);
                            const dispatch_generic_t0 = self.probeNow(debug_mode);
                            const meta = tcp_impl.TcpParsedMeta{
                                .src_port = src_port,
                                .dst_port = dst_port,
                                .seq_num = seq_num,
                                .ack_num = ack_num,
                                .window = std.mem.readInt(u16, data_ptr[tcp_off + 14 .. tcp_off + 16], .big),
                                .flags = tcp_flags,
                                .hlen = 20,
                                .payload_len = if (ip_total_len > 40) ip_total_len - 40 else 0,
                                .flow_hash = flow_hash,
                            };

                            const lookup_t0 = self.probeNow(debug_mode);
                            const fast_session = if (self.rx.last_flow_conn.isValid() and
                                self.rx.last_flow_src_ip == src_ip and
                                self.rx.last_flow_dst_ip == dst_ip and
                                self.rx.last_flow_src_port == src_port and
                                self.rx.last_flow_dst_port == dst_port)
                            blk: {
                                self.stats.tcp_last_flow_hits += 1;
                                self.probeAdd(debug_mode, &self.perf_probe.session_lookup_last_flow_hit_ns, lookup_t0);
                                if (probeEnabled() and debug_mode) self.perf_probe.session_lookup_last_flow_hit_calls += 1;
                                break :blk filterActiveTcpSession(self.sessions.getByConnHandle(self.rx.last_flow_conn));
                            } else blk: {
                                const lookup_key_t0 = self.probeNow(debug_mode);
                                const cached_conn_opt = self.rx.tcp_rx_flow_cache.lookup(src_ip, dst_ip, src_port, dst_port);
                                self.probeAdd(debug_mode, &self.perf_probe.session_lookup_cache_key_build_ns, lookup_key_t0);
                                if (probeEnabled() and debug_mode) self.perf_probe.session_lookup_cache_key_build_calls += 1;
                                const cache_lookup_t0 = self.probeNow(debug_mode);
                                if (cached_conn_opt) |cached_conn| {
                                    self.rx.last_flow_conn = cached_conn;
                                    self.rx.last_flow_src_ip = src_ip;
                                    self.rx.last_flow_dst_ip = dst_ip;
                                    self.rx.last_flow_src_port = src_port;
                                    self.rx.last_flow_dst_port = dst_port;
                                    self.stats.tcp_flow_cache_hits += 1;
                                    self.probeAdd(debug_mode, &self.perf_probe.session_lookup_cache_hit_ns, cache_lookup_t0);
                                    if (probeEnabled() and debug_mode) self.perf_probe.session_lookup_cache_hit_calls += 1;
                                    self.probeAdd(debug_mode, &self.perf_probe.session_lookup_cache_hash_probe_ns, cache_lookup_t0);
                                    if (probeEnabled() and debug_mode) self.perf_probe.session_lookup_cache_hash_probe_calls += 1;
                                    break :blk filterActiveTcpSession(self.sessions.getByConnHandle(cached_conn));
                                }
                                // 本地 miss → 尝试共享流缓存 (Phase 2+)
                                {
                                    const shared_result = if (self.shared_flow_lookup_fn) |fn_ptr|
                                        fn_ptr(self.shared_flow_lookup_ctx.?, src_ip, dst_ip, src_port, dst_port)
                                    else
                                        null;
                                    if (shared_result) |res| {
                                        if (res.shard_idx == self.shard_idx) {
                                            self.stats.tcp_flow_cache_hits += 1;
                                            self.rx.tcp_rx_flow_cache.insert(src_ip, dst_ip, src_port, dst_port, res.conn);
                                            self.rx.last_flow_conn = res.conn;
                                            self.rx.last_flow_src_ip = src_ip;
                                            self.rx.last_flow_dst_ip = dst_ip;
                                            self.rx.last_flow_src_port = src_port;
                                            self.rx.last_flow_dst_port = dst_port;
                                            self.probeAdd(debug_mode, &self.perf_probe.session_lookup_cache_hit_ns, cache_lookup_t0);
                                            if (probeEnabled() and debug_mode) self.perf_probe.session_lookup_cache_hit_calls += 1;
                                            self.probeAdd(debug_mode, &self.perf_probe.session_lookup_cache_hash_probe_ns, cache_lookup_t0);
                                            if (probeEnabled() and debug_mode) self.perf_probe.session_lookup_cache_hash_probe_calls += 1;
                                            break :blk filterActiveTcpSession(self.sessions.getByConnHandle(res.conn));
                                        }
                                        // 异 shard 命中 → 回退本地 session 查找
                                    }
                                }
                                self.stats.tcp_flow_cache_misses += 1;
                                const table_probe_t0 = self.probeNow(debug_mode);
                                const found = blk2: {
                                    const local = self.sessions.findTcpConnForPacketFamily(dst_ip, dst_port, src_ip, src_port, .ipv4, flow_hash);
                                    if (local) |s| {
                                        if (filterActiveTcpSession(s)) |act| {
                                            const conn = act.connHandle();
                                            self.rx.tcp_rx_flow_cache.insert(src_ip, dst_ip, src_port, dst_port, conn);
                                            self.rx.last_flow_conn = conn;
                                            self.rx.last_flow_src_ip = src_ip;
                                            self.rx.last_flow_dst_ip = dst_ip;
                                            self.rx.last_flow_src_port = src_port;
                                            self.rx.last_flow_dst_port = dst_port;
                                            break :blk2 act;
                                        }
                                    }
                                    // Phase 3: 共享会话查找兜底 — 本地 miss 时尝试跨 shard 查找
                                    if (self.shared_session_lookup_fn) |fn_ptr| {
                                        if (fn_ptr(self.shared_session_lookup_ctx.?, dst_ip, dst_port, src_ip, src_port, 6, flow_hash)) |res| {
                                            if (res.shard_idx == self.shard_idx) {
                                                self.stats.tcp_flow_cache_hits += 1;
                                                self.rx.tcp_rx_flow_cache.insert(src_ip, dst_ip, src_port, dst_port, res.conn);
                                                self.rx.last_flow_conn = res.conn;
                                                self.rx.last_flow_src_ip = src_ip;
                                                self.rx.last_flow_dst_ip = dst_ip;
                                                self.rx.last_flow_src_port = src_port;
                                                self.rx.last_flow_dst_port = dst_port;
                                                if (self.sessions.getByConnHandle(res.conn)) |s| break :blk2 filterActiveTcpSession(s);
                                            }
                                            // 异 shard 命中 — 无法直接使用
                                            self.stats.tcp_flow_cache_misses += 1;
                                        }
                                    }
                                    break :blk2 null;
                                };
                                self.probeAdd(debug_mode, &self.perf_probe.session_lookup_table_probe_ns, table_probe_t0);
                                if (probeEnabled() and debug_mode) self.perf_probe.session_lookup_table_probe_calls += 1;
                                self.probeAdd(debug_mode, &self.perf_probe.session_lookup_cache_miss_ns, cache_lookup_t0);
                                if (probeEnabled() and debug_mode) self.perf_probe.session_lookup_cache_miss_calls += 1;
                                self.probeAdd(debug_mode, &self.perf_probe.session_lookup_cache_hash_probe_ns, cache_lookup_t0);
                                if (probeEnabled() and debug_mode) self.perf_probe.session_lookup_cache_hash_probe_calls += 1;
                                break :blk found;
                            };

                            tcp_impl.handleTcpRx(self, .ipv4, src_ip, dst_ip, peer_mac, l2_buf, meta, fast_session, null, null) catch |err| {
                                std.log.warn("processFrame: handleTcpRx (generic fast) failed, err={s}, src_port={d} dst_port={d}", .{ @errorName(err), meta.src_port, meta.dst_port });
                                self.pool.free(l2_buf);
                                return err;
                            };
                            self.probeAdd(debug_mode, &self.perf_probe.l3_parse_ns, l3_t0);
                            self.probeAdd(debug_mode, &self.perf_probe.tcp_dispatch_generic_path_ns, dispatch_generic_t0);
                            if (probeEnabled() and debug_mode) self.perf_probe.tcp_dispatch_generic_path_calls += 1;
                            return;
                        }
                    }
                } else if (ip_ver_ihl == 0x45 and ip_proto == 17) { // IPv4 + UDP
                    const ip_total_len = std.mem.readInt(u16, data_ptr[16..18], .big);
                    if (14 + ip_total_len <= l2_buf.data_len) {
                        const udp_off = 14 + 20;

                        // 快速路径：直接分发 UDP
                        const l3_t0 = self.probeNow(debug_mode);
                        l2_buf.data_off += udp_off;
                        l2_buf.data_len = ip_total_len - 20;

                        self.handleUdpRx(.ipv4, l2_buf) catch |err| {
                            std.log.warn("processFrame: handleUdpRx (ipv4 fast) failed, err={s}", .{@errorName(err)});
                            return err;
                        };
                        self.probeAdd(debug_mode, &self.perf_probe.l3_parse_ns, l3_t0);
                        return;
                    }
                }
            }
        }

        const l2_t0 = self.probeNow(debug_mode);
        const eth_view = ethernet.parse(l2_buf) catch |err| {
            std.log.warn("processFrame: ethernet.parse failed, err={s}, data_len={d}", .{ @errorName(err), l2_buf.data_len });
            self.pool.free(l2_buf);
            return err;
        };
        self.probeAdd(debug_mode, &self.perf_probe.l2_parse_ns, l2_t0);
        l2_buf.data_off += eth_view.payload_offset;
        l2_buf.data_len = eth_view.payload_len;

        switch (eth_view.hdr.ether_type) {
            ethernet.ETHER_TYPE_IPV4 => {
                const l3_t0 = self.probeNow(debug_mode);
                const ip4 = ipv4_mod.parse(l2_buf) catch |err| {
                    std.log.warn("processFrame: ipv4_mod.parse failed, err={s}, data_len={d}", .{ @errorName(err), l2_buf.data_len });
                    self.pool.free(l2_buf);
                    return err;
                };
                self.probeAdd(debug_mode, &self.perf_probe.l3_parse_ns, l3_t0);

                // 分片包处理
                if (ipv4_mod.isFragmented(&ip4.hdr)) {
                    if (self.rx.reassembly.addFragment(l2_buf, self.last_now_ns, &self.pool)) |reassembled| {
                        if (reassembled) |full_pkt| {
                            // 重组成功，addFragment 已接管并释放分片，直接处理完整包
                            return self.processFrame(full_pkt);
                        } else {
                            // 还在等待更多分片，原始包已由 reassembly.addFragment 接管
                            return;
                        }
                    } else |err| {
                        std.log.warn("processFrame: reassembly.addFragment failed, err={s}", .{@errorName(err)});
                        self.pool.free(l2_buf);
                        self.stats.rx_dropped_invalid_frame += 1;
                        return err;
                    }
                }

                l2_buf.data_off += ip4.payload_offset;
                l2_buf.data_len = ip4.payload_len;
                switch (ip4.hdr.proto) {
                    @intFromEnum(types.Proto.tcp) => {
                        @branchHint(.likely);
                        const tcp_dispatch_t0 = self.probeNow(debug_mode);
                        defer self.probeAdd(debug_mode, &self.perf_probe.tcp_dispatch_ns, tcp_dispatch_t0);
                        defer self.probeAdd(debug_mode, &self.perf_probe.tcp_dispatch_ctrl_path_ns, tcp_dispatch_t0);
                        if (probeEnabled() and debug_mode) self.perf_probe.tcp_dispatch_ctrl_path_calls += 1;
                        self.handleTcpRx(.ipv4, ip4.hdr.src, ip4.hdr.dst, eth_view.hdr.src, l2_buf, null, null, null, null) catch |err| {
                            // handleTcpRx 失败时需释放缓冲区（所有权未转移）
                            std.log.warn("processFrame: handleTcpRx (ipv4 generic) failed, err={s}", .{@errorName(err)});
                            self.pool.free(l2_buf);
                            return err;
                        };
                        return;
                    },
                    @intFromEnum(types.Proto.udp) => {
                        self.validateUdpChecksumIpv4(l2_buf, ip4.hdr.src, ip4.hdr.dst) catch |err| {
                            std.log.warn("processFrame: validateUdpChecksumIpv4 failed, err={s}", .{@errorName(err)});
                            self.pool.free(l2_buf);
                            return err;
                        };
                        return self.handleUdpRx(.ipv4, l2_buf);
                    },
                    1 => {
                        @branchHint(.unlikely);
                        return self.handleIcmpv4Rx(l2_buf, ip4.hdr.src, ip4.hdr.dst, eth_view.hdr.src);
                    },
                    else => {
                        @branchHint(.unlikely);
                        self.pool.free(l2_buf);
                        try self.pushEvent(.{
                            .typ = .err,
                            .l3_proto = .ipv4,
                            .err = types.Error.NotSupported,
                        });
                        self.stats.rx_dropped_unsupported_proto += 1;
                        return types.Error.NotSupported;
                    },
                }
            },
            ethernet.ETHER_TYPE_IPV6 => {
                const t_start = self.probeNow(self.cfg.debug_mode);
                const ip6 = ipv6_mod.parse(l2_buf) catch |err| {
                    std.log.warn("processFrame: ipv6_mod.parse failed, err={s}, data_len={d}", .{ @errorName(err), l2_buf.data_len });
                    self.pool.free(l2_buf);
                    return err;
                };
                self.probeAdd(self.cfg.debug_mode, &self.perf_probe.l3_parse_ns, t_start);
                l2_buf.data_off += ip6.payload_offset;
                l2_buf.data_len = ip6.payload_len;
                switch (ip6.hdr.next_header) {
                    ipv6_mod.IPV6_NEXT_TCP => {
                        @branchHint(.likely);
                        const tcp_dispatch_t0 = self.probeNow(debug_mode);
                        defer self.probeAdd(debug_mode, &self.perf_probe.tcp_dispatch_ns, tcp_dispatch_t0);
                        defer self.probeAdd(debug_mode, &self.perf_probe.tcp_dispatch_ctrl_path_ns, tcp_dispatch_t0);
                        if (probeEnabled() and debug_mode) self.perf_probe.tcp_dispatch_ctrl_path_calls += 1;
                        self.handleTcpRx(.ipv6, 0, 0, eth_view.hdr.src, l2_buf, null, null, ip6.hdr.src, ip6.hdr.dst) catch |err| {
                            // handleTcpRx 失败时需释放缓冲区（所有权未转移）
                            std.log.warn("processFrame: handleTcpRx (ipv6) failed, err={s}", .{@errorName(err)});
                            self.pool.free(l2_buf);
                            return err;
                        };
                        return;
                    },
                    ipv6_mod.IPV6_NEXT_UDP => {
                        @branchHint(.likely);
                        self.validateUdpChecksumIpv6(l2_buf, ip6.hdr.src, ip6.hdr.dst) catch |err| {
                            std.log.warn("processFrame: validateUdpChecksumIpv6 failed, err={s}", .{@errorName(err)});
                            self.pool.free(l2_buf);
                            return err;
                        };
                        return self.handleUdpRx(.ipv6, l2_buf);
                    },
                    ipv6_mod.IPV6_NEXT_ICMPV6 => {
                        @branchHint(.unlikely);
                        self.validateIcmpv6Checksum(l2_buf, ip6.hdr.src, ip6.hdr.dst) catch |err| {
                            std.log.warn("processFrame: validateIcmpv6Checksum failed, err={s}", .{@errorName(err)});
                            self.pool.free(l2_buf);
                            return err;
                        };
                        return self.handleIcmpv6Rx(l2_buf, ip6.hdr.src, ip6.hdr.dst, eth_view.hdr.src);
                    },
                    else => {
                        @branchHint(.unlikely);
                        self.pool.free(l2_buf);
                        try self.pushEvent(.{
                            .typ = .err,
                            .l3_proto = .ipv6,
                            .err = types.Error.NotSupported,
                        });
                        self.stats.rx_dropped_unsupported_proto += 1;
                        return types.Error.NotSupported;
                    },
                }
            },
            ethernet.ETHER_TYPE_ARP => {
                const arp_hdr = arp_mod.parse(l2_buf) catch {
                    self.pool.free(l2_buf);
                    return;
                };

                if (arp_hdr.oper == arp_mod.ARP_OP_REQUEST) {
                    if (arp_hdr.tpa == self.cfg.iface.ip) {
                        // 从 ARP request 直接学习对端 MAC，避免后续 TCP/SYN-ACK 因缺少邻居项而悬挂。
                        self.arp_cache.insert(arp_hdr.spa, arp_hdr.sha, self.last_now_ns);

                        // 发送 ARP Reply
                        const reply = self.pool.alloc(self.pool.owner_core, 0) catch {
                            self.pool.free(l2_buf);
                            return;
                        };
                        reply.data_off = self.cfg.memory.packet_headroom;
                        reply.data_len = 0;

                        arp_mod.writeReply(reply, self.cfg.iface, arp_hdr.sha, arp_hdr.spa) catch {
                            self.pool.free(reply);
                            self.pool.free(l2_buf);
                            return;
                        };
                        ethernet.buildFrame(reply, arp_hdr.sha, self.cfg.iface.mac, ethernet.ETHER_TYPE_ARP) catch {
                            self.pool.free(reply);
                            self.pool.free(l2_buf);
                            return;
                        };

                        // 填充至最小以太网帧长 (60字节, 不含FCS)
                        if (reply.data_len < 60) {
                            const padding = 60 - reply.data_len;
                            if (buffer_mod.tailroom(reply) >= padding) {
                                const old_len = reply.data_len;
                                reply.data_len += padding;
                                @memset(reply.buf_addr[reply.data_off + old_len .. reply.data_off + reply.data_len], 0);
                            }
                        }

                        _ = self.tx.tx_ring.push(reply);
                        self.replayArpPending(arp_hdr.spa, arp_hdr.sha);
                    }
                } else if (arp_hdr.oper == arp_mod.ARP_OP_REPLY) {
                    // 更新 ARP 缓存
                    self.arp_cache.insert(arp_hdr.spa, arp_hdr.sha, self.last_now_ns);
                    // 触发重传逻辑
                    self.replayArpPending(arp_hdr.spa, arp_hdr.sha);
                }

                self.pool.free(l2_buf);
                return;
            },
            else => {
                self.pool.free(l2_buf);
                try self.pushEvent(.{
                    .typ = .err,
                    .err = types.Error.NotSupported,
                });
                self.stats.rx_dropped_unsupported_proto += 1;
                return types.Error.NotSupported;
            },
        }
    }

    fn validateUdpChecksum(self: *Engine, l4_buf: *buffer_mod.PacketBuf, l3_proto: EventL3Proto, src_ip_v4: ?types.Ipv4Addr, src_ip_v6: ?types.Ipv6Addr, dst_ip_v4: ?types.Ipv4Addr, dst_ip_v6: ?types.Ipv6Addr) types.Error!void {
        // 硬件已验证校验和
        if ((l4_buf.ol_flags & buffer_mod.OL_RX_CSUM_OK) != 0) return;

        const udp = try udp_mod.parse(l4_buf);
        // UDP checksum 为 0 表示未计算（IPv4 允许）
        if (udp.hdr.checksum == 0) return;

        const l4_data = buffer_mod.sliceConst(l4_buf);

        const checksum_valid = switch (l3_proto) {
            .ipv4 => blk: {
                const computed = udp_mod.checksumIpv4(src_ip_v4.?, dst_ip_v4.?, udp.hdr.length, l4_data);
                break :blk computed == 0xFFFF;
            },
            .ipv6 => blk: {
                const computed = udp_mod.checksumIpv6(src_ip_v6.?, dst_ip_v6.?, udp.hdr.length, l4_data);
                break :blk computed == 0xFFFF;
            },
            else => true,
        };

        if (checksum_valid) return;

        // 校验和失败
        self.stats.rx_dropped_checksum_fail += 1;
        try self.pushEvent(.{
            .typ = .err,
            .l3_proto = l3_proto,
            .l4_proto = .udp,
            .err = types.Error.Invalid,
        });
        return types.Error.Invalid;
    }

    /// 验证 IPv4 UDP 校验和
    /// Validate IPv4 UDP checksum
    fn validateUdpChecksumIpv4(self: *Engine, l4_buf: *buffer_mod.PacketBuf, src_ip: types.Ipv4Addr, dst_ip: types.Ipv4Addr) types.Error!void {
        return validateUdpChecksum(self, l4_buf, .ipv4, src_ip, null, dst_ip, null);
    }

    /// 验证 IPv6 UDP 校验和
    /// Validate IPv6 UDP checksum
    fn validateUdpChecksumIpv6(self: *Engine, l4_buf: *buffer_mod.PacketBuf, src_ip: types.Ipv6Addr, dst_ip: types.Ipv6Addr) types.Error!void {
        return validateUdpChecksum(self, l4_buf, .ipv6, null, src_ip, null, dst_ip);
    }

    fn validateIcmpv6Checksum(self: *Engine, l4_buf: *buffer_mod.PacketBuf, src_ip: types.Ipv6Addr, dst_ip: types.Ipv6Addr) types.Error!void {
        if ((l4_buf.ol_flags & buffer_mod.OL_RX_CSUM_OK) != 0) return;

        const hdr = try icmpv6_mod.parse(l4_buf);
        if (hdr.checksum == 0) {
            self.stats.rx_dropped_checksum_fail += 1;
            try self.pushEvent(.{
                .typ = .err,
                .l3_proto = .ipv6,
                .l4_proto = .icmpv6,
                .err = types.Error.Invalid,
            });
            return types.Error.Invalid;
        }

        const computed = icmpv6_mod.checksumIpv6(src_ip, dst_ip, buffer_mod.sliceConst(l4_buf));
        if (computed == 0xFFFF) return;

        self.stats.rx_dropped_checksum_fail += 1;
        try self.pushEvent(.{
            .typ = .err,
            .l3_proto = .ipv6,
            .l4_proto = .icmpv6,
            .err = types.Error.Invalid,
        });
        return types.Error.Invalid;
    }

    // ═══════════════════════════════════════════════════════════════════════════
    // MARK: - 时间管理（定时器轮询 / deadline 推进）
    // 实现逻辑在 engine_time.zig；本节为薄包装
    // ═══════════════════════════════════════════════════════════════════════════

    /// 推进协议时间
    /// Advance protocol time
    pub fn advance(self: *Engine, now_ns: u64) types.Error!void {
        return self.advanceBounded(now_ns, 16);
    }

    /// Advance protocol time while limiting timer events materialized into one
    /// execution round. The unbounded compatibility entry point above remains
    /// available for legacy callers.
    /// `time_budget_ns` bounds the wall-clock time: if the advance exceeds this
    /// threshold the function returns early, leaving remaining work for the next
    /// call.  0 means no time limit (legacy behaviour).
    pub fn advanceBounded(self: *Engine, now_ns: u64, timer_budget: usize) types.Error!void {
        return self.advanceWithTimeBudget(now_ns, timer_budget, 0);
    }

    /// Advance with a per-call time budget.  When the elapsed wall-clock time
    /// exceeds `time_budget_ns` the function returns early (remaining work is
    /// deferred to the next call).  `time_budget_ns = 0` disables the limit.
    pub fn advanceWithTimeBudget(self: *Engine, now_ns: u64, timer_budget: usize, time_budget_ns: u64) types.Error!void {
        const start_ts = if (time_budget_ns > 0) blk: {
            var ts: std.os.linux.timespec = undefined;
            _ = std.os.linux.clock_gettime(std.os.linux.CLOCK.MONOTONIC, &ts);
            break :blk ts;
        } else null;

        self.last_now_ns = now_ns;

        const result = time_impl.pollBounded(&self.timer, now_ns, @max(timer_budget, 1));

        var i: usize = 0;
        while (i < result.event_count) : (i += 1) {
            try self.pushEvent(result.events[i]);
        }

        var j: usize = 0;
        while (j < result.raw_event_count) : (j += 1) {
            if (time_budget_ns > 0) {
                if (start_ts) |st| {
                    var now_ts: std.os.linux.timespec = undefined;
                    _ = std.os.linux.clock_gettime(std.os.linux.CLOCK.MONOTONIC, &now_ts);
                    const elapsed = (@as(u64, @intCast(now_ts.sec)) * 1_000_000_000 + @as(u64, @intCast(now_ts.nsec))) -
                        (@as(u64, @intCast(st.sec)) * 1_000_000_000 + @as(u64, @intCast(st.nsec)));
                    if (elapsed > time_budget_ns) break;
                }
            }
            try session_api.handleRawTimerEvent(self, now_ns, result.raw_events[j]);
        }

        self.deadline = result.new_deadline;
        self.rx.reassembly.gc(now_ns, &self.pool);
        self.arp_cache.gc(now_ns);

        // UDP Session GC (Incremental scan)
        // P0-PERF 2026-08-01: 原实现对每个待扫描槽位执行 `% max_sessions`
        // 运行时整数除法（64 次/调用，KVM 下 idiv ~30-90 cycles），且每次
        // advance 都扫描一轮——busy 状态下 advance 高频触发时该循环实测占
        // zlstackd 全部 CPU 的 ~20%（perf 定位）。修复：1) 用分支包装替换
        // 除法；2) 扫描节流到 100ms 一次（UDP 空闲超时默认 30s，512 槽
        // 全量扫描 0.8s，远低于超时精度要求）。
        const udp_idle_timeout = self.cfg.tables.udp_idle_timeout_ns;
        const max_sessions = self.sessions.udp.hot.len;
        if (max_sessions > 0 and now_ns >= self.last_udp_gc_ns + 100 * 1_000_000) {
            self.last_udp_gc_ns = now_ns;
            var gc_count: usize = 0;
            while (gc_count < 64) : (gc_count += 1) {
                const idx = self.gc_udp_index;
                const next_idx = self.gc_udp_index + 1;
                self.gc_udp_index = if (next_idx >= max_sessions) 0 else next_idx;

                const session = &self.sessions.udp.hot[idx];
                if (session.in_use) {
                    if (now_ns > session.last_rx_ns + udp_idle_timeout) {
                        const conn = ConnHandle{ .slot = @intCast(idx + self.sessions.udpSlotBase() + 1), .generation = session.conn_generation };
                        self.rx.udp_rx_flow_cache.invalidate(conn);
                        self.sessions.closeUdp(idx);
                    }
                }
            }
        }
    }

    /// 获取下一次需要推进的 deadline
    /// Get the next deadline requiring advancement
    pub fn nextDeadline(self: *const Engine) Deadline {
        return self.deadline;
    }

    // ═══════════════════════════════════════════════════════════════════════════
    // MARK: - 会话管理（handle 生命周期 / send / recv / close）
    // ═══════════════════════════════════════════════════════════════════════════

    /// 创建UDP连接句柄
    /// Create a UDP connection handle
    pub fn openUdp(self: *Engine, local_port: types.Port) types.Error!ConnHandle {
        return session_api.openUdp(self, local_port);
    }

    /// 创建IPv6 UDP连接句柄
    /// Create an IPv6 UDP connection handle
    pub fn openUdp6(self: *Engine, local_port: types.Port) types.Error!ConnHandle {
        return session_api.openUdp6(self, local_port);
    }

    /// 创建监听器
    /// Create a listener
    pub fn listen(self: *Engine, local_port: types.Port) types.Error!ListenerHandle {
        return session_api.listen(self, local_port);
    }

    /// 创建IPv6监听器
    /// Create an IPv6 listener
    pub fn listen6(self: *Engine, local_port: types.Port) types.Error!ListenerHandle {
        return session_api.listen6(self, local_port);
    }

    /// 创建预接受的 TCP 连接句柄
    pub fn createAcceptedTcp(self: *Engine, local_port: types.Port) types.Error!ConnHandle {
        return session_api.createAcceptedTcp(self, local_port);
    }

    /// 设置 TCP 接收序列号（rcv_nxt）
    pub fn setTcpRecvNext(self: *Engine, conn: ConnHandle, rcv_nxt: u32) types.Error!void {
        return session_api.setTcpRecvNext(self, conn, rcv_nxt);
    }

    /// 统计活跃非监听会话数（Tcp 连接 + UDP 会话）
    pub fn countActiveNonListenerSessions(self: *const Engine) u32 {
        return session_api.countActiveNonListenerSessions(self);
    }

    /// 检查监听器是否有待接受的连接
    pub fn hasPendingAccept(self: *Engine, listener: ListenerHandle) bool {
        return session_api.hasPendingAccept(self, listener);
    }

    /// 接受连接
    /// Accept a pending connection
    pub fn accept(self: *Engine, listener: ListenerHandle) types.Error!ConnHandle {
        return session_api.accept(self, listener);
    }

    /// 发起连接
    /// Create an outgoing connection
    pub fn connect(self: *Engine, remote_ip: types.Ipv4Addr, remote_port: types.Port) types.Error!ConnHandle {
        return session_api.connect(self, remote_ip, remote_port);
    }

    /// 发起IPv6连接
    /// Create an outgoing IPv6 connection
    pub fn connect6(self: *Engine, remote_ip: types.Ipv6Addr, remote_port: types.Port) types.Error!ConnHandle {
        return session_api.connect6(self, remote_ip, remote_port);
    }

    /// 发送数据缓冲区（通过 PacketBuf）
    pub fn sendBuf(self: *Engine, conn: ConnHandle, data_buf: *buffer_mod.PacketBuf) types.Error!void {
        return session_api.sendBuf(self, conn, data_buf);
    }

    /// 发送应用数据（copy-in 语义）
    /// Send application data with copy-in semantics
    ///
    /// 所有权说明：
    /// - `data` 由调用方拥有
    /// - 当前最小实现不保留 payload 内容，只建立待发送元数据占位
    /// - 后续实现应在调用期间 copy-in 到 Engine 内部发送结构
    pub fn allocPacket(self: *Engine, size: u16) types.Error!*buffer_mod.PacketBuf {
        const needed = size + self.pool.packet_headroom;
        if (self.tx.tx_buf_cache_count > 0) {
            const buf = self.tx.tx_buf_cache[self.tx.tx_buf_cache_count - 1];
            // 简单校验大小规格是否匹配 (目前 cache 主要服务于同规格的小包)
            if (buf.buf_len >= needed) {
                self.tx.tx_buf_cache_count -= 1;
                buf.refcnt = 1;
                buf.ol_flags = 0;
                buf.free_cb = null;
                buf.free_ctx = null;
                return buf;
            } else {
                // 如果规格不匹配，清空当前 cache 并释放（避免碎片）
                self.pool.freeBatch(self.tx.tx_buf_cache[0..self.tx.tx_buf_cache_count]);
                self.tx.tx_buf_cache_count = 0;
            }
        }

        var refill: [64]*buffer_mod.PacketBuf = undefined;
        const n = self.pool.allocBatch(size, &refill);
        if (n == 0) return types.Error.NoMem;

        const last = refill[n - 1];
        if (n > 1) {
            const to_copy = @min(n - 1, self.tx.tx_buf_cache.len);
            for (refill[0..to_copy], 0..) |b, i| {
                self.tx.tx_buf_cache[i] = b;
            }
            self.tx.tx_buf_cache_count = @intCast(to_copy);
            if (n - 1 > to_copy) {
                self.pool.freeBatch(refill[to_copy .. n - 1]);
            }
        }
        return last;
    }

    /// 批量申请 PacketBuf 缓冲区
    pub fn allocPacketBatch(self: *Engine, size: u16, out: []*buffer_mod.PacketBuf) usize {
        if (out.len == 0) return 0;
        var count: usize = 0;
        const needed = size + self.pool.packet_headroom;

        // 快速路径：先从 tx_buf_cache 提取
        while (self.tx.tx_buf_cache_count > 0 and count < out.len) {
            const buf = self.tx.tx_buf_cache[self.tx.tx_buf_cache_count - 1];
            if (buf.buf_len >= needed) {
                self.tx.tx_buf_cache_count -= 1;
                buf.refcnt = 1;
                buf.ol_flags = 0;
                buf.free_cb = null;
                buf.free_ctx = null;
                out[count] = buf;
                count += 1;
            } else {
                self.pool.freeBatch(self.tx.tx_buf_cache[0..self.tx.tx_buf_cache_count]);
                self.tx.tx_buf_cache_count = 0;
                break;
            }
        }

        if (count == out.len) return count;

        // 批量从底层 Pool 申请剩余部分
        const remaining = out[count..];
        const n = self.pool.allocBatch(size, remaining);
        count += n;
        return count;
    }

    /// 发送数据（通过字节切片）
    pub fn send(self: *Engine, conn: ConnHandle, data: []const u8) types.Error!usize {
        return session_api.send(self, conn, data);
    }

    /// P0-TASK15: build a TCP/UDP frame into an external buffer (shared UMEM
    /// lend chunk) without pushing to the local TX ring. See
    /// session_api.sendExternal for the full contract.
    pub fn sendExternal(self: *Engine, conn: ConnHandle, out_buf: []u8, payload: []const u8) types.Error!usize {
        return session_api.sendExternal(self, conn, out_buf, payload);
    }

    /// 发送UDP数据（单发，无连接状态）
    /// Send UDP datagram statelessly
    pub fn sendTo(self: *Engine, conn: ConnHandle, dst_ip: types.Ipv4Addr, dst_port: types.Port, data: []const u8) types.Error!usize {
        return session_api.sendTo(self, conn, dst_ip, dst_port, data);
    }

    /// 发送IPv6 UDP数据（单发，无连接状态）
    /// Send IPv6 UDP datagram statelessly
    pub fn sendTo6(self: *Engine, conn: ConnHandle, dst_ip: types.Ipv6Addr, dst_port: types.Port, data: []const u8) types.Error!usize {
        return session_api.sendTo6(self, conn, dst_ip, dst_port, data);
    }

    /// 接收应用报文（零拷贝 PacketBuf 语义）
    /// Receive one PacketBuf for application consumption
    pub fn recvPacket(self: *Engine, conn: ConnHandle) types.Error!*buffer_mod.PacketBuf {
        return session_api.recvPacket(self, conn);
    }

    /// 批量接收应用报文（零拷贝 PacketBuf 语义）
    pub fn recvBatch(self: *Engine, conn: ConnHandle, out: []?*buffer_mod.PacketBuf) types.Error!usize {
        return session_api.recvBatch(self, conn, out);
    }

    /// 释放接收数据包到内存池
    pub fn releaseRxPacket(self: *Engine, pkt: *buffer_mod.PacketBuf) void {
        session_api.releaseRxPacket(self, pkt);
    }

    /// 关闭连接
    /// Close a connection
    pub fn close(self: *Engine, conn: ConnHandle) types.Error!void {
        return session_api.close(self, conn);
    }

    /// 中止连接
    /// Abort a connection
    pub fn abort(self: *Engine, conn: ConnHandle) types.Error!void {
        return session_api.abort(self, conn);
    }

    /// 彻底清理并终结连接槽位（释放所有待读包，取消重传定时器，释放 rtx/ooo，关闭会话）
    pub fn purgeConn(self: *Engine, conn: ConnHandle) void {
        if (!conn.isValid()) return;
        if (self.sessions.getByConnHandle(conn)) |session| {
            session_api.closeTimedOutTcpSession(self, session);
        } else if (self.sessions.getByUdpConnHandle(conn)) |session| {
            session_api.clearPartialRxSlot(self, conn.slot);
            self.rx.udp_rx_flow_cache.invalidate(conn);
            self.sessions.close(session.socket_id);
            if (conn.slot < self.rx.rx_rings.len) {
                if (self.rx.rx_rings[conn.slot]) |ring| session_api.drainRing(self, ring);
            }
            deliver_mod.clearConnQueue(self.getPool(), self.rx.conn_rx_queues, conn);
        } else {
            deliver_mod.clearConnQueue(self.getPool(), self.rx.conn_rx_queues, conn);
        }
    }

    /// 获取 Socket 选项
    pub fn getSockOpt(self: *Engine, conn: ConnHandle) types.Error!session_types.SockOpt {
        return session_api.getSockOpt(self, conn);
    }

    /// 设置 Socket 选项
    pub fn setSockOpt(self: *Engine, conn: ConnHandle, opt: session_types.SockOpt) types.Error!void {
        return session_api.setSockOpt(self, conn, opt);
    }

    /// 获取本地地址（Socket 名称）
    pub fn getSockName(self: *Engine, conn: ConnHandle) types.Error!session_types.SockAddr {
        return session_api.getSockName(self, conn);
    }

    /// 获取对端地址
    pub fn getPeerName(self: *Engine, conn: ConnHandle) types.Error!session_types.SockAddr {
        return session_api.getPeerName(self, conn);
    }

    /// 获取 TCP 连接状态
    pub fn getTcpState(self: *Engine, conn: ConnHandle) types.Error!session_types.TcpState {
        return session_api.getTcpState(self, conn);
    }

    // ═══════════════════════════════════════════════════════════════════════════
    // MARK: - TX 路径（帧序列化 / 发送队列）
    // 序列化实现在 engine_tx.zig；本节负责状态更新与统计
    // ═══════════════════════════════════════════════════════════════════════════

    /// 获取当前可用的 ARP 缓存实例
    pub fn getArpCache(self: *Engine) *@import("../l2/arp.zig").ArpCache {
        return &self.arp_cache;
    }

    /// 获取 NDP（邻居发现协议）缓存
    pub fn getNdpCache(self: *Engine) *icmpv6_mod.NeighborCache {
        return &self.ndp_cache;
    }

    fn replayArpPending(self: *Engine, ip: types.Ipv4Addr, mac: types.MacAddr) void {
        const entry = self.arp_cache.get(ip) orelse return;
        var curr = entry.pending_queue;
        entry.pending_queue = null;

        while (curr) |pkt| {
            const next = pkt.next;
            pkt.next = null;

            // 填充以太网头并发送
            ethernet.buildFrame(pkt, mac, self.cfg.iface.mac, ethernet.ETHER_TYPE_IPV4) catch {
                self.pool.free(pkt);
                curr = next;
                continue;
            };

            if (!self.tx.tx_ring.push(pkt)) {
                self.pool.free(pkt);
            }
            curr = next;
        }
    }

    /// 发送 ICMP Port Unreachable
    fn sendIcmpUnreachable(self: *Engine, target_ip: types.Ipv4Addr, local_ip: types.Ipv4Addr, target_mac: types.MacAddr, original_pkt: *buffer_mod.PacketBuf) void {
        const reply = self.pool.alloc(self.pool.owner_core, 0) catch return;
        reply.data_off = self.cfg.memory.packet_headroom;
        reply.data_len = 0;

        // ICMP Unreachable 需要包含原 IP 头 + 8 字节数据
        const original_l3_off = original_pkt.l3_len; // 假设 l3_len 存储了偏移或直接从 l3_offs 获取
        _ = original_l3_off;

        // 简化实现：仅发送基础 Echo Reply 风格的响应或占位
        // 实际上应从 engine_icmp.zig 调用扩展方法
        _ = target_ip;
        _ = local_ip;
        _ = target_mac;
        self.pool.free(reply);
    }

    /// 查看待发送帧元数据
    /// Peek pending TX frame metadata
    pub fn peekTx(self: *const Engine) ?TxFrameMeta {
        return tx_compat.peekTx(self);
    }

    /// 暴露给外部或测试使用的 flushTx (原逻辑是出队一个 packet 然后通过 out_array 返回，现在也可以支持链式)
    /// Flush pending TX packets from tx_ring into out_array using vectorized popBatch
    pub fn flushTx(self: *Engine, out_array: []*buffer_mod.PacketBuf) usize {
        return self.tx.tx_ring.popBatch(out_array);
    }

    /// 将下一个待发送帧写入调用方提供的缓冲区
    /// Serialize the next pending TX frame into caller-owned buffer
    /// 注意：如果当前 TX 队列里是通过 sendBuf 链式的结构，调用方应当直接读取 pkt 链表。
    /// writeNextTx 只是为了向后兼容遗留测试。
    pub fn writeNextTx(self: *Engine, out: []u8) types.Error!usize {
        return tx_compat.writeNextTx(self, out);
    }

    /// 获取统计信息
    /// Get engine statistics
    pub fn getStats(self: *const Engine) Stats {
        return tx_compat.getStats(self);
    }

    /// Periodic diagnostics variant that avoids scanning all session buckets.
    pub fn getStatsFast(self: *const Engine) Stats {
        return tx_compat.getStatsFast(self);
    }

    /// 获取内存池引用
    pub fn getPool(self: *Engine) *pool_mod.Pool {
        return &self.pool;
    }

    /// 获取内存池引用（const 版本）
    pub fn getPoolConst(self: *const Engine) *const pool_mod.Pool {
        return &self.pool;
    }

    // ═══════════════════════════════════════════════════════════════════════════
    // MARK: - 内部实现（RX handlers / 事件队列 / 辅助函数）
    //
    // 以下函数为包内私有（无 pub），仅在 Engine 方法中调用。
    // 会话匹配逻辑委托给 engine_rx.zig，推事件在本文件内完成。
    // ═══════════════════════════════════════════════════════════════════════════

    fn handleUdpRx(self: *Engine, l3_proto: EventL3Proto, buf: *buffer_mod.PacketBuf) types.Error!void {
        var free_buf = true;
        // Keep ownership coverage active while UDP parsing/classification runs.
        // rx_impl.handleUdp does not transfer the PacketBuf on failure.
        errdefer if (free_buf) self.pool.free(buf);

        const rx_ctx = rx_impl.RxCtx{ .sessions = &self.sessions, .tx_meta = &self.tx.pending_tx };
        const result = try rx_impl.handleUdp(rx_ctx, l3_proto, buf);

        if (result.matched_conn) |conn| {
            buf.data_off += udp_mod.UDP_HDR_SIZE;
            buf.data_len = result.payload_len;

            if (self.cfg.zero_copy) {
                self.pool.ref(buf);
                if (deliver_mod.enqueuePacketToConn(self.rx.conn_rx_queues, conn, buf)) |_| {
                    // Keep free_buf=true so the final cleanup drops the
                    // engine's original reference; the queue owns the extra
                    // reference acquired above.
                } else |_| {
                    // The queue did not acquire the extra reference; release it
                    // before errdefer/final cleanup drops the original reference.
                    self.pool.free(buf);
                    self.stats.dropped_frames += 1;
                    self.stats.rx_dropped_udp_deliver += 1;
                }
            } else {
                const stable_buf = clonePayloadToStableBuffer(self.getPool(), buf) catch {
                    self.stats.dropped_frames += 1;
                    self.stats.rx_dropped_udp_deliver += 1;
                    return;
                };
                if (deliver_mod.enqueuePacketToConn(self.rx.conn_rx_queues, conn, stable_buf)) |_| {
                    free_buf = true;
                } else |_| {
                    self.pool.free(stable_buf);
                    self.stats.dropped_frames += 1;
                    self.stats.rx_dropped_udp_deliver += 1;
                }
            }
        }

        try self.pushEvent(.{
            .typ = .recv_ready,
            .conn = result.matched_conn,
            .l3_proto = l3_proto,
            .l4_proto = .udp,
            .readable_bytes = result.payload_len,
        });

        if (free_buf) {
            self.pool.free(buf);
        }
    }

    fn handleIcmpv4Rx(self: *Engine, buf: *buffer_mod.PacketBuf, src_ip: types.Ipv4Addr, dst_ip: types.Ipv4Addr, peer_mac: types.MacAddr) types.Error!void {
        defer self.pool.free(buf);
        const icmp_mod = @import("../l3/icmpv4.zig");
        const msg = icmp_mod.parseEcho(buf) catch |err| {
            return err;
        };

        if (msg.hdr.msg_type == icmp_mod.ICMPV4_ECHO_REQUEST) {
            if (icmp_impl.shouldRateLimitIcmp(
                self.stats.rx_frames,
                self.cfg.tcp.icmp_rate_budget_frames,
                self.cfg.tcp.icmp_rate_window_frames,
            )) {
                return;
            }

            const ctx = icmp_impl.IcmpCtx{
                .pool = &self.pool,
                .tx_ring = &self.tx.tx_ring,
                .cfg = self.cfg,
                .stats = &self.stats,
                .packet_headroom = packetHeadroom(self.cfg),
            };

            if (icmp_impl.handleIcmpv4Echo(ctx, buf, src_ip, dst_ip, peer_mac)) |reply| {
                if (!self.tx.tx_ring.push(reply)) {
                    self.pool.free(reply);
                }
            }
        }
    }

    fn handleTcpRx(self: *Engine, l3_proto: EventL3Proto, src_ip: u32, dst_ip: u32, peer_mac: types.MacAddr, buf: *buffer_mod.PacketBuf, meta: ?tcp_impl.TcpParsedMeta, session: ?*session_table_mod.TcpSessionEntry, src_ip6: ?types.Ipv6Addr, dst_ip6: ?types.Ipv6Addr) types.Error!void {
        return tcp_impl.handleTcpRx(self, l3_proto, src_ip, dst_ip, peer_mac, buf, meta, session, src_ip6, dst_ip6);
    }

    fn handleIcmpv6Rx(self: *Engine, buf: *buffer_mod.PacketBuf, src_ip: types.Ipv6Addr, dst_ip: types.Ipv6Addr, peer_mac: types.MacAddr) types.Error!void {
        defer self.pool.free(buf);
        const msg = icmpv6_mod.parseEcho(buf) catch |err| {
            return err;
        };

        try icmpv6_mod.handleMsg(&self.ndp_cache, buf, src_ip, self.last_now_ns);

        if (msg.hdr.msg_type == icmpv6_mod.ICMPV6_ECHO_REQUEST) {
            if (icmp_impl.shouldRateLimitIcmp(
                self.stats.rx_frames,
                self.cfg.tcp.icmp_rate_budget_frames,
                self.cfg.tcp.icmp_rate_window_frames,
            )) {
                return;
            }

            const ctx = icmp_impl.IcmpCtx{
                .pool = &self.pool,
                .tx_ring = &self.tx.tx_ring,
                .cfg = self.cfg,
                .stats = &self.stats,
                .packet_headroom = packetHeadroom(self.cfg),
            };

            if (icmp_impl.handleIcmpv6Echo(ctx, buf, src_ip, dst_ip, peer_mac)) |reply| {
                if (!self.tx.tx_ring.push(reply)) {
                    self.pool.free(reply);
                }
            }
        }

        try self.pushEvent(.{
            .typ = .recv_ready,
            .l3_proto = .ipv6,
            .l4_proto = .icmpv6,
            .readable_bytes = buf.data_len,
        });
    }

    // MARK: - 事件队列

    fn pushEvent(self: *Engine, ev: Event) types.Error!void {
        return session_api.pushEvent(self, ev);
    }

    /// 确保连接接收 Ring 已分配
    pub fn ensureRxRing(self: *Engine, slot: usize) types.Error!*spsc_ring_mod.SpscRing {
        if (slot >= self.rx.rx_rings.len) return types.Error.NotFound;
        if (self.rx.rx_rings[slot]) |ring| return ring;
        const ring_ptr = &self.rx.rx_ring_storage[slot];
        ring_ptr.* = spsc_ring_mod.SpscRing.initWithOpt(self.allocator, self.cfg.tables.default_ring_capacity, !self.cfg.single_threaded) catch |err| {
            self.stats.rx_ring_alloc_failures += 1;
            return err;
        };
        self.rx.rx_rings[slot] = ring_ptr;
        return ring_ptr;
    }

    /// 轮询一个事件
    /// Poll one event
    /// 注意：使用动态版本以正确处理 pending_events 的实际运行时长度（而非编译期常量 MAX_PENDING_EVENTS）
    pub fn pollEvent(self: *Engine) ?Event {
        return event_api.pollEventDynamic(self);
    }

    /// 批量轮询事件
    /// Poll multiple events
    pub fn pollEvents(self: *Engine, out: []Event) usize {
        return event_api.pollEventsDynamic(self, out);
    }

    /// O(1) scheduler diagnostics. These accessors intentionally avoid the
    /// full getStats() aggregation, which scans session hash buckets and is
    /// not suitable for an App worker admission check.
    pub fn eventQueueDepth(self: *const Engine) usize {
        return self.events.pending_event_count;
    }

    pub fn eventQueueDropped(self: *const Engine) u64 {
        return self.stats.event_queue_dropped;
    }

    pub fn txRingDepth(self: *const Engine) usize {
        return self.tx.tx_ring.depth();
    }

    /// 调度自定义截止时间定时器
    pub fn scheduleCustomDeadline(self: *Engine, deadline_ns: u64, value: u64) types.Error!void {
        self.deadline = try time_impl.scheduleCustom(&self.timer, deadline_ns, value);
    }

    // MARK: - 借用缓冲区辅助（测试与内部调用共用）

    /// 借出缓冲区（增加引用计数）
    pub fn borrowedBuffer(self: *Engine, data: []const u8) buffer_mod.Buffer {
        _ = self;
        return rx_impl.borrowedBuffer(data);
    }

    /// 截取子缓冲区（共享同一底层内存）
    pub fn subBuffer(self: *Engine, buf: *const buffer_mod.Buffer, offset: u16, len: u16) buffer_mod.Buffer {
        _ = self;
        return rx_impl.subBuffer(buf, offset, len);
    }
};

fn ringCapacity(cfg: Config) u32 {
    return helpers.ringCapacity(cfg);
}

fn packetHeadroom(cfg: Config) u16 {
    return helpers.packetHeadroom(cfg);
}

test "batch suffix cleanup releases only unprocessed unique packets" {
    const testing = std.testing;
    var engine = try Engine.init(testing.allocator, config_mod.defaultConfig());
    defer engine.deinit();

    const first = try engine.pool.alloc(engine.pool.owner_core, 0);
    const second = try engine.pool.alloc(engine.pool.owner_core, 0);
    const suffix = try engine.pool.alloc(engine.pool.owner_core, 0);
    const before = engine.pool.slabDiag256().live;
    const frames = [_]*buffer_mod.PacketBuf{ first, second, second, suffix, first, suffix };

    engine.cleanupUnprocessedBatch(frames[0..], 2);

    try testing.expectEqual(before - 1, engine.pool.slabDiag256().live);
    engine.pool.free(first);
    engine.pool.free(second);
    try testing.expectEqual(before - 3, engine.pool.slabDiag256().live);
}

test {
    _ = @import("engine_test.zig");
}
