//! Engine 协议栈顶层门面（Facade）。
/// 协议栈顶层门面
const std = @import("std");
const builtin = @import("builtin");
const types = @import("types.zig");
const config_mod = @import("config.zig");
const buffer_mod = @import("../mem/buffer.zig");
const pool_mod = @import("../mem/pool.zig");
const spsc_ring_mod = @import("../mem/spsc_ring.zig");
const session_table_mod = @import("../session/table.zig");
const deliver_mod = @import("../session/deliver.zig");
const route_mod = @import("../l3/route.zig");
const ethernet = @import("../l2/ethernet.zig");
const ipv4_mod = @import("../l3/ipv4.zig");
const ipv6_mod = @import("../l3/ipv6.zig");
const arp_mod = @import("../l2/arp.zig");
const udp_mod = @import("../l4/udp/udp.zig");
const tcp_mod = @import("../l4/tcp/tcp.zig");
const icmpv6_mod = @import("../l3/icmpv6.zig");
const traits_mod = @import("traits.zig");
const timer_mod = @import("../timer/timer.zig");
const event_mod = @import("event.zig");
const deadline_mod = @import("deadline.zig");
const flow_ctrl_mod = @import("flow_ctrl.zig");
const dos_protection = @import("dos_protection.zig");
const session_types = @import("../session/types.zig");
const ipv4_reassembly = @import("../l3/ipv4_reassembly.zig");
const ipv6_reassembly = @import("../l3/ipv6_reassembly.zig");

const helpers = @import("engine_helpers.zig");
const engine_stats = @import("engine_stats.zig");
const session_api = @import("engine_session_api.zig");
const event_api = @import("engine_event.zig");
const tx_compat = @import("tx/engine_tx_compat.zig");
const icmp_impl = @import("engine_icmp.zig");
const tcp_impl = @import("tcp/engine_tcp.zig");
const time_impl = @import("engine_time.zig");
const rx_impl = @import("rx/engine_rx.zig");
const timer_impl = @import("engine_timer.zig");
const flow_cache = @import("engine_flow_cache.zig");
const engine_init = @import("engine_init.zig");

const handles = @import("handles.zig");

pub const Config = config_mod.Config;
pub const Event = event_mod.Event;
pub const EventType = event_mod.EventType;
pub const EventL3Proto = event_mod.EventL3Proto;
pub const EventL4Proto = event_mod.EventL4Proto;
pub const TxFrameMeta = event_mod.TxFrameMeta;
pub const Deadline = deadline_mod.Deadline;
pub const ConnHandle = handles.ConnHandle;
pub const ListenerHandle = handles.ListenerHandle;
pub const Session = session_table_mod.Session;
pub const SessionTable = session_table_mod.SessionTable;
pub const Timer = timer_mod.Timer;
pub const Stats = event_mod.Stats;
pub const SharedFlowResult = struct {
    conn: ConnHandle,
    shard_idx: usize,
};

pub const SharedFlowLookupFn = *const fn (
    ctx: *anyopaque,
    src_ip: u32,
    dst_ip: u32,
    src_port: types.Port,
    dst_port: types.Port,
) ?SharedFlowResult;

pub const SharedSessionLookupFn = *const fn (
    ctx: *anyopaque,
    dst_ip: u32,
    dst_port: types.Port,
    src_ip: u32,
    src_port: types.Port,
    proto: u8,
    flow_hash: u32,
) ?SharedFlowResult;
pub const FastParser = rx_impl.engine_rx_parser.FastParser;
pub const TcpRxFlowCache = flow_cache.TcpRxFlowCache;
pub const UdpRxFlowCache = flow_cache.UdpRxFlowCache;
pub const PerfProbe = @import("engine_probe.zig").PerfProbe;

pub const PacketView = struct {
    data: []const u8,
};

/// UDP RX 的来源信息
/// 原本的 `handleUdpRx(l3_proto, buf)` 只能送去投递；生成 ICMP 差错（Port Unreachable）
/// 还需要原始包的地址与 MAC，故把来源作为参数传入。
pub const UdpRxOrigin = union(enum) {
    ipv4: struct {
        src: types.Ipv4Addr,
        dst: types.Ipv4Addr,
        peer_mac: types.MacAddr,
        /// 原始 L3 头长度（含 IPv4 选项）：原始包起点 = data_off - l3_hdr_len
        l3_hdr_len: u16,
    },
    ipv6: struct {
        src: types.Ipv6Addr,
        dst: types.Ipv6Addr,
        peer_mac: types.MacAddr,
        /// 原始 L3 头长度（40 + 扩展头链）：原始包起点 = data_off - l3_hdr_len
        l3_hdr_len: u16,
    },
};

/// 取触发 ICMP 差错的原始 IP 包切片
/// 调用 `handleUdpRx` 时 data_off 指向 UDP 头，往前退 l3_hdr_len 即 IP 头起点；
/// 返回从 IP 头到 IP 负载末尾的只读切片。
fn invokingUdpSlice(buf: *const buffer_mod.PacketBuf, l3_hdr_len: u16) []const u8 {
    if (l3_hdr_len == 0 or buf.data_off < l3_hdr_len) return &.{};
    const start: usize = buf.data_off - l3_hdr_len;
    const end: usize = @min(@as(usize, buf.data_off) + @as(usize, buf.data_len), @as(usize, buf.buf_len));
    if (end <= start) return &.{};
    return buf.buf_addr[start..end];
}

pub const Engine = struct {
    pub const PartialRxState = struct {
        pkt: ?*buffer_mod.PacketBuf = null,
        offset: u16 = 0,
    };

    pub const EventRuntime = struct {
        pending_events: []Event,
        pending_event_head: usize = 0,
        pending_event_count: usize = 0,
        recv_ready_event_idx: []u32,
        send_ready_event_idx: []u32,
    };

    pub const TxRuntime = struct {
        pending_tx: ?TxFrameMeta = null,
        pending_tx_data: [1500]u8 = undefined,
        tx_ring: spsc_ring_mod.SpscRing,
        tx_buf_cache: [128]*buffer_mod.PacketBuf = undefined,
        tx_buf_cache_count: u32 = 0,
    };

    pub const RxRuntime = struct {
        conn_rx_queues: []deliver_mod.ConnRxQueue,
        rx_rings: []?*spsc_ring_mod.SpscRing,
        partial_rx: []PartialRxState,
        tcp_rx_flow_cache: TcpRxFlowCache,
        udp_rx_flow_cache: UdpRxFlowCache,
        reassembly: ipv4_reassembly.ReassemblyBuffer,
        ipv6_reassembly: ipv6_reassembly.ReassemblyBuffer,
        rx_ring_storage: []spsc_ring_mod.SpscRing,

        last_flow_src_ip: u32 = 0,
        last_flow_dst_ip: u32 = 0,
        last_flow_src_port: types.Port = 0,
        last_flow_dst_port: types.Port = 0,
        last_flow_conn: ConnHandle = ConnHandle.invalid(),

        // P2 阶段B 栈内软聚合（GRO）瞬态状态，仅当 cfg.offload.rx_gro 为真时由
        // processFrameBatch 在每段 handleTcpRx 前置位、由 is_data_hot 尾部消费。
        // rx_gro 关闭时这两个字段永不被读取，快路径零开销（保持默认关）。
        //   gro_suppress_tail: 本段是聚合运行的非末端成员 → 延迟 rcv_wnd/ACK/事件到末端。
        //   gro_run_bytes: 本聚合运行内非末端成员已交付字节累加，末端事件据此给总量。
        gro_suppress_tail: bool = false,
        gro_run_bytes: u32 = 0,
    };

    pub const MemoryRuntime = struct {};

    allocator: std.mem.Allocator,
    cfg: Config,
    platform: traits_mod.Platform,
    sessions: SessionTable,
    routes: *route_mod.RouteTable,
    arp_cache: arp_mod.ArpCache,
    ndp_cache: icmpv6_mod.NeighborCache,

    shared_net_view: ?*anyopaque = null,
    shared_flow_view: ?*anyopaque = null,
    shared_session_view: ?*anyopaque = null,
    shard_idx: usize = 0,
    current_rx_queue_id: u16 = 0,

    shared_flow_lookup_fn: ?SharedFlowLookupFn = null,
    shared_flow_lookup_ctx: ?*anyopaque = null,
    shared_session_lookup_fn: ?SharedSessionLookupFn = null,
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
    /// 诊断开关：按连接记录 RX/TX/ACK 细节并在异常关闭时输出（env 门控，默认关）。
    session_diag_enabled: bool = false,
    /// 仅限属主线程的全局 ARP 探测节流，单位为单调纳秒。
    arp_probe_next_ns: u64 = 0,
    syn_cookie_key: [16]u8 = undefined,
    dos_protector: dos_protection.DosProtector = .{ .config = .{} },
    gc_udp_index: u32 = 0,
    last_udp_gc_ns: u64 = 0,
    flow_ctrl: *const flow_ctrl_mod.FlowCtrlState = &flow_ctrl_mod.default_state,

    pub fn setFlowCtrl(self: *Engine, ctrl: *const flow_ctrl_mod.FlowCtrlState) void {
        self.flow_ctrl = ctrl;
    }
    pub fn findSessionByTuple(self: *Engine, dst_ip: u32, dst_port: types.Port, src_ip: u32, src_port: types.Port, flow_hash: u32) ?SharedFlowResult {
        if (self.sessions.findTcpConnForPacketFamily(dst_ip, dst_port, src_ip, src_port, .ipv4, flow_hash)) |entry| {
            return .{ .conn = entry.connHandle(), .shard_idx = self.shard_idx };
        }
        return null;
    }
    pub fn getTcpRxQueueId(self: *const Engine, conn: ConnHandle) ?u16 {
        const s = self.sessions.getByConnHandle(conn) orelse return null;
        return self.sessions.getTcpCtrlConst(s).rx_queue_id;
    }

    /// 用默认配置初始化引擎。
    ///
    /// 拥塞控制：这里注入的是 `traits_mod.noop()`（`AlgorithmId.noop`，不做拥塞控制）。
    /// 生产部署应通过 `initWithCc(...)` 显式注入算法（`src/cc/bbr.zig`、`src/cc/bbr2.zig`、
    /// `src/l4/tcp/cc_newreno.zig` 导出的 `CongestionControl`）。
    /// 保持 `noop` 默认值的理由（fix-plan ZL-13 决策 B）：改成 `newreno` 会改变所有连接
    /// 的 cwnd/丢包行为，需要基准数据支撑，本轮不做无数据的默认值变更。
    pub fn init(allocator: std.mem.Allocator, cfg: Config) types.Error!Engine {
        return initWithFull(allocator, cfg, traits_mod.noop(), traits_mod.defaultPlatform());
    }
    /// 初始化引擎，并显式注入拥塞控制算法（推荐的生产入口）。
    pub fn initWithCc(allocator: std.mem.Allocator, cfg: Config, cc: traits_mod.CongestionControl) types.Error!Engine {
        return initWithFull(allocator, cfg, cc, traits_mod.defaultPlatform());
    }
    pub fn initInto(out: *Engine, allocator: std.mem.Allocator, cfg: Config) types.Error!void {
        return initWithFullInto(out, allocator, cfg, traits_mod.noop(), traits_mod.defaultPlatform());
    }
    pub fn initWithFull(allocator: std.mem.Allocator, cfg: Config, cc: traits_mod.CongestionControl, platform: traits_mod.Platform) types.Error!Engine {
        var engine: Engine = undefined;
        try initWithFullInto(&engine, allocator, cfg, cc, platform);
        return engine;
    }
    pub fn initWithFullInto(out: *Engine, allocator: std.mem.Allocator, cfg: Config, cc: traits_mod.CongestionControl, platform: traits_mod.Platform) types.Error!void {
        return engine_init.initWithFullInto(Engine, PartialRxState, out, allocator, cfg, cc, platform);
    }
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
        shared_flow_lookup_fn: ?SharedFlowLookupFn,
        shared_flow_lookup_ctx: ?*anyopaque,
        shared_session_lookup_fn: ?SharedSessionLookupFn,
        shared_session_lookup_ctx: ?*anyopaque,
    ) types.Error!void {
        return engine_init.initWithFullIntoFromShared(
            Engine,
            PartialRxState,
            out,
            allocator,
            cfg,
            cc,
            platform,
            shared_net_view,
            shared_flow_view,
            shared_session_view,
            shard_idx,
            shared_flow_lookup_fn,
            shared_flow_lookup_ctx,
            shared_session_lookup_fn,
            shared_session_lookup_ctx,
        );
    }
    pub fn deinit(self: *Engine) void {
        self.rx.reassembly.deinit(&self.pool);
        self.rx.ipv6_reassembly.deinit(&self.pool);
        self.arp_cache.deinit();
        self.ndp_cache.deinit();
        session_api.deinitEngine(self);
        engine_init.deinitCachesAndPool(self);
    }
    pub fn resetPerfProbe(self: *Engine) void {
        self.perf_probe = .{};
    }
    pub fn getPerfProbe(self: *const Engine) PerfProbe {
        return self.perf_probe;
    }
    pub fn perfNowNs(self: *const Engine) u64 {
        return tcp_impl.perfNowNs(self.platform);
    }
    pub inline fn probeNow(self: *const Engine, enabled: bool) u64 {
        return tcp_impl.probeNow(self.platform, enabled);
    }
    pub inline fn probeAdd(self: *const Engine, enabled: bool, target: *u64, start_ns: u64) void {
        tcp_impl.probeAdd(self.platform, enabled, target, start_ns);
    }

    // MARK: - RX 接收路径
    pub fn cleanupUnprocessedBatch(self: *Engine, frames: []const *buffer_mod.PacketBuf, processed_count: usize) void {
        rx_impl.cleanupUnprocessedBatch(self, frames, processed_count);
    }
    pub fn ingestBatch(self: *Engine, frames: []const *buffer_mod.PacketBuf, now_ns: u64) void {
        rx_impl.ingestBatch(self, frames, now_ns);
    }
    pub fn processFrame(self: *Engine, l2_buf: *buffer_mod.PacketBuf) types.Error!void {
        return rx_impl.processFrame(self, l2_buf);
    }
    pub fn validateUdpChecksumIpv4(self: *Engine, l4_buf: *buffer_mod.PacketBuf, src_ip: types.Ipv4Addr, dst_ip: types.Ipv4Addr) types.Error!void {
        return rx_impl.engine_rx_frame.validateUdpChecksumIpv4(self, l4_buf, src_ip, dst_ip);
    }
    pub fn validateUdpChecksumIpv6(self: *Engine, l4_buf: *buffer_mod.PacketBuf, src_ip: types.Ipv6Addr, dst_ip: types.Ipv6Addr) types.Error!void {
        return rx_impl.engine_rx_frame.validateUdpChecksumIpv6(self, l4_buf, src_ip, dst_ip);
    }
    pub fn validateIcmpv6Checksum(self: *Engine, l4_buf: *buffer_mod.PacketBuf, src_ip: types.Ipv6Addr, dst_ip: types.Ipv6Addr) types.Error!void {
        return rx_impl.engine_rx_frame.validateIcmpv6Checksum(self, l4_buf, src_ip, dst_ip);
    }
    pub fn handleUdpRx(self: *Engine, buf: *buffer_mod.PacketBuf, origin: UdpRxOrigin) types.Error!void {
        if (self.last_now_ns > 1_000_000_000 and !self.dos_protector.allowUdp(self.last_now_ns)) {
            self.stats.udp_dropped_dos_rate_limit += 1;
            self.pool.free(buf);
            return;
        }
        const l3_proto: EventL3Proto = switch (origin) {
            .ipv4 => .ipv4,
            .ipv6 => .ipv6,
        };
        var free_buf = true;
        errdefer if (free_buf) self.pool.free(buf);
        const rx_ctx = rx_impl.RxCtx{ .sessions = &self.sessions, .tx_meta = &self.tx.pending_tx };
        const result = try rx_impl.handleUdp(rx_ctx, l3_proto, buf);
        std.log.debug("[ENGINE_HANDLE_UDP] shard={} matched={any} len={}", .{ self.shard_idx, result.matched_conn, result.payload_len });
        if (result.matched_conn) |conn| {
            buf.data_off += udp_mod.UDP_HDR_SIZE;
            buf.data_len = result.payload_len;
            if (self.cfg.zero_copy) {
                self.pool.ref(buf);
                if (deliver_mod.enqueuePacketToConn(self.rx.conn_rx_queues, conn, buf)) |_| {} else |_| {
                    self.pool.free(buf);
                    self.stats.dropped_frames += 1;
                    self.stats.rx_dropped_udp_deliver += 1;
                }
            } else {
                const stable_buf = rx_impl.engine_rx_batch.clonePayloadToStableBuffer(self.getPool(), buf) catch {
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
        } else {
            // 无监听会话 → 按 RFC 792 / RFC 4443 回 Port Unreachable（ZL-05）
            const l3_hdr_len = switch (origin) {
                .ipv4 => |o| o.l3_hdr_len,
                .ipv6 => |o| o.l3_hdr_len,
            };
            self.sendIcmpPortUnreachable(origin, invokingUdpSlice(buf, l3_hdr_len));
        }
        try self.pushEvent(.{ .typ = .recv_ready, .conn = result.matched_conn, .l3_proto = l3_proto, .l4_proto = .udp, .readable_bytes = result.payload_len });
        if (free_buf) self.pool.free(buf);
    }

    /// UDP 无监听会话时回送 ICMP Port Unreachable
    /// 限速（复用 cfg.tcp.icmp_rate_*）与 RFC 不应答规则在此统一把关。
    /// 参数 invoking_pkt: 触发差错的原始 IP 包（以 IP 头开始）
    pub fn sendIcmpPortUnreachable(self: *Engine, origin: UdpRxOrigin, invoking_pkt: []const u8) void {
        if (icmp_impl.shouldRateLimitIcmp(self.stats.rx_frames, self.cfg.tcp.icmp_rate_budget_frames, self.cfg.tcp.icmp_rate_window_frames)) {
            self.stats.icmp_errors_suppressed += 1;
            return;
        }
        const ctx = icmp_impl.IcmpCtx{ .pool = &self.pool, .tx_ring = &self.tx.tx_ring, .cfg = self.cfg, .stats = &self.stats, .packet_headroom = helpers.packetHeadroom(self.cfg) };
        const reply = switch (origin) {
            .ipv4 => |o| blk: {
                if (!icmp_impl.allowIcmpErrorV4(o.src, o.dst, o.peer_mac)) {
                    self.stats.icmp_errors_suppressed += 1;
                    return;
                }
                break :blk icmp_impl.buildUdpPortUnreachableV4(ctx, invoking_pkt, o.peer_mac, o.src, o.dst);
            },
            .ipv6 => |o| blk: {
                if (!icmp_impl.allowIcmpErrorV6(o.src, o.dst, o.peer_mac)) {
                    self.stats.icmp_errors_suppressed += 1;
                    return;
                }
                break :blk icmp_impl.buildUdpPortUnreachableV6(ctx, invoking_pkt, o.peer_mac, o.src, o.dst);
            },
        };
        const pkt = reply orelse {
            self.stats.icmp_errors_dropped += 1;
            return;
        };
        if (!self.tx.tx_ring.push(pkt)) {
            self.pool.free(pkt);
            self.stats.icmp_errors_dropped += 1;
            self.stats.tx_dropped_queue_full += 1;
            return;
        }
        self.stats.icmp_errors_sent += 1;
    }
    pub fn handleIcmpv4Rx(self: *Engine, buf: *buffer_mod.PacketBuf, src_ip: types.Ipv4Addr, dst_ip: types.Ipv4Addr, peer_mac: types.MacAddr) types.Error!void {
        defer self.pool.free(buf);
        if (self.last_now_ns > 1_000_000_000 and !self.dos_protector.allowIcmp(self.last_now_ns)) {
            self.stats.icmp_dropped_dos_rate_limit += 1;
            return;
        }
        const icmp_mod = @import("../l3/icmpv4.zig");
        const msg = icmp_mod.parseEcho(buf) catch |err| return err;
        if (msg.hdr.msg_type == icmp_mod.ICMPV4_ECHO_REQUEST) {
            if (icmp_impl.shouldRateLimitIcmp(self.stats.rx_frames, self.cfg.tcp.icmp_rate_budget_frames, self.cfg.tcp.icmp_rate_window_frames)) return;
            const ctx = icmp_impl.IcmpCtx{ .pool = &self.pool, .tx_ring = &self.tx.tx_ring, .cfg = self.cfg, .stats = &self.stats, .packet_headroom = helpers.packetHeadroom(self.cfg) };
            if (icmp_impl.handleIcmpv4Echo(ctx, buf, src_ip, dst_ip, peer_mac)) |reply| {
                if (!self.tx.tx_ring.push(reply)) self.pool.free(reply);
            }
        }
    }
    pub fn handleIcmpv6Rx(self: *Engine, buf: *buffer_mod.PacketBuf, src_ip: types.Ipv6Addr, dst_ip: types.Ipv6Addr, peer_mac: types.MacAddr) types.Error!void {
        defer self.pool.free(buf);
        if (self.last_now_ns > 1_000_000_000 and !self.dos_protector.allowIcmp(self.last_now_ns)) {
            self.stats.icmp_dropped_dos_rate_limit += 1;
            return;
        }
        const hdr = icmpv6_mod.parse(buf) catch |err| return err;
        try icmpv6_mod.handleMsg(&self.ndp_cache, buf, src_ip, self.last_now_ns);
        switch (hdr.msg_type) {
            icmpv6_mod.ICMPV6_ECHO_REQUEST => {
                if (icmp_impl.shouldRateLimitIcmp(self.stats.rx_frames, self.cfg.tcp.icmp_rate_budget_frames, self.cfg.tcp.icmp_rate_window_frames)) return;
                const ctx = icmp_impl.IcmpCtx{ .pool = &self.pool, .tx_ring = &self.tx.tx_ring, .cfg = self.cfg, .stats = &self.stats, .packet_headroom = helpers.packetHeadroom(self.cfg) };
                if (icmp_impl.handleIcmpv6Echo(ctx, buf, src_ip, dst_ip, peer_mac)) |reply| {
                    if (!self.tx.tx_ring.push(reply)) self.pool.free(reply);
                }
            },
            icmpv6_mod.ICMPV6_NEIGHBOR_SOLICIT => {
                if (self.cfg.ipv6_addr) |my_ip6| {
                    const ctx = icmp_impl.IcmpCtx{ .pool = &self.pool, .tx_ring = &self.tx.tx_ring, .cfg = self.cfg, .stats = &self.stats, .packet_headroom = helpers.packetHeadroom(self.cfg) };
                    if (icmp_impl.handleIcmpv6NeighborSolicit(ctx, buf, src_ip, peer_mac, my_ip6)) |reply| {
                        if (!self.tx.tx_ring.push(reply)) self.pool.free(reply);
                    }
                }
            },
            else => {},
        }
        try self.pushEvent(.{ .typ = .recv_ready, .l3_proto = .ipv6, .l4_proto = .icmpv6, .readable_bytes = buf.data_len });
    }
    /// 每个 engine 每 100 ms 最多排队一个 ARP 探测。这个仅限属主线程的
    /// 原语不会保留 UDP 数据报，也不会发布邻居更新。
    /// 调用方必须先驱动 TX 并路由应答，然后才能启用它。
    pub fn requestArp(self: *Engine, target: types.Ipv4Addr, now_ns: u64) types.Error!bool {
        if (target == 0 or target == 0xffffffff) return types.Error.Invalid;
        if (now_ns < self.arp_probe_next_ns) return false;
        const pkt = self.pool.alloc(self.pool.owner_core, 60) catch return types.Error.NoMem;
        errdefer self.pool.free(pkt);
        pkt.data_off = @max(self.cfg.memory.packet_headroom, 42);
        pkt.data_len = 0;
        try arp_mod.writeRequest(pkt, self.cfg.iface, target);
        try ethernet.buildFrame(pkt, [_]u8{0xff} ** 6, self.cfg.iface.mac, ethernet.ETHER_TYPE_ARP);
        if (pkt.data_len < 60) {
            const padding = 60 - pkt.data_len;
            if (buffer_mod.tailroom(pkt) < padding) return types.Error.NoMem;
            const old_len = pkt.data_len;
            pkt.data_len += padding;
            @memset(pkt.buf_addr[pkt.data_off + old_len .. pkt.data_off + pkt.data_len], 0);
        }
        if (!self.tx.tx_ring.push(pkt)) return types.Error.QueueFull;
        self.arp_probe_next_ns = now_ns +| (100 * std.time.ns_per_ms);
        return true;
    }

    pub fn udpNextHop(self: *Engine, target: types.Ipv4Addr) types.Error!types.Ipv4Addr {
        return session_api.udpNextHop(self, target);
    }

    pub fn replayArpPending(self: *Engine, ip: types.Ipv4Addr, mac: types.MacAddr) void {
        const entry = self.arp_cache.get(ip) orelse return;
        var curr = entry.pending_queue;
        entry.pending_queue = null;
        while (curr) |pkt| {
            const next = pkt.next;
            pkt.next = null;
            ethernet.buildFrame(pkt, mac, self.cfg.iface.mac, ethernet.ETHER_TYPE_IPV4) catch {
                self.pool.free(pkt);
                curr = next;
                continue;
            };
            if (!self.tx.tx_ring.push(pkt)) self.pool.free(pkt);
            curr = next;
        }
    }
    // sendIcmpUnreachable：已删除死代码（原为空桩，从未被调用）。
    // 将来若需要 ICMP Unreachable 支持，请在 engine_icmp.zig 中实现。

    // MARK: - 时间推进
    pub fn advance(self: *Engine, now_ns: u64) types.Error!void {
        return timer_impl.advance(self, now_ns);
    }
    pub fn advanceBounded(self: *Engine, now_ns: u64, timer_budget: usize) types.Error!void {
        return timer_impl.advanceBounded(self, now_ns, timer_budget);
    }
    pub fn advanceWithTimeBudget(self: *Engine, now_ns: u64, timer_budget: usize, time_budget_ns: u64) types.Error!void {
        return timer_impl.advanceWithTimeBudget(self, now_ns, timer_budget, time_budget_ns);
    }
    pub fn nextDeadline(self: *const Engine) Deadline {
        return timer_impl.nextDeadline(self);
    }
    pub fn scheduleCustomDeadline(self: *Engine, deadline_ns: u64, value: u64) types.Error!void {
        self.deadline = try time_impl.scheduleCustom(&self.timer, deadline_ns, value);
    }

    // MARK: - 会话 API 门面
    pub fn openUdp(self: *Engine, local_port: types.Port) types.Error!ConnHandle {
        return session_api.openUdp(self, local_port);
    }
    pub fn openUdp6(self: *Engine, local_port: types.Port) types.Error!ConnHandle {
        return session_api.openUdp6(self, local_port);
    }
    pub fn listen(self: *Engine, local_port: types.Port) types.Error!ListenerHandle {
        return session_api.listen(self, local_port);
    }
    pub fn listen6(self: *Engine, local_port: types.Port) types.Error!ListenerHandle {
        return session_api.listen6(self, local_port);
    }
    pub fn createAcceptedTcp(self: *Engine, local_port: types.Port) types.Error!ConnHandle {
        return session_api.createAcceptedTcp(self, local_port);
    }
    pub fn setTcpRecvNext(self: *Engine, conn: ConnHandle, rcv_nxt: u32) types.Error!void {
        return session_api.setTcpRecvNext(self, conn, rcv_nxt);
    }
    pub fn countActiveNonListenerSessions(self: *const Engine) u32 {
        return session_api.countActiveNonListenerSessions(self);
    }
    pub fn hasPendingAccept(self: *Engine, listener: ListenerHandle) bool {
        return session_api.hasPendingAccept(self, listener);
    }
    pub fn accept(self: *Engine, listener: ListenerHandle) types.Error!ConnHandle {
        return session_api.accept(self, listener);
    }
    pub fn connect(self: *Engine, remote_ip: types.Ipv4Addr, remote_port: types.Port) types.Error!ConnHandle {
        return session_api.connect(self, remote_ip, remote_port);
    }
    pub fn connect6(self: *Engine, remote_ip: types.Ipv6Addr, remote_port: types.Port) types.Error!ConnHandle {
        return session_api.connect6(self, remote_ip, remote_port);
    }
    pub fn sendBuf(self: *Engine, conn: ConnHandle, data_buf: *buffer_mod.PacketBuf) types.Error!void {
        return session_api.sendBuf(self, conn, data_buf);
    }
    pub fn send(self: *Engine, conn: ConnHandle, data: []const u8) types.Error!usize {
        return session_api.send(self, conn, data);
    }
    pub fn sendExternal(self: *Engine, conn: ConnHandle, out_buf: []u8, payload: []const u8) types.Error!usize {
        return session_api.sendExternal(self, conn, out_buf, payload);
    }
    pub fn sendTo(self: *Engine, conn: ConnHandle, dst_ip: types.Ipv4Addr, dst_port: types.Port, data: []const u8) types.Error!usize {
        return session_api.sendTo(self, conn, dst_ip, dst_port, data);
    }
    pub fn sendTo6(self: *Engine, conn: ConnHandle, dst_ip: types.Ipv6Addr, dst_port: types.Port, data: []const u8) types.Error!usize {
        return session_api.sendTo6(self, conn, dst_ip, dst_port, data);
    }
    pub fn recvPacket(self: *Engine, conn: ConnHandle) types.Error!*buffer_mod.PacketBuf {
        return session_api.recvPacket(self, conn);
    }
    pub fn hasReadablePackets(self: *Engine, conn: ConnHandle) bool {
        return deliver_mod.queueLenConn(self.rx.conn_rx_queues, conn) > 0;
    }
    pub fn recvBatch(self: *Engine, conn: ConnHandle, out: []?*buffer_mod.PacketBuf) types.Error!usize {
        return session_api.recvBatch(self, conn, out);
    }
    pub fn releaseRxPacket(self: *Engine, pkt: *buffer_mod.PacketBuf) void {
        session_api.releaseRxPacket(self, pkt);
    }
    pub fn close(self: *Engine, conn: ConnHandle) types.Error!void {
        return session_api.close(self, conn);
    }
    pub fn abort(self: *Engine, conn: ConnHandle) types.Error!void {
        return session_api.abort(self, conn);
    }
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
    pub fn getSockOpt(self: *Engine, conn: ConnHandle) types.Error!session_types.SockOpt {
        return session_api.getSockOpt(self, conn);
    }
    pub fn setSockOpt(self: *Engine, conn: ConnHandle, opt: session_types.SockOpt) types.Error!void {
        return session_api.setSockOpt(self, conn, opt);
    }
    pub fn getSockName(self: *Engine, conn: ConnHandle) types.Error!session_types.SockAddr {
        return session_api.getSockName(self, conn);
    }
    pub fn getPeerName(self: *Engine, conn: ConnHandle) types.Error!session_types.SockAddr {
        return session_api.getPeerName(self, conn);
    }
    pub fn getPeerAddr(self: *Engine, conn: ConnHandle) types.Error!types.PeerAddr {
        return session_api.getPeerAddr(self, conn);
    }
    pub fn getTcpState(self: *Engine, conn: ConnHandle) types.Error!session_types.TcpState {
        return session_api.getTcpState(self, conn);
    }

    // MARK: - 缓冲区与内存池
    pub fn allocPacket(self: *Engine, size: u16) types.Error!*buffer_mod.PacketBuf {
        const needed = size + self.pool.packet_headroom;
        if (self.tx.tx_buf_cache_count > 0) {
            const buf = self.tx.tx_buf_cache[self.tx.tx_buf_cache_count - 1];
            if (buf.buf_len >= needed) {
                self.tx.tx_buf_cache_count -= 1;
                buf.refcnt = 1;
                buf.ol_flags = 0;
                buf.free_cb = null;
                buf.free_ctx = null;
                return buf;
            } else {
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
            if (n - 1 > to_copy) self.pool.freeBatch(refill[to_copy .. n - 1]);
        }
        return last;
    }
    pub fn allocPacketBatch(self: *Engine, size: u16, out: []*buffer_mod.PacketBuf) usize {
        if (out.len == 0) return 0;
        var count: usize = 0;
        const needed = size + self.pool.packet_headroom;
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
        count += self.pool.allocBatch(size, out[count..]);
        return count;
    }
    pub fn getPool(self: *Engine) *pool_mod.Pool {
        return &self.pool;
    }
    pub fn getPoolConst(self: *const Engine) *const pool_mod.Pool {
        return &self.pool;
    }
    pub fn getArpCache(self: *Engine) *arp_mod.ArpCache {
        return &self.arp_cache;
    }
    pub fn getNdpCache(self: *Engine) *icmpv6_mod.NeighborCache {
        return &self.ndp_cache;
    }
    pub fn getDefaultRouter(self: *const Engine) ?icmpv6_mod.DefaultRouter {
        return self.ndp_cache.getDefaultRouter(self.last_now_ns);
    }
    /// 当 engine 配置了本地 IPv6 地址时返回 true。
    pub fn hasIpv6(self: *const Engine) bool {
        return self.cfg.ipv6_addr != null;
    }

    // MARK: - TX 诊断与兼容接口
    pub fn peekTx(self: *const Engine) ?TxFrameMeta {
        return tx_compat.peekTx(self);
    }
    pub fn flushTx(self: *Engine, out_array: []*buffer_mod.PacketBuf) usize {
        return self.tx.tx_ring.popBatch(out_array);
    }
    pub fn writeNextTx(self: *Engine, out: []u8) types.Error!usize {
        return tx_compat.writeNextTx(self, out);
    }
    pub fn getStats(self: *const Engine) Stats {
        return tx_compat.getStats(self);
    }
    pub fn getStatsFast(self: *const Engine) Stats {
        return tx_compat.getStatsFast(self);
    }

    // MARK: - 事件队列
    pub fn pushEvent(self: *Engine, ev: Event) types.Error!void {
        return session_api.pushEvent(self, ev);
    }
    pub fn pollEvent(self: *Engine) ?Event {
        return event_api.pollEventDynamic(self);
    }
    /// §12.72: 空事件队列快路径内联到调用方（drainEngineSignals 每轮调用，
    /// 空轮占多数）；原先空轮也要付 6 寄存器保存 + Event 拷贝路径的
    /// large-stack 序言（profile 中 pollEvents 占 0.90% daemon cycles）。
    /// 仅确有 pending 事件时才进入动态批量排空 slow path。
    pub inline fn pollEvents(self: *Engine, out: []Event) usize {
        if (self.events.pending_event_count == 0) return 0;
        return event_api.pollEventsDynamic(self, out);
    }
    pub inline fn eventQueueDepth(self: *const Engine) usize {
        return self.events.pending_event_count;
    }
    pub fn eventQueueDropped(self: *const Engine) u64 {
        return self.stats.event_queue_dropped;
    }
    pub fn txRingDepth(self: *const Engine) usize {
        return self.tx.tx_ring.depth();
    }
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

    pub fn borrowedBuffer(self: *Engine, data: []const u8) buffer_mod.Buffer {
        _ = self;
        return rx_impl.borrowedBuffer(data);
    }
    pub fn subBuffer(self: *Engine, buf: *const buffer_mod.Buffer, offset: u16, len: u16) buffer_mod.Buffer {
        _ = self;
        return rx_impl.subBuffer(buf, offset, len);
    }
};

test {
    _ = @import("engine_test.zig");
    _ = @import("rx/engine_rx.zig");
}
