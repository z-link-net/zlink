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
const session_types = @import("../session/types.zig");
const deliver_mod = @import("../session/deliver.zig");
const buffer_mod = @import("../mem/buffer.zig");
const ethernet = @import("../l2/ethernet.zig");
const ipv4_mod = @import("../l3/ipv4.zig");
const ipv6_mod = @import("../l3/ipv6.zig");
const udp_mod = @import("../udp/udp.zig");
const tcp_mod = @import("../tcp/tcp.zig");
const icmpv6_mod = @import("../l3/icmpv6.zig");
const batch_mod = @import("batch.zig");
const route_mod = @import("../l3/route.zig");
const arp_mod = @import("../l2/arp.zig");

// ─── 内部子模块（私有，不通过 lib.zig 暴露） ──────────────────────────────────
const rx_impl = @import("engine_rx.zig");
const tx_impl = @import("engine_tx.zig");
const time_impl = @import("engine_time.zig");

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

const MAX_PENDING_EVENTS = 64;
/// 协议核心引擎
/// Protocol core engine
pub const Engine = struct {
    const PartialRxState = struct {
        pkt: ?*buffer_mod.PacketBuf = null,
        offset: u16 = 0,
    };

    allocator: std.mem.Allocator,
    cfg: Config,
    sessions: SessionTable,
    routes: *route_mod.RouteTable,
    arp_cache: arp_mod.ArpCache,
    timer: Timer,
    cc: traits_mod.CongestionControl,
    conn_rx_queues: []deliver_mod.ConnRxQueue,
    rx_rings: []?*spsc_ring_mod.SpscRing,
    partial_rx: []PartialRxState,
    stats: Stats = .{},
    pending_events: [MAX_PENDING_EVENTS]Event = undefined,
    pending_event_head: usize = 0,
    pending_event_count: usize = 0,
    pending_tx: ?TxFrameMeta = null,
    pending_tx_data: [1500]u8 = undefined,
    tx_ring: spsc_ring_mod.SpscRing,
    pool: pool_mod.Pool,
    deadline: Deadline = null,
    last_now_ns: u64 = 0,

    /// 初始化协议引擎
    /// Initialize protocol engine
    pub fn init(allocator: std.mem.Allocator, cfg: Config) types.Error!Engine {
        if (!builtin.is_test) @compileError("Engine.init requires CongestionControl injection in non-test builds. Use Engine.initWithCc().");
        return initWithCc(allocator, cfg, traits_mod.noop());
    }

    pub fn initWithCc(allocator: std.mem.Allocator, cfg: Config, cc: traits_mod.CongestionControl) types.Error!Engine {
        try config_mod.validate(&cfg);
        var sessions = try SessionTable.init(allocator);
        errdefer sessions.deinit();

        var timer = try Timer.init(allocator);
        errdefer timer.deinit();

        const conn_rx_queues = allocator.alloc(deliver_mod.ConnRxQueue, deliver_mod.MAX_SOCKETS) catch return types.Error.NoMem;
        errdefer allocator.free(conn_rx_queues);
        for (conn_rx_queues) |*queue| {
            queue.* = deliver_mod.ConnRxQueue.init();
        }

        const rx_rings = allocator.alloc(?*spsc_ring_mod.SpscRing, deliver_mod.MAX_SOCKETS) catch return types.Error.NoMem;
        errdefer allocator.free(rx_rings);
        @memset(rx_rings, null);

        const partial_rx = allocator.alloc(PartialRxState, deliver_mod.MAX_SOCKETS) catch return types.Error.NoMem;
        errdefer allocator.free(partial_rx);
        @memset(partial_rx, .{ .pkt = null, .offset = 0 });

        var tx_ring = try spsc_ring_mod.SpscRing.init(allocator, ringCapacity(cfg));
        errdefer tx_ring.deinit(allocator);

        var pool = try pool_mod.Pool.init(allocator, 0);
        errdefer pool.deinit();

        var routes = route_mod.RouteTable.init(allocator) catch return types.Error.NoMem;
        errdefer routes.deinit();

        const arp_cache = arp_mod.ArpCache.init();

        return Engine{
            .allocator = allocator,
            .cfg = cfg,
            .sessions = sessions,
            .routes = routes,
            .arp_cache = arp_cache,
            .timer = timer,
            .cc = cc,
            .conn_rx_queues = conn_rx_queues,
            .rx_rings = rx_rings,
            .partial_rx = partial_rx,
            .stats = .{},
            .pending_events = undefined,
            .pending_event_head = 0,
            .pending_event_count = 0,
            .pending_tx = null,
            .pending_tx_data = undefined,
            .tx_ring = tx_ring,
            .pool = pool,
            .deadline = null,
            .last_now_ns = 0,
        };
    }

    /// 释放协议引擎资源
    /// Deinitialize protocol engine
    pub fn deinit(self: *Engine) void {
        for (self.partial_rx, 0..) |_, slot| {
            self.clearPartialRxSlot(slot);
        }
        for (self.sessions.sessions) |*session| {
            if (session.in_use and session.key.proto == .tcp) self.releaseSessionTcpBuffers(session);
        }
        self.drainRing(&self.tx_ring);
        for (self.rx_rings) |ring_opt| {
            if (ring_opt) |ring| self.drainRing(ring);
        }
        self.tx_ring.deinit(self.allocator);
        for (self.rx_rings) |ring_opt| {
            if (ring_opt) |ring| {
                ring.deinit(self.allocator);
                self.allocator.destroy(ring);
            }
        }
        self.allocator.free(self.rx_rings);
        self.allocator.free(self.partial_rx);
        deliver_mod.clearAllQueues(self.allocator, self.conn_rx_queues);
        self.allocator.free(self.conn_rx_queues);
        self.timer.deinit();
        self.sessions.deinit();
        self.routes.deinit();
        self.pool.deinit();
    }

    // ═══════════════════════════════════════════════════════════════════════════
    // MARK: - RX 路径（接收 / 帧解析 / 会话分发）
    // 实现逻辑在 engine_rx.zig；本节仅为薄包装 + 事件推送
    // ═══════════════════════════════════════════════════════════════════════════

    /// 批量输入多帧数据 (批处理语义)
    /// Ingest multiple frames in batch
    pub fn ingestBatch(self: *Engine, frames: []const *buffer_mod.PacketBuf, now_ns: u64) void {
        self.advance(now_ns) catch {}; // 统一时钟推进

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
            if (pkt.data_len < 14 + 20) {
                self.stats.rx_dropped_invalid_frame += 1;
                continue;
            }

            valid_frames[valid_count] = pkt;
            valid_count += 1;

            if (valid_count == batch_mod.BATCH_SIZE) {
                self.processFrameBatch(valid_frames[0..valid_count]) catch {};
                valid_count = 0;
            }
        }

        if (valid_count > 0) {
            self.processFrameBatch(valid_frames[0..valid_count]) catch {};
        }
    }

    /// 批量处理帧（向量化处理语义）
    fn processFrameBatch(self: *Engine, frames: []const *buffer_mod.PacketBuf) types.Error!void {
        // 第一阶段：预取 L2 首部
        for (frames) |pkt| {
            @prefetch(pkt.buf_addr + pkt.data_off, .{ .cache = .data, .rw = .read, .locality = 3 });
        }

        // 目前简化：由于协议栈涉及大量异构分支，第一步向量化改造为分组预取。
        // 将来可进一步拆分为 L2 阶段、L3 阶段等真正的流水线。
        for (frames) |pkt| {
            self.processFrame(pkt) catch {};
        }
    }

    /// 处理单帧（内部）
    fn processFrame(self: *Engine, l2_buf: *buffer_mod.PacketBuf) types.Error!void {
        self.stats.rx_frames += 1;

        const eth_view = try ethernet.parse(l2_buf);
        l2_buf.data_off += eth_view.payload_offset;
        l2_buf.data_len = eth_view.payload_len;

        switch (eth_view.hdr.ether_type) {
            ethernet.ETHER_TYPE_IPV4 => {
                const ip4 = try ipv4_mod.parse(l2_buf);

                // 分片包过滤
                if (ipv4_mod.isFragmented(&ip4.hdr)) {
                    // TODO: Q2 - IP 分片重组 (Reassembly Buffer)
                    // 暂时丢弃分片报文，记录丢弃统计
                    self.pool.free(l2_buf);
                    self.stats.rx_dropped_unsupported_proto += 1;
                    return types.Error.NotSupported;
                }

                l2_buf.data_off += ip4.payload_offset;
                l2_buf.data_len = ip4.payload_len;
                switch (ip4.hdr.proto) {
                    @intFromEnum(types.Proto.udp) => {
                        try self.validateUdpChecksumIpv4(l2_buf, ip4.hdr.src, ip4.hdr.dst);
                        return self.handleUdpRx(.ipv4, l2_buf);
                    },
                    @intFromEnum(types.Proto.tcp) => return self.handleTcpRx(.ipv4, ip4.hdr.src, ip4.hdr.dst, eth_view.hdr.src, l2_buf),
                    1 => return self.handleIcmpv4Rx(l2_buf, ip4.hdr.src, ip4.hdr.dst, eth_view.hdr.src),
                    else => {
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
                const ip6 = try ipv6_mod.parse(l2_buf);
                l2_buf.data_off += ip6.payload_offset;
                l2_buf.data_len = ip6.payload_len;
                switch (ip6.hdr.next_header) {
                    ipv6_mod.IPV6_NEXT_UDP => {
                        try self.validateUdpChecksumIpv6(l2_buf, ip6.hdr.src, ip6.hdr.dst);
                        return self.handleUdpRx(.ipv6, l2_buf);
                    },
                    ipv6_mod.IPV6_NEXT_TCP => return self.handleTcpRx(.ipv6, 0, 0, eth_view.hdr.src, l2_buf),
                    ipv6_mod.IPV6_NEXT_ICMPV6 => return self.handleIcmpv6Rx(l2_buf),
                    else => {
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
                try self.pushEvent(.{
                    .typ = .recv_ready,
                    .l3_proto = .arp,
                    .readable_bytes = eth_view.payload_len,
                });
                return;
            },
            else => {
                try self.pushEvent(.{
                    .typ = .err,
                    .err = types.Error.NotSupported,
                });
                self.stats.rx_dropped_unsupported_proto += 1;
                return types.Error.NotSupported;
            },
        }
    }

    fn validateUdpChecksumIpv4(self: *Engine, l4_buf: *buffer_mod.PacketBuf, src_ip: types.Ipv4Addr, dst_ip: types.Ipv4Addr) types.Error!void {
        if ((l4_buf.ol_flags & buffer_mod.OL_RX_CSUM_OK) != 0) return;
        const udp = try udp_mod.parse(l4_buf);
        if (udp.hdr.checksum == 0) return;
        const payload = l4_buf.buf_addr[l4_buf.data_off + udp.payload_offset .. l4_buf.data_off + udp.payload_offset + udp.payload_len];
        const expected = udp_mod.checksumIpv4(src_ip, dst_ip, udp.hdr.length, payload);
        if (expected == udp.hdr.checksum) return;
        self.stats.rx_dropped_checksum_fail += 1;
        try self.pushEvent(.{
            .typ = .err,
            .l3_proto = .ipv4,
            .l4_proto = .udp,
            .err = types.Error.Invalid,
        });
        return types.Error.Invalid;
    }

    fn validateUdpChecksumIpv6(self: *Engine, l4_buf: *buffer_mod.PacketBuf, src_ip: types.Ipv6Addr, dst_ip: types.Ipv6Addr) types.Error!void {
        if ((l4_buf.ol_flags & buffer_mod.OL_RX_CSUM_OK) != 0) return;
        const udp = try udp_mod.parse(l4_buf);
        if (udp.hdr.checksum == 0) return;
        const payload = l4_buf.buf_addr[l4_buf.data_off + udp.payload_offset .. l4_buf.data_off + udp.payload_offset + udp.payload_len];
        const expected = udp_mod.checksumIpv6(src_ip, dst_ip, udp.hdr.length, payload);
        if (expected == udp.hdr.checksum) return;
        self.stats.rx_dropped_checksum_fail += 1;
        try self.pushEvent(.{
            .typ = .err,
            .l3_proto = .ipv6,
            .l4_proto = .udp,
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
        self.last_now_ns = now_ns;

        const result = time_impl.poll(&self.timer, now_ns);
        var i: usize = 0;
        while (i < result.event_count) : (i += 1) {
            try self.pushEvent(result.events[i]);
        }

        var j: usize = 0;
        while (j < result.raw_event_count) : (j += 1) {
            switch (result.raw_events[j]) {
                .tcp_retransmit => |pcb_id| {
                    if (self.sessions.getByPcbId(pcb_id)) |session| {
                        if (session.tcp_state == .syn_sent) {
                            try self.pushEvent(.{
                                .typ = .err,
                                .conn = session.connHandle(),
                                .l3_proto = self.sessionL3Proto(session),
                                .l4_proto = .tcp,
                                .err = types.Error.Timeout,
                            });
                            session.tcp_state = .closed;
                        }
                    }
                },
                .tcp_close_timeout => |pcb_id| {
                    if (self.sessions.getByPcbId(pcb_id)) |session| {
                        if (session.tcp_state == .time_wait or session.tcp_state == .fin_wait_2) {
                            try self.pushEvent(.{
                                .typ = .closed,
                                .conn = session.connHandle(),
                                .l3_proto = self.sessionL3Proto(session),
                                .l4_proto = .tcp,
                            });
                            session.tcp_state = .closed;
                            session.in_use = false;
                        }
                    }
                },
                .tcp_persist => |pcb_id| {
                    if (self.sessions.getByPcbId(pcb_id)) |session| {
                        if (session.tcp_state == .established and session.tcp_ctrl.snd_wnd == 0) {
                            const l3_proto = self.sessionL3Proto(session);
                            const l4_proto = self.sessionL4Proto(session);
                            self.setPendingTx(.{
                                .frame_len = ethernet.ETH_HDR_SIZE + (if (l3_proto == .ipv4) ipv4_mod.IPV4_HDR_MIN_SIZE else ipv6_mod.IPV6_HDR_SIZE) + tcp_mod.TCP_HDR_MIN_SIZE,
                                .payload_len = 0,
                                .l3_proto = l3_proto,
                                .l4_proto = l4_proto,
                                .src_port = session.key.local_port,
                                .dst_port = session.key.remote_port,
                                .dst_ip = session.key.remote_ip,
                                .dst_ip6 = if (session.addr_family == .ipv6) session.remote_ip6 else null,
                                .tcp_flags = tcp_mod.TCP_FLAG_ACK,
                            }, session.connHandle());
                            // 重启 persist 定时器
                            _ = self.timer.schedule(now_ns + persistIntervalNs(self.cfg), .{ .tcp_persist = pcb_id }) catch {};
                        }
                    }
                },
                .tcp_keepalive => |pcb_id| {
                    if (self.sessions.getByPcbId(pcb_id)) |session| {
                        if (session.tcp_state == .established and session.sock_opt.keepalive) {
                            if (now_ns - session.last_rx_ns >= @as(u64, session.sock_opt.keepalive_idle_ms) * 1_000_000) {
                                if (session.tcp_ctrl.keepalive_probe_count >= session.sock_opt.keepalive_probes) {
                                    // 连续探测失败，断开连接
                                    try self.pushEvent(.{
                                        .typ = .closed,
                                        .conn = session.connHandle(),
                                        .l3_proto = self.sessionL3Proto(session),
                                        .l4_proto = .tcp,
                                    });
                                    session.tcp_state = .closed;
                                    session.in_use = false;
                                } else {
                                    // 发送保活探测包 (发送一个序列号为 snd_una - 1 的 ACK 包)
                                    const l3_proto = self.sessionL3Proto(session);

                                    var probe_buf = self.pool.alloc(0, 0) catch return types.Error.NoMem;
                                    probe_buf.data_off = packetHeadroom(self.cfg);

                                    try tcp_mod.write(probe_buf, .{
                                        .src_port = session.key.local_port,
                                        .dst_port = session.key.remote_port,
                                        .seq_num = session.tcp_ctrl.snd_una -% 1,
                                        .ack_num = session.tcp_ctrl.rcv_nxt,
                                        .data_offset_flags = tcp_mod.buildOffsetFlags(5, tcp_mod.TCP_FLAG_ACK),
                                        .window = @intCast(session.tcp_ctrl.rcv_wnd),
                                        .checksum = 0,
                                        .urgent_ptr = 0,
                                    });
                                    if (l3_proto == .ipv4) {
                                        try ipv4_mod.write(probe_buf, ipv4_mod.buildHeader(session.key.remote_ip, session.key.local_ip, @intFromEnum(types.Proto.tcp), tcp_mod.TCP_HDR_MIN_SIZE));
                                        try @import("../l2/ethernet.zig").buildFrame(probe_buf, session.tcp_ctrl.dst_mac, self.cfg.iface.mac, @import("../l2/ethernet.zig").ETHER_TYPE_IPV4);
                                    } else {
                                        // IPv6 keepalive probe construction
                                        try ipv6_mod.write(probe_buf, ipv6_mod.buildHeader(session.remote_ip6, self.cfg.ipv6_addr orelse [_]u8{0} ** 16, ipv6_mod.IPV6_NEXT_TCP, tcp_mod.TCP_HDR_MIN_SIZE));
                                        try @import("../l2/ethernet.zig").buildFrame(probe_buf, session.tcp_ctrl.dst_mac, self.cfg.iface.mac, @import("../l2/ethernet.zig").ETHER_TYPE_IPV6);
                                    }
                                    if (!self.tx_ring.push(probe_buf)) {
                                        self.pool.free(probe_buf);
                                    }

                                    session.tcp_ctrl.keepalive_probe_count += 1;
                                    // 调度下一次探测
                                    _ = self.timer.schedule(now_ns + @as(u64, session.sock_opt.keepalive_intvl_ms) * 1_000_000, .{ .tcp_keepalive = pcb_id }) catch {};
                                }
                            } else {
                                // 连接活跃，重置探测计数并重新调度 idle 定时器
                                session.tcp_ctrl.keepalive_probe_count = 0;
                                const next_deadline = session.last_rx_ns + @as(u64, session.sock_opt.keepalive_idle_ms) * 1_000_000;
                                _ = self.timer.schedule(next_deadline, .{ .tcp_keepalive = pcb_id }) catch {};
                            }
                        }
                    }
                },
                else => {},
            }
        }

        self.deadline = result.new_deadline;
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
        if (self.countActiveUdpSessions() >= self.cfg.tables.max_udp_sessions) return types.Error.NoMem;
        return self.sessions.createUdpHandle(local_port);
    }

    /// 创建IPv6 UDP连接句柄
    /// Create an IPv6 UDP connection handle
    pub fn openUdp6(self: *Engine, local_port: types.Port) types.Error!ConnHandle {
        if (self.countActiveUdpSessions() >= self.cfg.tables.max_udp_sessions) return types.Error.NoMem;
        return self.sessions.createUdpHandleV6(local_port);
    }

    /// 创建监听器
    /// Create a listener
    pub fn listen(self: *Engine, local_port: types.Port) types.Error!ListenerHandle {
        if (self.countActiveListeners() >= self.cfg.tables.max_listeners) return types.Error.NoMem;
        const listener = try self.sessions.createTcpListenerHandle(local_port);
        return listener;
    }

    /// 创建IPv6监听器
    /// Create an IPv6 listener
    pub fn listen6(self: *Engine, local_port: types.Port) types.Error!ListenerHandle {
        if (self.countActiveListeners() >= self.cfg.tables.max_listeners) return types.Error.NoMem;
        const listener = try self.sessions.createTcpListenerHandleV6(local_port);
        return listener;
    }

    pub fn createAcceptedTcp(self: *Engine, local_port: types.Port) types.Error!ConnHandle {
        if (self.countActiveTcpConnections() >= self.cfg.tables.max_tcp_conn) return types.Error.NoMem;
        return self.sessions.createAcceptedTcpHandle(local_port);
    }

    pub fn setTcpRecvNext(self: *Engine, conn: ConnHandle, rcv_nxt: u32) types.Error!void {
        const session = self.sessions.getByConnHandle(conn) orelse return types.Error.NotFound;
        if (session.key.proto != .tcp) return types.Error.NotSupported;
        session.tcp_ctrl.rcv_nxt = rcv_nxt;
    }

    pub fn countActiveNonListenerSessions(self: *const Engine) u32 {
        var count: u32 = 0;
        for (self.sessions.sessions) |session| {
            if (session.in_use and session.state != .listening) count += 1;
        }
        return count;
    }

    /// 接受连接
    /// Accept a pending connection
    pub fn accept(self: *Engine, listener: ListenerHandle) types.Error!ConnHandle {
        const session = self.sessions.getByListenerHandle(listener) orelse return types.Error.NotFound;
        if (self.countActiveTcpConnections() >= self.cfg.tables.max_tcp_conn) return types.Error.NoMem;
        const conn = switch (session.addr_family) {
            .ipv4 => try self.sessions.createAcceptedTcpHandle(session.key.local_port),
            .ipv6 => try self.sessions.createAcceptedTcpHandleV6(session.key.local_port),
        };
        return conn;
    }

    /// 发起连接
    /// Create an outgoing connection
    pub fn connect(self: *Engine, remote_ip: types.Ipv4Addr, remote_port: types.Port) types.Error!ConnHandle {
        if (self.countActiveTcpConnections() >= self.cfg.tables.max_tcp_conn) return types.Error.NoMem;
        const conn = try self.sessions.connectTcpHandle(remote_ip, remote_port);
        const session = self.sessions.getByConnHandle(conn) orelse return types.Error.NotFound;

        self.setPendingTx(.{
            .frame_len = ethernet.ETH_HDR_SIZE + ipv4_mod.IPV4_HDR_MIN_SIZE + tcp_mod.TCP_HDR_MIN_SIZE,
            .payload_len = 0,
            .l3_proto = .ipv4,
            .l4_proto = .tcp,
            .src_port = session.key.local_port,
            .dst_port = remote_port,
            .dst_ip = remote_ip,
            .tcp_flags = tcp_mod.TCP_FLAG_SYN,
        }, null);

        session.tcp_state = .syn_sent;

        const timeout_ns = @as(u64, self.cfg.timers.tcp_init_rto_ms) * 1_000_000;
        _ = self.timer.schedule(
            self.last_now_ns + timeout_ns,
            .{ .tcp_retransmit = session.pcb_id },
        ) catch {};

        return conn;
    }

    /// 发起IPv6连接
    /// Create an outgoing IPv6 connection
    pub fn connect6(self: *Engine, remote_ip: types.Ipv6Addr, remote_port: types.Port) types.Error!ConnHandle {
        const conn = try self.sessions.connectTcpHandleV6(remote_ip, remote_port);
        const session = self.sessions.getByConnHandle(conn) orelse return types.Error.NotFound;

        self.setPendingTx(.{
            .frame_len = ethernet.ETH_HDR_SIZE + ipv6_mod.IPV6_HDR_SIZE + tcp_mod.TCP_HDR_MIN_SIZE,
            .payload_len = 0,
            .l3_proto = .ipv6,
            .l4_proto = .tcp,
            .src_port = session.key.local_port,
            .dst_port = remote_port,
            .dst_ip6 = remote_ip,
            .tcp_flags = tcp_mod.TCP_FLAG_SYN,
        }, null);

        try self.pushEvent(.{
            .typ = .connected,
            .conn = conn,
            .l3_proto = self.sessionL3Proto(session),
            .l4_proto = self.sessionL4Proto(session),
        });
        return conn;
    }

    pub fn sendBuf(self: *Engine, conn: ConnHandle, data_buf: *buffer_mod.PacketBuf) types.Error!void {
        const session = self.sessions.getByConnHandle(conn) orelse return types.Error.NotFound;

        const l3_proto = self.sessionL3Proto(session);
        const l4_proto = self.sessionL4Proto(session);

        const ip_header_len: u16 = switch (l3_proto) {
            .ipv4 => ipv4_mod.IPV4_HDR_MIN_SIZE,
            .ipv6 => ipv6_mod.IPV6_HDR_SIZE,
            .arp => return types.Error.NotSupported,
        };
        const l4_header_len: u16 = switch (l4_proto) {
            .tcp => 20,
            .udp => 8,
            .icmpv6 => unreachable,
        };

        const header_len: u16 = ethernet.ETH_HDR_SIZE + ip_header_len + l4_header_len;
        const payload_len = data_buf.data_len;
        const frame_len = header_len + payload_len;

        // 分配一个新的头缓冲
        var hdr_buf = self.pool.alloc(0, header_len) catch return types.Error.NoMem;
        errdefer self.pool.free(hdr_buf);

        const meta = TxFrameMeta{
            .frame_len = frame_len,
            .payload_len = payload_len,
            .l3_proto = l3_proto,
            .l4_proto = l4_proto,
            .src_port = session.key.local_port,
            .dst_port = session.key.remote_port,
            .dst_ip = session.key.remote_ip,
            .dst_ip6 = if (session.addr_family == .ipv6) session.remote_ip6 else null,
            .tcp_flags = 0,
            .tx_ol_flags = data_buf.ol_flags,
        };

        // TODO: 这里的序列化需要重构引擎内部的 serializeTx，使之能正确处理分离缓冲
        // 为了渐进式实现 J2，我们先让 serializeTx 只写入头部
        const written = try tx_impl.serializeTx(hdr_buf.buf_addr[0..hdr_buf.buf_len], meta, &[_]u8{}, self.cfg, &self.arp_cache);
        hdr_buf.data_off = 0;
        hdr_buf.data_len = @intCast(written);

        // 链接 payload 缓冲
        hdr_buf.next = data_buf;

        if (!self.tx_ring.push(hdr_buf)) {
            // 注意：发送失败时我们不会 free data_buf，由调用方或这里按约定处理。
            // 这里我们规定 sendBuf 转移所有权。
            self.pool.free(data_buf);
            self.stats.tx_dropped_queue_full += 1;
            return types.Error.NoMem;
        }

        self.stats.tx_frames += 1;
        if (l4_proto == .tcp and payload_len > 0) {
            const tcp_rtx = @import("../tcp/tcp_rtx.zig");
            buffer_mod.setTcpPayloadLenFlag(hdr_buf, payload_len);
            // rtx 队列也直接使用这个分离的头，重传时只需从头开始发
            tcp_rtx.enqueueRtx(&session.tcp_ctrl, hdr_buf, session.tcp_ctrl.snd_nxt, &self.pool, self.last_now_ns);
            session.tcp_ctrl.snd_nxt +%= payload_len;
        }

        try self.pushEvent(.{
            .typ = .send_ready,
            .conn = conn,
            .l3_proto = l3_proto,
            .l4_proto = l4_proto,
            .writable_bytes = payload_len,
        });
    }

    /// 发送应用数据（copy-in 语义）
    /// Send application data with copy-in semantics
    ///
    /// 所有权说明：
    /// - `data` 由调用方拥有
    /// - 当前最小实现不保留 payload 内容，只建立待发送元数据占位
    /// - 后续实现应在调用期间 copy-in 到 Engine 内部发送结构
    pub fn send(self: *Engine, conn: ConnHandle, data: []const u8) types.Error!usize {
        const session = self.sessions.getByConnHandle(conn) orelse return types.Error.NotFound;
        if (data.len == 0) return types.Error.Invalid;

        const payload_len: u16 = @intCast(data.len);
        const l3_proto: EventL3Proto = switch (session.addr_family) {
            .ipv4 => .ipv4,
            .ipv6 => .ipv6,
        };
        const l4_proto: EventL4Proto = switch (session.key.proto) {
            .tcp => .tcp,
            .udp => .udp,
        };

        if (l4_proto == .tcp) {
            const chunk_size = @min(data.len, session.tcp_ctrl.snd_wnd);
            if (chunk_size == 0) return types.Error.WouldBlock;

            const allowed = self.cc.cwnd(self.cc.ctx);
            if (chunk_size > allowed) return types.Error.WouldBlock;

            // 分配数据缓冲 (由于目前是 copy-in API，这里必须 copy 一次)
            const data_pkt = self.pool.alloc(0, @intCast(chunk_size)) catch return types.Error.NoMem;
            errdefer self.pool.free(data_pkt);

            data_pkt.data_off = packetHeadroom(self.cfg); // 预留给未来可能就地填充包头
            @memcpy(data_pkt.buf_addr[data_pkt.data_off .. data_pkt.data_off + chunk_size], data[0..chunk_size]);
            data_pkt.data_len = @intCast(chunk_size);
            data_pkt.next = null;

            try self.sendBuf(conn, data_pkt);
            return chunk_size;
        }

        const ip_header_len: u16 = switch (l3_proto) {
            .ipv4 => ipv4_mod.IPV4_HDR_MIN_SIZE,
            .ipv6 => ipv6_mod.IPV6_HDR_SIZE,
            .arp => return types.Error.NotSupported,
        };
        const l4_header_len: u16 = switch (l4_proto) {
            .tcp => 20,
            .udp => 8,
            .icmpv6 => unreachable,
        };

        const frame_len: u16 = ethernet.ETH_HDR_SIZE + ip_header_len + l4_header_len + payload_len;

        // 目前遗留代码仍然是通过拷贝到 pending_tx_data 之后再封装到 TX 队列中。
        // 这不符合零拷贝目标。对于短包，可以复用这个机制。但对于大包或零拷贝接口，应当直接组装帧头。
        // 为了实现 J2 纯零拷贝发送，我们将直接分配一个 PacketBuf 来容纳包头，然后用 next 指针链接传入的数据（如果数据本身是 PacketBuf）。
        // 由于这里的 API 是传入 `[]const u8`，真正的零拷贝应该发生在新的 sendBuf API 中，但我们可以在这里把拷贝操作转换为分配 PacketBuf 链，为之后暴露 sendBuf 做准备。
        if (payload_len > txInlinePayloadCap(self.cfg)) return types.Error.NoMem;
        std.mem.copyForwards(u8, self.pending_tx_data[0..payload_len], data);

        self.setPendingTx(.{
            .frame_len = frame_len,
            .payload_len = payload_len,
            .l3_proto = l3_proto,
            .l4_proto = l4_proto,
            .src_port = session.key.local_port,
            .dst_port = session.key.remote_port,
            .dst_ip = session.key.remote_ip,
            .dst_ip6 = if (session.addr_family == .ipv6) session.remote_ip6 else null,
            .tcp_flags = 0,
        }, conn);
        try self.pushEvent(.{
            .typ = .send_ready,
            .conn = conn,
            .l3_proto = l3_proto,
            .l4_proto = l4_proto,
            .writable_bytes = payload_len,
        });
        return data.len;
    }

    /// 发送UDP数据（单发，无连接状态）
    /// Send UDP datagram statelessly
    pub fn sendTo(self: *Engine, conn: ConnHandle, dst_ip: types.Ipv4Addr, dst_port: types.Port, data: []const u8) types.Error!usize {
        const session = self.sessions.getByConnHandle(conn) orelse return types.Error.NotFound;
        if (session.key.proto != .udp) return types.Error.NotSupported;
        if (data.len == 0) return types.Error.Invalid;

        const payload_len: u16 = @intCast(data.len);
        const l3_proto: EventL3Proto = switch (session.addr_family) {
            .ipv4 => .ipv4,
            .ipv6 => .ipv6,
        };
        const ip_header_len: u16 = switch (l3_proto) {
            .ipv4 => ipv4_mod.IPV4_HDR_MIN_SIZE,
            .ipv6 => ipv6_mod.IPV6_HDR_SIZE,
            .arp => return types.Error.NotSupported,
        };
        const frame_len: u16 = ethernet.ETH_HDR_SIZE + ip_header_len + udp_mod.UDP_HDR_SIZE + payload_len;

        if (payload_len > txInlinePayloadCap(self.cfg)) return types.Error.NoMem;
        std.mem.copyForwards(u8, self.pending_tx_data[0..payload_len], data);

        self.setPendingTx(.{
            .frame_len = frame_len,
            .payload_len = payload_len,
            .l3_proto = l3_proto,
            .l4_proto = .udp,
            .src_port = session.key.local_port,
            .dst_port = dst_port,
            .dst_ip = dst_ip,
            .tcp_flags = 0,
        }, null);
        try self.pushEvent(.{
            .typ = .send_ready,
            .conn = conn,
            .l3_proto = l3_proto,
            .l4_proto = .udp,
            .writable_bytes = payload_len,
        });

        return data.len;
    }

    /// 发送IPv6 UDP数据（单发，无连接状态）
    /// Send IPv6 UDP datagram statelessly
    pub fn sendTo6(self: *Engine, conn: ConnHandle, dst_ip: types.Ipv6Addr, dst_port: types.Port, data: []const u8) types.Error!usize {
        const session = self.sessions.getByConnHandle(conn) orelse return types.Error.NotFound;
        if (session.key.proto != .udp) return types.Error.NotSupported;
        if (session.addr_family != .ipv6) return types.Error.NotSupported;
        if (data.len == 0) return types.Error.Invalid;

        const payload_len: u16 = @intCast(data.len);
        const frame_len: u16 = ethernet.ETH_HDR_SIZE + ipv6_mod.IPV6_HDR_SIZE + udp_mod.UDP_HDR_SIZE + payload_len;

        if (payload_len > txInlinePayloadCap(self.cfg)) return types.Error.NoMem;
        std.mem.copyForwards(u8, self.pending_tx_data[0..payload_len], data);

        self.setPendingTx(.{
            .frame_len = frame_len,
            .payload_len = payload_len,
            .l3_proto = .ipv6,
            .l4_proto = .udp,
            .src_port = session.key.local_port,
            .dst_port = dst_port,
            .dst_ip6 = dst_ip,
            .tcp_flags = 0,
        }, null);
        try self.pushEvent(.{
            .typ = .send_ready,
            .conn = conn,
            .l3_proto = .ipv6,
            .l4_proto = .udp,
            .writable_bytes = payload_len,
        });

        return data.len;
    }

    /// 接收应用报文（零拷贝 PacketBuf 语义）
    /// Receive one PacketBuf for application consumption
    pub fn recvPacket(self: *Engine, conn: ConnHandle) types.Error!*buffer_mod.PacketBuf {
        const session = self.sessions.getByConnHandle(conn) orelse return types.Error.NotFound;

        if (self.rx_rings[conn.slot]) |ring| {
            if (ring.pop()) |pkt| {
                if (session.key.proto == .tcp) {
                    _ = @import("../tcp/tcp_ooo.zig");
                    // 尝试释放 OOO 链表中的空洞补齐报文，如果成功会有数据入队，这里暂不复杂化
                    // 实际 recvPacket 通常用于 UDP。TCP 推荐在 event driven 下直接取 payload。
                    // 为了兼容，如果存在 OOO 可交付的数据，在 ingest 时已放入 ring
                }
                return pkt;
            }
        }

        const entry = deliver_mod.recvFromConn(self.conn_rx_queues, conn) orelse return types.Error.WouldBlock;
        defer self.allocator.free(entry.data);

        const pkt = self.pool.alloc(0, @intCast(entry.data.len)) catch return types.Error.NoMem;
        errdefer self.pool.free(pkt);
        pkt.data_off = packetHeadroom(self.cfg);
        if (entry.data.len > pkt.buf_len - pkt.data_off) return types.Error.NoMem;
        @memcpy(pkt.buf_addr[pkt.data_off .. pkt.data_off + entry.data.len], entry.data);
        pkt.data_len = @intCast(entry.data.len);
        return pkt;
    }

    pub fn releaseRxPacket(self: *Engine, pkt: *buffer_mod.PacketBuf) void {
        self.pool.free(pkt);
    }

    /// 关闭连接
    /// Close a connection
    pub fn close(self: *Engine, conn: ConnHandle) types.Error!void {
        const session = self.sessions.getByConnHandle(conn) orelse return types.Error.NotFound;
        const l3_proto = self.sessionL3Proto(session);
        const l4_proto = self.sessionL4Proto(session);

        if (l4_proto == .tcp) {
            session.tcp_state = .fin_wait_1;
        }

        self.setPendingTx(.{
            .frame_len = ethernet.ETH_HDR_SIZE + (if (l3_proto == .ipv4) ipv4_mod.IPV4_HDR_MIN_SIZE else ipv6_mod.IPV6_HDR_SIZE) + tcp_mod.TCP_HDR_MIN_SIZE,
            .payload_len = 0,
            .l3_proto = l3_proto,
            .l4_proto = l4_proto,
            .src_port = session.key.local_port,
            .dst_port = session.key.remote_port,
            .tcp_flags = tcp_mod.TCP_FLAG_FIN | tcp_mod.TCP_FLAG_ACK,
        }, null);

        self.clearPartialRxSlot(conn.slot);
        if (l4_proto == .tcp) self.releaseSessionTcpBuffers(session);
        self.sessions.close(session.socket_id);
        if (self.rx_rings[conn.slot]) |ring| self.drainRing(ring);
        deliver_mod.clearConnQueue(self.allocator, self.conn_rx_queues, conn);
        try self.pushEvent(.{
            .typ = .closed,
            .conn = conn,
            .l3_proto = l3_proto,
            .l4_proto = l4_proto,
        });
    }

    /// 中止连接
    /// Abort a connection
    pub fn abort(self: *Engine, conn: ConnHandle) types.Error!void {
        const session = self.sessions.getByConnHandle(conn) orelse return types.Error.NotFound;
        const l3_proto = self.sessionL3Proto(session);
        const l4_proto = self.sessionL4Proto(session);

        self.setPendingTx(.{
            .frame_len = ethernet.ETH_HDR_SIZE + (if (l3_proto == .ipv4) ipv4_mod.IPV4_HDR_MIN_SIZE else ipv6_mod.IPV6_HDR_SIZE) + tcp_mod.TCP_HDR_MIN_SIZE,
            .payload_len = 0,
            .l3_proto = l3_proto,
            .l4_proto = l4_proto,
            .src_port = session.key.local_port,
            .dst_port = session.key.remote_port,
            .tcp_flags = tcp_mod.TCP_FLAG_RST,
        }, null);

        self.clearPartialRxSlot(conn.slot);
        if (l4_proto == .tcp) self.releaseSessionTcpBuffers(session);
        self.sessions.close(session.socket_id);
        if (self.rx_rings[conn.slot]) |ring| self.drainRing(ring);
        deliver_mod.clearConnQueue(self.allocator, self.conn_rx_queues, conn);
        try self.pushEvent(.{
            .typ = .reset,
            .conn = conn,
            .l3_proto = l3_proto,
            .l4_proto = l4_proto,
        });
    }

    // ═══════════════════════════════════════════════════════════════════════════
    // MARK: - TX 路径（帧序列化 / 发送队列）
    // 序列化实现在 engine_tx.zig；本节负责状态更新与统计
    // ═══════════════════════════════════════════════════════════════════════════

    /// 获取当前可用的 ARP 缓存实例
    pub fn getArpCache(self: *Engine) *@import("../l2/arp.zig").ArpCache {
        return &self.arp_cache;
    }

    /// 查看待发送帧元数据
    /// Peek pending TX frame metadata
    pub fn peekTx(self: *const Engine) ?TxFrameMeta {
        return self.pending_tx;
    }

    /// 暴露给外部或测试使用的 flushTx (原逻辑是出队一个 packet 然后通过 out_array 返回，现在也可以支持链式)
    /// Flush pending TX packets from tx_ring into out_array
    pub fn flushTx(self: *Engine, out_array: []*buffer_mod.PacketBuf) usize {
        var count: usize = 0;
        while (count < out_array.len) : (count += 1) {
            if (self.tx_ring.pop()) |pkt| {
                out_array[count] = pkt;
                self.stats.tx_frames += 1;
            } else {
                break;
            }
        }
        return count;
    }

    /// 将下一个待发送帧写入调用方提供的缓冲区
    /// Serialize the next pending TX frame into caller-owned buffer
    /// 注意：如果当前 TX 队列里是通过 sendBuf 链式的结构，调用方应当直接读取 pkt 链表。
    /// writeNextTx 只是为了向后兼容遗留测试。
    pub fn writeNextTx(self: *Engine, out: []u8) types.Error!usize {
        const meta = self.pending_tx orelse return types.Error.NotFound;

        const written = try tx_impl.serializeTx(out, meta, self.pending_tx_data[0..meta.payload_len], self.cfg, &self.arp_cache);
        self.pending_tx = null;
        self.stats.tx_frames += 1;
        return written;
    }

    /// 获取统计信息
    /// Get engine statistics
    pub fn getStats(self: *const Engine) Stats {
        return self.stats;
    }

    // ═══════════════════════════════════════════════════════════════════════════
    // MARK: - 内部实现（RX handlers / 事件队列 / 辅助函数）
    //
    // 以下函数为包内私有（无 pub），仅在 Engine 方法中调用。
    // 会话匹配逻辑委托给 engine_rx.zig，推事件在本文件内完成。
    // ═══════════════════════════════════════════════════════════════════════════

    fn handleUdpRx(self: *Engine, l3_proto: EventL3Proto, buf: *buffer_mod.PacketBuf) types.Error!void {
        const rx_ctx = rx_impl.RxCtx{ .sessions = &self.sessions, .tx_meta = &self.pending_tx };
        const result = try rx_impl.handleUdp(rx_ctx, l3_proto, buf);
        var free_buf = true;
        if (result.matched_conn) |conn| {
            buf.data_off += udp_mod.UDP_HDR_SIZE;
            buf.data_len = result.payload_len;
            const ring = try self.ensureRxRing(conn.slot);
            if (!ring.push(buf)) {
                self.stats.dropped_frames += 1;
            } else {
                free_buf = false;
            }
        }
        if (free_buf) {
            self.pool.free(buf);
        }
        try self.pushEvent(.{
            .typ = .recv_ready,
            .conn = result.matched_conn,
            .l3_proto = l3_proto,
            .l4_proto = .udp,
            .readable_bytes = result.payload_len,
        });
    }

    fn handleIcmpv4Rx(self: *Engine, buf: *buffer_mod.PacketBuf, src_ip: types.Ipv4Addr, dst_ip: types.Ipv4Addr, peer_mac: types.MacAddr) types.Error!void {
        const icmp_mod = @import("../l3/icmpv4.zig");
        const msg = icmp_mod.parseEcho(buf) catch |err| {
            self.pool.free(buf);
            return err;
        };

        if (msg.hdr.msg_type == icmp_mod.ICMPV4_ECHO_REQUEST) {
            // Rate limit check
            if (self.cfg.tcp.icmp_rate_budget_frames != 0 and (self.stats.rx_frames % self.cfg.tcp.icmp_rate_window_frames) > self.cfg.tcp.icmp_rate_budget_frames) {
                self.pool.free(buf);
                return;
            }

            // Build ICMP Echo Reply
            var reply = self.pool.alloc(0, 0) catch {
                self.pool.free(buf);
                return types.Error.NoMem;
            };
            reply.data_off = packetHeadroom(self.cfg);
            reply.data_len = 0;

            const payload_offset = 8;
            const payload_len = buf.data_len - payload_offset;
            const payload = buf.buf_addr[buf.data_off + payload_offset .. buf.data_off + payload_offset + payload_len];

            var reply_msg = msg;
            reply_msg.hdr.msg_type = icmp_mod.ICMPV4_ECHO_REPLY;
            reply_msg.hdr.code = 0;
            reply_msg.hdr.checksum = 0;

            try icmp_mod.writeEcho(reply, reply_msg, payload);
            try ipv4_mod.write(reply, ipv4_mod.buildHeader(dst_ip, src_ip, 1, @intCast(reply.data_len)));
            try @import("../l2/ethernet.zig").buildFrame(reply, peer_mac, self.cfg.iface.mac, @import("../l2/ethernet.zig").ETHER_TYPE_IPV4);

            if (!self.tx_ring.push(reply)) {
                self.pool.free(reply);
            }
        }
        self.pool.free(buf);
    }

    fn handleTcpRx(self: *Engine, l3_proto: EventL3Proto, src_ip: u32, dst_ip: u32, peer_mac: types.MacAddr, buf: *buffer_mod.PacketBuf) types.Error!void {
        const tcp = try tcp_mod.parse(buf);
        const family: session_types.AddressFamily = switch (l3_proto) {
            .ipv4, .arp => .ipv4,
            .ipv6 => .ipv6,
        };
        if (self.cfg.tcp.rx_fastpath_enabled and (tcp.flags & (tcp_mod.TCP_FLAG_SYN | tcp_mod.TCP_FLAG_FIN | tcp_mod.TCP_FLAG_RST)) == 0) {
            if (self.sessions.findTcpConnByLocalPortFamily(tcp.hdr.dst_port, family)) |session| {
                const conn = session.connHandle();
                var free_buf_fast = true;
                var delivered_fast: u32 = 0;

                session.tcp_ctrl.dst_mac = peer_mac;
                session.last_rx_ns = self.last_now_ns;

                if (session.tcp_state == .established and
                    tcp.payload_len > 0 and
                    (tcp.flags & tcp_mod.TCP_FLAG_ACK) != 0 and
                    !session.tcp_ctrl.ts_enabled and
                    tcp.tsval == null and
                    !tcp.sack_permitted and
                    tcp.sack_blocks_len == 0 and
                    session.tcp_ctrl.rtx_list == null and
                    session.tcp_ctrl.snd_una == 0 and
                    session.tcp_ctrl.snd_nxt == 0)
                {
                    const scaled_window_hot = if (session.tcp_ctrl.wscale_ok)
                        @as(u32, tcp.window) << @as(u5, @intCast(session.tcp_ctrl.snd_wscale))
                    else
                        @as(u32, tcp.window);
                    session.tcp_ctrl.snd_wnd = scaled_window_hot;

                    buf.data_off += tcp.payload_offset;
                    buf.data_len = tcp.payload_len;
                    const tcp_ooo_hot = @import("../tcp/tcp_ooo.zig");
                    tcp_ooo_hot.insertOoo(&session.tcp_ctrl, buf, tcp.seq_num, &self.pool, self.cfg.tables.max_ooo_bytes);
                    free_buf_fast = false;
                    const ring_hot = try self.ensureRxRing(conn.slot);
                    delivered_fast = tcp_ooo_hot.deliverOoo(&session.tcp_ctrl, ring_hot);

                    if (free_buf_fast) {
                        self.pool.free(buf);
                    }
                    if (delivered_fast == 0) return;
                    try self.pushEvent(.{
                        .typ = .recv_ready,
                        .conn = conn,
                        .listener = null,
                        .l3_proto = l3_proto,
                        .l4_proto = .tcp,
                        .readable_bytes = delivered_fast,
                    });
                    return;
                }

                if (session.tcp_ctrl.ts_enabled and tcp.tsval != null) {
                    if (tcp_mod.seqLt(tcp.tsval.?, session.tcp_ctrl.ts_recent) and (tcp.flags & tcp_mod.TCP_FLAG_RST) == 0) {
                        self.pool.free(buf);
                        self.enqueueTcpControlPacket(l3_proto, session.key.local_port, session.key.remote_port, session.key.local_ip, session.key.remote_ip, peer_mac, session.tcp_ctrl.rcv_nxt, tcp_mod.TCP_FLAG_ACK) catch {};
                        return;
                    }
                }

                if (session.tcp_ctrl.ts_enabled and tcp.tsval != null and tcp_mod.seqLe(tcp.seq_num, session.tcp_ctrl.rcv_nxt) and tcp_mod.seqLe(session.tcp_ctrl.rcv_nxt, tcp.seq_num +% tcp.payload_len)) {
                    session.tcp_ctrl.ts_recent = tcp.tsval.?;
                    session.tcp_ctrl.ts_recent_update = self.last_now_ns;
                }

                if (session.tcp_state == .syn_received and (tcp.flags & tcp_mod.TCP_FLAG_ACK) != 0) {
                    session.tcp_state = .established;
                }

                if ((tcp.flags & tcp_mod.TCP_FLAG_ACK) != 0) {
                    const tcp_rtx = @import("../tcp/tcp_rtx.zig");
                    const prev_snd_una = session.tcp_ctrl.snd_una;
                    const prev_snd_wnd = session.tcp_ctrl.snd_wnd;

                    const scaled_window = if (session.tcp_ctrl.wscale_ok)
                        @as(u32, tcp.window) << @as(u5, @intCast(session.tcp_ctrl.snd_wscale))
                    else
                        @as(u32, tcp.window);
                    session.tcp_ctrl.snd_wnd = scaled_window;

                    if (tcp.sack_permitted) {
                        session.tcp_ctrl.sack_permitted = true;
                    }
                    if (tcp.sack_blocks_len > 0) {
                        session.tcp_ctrl.recv_sack_blocks_len = tcp.sack_blocks_len;
                        @memcpy(session.tcp_ctrl.recv_sack_blocks[0..tcp.sack_blocks_len], tcp.sack_blocks[0..tcp.sack_blocks_len]);
                    } else {
                        session.tcp_ctrl.recv_sack_blocks_len = 0;
                    }

                    if (scaled_window == 0 and prev_snd_wnd > 0) {
                        _ = self.timer.schedule(self.last_now_ns + persistIntervalNs(self.cfg), .{ .tcp_persist = session.pcb_id }) catch {};
                    }

                    const rtt_ns = tcp_rtx.ackRtx(&session.tcp_ctrl, tcp.ack_num, &self.pool, self.last_now_ns);
                    if (tcp_rtx.maybeFastRetransmit(&session.tcp_ctrl, tcp.ack_num, &self.pool, self.last_now_ns)) |rtx_pkt| {
                        self.cc.on_loss(self.cc.ctx);
                        self.pool.ref(rtx_pkt);
                        if (!self.tx_ring.push(rtx_pkt)) {
                            self.pool.free(rtx_pkt);
                            self.stats.tx_dropped_queue_full += 1;
                        } else {
                            self.stats.tx_frames += 1;
                        }
                    }
                    if (tcp.ack_num > prev_snd_una) {
                        self.cc.on_ack(self.cc.ctx, rtt_ns, tcp.ack_num - prev_snd_una);
                    }
                }

                if (tcp.payload_len > 0) {
                    buf.data_off += tcp.payload_offset;
                    buf.data_len = tcp.payload_len;
                    const tcp_ooo = @import("../tcp/tcp_ooo.zig");
                    tcp_ooo.insertOoo(&session.tcp_ctrl, buf, tcp.seq_num, &self.pool, self.cfg.tables.max_ooo_bytes);
                    free_buf_fast = false;
                    const ring = try self.ensureRxRing(conn.slot);
                    delivered_fast = tcp_ooo.deliverOoo(&session.tcp_ctrl, ring);
                }

                if (free_buf_fast) {
                    self.pool.free(buf);
                }

                const event_type_fast: EventType = if (tcp.payload_len > 0)
                    .recv_ready
                else if ((tcp.flags & tcp_mod.TCP_FLAG_ACK) != 0)
                    .connected
                else
                    .recv_ready;

                if (event_type_fast == .recv_ready and delivered_fast == 0) {
                    return;
                }

                try self.pushEvent(.{
                    .typ = event_type_fast,
                    .conn = conn,
                    .listener = null,
                    .l3_proto = l3_proto,
                    .l4_proto = .tcp,
                    .readable_bytes = if (delivered_fast > 0) delivered_fast else tcp.payload_len,
                });
                return;
            }
        }

        const rx_ctx = rx_impl.RxCtx{ .sessions = &self.sessions, .tx_meta = &self.pending_tx };
        const result = try rx_impl.handleTcp(rx_ctx, l3_proto, buf);

        var free_buf = true;
        var delivered: u32 = 0;
        // 1. SYN 防御 (SYN Cookie)
        if (result.event_type == .accept_ready) {
            // 这是一条匹配到了 Listener 的 SYN 包
            const tcp_syn_cookie = @import("../tcp/tcp_syn_cookie.zig");
            const cookie = tcp_syn_cookie.SynCookie.init();
            const slot = tcp_syn_cookie.SynCookie.getTimestampSlot(self.last_now_ns);
            const isn = cookie.generate(src_ip, dst_ip, tcp.hdr.src_port, tcp.hdr.dst_port, slot);

            // 回复 SYN-ACK 到 tx_ring
            var syn_ack = self.pool.alloc(0, 0) catch return types.Error.NoMem;
            syn_ack.data_off = packetHeadroom(self.cfg);
            syn_ack.data_len = 0;
            try tcp_mod.write(syn_ack, .{
                .src_port = tcp.hdr.dst_port,
                .dst_port = tcp.hdr.src_port,
                .seq_num = isn,
                .ack_num = tcp.seq_num + 1,
                .data_offset_flags = tcp_mod.buildOffsetFlags(5, tcp_mod.TCP_FLAG_SYN | tcp_mod.TCP_FLAG_ACK),
                .window = self.cfg.tcp.default_ctrl_window,
                .checksum = 0,
                .urgent_ptr = 0,
            });
            try ipv4_mod.write(syn_ack, ipv4_mod.buildHeader(dst_ip, src_ip, @intFromEnum(types.Proto.tcp), tcp_mod.TCP_HDR_MIN_SIZE));
            try @import("../l2/ethernet.zig").buildFrame(syn_ack, peer_mac, self.cfg.iface.mac, @import("../l2/ethernet.zig").ETHER_TYPE_IPV4);

            if (!self.tx_ring.push(syn_ack)) {
                self.pool.free(syn_ack);
            }

            self.pool.free(buf);

            // Emit accept_ready for compatibility with old tests
            try self.pushEvent(.{
                .typ = .accept_ready,
                .conn = null,
                .listener = result.matched_listener,
                .l3_proto = l3_proto,
                .l4_proto = .tcp,
                .readable_bytes = tcp.payload_len,
            });

            return;
        }

        if (result.matched_conn == null and (tcp.flags & tcp_mod.TCP_FLAG_ACK) != 0 and (tcp.flags & tcp_mod.TCP_FLAG_SYN) == 0) {
            if (self.sessions.findTcpListenerByLocalPortFamily(tcp.hdr.dst_port, .ipv4)) |listener_session| {
                const tcp_syn_cookie = @import("../tcp/tcp_syn_cookie.zig");
                const cookie = tcp_syn_cookie.SynCookie.init();
                if (cookie.verify(tcp.ack_num, src_ip, dst_ip, tcp.hdr.src_port, tcp.hdr.dst_port, self.last_now_ns)) {
                    // Valid ACK! Allocate session
                    if (self.countActiveTcpConnections() >= self.cfg.tables.max_tcp_conn) {
                        // 在极限洪水攻击或资源耗尽时，直接静默丢弃 (Drop)，不再发送 RST，防止被利用进行反射放大攻击
                        self.stats.dropped_frames += 1;
                        return;
                    } else if (self.sessions.createAcceptedTcpHandle(tcp.hdr.dst_port)) |conn| {
                        if (self.sessions.getByConnHandle(conn)) |session| {
                            session.tcp_state = .established;
                            session.last_rx_ns = self.last_now_ns;
                            session.tcp_ctrl.rcv_nxt = tcp.seq_num;
                            session.tcp_ctrl.dst_mac = peer_mac;
                            // 记录对方通告的窗口缩放选项
                            if (tcp.wscale) |ws| {
                                session.tcp_ctrl.snd_wscale = ws;
                                session.tcp_ctrl.rcv_wscale = 7; // 默认缩放 128x
                                session.tcp_ctrl.wscale_ok = true;
                            }
                            // 初始化拥塞控制
                            self.cc.init(self.cc.ctx);
                        }
                        try self.pushEvent(.{
                            .typ = .connected,
                            .conn = conn,
                            .listener = listener_session.listenerHandle(),
                            .l3_proto = l3_proto,
                            .l4_proto = .tcp,
                            .readable_bytes = 0,
                        });
                    } else |_| {}
                }
            }
        }

        if (result.matched_conn) |conn| {
            if (self.sessions.getByConnHandle(conn)) |session| {
                session.tcp_ctrl.dst_mac = peer_mac;
                session.last_rx_ns = self.last_now_ns;

                // PAWS 防御 (Protect Against Wrapped Sequences)
                if (session.tcp_ctrl.ts_enabled and tcp.tsval != null) {
                    if (tcp_mod.seqLt(tcp.tsval.?, session.tcp_ctrl.ts_recent) and (tcp.flags & tcp_mod.TCP_FLAG_RST) == 0) {
                        // Drop outdated packet, but send an ACK to resync
                        self.pool.free(buf);
                        self.enqueueTcpControlPacket(l3_proto, session.key.local_port, session.key.remote_port, session.key.local_ip, session.key.remote_ip, peer_mac, session.tcp_ctrl.rcv_nxt, tcp_mod.TCP_FLAG_ACK) catch {};
                        return;
                    }
                }

                // 更新 ts_recent
                if (session.tcp_ctrl.ts_enabled and tcp.tsval != null and tcp_mod.seqLe(tcp.seq_num, session.tcp_ctrl.rcv_nxt) and tcp_mod.seqLe(session.tcp_ctrl.rcv_nxt, tcp.seq_num +% tcp.payload_len)) {
                    session.tcp_ctrl.ts_recent = tcp.tsval.?;
                    session.tcp_ctrl.ts_recent_update = self.last_now_ns;
                }

                if (session.tcp_state == .syn_sent and result.event_type == .connected) {
                    session.tcp_state = .established;
                }

                if (session.tcp_state == .syn_received and (tcp.flags & tcp_mod.TCP_FLAG_ACK) != 0) {
                    session.tcp_state = .established;
                }

                if ((tcp.flags & tcp_mod.TCP_FLAG_FIN) != 0) {
                    if (session.tcp_state == .established) {
                        session.tcp_state = .close_wait;
                    } else if (session.tcp_state == .fin_wait_1) {
                        if ((tcp.flags & tcp_mod.TCP_FLAG_ACK) != 0) {
                            session.tcp_state = .time_wait;
                        } else {
                            session.tcp_state = .closing;
                        }
                    } else if (session.tcp_state == .fin_wait_2) {
                        session.tcp_state = .time_wait;
                    }
                }

                if ((tcp.flags & tcp_mod.TCP_FLAG_ACK) != 0) {
                    const tcp_rtx = @import("../tcp/tcp_rtx.zig");
                    const prev_snd_una = session.tcp_ctrl.snd_una;
                    const prev_snd_wnd = session.tcp_ctrl.snd_wnd;

                    // 更新对端通告窗口大小 (应用 Wscale)
                    const scaled_window = if (session.tcp_ctrl.wscale_ok)
                        @as(u32, tcp.window) << @as(u5, @intCast(session.tcp_ctrl.snd_wscale))
                    else
                        @as(u32, tcp.window);
                    session.tcp_ctrl.snd_wnd = scaled_window;

                    if (tcp.sack_permitted) {
                        session.tcp_ctrl.sack_permitted = true;
                    }
                    if (tcp.sack_blocks_len > 0) {
                        session.tcp_ctrl.recv_sack_blocks_len = tcp.sack_blocks_len;
                        @memcpy(session.tcp_ctrl.recv_sack_blocks[0..tcp.sack_blocks_len], tcp.sack_blocks[0..tcp.sack_blocks_len]);
                    } else {
                        session.tcp_ctrl.recv_sack_blocks_len = 0;
                    }

                    if (scaled_window == 0 and prev_snd_wnd > 0) {
                        _ = self.timer.schedule(self.last_now_ns + persistIntervalNs(self.cfg), .{ .tcp_persist = session.pcb_id }) catch {};
                    }

                    const rtt_ns = tcp_rtx.ackRtx(&session.tcp_ctrl, tcp.ack_num, &self.pool, self.last_now_ns);
                    if (tcp_rtx.maybeFastRetransmit(&session.tcp_ctrl, tcp.ack_num, &self.pool, self.last_now_ns)) |rtx_pkt| {
                        self.cc.on_loss(self.cc.ctx);
                        self.pool.ref(rtx_pkt);
                        if (!self.tx_ring.push(rtx_pkt)) {
                            self.pool.free(rtx_pkt);
                            self.stats.tx_dropped_queue_full += 1;
                        } else {
                            self.stats.tx_frames += 1;
                        }
                    }
                    if (tcp.ack_num > prev_snd_una) {
                        self.cc.on_ack(self.cc.ctx, rtt_ns, tcp.ack_num - prev_snd_una);
                    }
                }

                if (result.payload_len > 0) {
                    buf.data_off += tcp.payload_offset;
                    buf.data_len = tcp.payload_len;

                    // OOO 乱序重组与交付
                    const tcp_ooo = @import("../tcp/tcp_ooo.zig");
                    tcp_ooo.insertOoo(&session.tcp_ctrl, buf, tcp.seq_num, &self.pool, self.cfg.tables.max_ooo_bytes);
                    free_buf = false;

                    const ring = try self.ensureRxRing(conn.slot);
                    delivered = tcp_ooo.deliverOoo(&session.tcp_ctrl, ring);

                    // 若收到新数据，标记需要回复 ACK（这里触发快速 ACK 或 Delay ACK）
                    // TODO: 结合拥塞控制与 Delayed ACK 机制发送 ACK
                }
            }
        }

        if (free_buf) {
            self.pool.free(buf);
        }

        if (result.event_type == .recv_ready and delivered == 0) {
            // OOO packet buffered, no data delivered
            return;
        }

        try self.pushEvent(.{
            .typ = result.event_type,
            .conn = result.matched_conn,
            .listener = result.matched_listener,
            .l3_proto = l3_proto,
            .l4_proto = .tcp,
            .readable_bytes = if (delivered > 0) delivered else result.payload_len,
        });
    }

    fn handleIcmpv6Rx(self: *Engine, buf: *buffer_mod.PacketBuf) types.Error!void {
        defer self.pool.free(buf);
        const result = try rx_impl.handleIcmpv6(buf);
        try self.pushEvent(.{
            .typ = .recv_ready,
            .l3_proto = .ipv6,
            .l4_proto = .icmpv6,
            .readable_bytes = result.payload_len,
        });
    }

    // MARK: - 事件队列

    fn pushEvent(self: *Engine, ev: Event) types.Error!void {
        if (self.pending_event_count >= eventCapacity(self.cfg)) return types.Error.NoMem;
        const tail = (self.pending_event_head + self.pending_event_count) % MAX_PENDING_EVENTS;
        self.pending_events[tail] = ev;
        self.pending_event_count += 1;
    }

    fn ensureRxRing(self: *Engine, slot: usize) types.Error!*spsc_ring_mod.SpscRing {
        if (self.rx_rings[slot]) |ring| return ring;
        const ring_ptr = self.allocator.create(spsc_ring_mod.SpscRing) catch return types.Error.NoMem;
        errdefer self.allocator.destroy(ring_ptr);
        ring_ptr.* = try spsc_ring_mod.SpscRing.init(self.allocator, self.cfg.tables.max_rx_frames_per_conn);
        self.rx_rings[slot] = ring_ptr;
        return ring_ptr;
    }

    fn countActiveUdpSessions(self: *const Engine) u32 {
        var count: u32 = 0;
        for (self.sessions.sessions) |session| {
            if (session.in_use and session.key.proto == .udp) count += 1;
        }
        return count;
    }

    fn countActiveTcpConnections(self: *const Engine) u32 {
        var count: u32 = 0;
        for (self.sessions.sessions) |session| {
            if (session.in_use and session.key.proto == .tcp and session.state != .listening) count += 1;
        }
        return count;
    }

    fn countActiveListeners(self: *const Engine) u32 {
        var count: u32 = 0;
        for (self.sessions.sessions) |session| {
            if (session.in_use and session.state == .listening) count += 1;
        }
        return count;
    }

    fn enqueueTcpControlPacket(
        self: *Engine,
        l3_proto: EventL3Proto,
        src_port: types.Port,
        dst_port: types.Port,
        src_ip: u32,
        dst_ip: u32,
        peer_mac: types.MacAddr,
        ack_num: u32,
        flags: u8,
    ) types.Error!void {
        var ctrl = self.pool.alloc(0, 0) catch return types.Error.NoMem;
        errdefer self.pool.free(ctrl);
        ctrl.data_off = packetHeadroom(self.cfg);
        ctrl.data_len = 0;
        try tcp_mod.write(ctrl, .{
            .src_port = src_port,
            .dst_port = dst_port,
            .seq_num = 0,
            .ack_num = ack_num + 1,
            .data_offset_flags = tcp_mod.buildOffsetFlags(5, flags),
            .window = self.cfg.tcp.default_ctrl_window,
            .checksum = 0,
            .urgent_ptr = 0,
        });
        switch (l3_proto) {
            .ipv4 => try ipv4_mod.write(ctrl, ipv4_mod.buildHeader(dst_ip, src_ip, @intFromEnum(types.Proto.tcp), tcp_mod.TCP_HDR_MIN_SIZE)),
            .ipv6, .arp => return types.Error.NotSupported,
        }
        try ethernet.buildFrame(ctrl, peer_mac, self.cfg.iface.mac, ethernet.ETHER_TYPE_IPV4);
        if (!self.tx_ring.push(ctrl)) {
            self.pool.free(ctrl);
            self.stats.tx_dropped_queue_full += 1;
        }
    }

    fn tryRecvPartial(self: *Engine, conn: ConnHandle, out: []u8) ?usize {
        var state = &self.partial_rx[conn.slot];
        const pkt = state.pkt orelse return null;
        const copied = copyTcpPayloadAt(pkt, out, state.offset);
        const new_offset: u16 = state.offset + @as(u16, @intCast(copied));
        if (new_offset >= pkt.data_len) {
            self.pool.free(pkt);
            state.* = .{};
        } else {
            state.offset = new_offset;
        }
        return copied;
    }

    fn copyTcpPayload(self: *Engine, pkt: *buffer_mod.PacketBuf, out: []u8) usize {
        _ = self;
        return copyTcpPayloadAt(pkt, out, 0);
    }

    fn copyTcpPayloadAt(pkt: *buffer_mod.PacketBuf, out: []u8, offset: u16) usize {
        const start: usize = offset;
        const available: usize = pkt.data_len - start;
        const copied = @min(available, out.len);
        @memcpy(out[0..copied], pkt.buf_addr[pkt.data_off + start .. pkt.data_off + start + copied]);
        return copied;
    }

    fn clearPartialRxSlot(self: *Engine, slot: usize) void {
        if (self.partial_rx[slot].pkt) |pkt| {
            self.pool.free(pkt);
            self.partial_rx[slot] = .{};
        }
    }

    fn drainRing(self: *Engine, ring: *spsc_ring_mod.SpscRing) void {
        while (ring.pop()) |pkt| {
            self.pool.free(pkt);
        }
    }

    fn releaseSessionTcpBuffers(self: *Engine, session: *session_table_mod.Session) void {
        self.releasePacketList(&session.tcp_ctrl.rtx_list);
        self.releasePacketList(&session.tcp_ctrl.ooo_list);
        session.tcp_ctrl.ooo_bytes = 0;
    }

    fn releasePacketList(self: *Engine, head: *?*buffer_mod.PacketBuf) void {
        while (head.*) |pkt| {
            head.* = pkt.next;
            pkt.next = null;
            self.pool.free(pkt);
        }
    }

    /// 轮询一个事件
    /// Poll one event
    pub fn pollEvent(self: *Engine) ?Event {
        if (self.pending_event_count == 0) return null;
        const ev = self.pending_events[self.pending_event_head];
        self.pending_event_head = (self.pending_event_head + 1) % MAX_PENDING_EVENTS;
        self.pending_event_count -= 1;
        return ev;
    }

    /// 批量轮询事件
    /// Poll multiple events
    pub fn pollEvents(self: *Engine, out: []Event) usize {
        var count: usize = 0;
        while (count < out.len) : (count += 1) {
            out[count] = self.pollEvent() orelse break;
        }
        return count;
    }

    // MARK: - 会话辅助

    fn sessionL3Proto(self: *const Engine, session: *const session_table_mod.Session) EventL3Proto {
        _ = self;
        return switch (session.addr_family) {
            .ipv4 => .ipv4,
            .ipv6 => .ipv6,
        };
    }

    fn sessionL4Proto(self: *const Engine, session: *const session_table_mod.Session) EventL4Proto {
        _ = self;
        return switch (session.key.proto) {
            .tcp => .tcp,
            .udp => .udp,
        };
    }

    fn setPendingTx(self: *Engine, meta: TxFrameMeta, conn: ?ConnHandle) void {
        const payload = self.pending_tx_data[0..meta.payload_len];
        const buf = self.pool.alloc(0, 0) catch return;
        errdefer self.pool.free(buf);

        const frame_len = tx_impl.serializeTx(buf.buf_addr[0..buf.buf_len], meta, payload, self.cfg, &self.arp_cache) catch return;
        buf.data_off = 0;
        buf.data_len = @intCast(frame_len);

        if (!self.tx_ring.push(buf)) {
            self.pool.free(buf);
            self.stats.tx_dropped_queue_full += 1;
        } else {
            self.stats.tx_frames += 1;
            if (conn) |conn_handle| {
                if (meta.l4_proto == .tcp and meta.payload_len > 0) {
                    if (self.sessions.getByConnHandle(conn_handle)) |session| {
                        const tcp_rtx = @import("../tcp/tcp_rtx.zig");
                        buffer_mod.setTcpPayloadLenFlag(buf, meta.payload_len);
                        tcp_rtx.enqueueRtx(&session.tcp_ctrl, buf, session.tcp_ctrl.snd_nxt, &self.pool, self.last_now_ns);
                        session.tcp_ctrl.snd_nxt +%= meta.payload_len;
                    }
                }
            }
        }

        // 保持向后兼容（可选：如果有些旧测试还需要它，可以留着）
        self.pending_tx = meta;
    }

    pub fn scheduleCustomDeadline(self: *Engine, deadline_ns: u64, value: u64) types.Error!void {
        self.deadline = try time_impl.scheduleCustom(&self.timer, deadline_ns, value);
    }

    // MARK: - 借用缓冲区辅助（测试与内部调用共用）

    pub fn borrowedBuffer(self: *Engine, data: []const u8) buffer_mod.Buffer {
        _ = self;
        return rx_impl.borrowedBuffer(data);
    }

    pub fn subBuffer(self: *Engine, buf: *const buffer_mod.Buffer, offset: u16, len: u16) buffer_mod.Buffer {
        _ = self;
        return rx_impl.subBuffer(buf, offset, len);
    }
};

fn eventCapacity(cfg: Config) usize {
    const configured: usize = @intCast(cfg.tables.max_events);
    return if (configured < MAX_PENDING_EVENTS) configured else MAX_PENDING_EVENTS;
}

fn ringCapacity(cfg: Config) u32 {
    const v: u32 = cfg.tables.default_ring_capacity;
    if (std.math.isPowerOfTwo(v)) return v;
    var p: u32 = 1;
    while (p < v) : (p <<= 1) {}
    return p;
}

fn packetHeadroom(cfg: Config) u16 {
    return cfg.memory.packet_headroom;
}

fn txInlinePayloadCap(cfg: Config) u16 {
    return @min(cfg.tcp.tx_inline_payload_cap, @as(u16, 1500));
}

fn persistIntervalNs(cfg: Config) u64 {
    return @as(u64, cfg.timers.tcp_persist_interval_ms) * 1_000_000;
}

fn ingestOneForTest(engine: *Engine, frame: []const u8) types.Error!void {
    if (frame.len == 0) return types.Error.Invalid;
    var pkt = engine.pool.alloc(0, 0) catch return types.Error.NoMem;
    pkt.data_off = packetHeadroom(engine.cfg);
    if (frame.len > pkt.buf_len - pkt.data_off) {
        engine.pool.free(pkt);
        return types.Error.Invalid;
    }
    @memcpy(pkt.buf_addr[pkt.data_off .. pkt.data_off + frame.len], frame);
    pkt.data_len = @as(u16, @intCast(frame.len));
    var frames = [_]*buffer_mod.PacketBuf{pkt};
    engine.ingestBatch(frames[0..], engine.last_now_ns);
}

fn drainTxForTest(engine: *Engine) void {
    var out: [64]*buffer_mod.PacketBuf = undefined;
    while (true) {
        const n = engine.flushTx(out[0..]);
        if (n == 0) break;
        var i: usize = 0;
        while (i < n) : (i += 1) engine.pool.free(out[i]);
    }
}

test "engine ingestFrame accepts minimal IPv4 TCP ethernet frame" {
    const testing = std.testing;

    var engine = try Engine.init(testing.allocator, config_mod.defaultConfig());
    defer engine.deinit();

    const frame = [_]u8{
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55,
        0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb,
        0x08, 0x00, 0x45, 0x00, 0x00, 0x28,
        0x00, 0x00, 0x00, 0x00, 0x40, 0x06,
        0x00, 0x00, 0xc0, 0xa8, 0x01, 0x01,
        0xc0, 0xa8, 0x01, 0x02, 0x00, 0x50,
        0x30, 0x39, 0x00, 0x00, 0x00, 0x01,
        0x00, 0x00, 0x00, 0x00, 0x50, 0x10,
        0xff, 0xff, 0x00, 0x00, 0x00, 0x00,
    };

    try ingestOneForTest(&engine, frame[0..]);

    const ev = engine.pollEvent() orelse return error.TestUnexpectedResult;
    try testing.expectEqual(EventType.recv_ready, ev.typ);
    try testing.expectEqual(EventL3Proto.ipv4, ev.l3_proto.?);
    try testing.expectEqual(EventL4Proto.tcp, ev.l4_proto.?);
    try testing.expectEqual(@as(u32, 0), ev.readable_bytes);
    try testing.expectEqual(@as(u64, 1), engine.getStats().rx_frames);
}

test "engine ingestFrame accepts minimal IPv6 UDP ethernet frame" {
    const testing = std.testing;

    var engine = try Engine.init(testing.allocator, config_mod.defaultConfig());
    defer engine.deinit();

    var frame: [14 + 40 + 8]u8 = [_]u8{0} ** (14 + 40 + 8);
    frame[12] = 0x86;
    frame[13] = 0xdd;
    frame[14] = 0x60;
    frame[18] = 0x00;
    frame[19] = 0x08;
    frame[20] = 17;
    frame[54] = 0x14;
    frame[55] = 0xe9;
    frame[56] = 0x00;
    frame[57] = 0x35;
    frame[58] = 0x00;
    frame[59] = 0x08;

    try ingestOneForTest(&engine, frame[0..]);

    const ev = engine.pollEvent() orelse return error.TestUnexpectedResult;
    try testing.expectEqual(EventType.recv_ready, ev.typ);
    try testing.expectEqual(EventL3Proto.ipv6, ev.l3_proto.?);
    try testing.expectEqual(EventL4Proto.udp, ev.l4_proto.?);
    try testing.expectEqual(@as(u32, 0), ev.readable_bytes);
}

test "engine ingestFrame accepts minimal ICMPv6 ethernet frame" {
    const testing = std.testing;

    var engine = try Engine.init(testing.allocator, config_mod.defaultConfig());
    defer engine.deinit();

    var frame: [14 + 40 + 4]u8 = [_]u8{0} ** (14 + 40 + 4);
    frame[12] = 0x86;
    frame[13] = 0xdd;
    frame[14] = 0x60;
    frame[18] = 0x00;
    frame[19] = 0x04;
    frame[20] = 58;
    frame[54] = 128;
    frame[55] = 0;

    try ingestOneForTest(&engine, frame[0..]);

    const ev = engine.pollEvent() orelse return error.TestUnexpectedResult;
    try testing.expectEqual(EventType.recv_ready, ev.typ);
    try testing.expectEqual(EventL3Proto.ipv6, ev.l3_proto.?);
    try testing.expectEqual(EventL4Proto.icmpv6, ev.l4_proto.?);
    try testing.expectEqual(@as(u32, 4), ev.readable_bytes);
}

test "engine ingestFrame rejects unsupported IPv4 protocol" {
    const testing = std.testing;

    var engine = try Engine.init(testing.allocator, config_mod.defaultConfig());
    defer engine.deinit();

    const ev = engine.pollEvent() orelse return error.TestUnexpectedResult;
    try testing.expectEqual(EventType.err, ev.typ);
    try testing.expectEqual(EventL3Proto.ipv4, ev.l3_proto.?);
    try testing.expectEqual(types.Error.NotSupported, ev.err.?);
}

test "engine ingestFrame rejects unsupported IPv6 next header" {
    const testing = std.testing;

    var engine = try Engine.init(testing.allocator, config_mod.defaultConfig());
    defer engine.deinit();

    const ev = engine.pollEvent() orelse return error.TestUnexpectedResult;
    try testing.expectEqual(EventType.err, ev.typ);
    try testing.expectEqual(EventL3Proto.ipv6, ev.l3_proto.?);
    try testing.expectEqual(types.Error.NotSupported, ev.err.?);
}

test "engine ingestFrame can attach udp handle on matching local port" {
    const testing = std.testing;

    var engine = try Engine.init(testing.allocator, config_mod.defaultConfig());
    defer engine.deinit();

    const conn = try engine.openUdp(5353);

    const frame = [_]u8{
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55,
        0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb,
        0x08, 0x00, 0x45, 0x00, 0x00, 0x20,
        0x00, 0x00, 0x00, 0x00, 0x40, 0x11,
        0x00, 0x00, 0xc0, 0xa8, 0x01, 0x01,
        0xc0, 0xa8, 0x01, 0x02, 0x12, 0x34,
        0x14, 0xe9, 0x00, 0x0c, 0x00, 0x00,
        'd',  'n',  's',  '!',
    };

    try ingestOneForTest(&engine, frame[0..]);

    const ev = engine.pollEvent() orelse return error.TestUnexpectedResult;
    try testing.expectEqual(EventType.recv_ready, ev.typ);
    try testing.expect(ev.conn != null);
    try testing.expectEqual(conn.slot, ev.conn.?.slot);
}

test "engine ingestBatch drops udp with bad checksum when RX_CSUM_OK is absent" {
    const testing = std.testing;

    var engine = try Engine.init(testing.allocator, config_mod.defaultConfig());
    defer engine.deinit();

    _ = try engine.openUdp(5353);
    _ = engine.pollEvent();

    const frame = [_]u8{
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55,
        0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb,
        0x08, 0x00, 0x45, 0x00, 0x00, 0x20,
        0x00, 0x00, 0x00, 0x00, 0x40, 0x11,
        0x00, 0x00, 0xc0, 0xa8, 0x01, 0x01,
        0xc0, 0xa8, 0x01, 0x02, 0x12, 0x34,
        0x14, 0xe9, 0x00, 0x0c, 0x12, 0x34,
        'd',  'n',  's',  '!',
    };

    var pkt = try engine.pool.alloc(0, 0);
    pkt.data_off = packetHeadroom(engine.cfg);
    @memcpy(pkt.buf_addr[pkt.data_off .. pkt.data_off + frame.len], frame[0..]);
    pkt.data_len = frame.len;
    var frames = [_]*buffer_mod.PacketBuf{pkt};
    engine.ingestBatch(frames[0..], 0);

    const ev = engine.pollEvent() orelse return error.TestUnexpectedResult;
    try testing.expectEqual(EventType.err, ev.typ);
    try testing.expectEqual(EventL3Proto.ipv4, ev.l3_proto.?);
    try testing.expectEqual(EventL4Proto.udp, ev.l4_proto.?);
    try testing.expectEqual(types.Error.Invalid, ev.err.?);
    try testing.expectEqual(@as(u64, 1), engine.getStats().rx_dropped_checksum_fail);
}

test "engine ingestBatch bypasses udp checksum when RX_CSUM_OK is set" {
    const testing = std.testing;

    var engine = try Engine.init(testing.allocator, config_mod.defaultConfig());
    defer engine.deinit();

    const conn = try engine.openUdp(5353);
    _ = engine.pollEvent();

    const frame = [_]u8{
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55,
        0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb,
        0x08, 0x00, 0x45, 0x00, 0x00, 0x20,
        0x00, 0x00, 0x00, 0x00, 0x40, 0x11,
        0x00, 0x00, 0xc0, 0xa8, 0x01, 0x01,
        0xc0, 0xa8, 0x01, 0x02, 0x12, 0x34,
        0x14, 0xe9, 0x00, 0x0c, 0x12, 0x34,
        'd',  'n',  's',  '!',
    };

    var pkt = try engine.pool.alloc(0, 0);
    pkt.data_off = packetHeadroom(engine.cfg);
    pkt.ol_flags = buffer_mod.OL_RX_CSUM_OK;
    @memcpy(pkt.buf_addr[pkt.data_off .. pkt.data_off + frame.len], frame[0..]);
    pkt.data_len = frame.len;
    var frames = [_]*buffer_mod.PacketBuf{pkt};
    engine.ingestBatch(frames[0..], 0);

    const ev = engine.pollEvent() orelse return error.TestUnexpectedResult;
    try testing.expectEqual(EventType.recv_ready, ev.typ);
    try testing.expect(ev.conn != null);
    try testing.expectEqual(conn.slot, ev.conn.?.slot);
    try testing.expectEqual(@as(u32, 4), ev.readable_bytes);
    try testing.expectEqual(@as(u64, 0), engine.getStats().rx_dropped_checksum_fail);
}

test "engine ingestFrame can attach tcp listener on matching local port" {
    const testing = std.testing;

    var engine = try Engine.init(testing.allocator, config_mod.defaultConfig());
    defer engine.deinit();

    const listener = try engine.listen(8080);
    _ = engine.pollEvent();

    const frame = [_]u8{
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55,
        0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb,
        0x08, 0x00, 0x45, 0x00, 0x00, 0x28,
        0x00, 0x00, 0x00, 0x00, 0x40, 0x06,
        0x00, 0x00, 0xc0, 0xa8, 0x01, 0x01,
        0xc0, 0xa8, 0x01, 0x02, 0x12, 0x34,
        0x1f, 0x90, 0x00, 0x00, 0x00, 0x01,
        0x00, 0x00, 0x00, 0x00, 0x50, 0x02,
        0xff, 0xff, 0x00, 0x00, 0x00, 0x00,
    };

    try ingestOneForTest(&engine, frame[0..]);

    const ev = engine.pollEvent() orelse return error.TestUnexpectedResult;
    try testing.expectEqual(EventType.accept_ready, ev.typ);
    try testing.expect(ev.listener != null);
    try testing.expectEqual(listener.slot, ev.listener.?.slot);
}

test "engine ingestFrame can classify tcp syn-ack for an existing connection" {
    const testing = std.testing;

    var engine = try Engine.init(testing.allocator, config_mod.defaultConfig());
    defer engine.deinit();

    const listener = try engine.listen(8080);
    _ = engine.pollEvent();
    const conn = try engine.accept(listener);
    _ = engine.pollEvent();

    const frame = [_]u8{
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55,
        0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb,
        0x08, 0x00, 0x45, 0x00, 0x00, 0x28,
        0x00, 0x00, 0x00, 0x00, 0x40, 0x06,
        0x00, 0x00, 0xc0, 0xa8, 0x01, 0x01,
        0xc0, 0xa8, 0x01, 0x02, 0x12, 0x34,
        0x1f, 0x90, 0x00, 0x00, 0x00, 0x01,
        0x00, 0x00, 0x00, 0x02, 0x50, 0x12,
        0xff, 0xff, 0x00, 0x00, 0x00, 0x00,
    };

    try ingestOneForTest(&engine, frame[0..]);

    const ev = engine.pollEvent() orelse return error.TestUnexpectedResult;
    try testing.expectEqual(EventType.connected, ev.typ);
    try testing.expect(ev.conn != null);
    try testing.expectEqual(conn.slot, ev.conn.?.slot);
}

test "engine ingestFrame keeps recv_ready for payload-bearing tcp ack" {
    const testing = std.testing;

    var engine = try Engine.init(testing.allocator, config_mod.defaultConfig());
    defer engine.deinit();

    const listener = try engine.listen(8080);
    _ = engine.pollEvent();
    const conn = try engine.accept(listener);
    _ = engine.pollEvent();

    const frame = [_]u8{
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55,
        0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb,
        0x08, 0x00, 0x45, 0x00, 0x00, 0x2d,
        0x00, 0x00, 0x00, 0x00, 0x40, 0x06,
        0x00, 0x00, 0xc0, 0xa8, 0x01, 0x01,
        0xc0, 0xa8, 0x01, 0x02, 0x12, 0x34,
        0x1f, 0x90, 0x00, 0x00, 0x00, 0x01,
        0x00, 0x00, 0x00, 0x02, 0x50, 0x10,
        0xff, 0xff, 0x00, 0x00, 0x00, 0x00,
        'h',  'e',  'l',  'l',  'o',
    };

    try ingestOneForTest(&engine, frame[0..]);

    const ev = engine.pollEvent() orelse return error.TestUnexpectedResult;
    try testing.expectEqual(EventType.recv_ready, ev.typ);
    try testing.expect(ev.conn != null);
    try testing.expectEqual(conn.slot, ev.conn.?.slot);
    try testing.expectEqual(@as(u32, 5), ev.readable_bytes);
}

test "engine ingestFrame can classify tcp ack for an existing connection" {
    const testing = std.testing;

    var engine = try Engine.init(testing.allocator, config_mod.defaultConfig());
    defer engine.deinit();

    const listener = try engine.listen(8080);
    _ = engine.pollEvent();
    const conn = try engine.accept(listener);
    _ = engine.pollEvent();

    const frame = [_]u8{
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55,
        0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb,
        0x08, 0x00, 0x45, 0x00, 0x00, 0x28,
        0x00, 0x00, 0x00, 0x00, 0x40, 0x06,
        0x00, 0x00, 0xc0, 0xa8, 0x01, 0x01,
        0xc0, 0xa8, 0x01, 0x02, 0x12, 0x34,
        0x1f, 0x90, 0x00, 0x00, 0x00, 0x01,
        0x00, 0x00, 0x00, 0x02, 0x50, 0x10,
        0xff, 0xff, 0x00, 0x00, 0x00, 0x00,
    };

    try ingestOneForTest(&engine, frame[0..]);

    const ev = engine.pollEvent() orelse return error.TestUnexpectedResult;
    try testing.expectEqual(EventType.connected, ev.typ);
    try testing.expect(ev.conn != null);
    try testing.expectEqual(conn.slot, ev.conn.?.slot);
}

test "engine ingestFrame can classify tcp fin for an existing connection" {
    const testing = std.testing;

    var engine = try Engine.init(testing.allocator, config_mod.defaultConfig());
    defer engine.deinit();

    const listener = try engine.listen(8080);
    _ = engine.pollEvent();
    const conn = try engine.accept(listener);
    _ = engine.pollEvent();

    const frame = [_]u8{
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55,
        0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb,
        0x08, 0x00, 0x45, 0x00, 0x00, 0x28,
        0x00, 0x00, 0x00, 0x00, 0x40, 0x06,
        0x00, 0x00, 0xc0, 0xa8, 0x01, 0x01,
        0xc0, 0xa8, 0x01, 0x02, 0x12, 0x34,
        0x1f, 0x90, 0x00, 0x00, 0x00, 0x01,
        0x00, 0x00, 0x00, 0x02, 0x50, 0x01,
        0xff, 0xff, 0x00, 0x00, 0x00, 0x00,
    };

    try ingestOneForTest(&engine, frame[0..]);

    const ev = engine.pollEvent() orelse return error.TestUnexpectedResult;
    try testing.expectEqual(EventType.closed, ev.typ);
    try testing.expect(ev.conn != null);
    try testing.expectEqual(conn.slot, ev.conn.?.slot);
}

test "engine ingestFrame can classify tcp rst for an existing connection" {
    const testing = std.testing;

    var engine = try Engine.init(testing.allocator, config_mod.defaultConfig());
    defer engine.deinit();

    const listener = try engine.listen(8080);
    _ = engine.pollEvent();
    const conn = try engine.accept(listener);
    _ = engine.pollEvent();

    const frame = [_]u8{
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55,
        0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb,
        0x08, 0x00, 0x45, 0x00, 0x00, 0x28,
        0x00, 0x00, 0x00, 0x00, 0x40, 0x06,
        0x00, 0x00, 0xc0, 0xa8, 0x01, 0x01,
        0xc0, 0xa8, 0x01, 0x02, 0x12, 0x34,
        0x1f, 0x90, 0x00, 0x00, 0x00, 0x01,
        0x00, 0x00, 0x00, 0x02, 0x50, 0x04,
        0xff, 0xff, 0x00, 0x00, 0x00, 0x00,
    };

    try ingestOneForTest(&engine, frame[0..]);

    const ev = engine.pollEvent() orelse return error.TestUnexpectedResult;
    try testing.expectEqual(EventType.reset, ev.typ);
    try testing.expect(ev.conn != null);
    try testing.expectEqual(conn.slot, ev.conn.?.slot);
}

test "engine ingestFrame can attach ipv6 tcp listener on matching local port" {
    const testing = std.testing;

    var cfg = config_mod.defaultConfig();
    cfg.ipv6_addr = [_]u8{0} ** 16;

    var engine = try Engine.init(testing.allocator, cfg);
    defer engine.deinit();

    const listener = try engine.listen6(8080);
    _ = engine.pollEvent();

    var frame: [14 + 40 + 20]u8 = [_]u8{0} ** (14 + 40 + 20);
    frame[12] = 0x86;
    frame[13] = 0xdd;
    frame[14] = 0x60;
    frame[18] = 0x00;
    frame[19] = 0x14;
    frame[20] = 6;
    frame[54] = 0x12;
    frame[55] = 0x34;
    frame[56] = 0x1f;
    frame[57] = 0x90;
    frame[66] = 0x50;
    frame[67] = 0x02;

    try ingestOneForTest(&engine, frame[0..]);

    const ev = engine.pollEvent() orelse return error.TestUnexpectedResult;
    try testing.expectEqual(EventType.accept_ready, ev.typ);
    try testing.expect(ev.listener != null);
    try testing.expectEqual(listener.slot, ev.listener.?.slot);
    try testing.expectEqual(EventL3Proto.ipv6, ev.l3_proto.?);
}

test "engine ingestFrame accepts minimal ARP ethernet frame" {
    const testing = std.testing;

    var engine = try Engine.init(testing.allocator, config_mod.defaultConfig());
    defer engine.deinit();

    const frame = [_]u8{
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55,
        0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb,
        0x08, 0x06, 0x00, 0x01, 0x08, 0x00,
    };

    try ingestOneForTest(&engine, frame[0..]);

    const ev = engine.pollEvent() orelse return error.TestUnexpectedResult;
    try testing.expectEqual(EventType.recv_ready, ev.typ);
    try testing.expectEqual(EventL3Proto.arp, ev.l3_proto.?);
    try testing.expect(ev.l4_proto == null);
    try testing.expectEqual(@as(u32, 4), ev.readable_bytes);
}

test "engine advance processes scheduled custom deadlines" {
    const testing = std.testing;

    var engine = try Engine.init(testing.allocator, config_mod.defaultConfig());
    defer engine.deinit();

    try engine.scheduleCustomDeadline(100, 7);
    try testing.expectEqual(@as(?u64, 100), engine.nextDeadline());

    try engine.advance(50);
    try testing.expectEqual(@as(?u64, 100), engine.nextDeadline());
    try testing.expect(engine.pollEvent() == null);

    try engine.advance(100);
    try testing.expect(engine.nextDeadline() == null);

    const ev = engine.pollEvent() orelse return error.TestUnexpectedResult;
    try testing.expectEqual(EventType.send_ready, ev.typ);
    try testing.expectEqual(@as(u32, 7), ev.writable_bytes);
}

test "engine accept can allocate a connection from a listener" {
    const testing = std.testing;

    var engine = try Engine.init(testing.allocator, config_mod.defaultConfig());
    defer engine.deinit();

    const listener = try engine.listen(8080);
    _ = engine.pollEvent();

    const conn = try engine.accept(listener);
    try testing.expect(conn.isValid());

    const ev = engine.pollEvent() orelse return error.TestUnexpectedResult;
    try testing.expectEqual(EventType.connected, ev.typ);
    try testing.expect(ev.conn != null);
    try testing.expect(ev.listener != null);
    try testing.expectEqual(EventL3Proto.ipv4, ev.l3_proto.?);
    try testing.expectEqual(EventL4Proto.tcp, ev.l4_proto.?);
}

test "engine abort clears state and emits reset event" {
    const testing = std.testing;

    var engine = try Engine.init(testing.allocator, config_mod.defaultConfig());
    defer engine.deinit();

    const conn = try engine.connect(0xC0A80102, 443);
    _ = engine.pollEvent();

    engine.setPendingTx(.{
        .frame_len = 32,
        .payload_len = 0,
        .l3_proto = .ipv4,
        .l4_proto = .tcp,
    });

    try engine.abort(conn);
    try testing.expect(engine.peekTx() == null);

    const ev = engine.pollEvent() orelse return error.TestUnexpectedResult;
    try testing.expectEqual(EventType.reset, ev.typ);
    try testing.expect(ev.conn != null);
    try testing.expectEqual(EventL3Proto.ipv4, ev.l3_proto.?);
    try testing.expectEqual(EventL4Proto.tcp, ev.l4_proto.?);
}

test "engine listen6 allocates ipv6 listener handle" {
    const testing = std.testing;

    var cfg = config_mod.defaultConfig();
    cfg.ipv6_addr = [_]u8{0} ** 16;

    var engine = try Engine.init(testing.allocator, cfg);
    defer engine.deinit();

    const listener = try engine.listen6(8080);
    try testing.expect(listener.isValid());

    const ev = engine.pollEvent() orelse return error.TestUnexpectedResult;
    try testing.expectEqual(EventType.accept_ready, ev.typ);
    try testing.expectEqual(EventL3Proto.ipv6, ev.l3_proto.?);
    try testing.expectEqual(EventL4Proto.tcp, ev.l4_proto.?);
}

test "engine accept preserves ipv6 listener family" {
    const testing = std.testing;

    var cfg = config_mod.defaultConfig();
    cfg.ipv6_addr = [_]u8{0} ** 16;

    var engine = try Engine.init(testing.allocator, cfg);
    defer engine.deinit();

    const listener = try engine.listen6(8080);
    _ = engine.pollEvent();

    const conn = try engine.accept(listener);
    try testing.expect(conn.isValid());

    const ev = engine.pollEvent() orelse return error.TestUnexpectedResult;
    try testing.expectEqual(EventType.connected, ev.typ);
    try testing.expect(ev.conn != null);
    try testing.expectEqual(EventL3Proto.ipv6, ev.l3_proto.?);
    try testing.expectEqual(EventL4Proto.tcp, ev.l4_proto.?);
}

test "engine get and set sock opt" {
    const testing = std.testing;

    var engine = try Engine.init(testing.allocator, config_mod.defaultConfig());
    defer engine.deinit();

    const conn = try engine.openUdp(5353);
    _ = engine.pollEvent();

    var opt = try engine.getSockOpt(conn);
    try testing.expectEqual(@as(u32, 65536), opt.recv_buf_size);
    try testing.expectEqual(false, opt.keepalive);

    opt.keepalive = true;
    opt.keepalive_idle_ms = 10000;
    opt.recv_buf_size = 1048576;
    try engine.setSockOpt(conn, opt);

    const new_opt = try engine.getSockOpt(conn);
    try testing.expectEqual(true, new_opt.keepalive);
    try testing.expectEqual(@as(u32, 10000), new_opt.keepalive_idle_ms);
    try testing.expectEqual(@as(u32, 1048576), new_opt.recv_buf_size);
}

test "engine openUdp6 allocates ipv6 udp connection handle" {
    const testing = std.testing;

    var cfg = config_mod.defaultConfig();
    cfg.ipv6_addr = [_]u8{0} ** 16;

    var engine = try Engine.init(testing.allocator, cfg);
    defer engine.deinit();

    const conn = try engine.openUdp6(5353);
    try testing.expect(conn.isValid());
}

test "engine send creates pending tx metadata and send_ready event" {
    const testing = std.testing;

    var engine = try Engine.init(testing.allocator, config_mod.defaultConfig());
    defer engine.deinit();

    const conn = try engine.connect(0xC0A80102, 443);
    _ = engine.pollEvent();

    const sent = try engine.send(conn, "payload");
    try testing.expectEqual(@as(usize, 7), sent);

    const meta = engine.peekTx() orelse return error.TestUnexpectedResult;
    try testing.expectEqual(@as(u16, 14 + 20 + 20 + 7), meta.frame_len);
    try testing.expectEqual(@as(u16, 7), meta.payload_len);
    try testing.expectEqual(EventL3Proto.ipv4, meta.l3_proto);
    try testing.expect(meta.l4_proto != null);
    try testing.expectEqual(EventL4Proto.tcp, meta.l4_proto.?);
    try testing.expectEqual(@as(types.Port, 0), meta.src_port);
    try testing.expectEqual(@as(types.Port, 443), meta.dst_port);
    try testing.expectEqual(tcp_mod.TCP_FLAG_SYN, meta.tcp_flags);

    const ev = engine.pollEvent() orelse return error.TestUnexpectedResult;
    try testing.expectEqual(EventType.send_ready, ev.typ);
    try testing.expect(ev.conn != null);
    try testing.expectEqual(EventL3Proto.ipv4, ev.l3_proto.?);
    try testing.expectEqual(EventL4Proto.tcp, ev.l4_proto.?);
    try testing.expectEqual(@as(u32, 7), ev.writable_bytes);
}

test "engine send enforces injected cwnd limit on tcp payload" {
    const testing = std.testing;

    const Ctx = struct {
        limit: u32,
    };
    var ctx = Ctx{ .limit = 1 };
    const cc = traits_mod.CongestionControl{
        .ctx = &ctx,
        .on_ack = struct {
            fn f(p: *anyopaque, rtt_ns: u64, bytes_acked: u32) void {
                _ = p;
                _ = rtt_ns;
                _ = bytes_acked;
            }
        }.f,
        .on_loss = struct {
            fn f(p: *anyopaque) void {
                _ = p;
            }
        }.f,
        .cwnd = struct {
            fn f(p: *anyopaque) u32 {
                const c: *Ctx = @ptrCast(@alignCast(p));
                return c.limit;
            }
        }.f,
    };

    var engine = try Engine.initWithCc(testing.allocator, config_mod.defaultConfig(), cc);
    defer engine.deinit();

    const conn = try engine.connect(0xC0A80102, 443);
    _ = engine.pollEvent();

    try testing.expectError(types.Error.WouldBlock, engine.send(conn, "ab"));
}

test "engine send can produce udp tx metadata" {
    const testing = std.testing;

    var engine = try Engine.init(testing.allocator, config_mod.defaultConfig());
    defer engine.deinit();

    const conn = try engine.openUdp(5353);
    const sent = try engine.send(conn, "dns");
    try testing.expectEqual(@as(usize, 3), sent);

    const meta = engine.peekTx() orelse return error.TestUnexpectedResult;
    try testing.expectEqual(EventL3Proto.ipv4, meta.l3_proto);
    try testing.expect(meta.l4_proto != null);
    try testing.expectEqual(EventL4Proto.udp, meta.l4_proto.?);
    try testing.expectEqual(@as(u16, 14 + 20 + 8 + 3), meta.frame_len);
    try testing.expectEqual(@as(u16, 3), meta.payload_len);
    try testing.expectEqual(@as(types.Port, 5353), meta.src_port);
    try testing.expectEqual(@as(types.Port, 0), meta.dst_port);
    try testing.expectEqual(@as(u8, 0), meta.tcp_flags);

    const ev = engine.pollEvent() orelse return error.TestUnexpectedResult;
    try testing.expectEqual(EventType.send_ready, ev.typ);
    try testing.expectEqual(EventL4Proto.udp, ev.l4_proto.?);
}

test "engine send can produce ipv6 udp tx metadata when ipv6 is configured" {
    const testing = std.testing;

    var cfg = config_mod.defaultConfig();
    cfg.ipv6_addr = [_]u8{0} ** 16;

    var engine = try Engine.init(testing.allocator, cfg);
    defer engine.deinit();

    const conn = try engine.openUdp6(5353);
    const sent = try engine.send(conn, "v6u");
    try testing.expectEqual(@as(usize, 3), sent);

    const meta = engine.peekTx() orelse return error.TestUnexpectedResult;
    try testing.expectEqual(EventL3Proto.ipv6, meta.l3_proto);
    try testing.expect(meta.l4_proto != null);
    try testing.expectEqual(EventL4Proto.udp, meta.l4_proto.?);
    try testing.expectEqual(@as(u16, 14 + ipv6_mod.IPV6_HDR_SIZE + 8 + 3), meta.frame_len);
    try testing.expectEqual(@as(u16, 3), meta.payload_len);
    try testing.expectEqual(@as(types.Port, 5353), meta.src_port);
    try testing.expectEqual(@as(types.Port, 0), meta.dst_port);
}

test "engine send can produce ipv6 tcp tx metadata when ipv6 is configured" {
    const testing = std.testing;

    var cfg = config_mod.defaultConfig();
    cfg.ipv6_addr = [_]u8{0} ** 16;

    var engine = try Engine.init(testing.allocator, cfg);
    defer engine.deinit();

    const remote_ip6 = [_]u8{ 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 };
    const conn = try engine.connect6(remote_ip6, 443);
    _ = engine.pollEvent();

    const sent = try engine.send(conn, "v6");
    try testing.expectEqual(@as(usize, 2), sent);

    const meta = engine.peekTx() orelse return error.TestUnexpectedResult;
    try testing.expectEqual(EventL3Proto.ipv6, meta.l3_proto);
    try testing.expect(meta.l4_proto != null);
    try testing.expectEqual(EventL4Proto.tcp, meta.l4_proto.?);
    try testing.expectEqual(@as(u16, 14 + ipv6_mod.IPV6_HDR_SIZE + 20 + 2), meta.frame_len);
    try testing.expectEqual(@as(u16, 2), meta.payload_len);
    try testing.expectEqual(@as(types.Port, 0), meta.src_port);
    try testing.expectEqual(@as(types.Port, 443), meta.dst_port);
    try testing.expectEqual(tcp_mod.TCP_FLAG_SYN, meta.tcp_flags);
}

test "engine recvPacket reads from connection delivery queue" {
    const testing = std.testing;

    var engine = try Engine.init(testing.allocator, config_mod.defaultConfig());
    defer engine.deinit();

    const conn = try engine.connect(0xC0A80102, 443);
    _ = engine.pollEvent();

    try deliver_mod.enqueueToConn(testing.allocator, engine.conn_rx_queues, conn, "hello");

    const pkt = try engine.recvPacket(conn);
    defer engine.releaseRxPacket(pkt);
    try testing.expectEqual(@as(u16, 5), pkt.data_len);
    try testing.expectEqualSlices(u8, "hello", pkt.buf_addr[pkt.data_off .. pkt.data_off + pkt.data_len]);
}

test "engine close clears connection delivery queue and emits event" {
    const testing = std.testing;

    var engine = try Engine.init(testing.allocator, config_mod.defaultConfig());
    defer engine.deinit();

    const conn = try engine.connect(0xC0A80102, 443);
    _ = engine.pollEvent();

    try deliver_mod.enqueueToConn(testing.allocator, engine.conn_rx_queues, conn, "bye");
    try testing.expect(deliver_mod.queueLenConn(engine.conn_rx_queues, conn) > 0);

    try engine.close(conn);
    try testing.expectEqual(@as(u16, 0), deliver_mod.queueLenConn(engine.conn_rx_queues, conn));

    const ev = engine.pollEvent() orelse return error.TestUnexpectedResult;
    try testing.expectEqual(EventType.closed, ev.typ);
    try testing.expect(ev.conn != null);
}

test "engine listen allocates listener handle" {
    const testing = std.testing;

    var engine = try Engine.init(testing.allocator, config_mod.defaultConfig());
    defer engine.deinit();

    const listener = try engine.listen(8080);
    try testing.expect(listener.isValid());

    const ev = engine.pollEvent() orelse return error.TestUnexpectedResult;
    try testing.expectEqual(EventType.accept_ready, ev.typ);
    try testing.expect(ev.listener != null);
    try testing.expectEqual(EventL3Proto.ipv4, ev.l3_proto.?);
    try testing.expectEqual(EventL4Proto.tcp, ev.l4_proto.?);
}

test "engine connect allocates connection handle" {
    const testing = std.testing;

    var engine = try Engine.init(testing.allocator, config_mod.defaultConfig());
    defer engine.deinit();

    const conn = try engine.connect(0xC0A80102, 443);
    try testing.expect(conn.isValid());

    const ev = engine.pollEvent() orelse return error.TestUnexpectedResult;
    try testing.expectEqual(EventType.connected, ev.typ);
    try testing.expect(ev.conn != null);
    try testing.expectEqual(EventL3Proto.ipv4, ev.l3_proto.?);
    try testing.expectEqual(EventL4Proto.tcp, ev.l4_proto.?);
}

test "engine init and stats" {
    const testing = std.testing;

    var engine = try Engine.init(testing.allocator, config_mod.defaultConfig());
    defer engine.deinit();

    const stats = engine.getStats();
    try testing.expectEqual(@as(u64, 0), stats.rx_frames);
    try testing.expectEqual(@as(u64, 0), stats.tx_frames);
}

test "engine ingestFrame rejects empty frames" {
    const testing = std.testing;

    var engine = try Engine.init(testing.allocator, config_mod.defaultConfig());
    defer engine.deinit();

    try testing.expectError(types.Error.Invalid, ingestOneForTest(&engine, ""));
    try testing.expect(engine.pollEvent() == null);
}

test "engine pollEvents drains queued events" {
    const testing = std.testing;

    var engine = try Engine.init(testing.allocator, config_mod.defaultConfig());
    defer engine.deinit();

    try engine.pushEvent(.{ .typ = .connected });
    try engine.pushEvent(.{ .typ = .recv_ready, .readable_bytes = 32 });

    var out: [4]Event = undefined;
    const n = engine.pollEvents(out[0..]);

    try testing.expectEqual(@as(usize, 2), n);
    try testing.expectEqual(EventType.connected, out[0].typ);
    try testing.expectEqual(EventType.recv_ready, out[1].typ);
    try testing.expect(engine.pollEvent() == null);
}

test "engine peekTx and writeNextTx use caller buffer" {
    const testing = std.testing;

    var engine = try Engine.init(testing.allocator, config_mod.defaultConfig());
    defer engine.deinit();

    // 为目标 IP 添加一条假 ARP 记录以通过查表
    engine.getArpCache().insert(0xC0A80102, [_]u8{ 0x11, 0x22, 0x33, 0x44, 0x55, 0x66 });

    engine.setPendingTx(.{
        .frame_len = 42,
        .payload_len = 0,
        .l3_proto = .ipv4,
        .l4_proto = .udp,
        .src_port = 5353,
        .dst_port = 53,
        .dst_ip = 0xC0A80102,
        .tcp_flags = 0,
    }, null);

    const meta = engine.peekTx() orelse return error.TestUnexpectedResult;
    try testing.expectEqual(@as(u16, 42), meta.frame_len);

    var out: [64]u8 = undefined;
    const written = try engine.writeNextTx(out[0..]);
    try testing.expectEqual(@as(usize, 42), written);
    try testing.expect(engine.peekTx() == null);
    try testing.expectEqual(@as(u64, 1), engine.getStats().tx_frames);

    var frame_buf = engine.borrowedBuffer(out[0..written]);
    const eth_view = try ethernet.parse(&frame_buf);
    try testing.expectEqual(ethernet.ETHER_TYPE_IPV4, eth_view.hdr.ether_type);
    try testing.expectEqualSlices(u8, &[_]u8{ 0x11, 0x22, 0x33, 0x44, 0x55, 0x66 }, eth_view.hdr.dst[0..]);

    var l3_buf = engine.subBuffer(&frame_buf, eth_view.payload_offset, eth_view.payload_len);
    const ip4 = try ipv4_mod.parse(&l3_buf);
    try testing.expectEqual(@as(u8, @intFromEnum(types.Proto.udp)), ip4.hdr.proto);

    var l4_buf = engine.subBuffer(&l3_buf, ip4.payload_offset, ip4.payload_len);
    const udp = try udp_mod.parse(&l4_buf);
    try testing.expectEqual(@as(u16, udp_mod.UDP_HDR_SIZE), udp.hdr.length);
    try testing.expectEqual(@as(types.Port, 5353), udp.hdr.src_port);
    try testing.expectEqual(@as(types.Port, 53), udp.hdr.dst_port);
}

test "engine writeNextTx serializes ipv4 tcp skeleton" {
    const testing = std.testing;

    var engine = try Engine.init(testing.allocator, config_mod.defaultConfig());
    defer engine.deinit();

    // 为目标 IP 添加一条假 ARP 记录以通过查表
    engine.getArpCache().insert(0xC0A80102, [_]u8{ 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff });

    engine.setPendingTx(.{
        .frame_len = 54,
        .payload_len = 0,
        .l3_proto = .ipv4,
        .l4_proto = .tcp,
        .src_port = 12345,
        .dst_port = 80,
        .dst_ip = 0xC0A80102,
        .tcp_flags = tcp_mod.TCP_FLAG_SYN,
    }, null);

    var out: [96]u8 = undefined;
    const written = try engine.writeNextTx(out[0..]);
    try testing.expectEqual(@as(usize, 54), written);

    var frame_buf = engine.borrowedBuffer(out[0..written]);
    const eth_view = try ethernet.parse(&frame_buf);
    try testing.expectEqual(ethernet.ETHER_TYPE_IPV4, eth_view.hdr.ether_type);

    var l3_buf = engine.subBuffer(&frame_buf, eth_view.payload_offset, eth_view.payload_len);
    const ip4 = try ipv4_mod.parse(&l3_buf);
    try testing.expectEqual(@as(u8, @intFromEnum(types.Proto.tcp)), ip4.hdr.proto);

    var l4_buf = engine.subBuffer(&l3_buf, ip4.payload_offset, ip4.payload_len);
    const tcp = try tcp_mod.parse(&l4_buf);
    try testing.expectEqual(@as(u8, tcp_mod.TCP_HDR_MIN_SIZE), tcp.data_offset);
    try testing.expectEqual(tcp_mod.TCP_FLAG_SYN, tcp.flags);
    try testing.expectEqual(@as(types.Port, 12345), std.mem.bigToNative(u16, tcp.hdr.src_port));
    try testing.expectEqual(@as(types.Port, 80), std.mem.bigToNative(u16, tcp.hdr.dst_port));
}

test "engine writeNextTx serializes ipv6 tcp skeleton" {
    const testing = std.testing;

    var cfg = config_mod.defaultConfig();
    cfg.ipv6_addr = [_]u8{0} ** 16;

    var engine = try Engine.init(testing.allocator, cfg);
    defer engine.deinit();

    engine.setPendingTx(.{
        .frame_len = 74,
        .payload_len = 0,
        .l3_proto = .ipv6,
        .l4_proto = .tcp,
        .src_port = 23456,
        .dst_port = 443,
        .tcp_flags = tcp_mod.TCP_FLAG_ACK,
    }, null);

    var out: [128]u8 = undefined;
    const written = try engine.writeNextTx(out[0..]);
    try testing.expectEqual(@as(usize, 74), written);

    var frame_buf = engine.borrowedBuffer(out[0..written]);
    const eth_view = try ethernet.parse(&frame_buf);
    try testing.expectEqual(ethernet.ETHER_TYPE_IPV6, eth_view.hdr.ether_type);

    var l3_buf = engine.subBuffer(&frame_buf, eth_view.payload_offset, eth_view.payload_len);
    const ip6 = try ipv6_mod.parse(&l3_buf);
    try testing.expectEqual(ipv6_mod.IPV6_NEXT_TCP, ip6.hdr.next_header);

    var l4_buf = engine.subBuffer(&l3_buf, ip6.payload_offset, ip6.payload_len);
    const tcp = try tcp_mod.parse(&l4_buf);
    try testing.expectEqual(tcp_mod.TCP_FLAG_ACK, tcp.flags);
    try testing.expectEqual(@as(types.Port, 23456), std.mem.bigToNative(u16, tcp.hdr.src_port));
    try testing.expectEqual(@as(types.Port, 443), std.mem.bigToNative(u16, tcp.hdr.dst_port));
}

test "engine writeNextTx serializes ipv6 udp skeleton" {
    const testing = std.testing;

    var cfg = config_mod.defaultConfig();
    cfg.ipv6_addr = [_]u8{0} ** 16;

    var engine = try Engine.init(testing.allocator, cfg);
    defer engine.deinit();

    engine.setPendingTx(.{
        .frame_len = 62,
        .payload_len = 0,
        .l3_proto = .ipv6,
        .l4_proto = .udp,
        .src_port = 5353,
        .dst_port = 53,
        .tcp_flags = 0,
    }, null);

    var out: [128]u8 = undefined;
    const written = try engine.writeNextTx(out[0..]);
    try testing.expectEqual(@as(usize, 62), written);

    var frame_buf = engine.borrowedBuffer(out[0..written]);
    const eth_view = try ethernet.parse(&frame_buf);
    try testing.expectEqual(ethernet.ETHER_TYPE_IPV6, eth_view.hdr.ether_type);

    var l3_buf = engine.subBuffer(&frame_buf, eth_view.payload_offset, eth_view.payload_len);
    const ip6 = try ipv6_mod.parse(&l3_buf);
    try testing.expectEqual(ipv6_mod.IPV6_NEXT_UDP, ip6.hdr.next_header);

    var l4_buf = engine.subBuffer(&l3_buf, ip6.payload_offset, ip6.payload_len);
    const udp = try udp_mod.parse(&l4_buf);
    try testing.expectEqual(@as(u16, udp_mod.UDP_HDR_SIZE), udp.hdr.length);
    try testing.expectEqual(@as(types.Port, 5353), udp.hdr.src_port);
    try testing.expectEqual(@as(types.Port, 53), udp.hdr.dst_port);
}

test "engine nextDeadline defaults to null" {
    const testing = std.testing;

    var engine = try Engine.init(testing.allocator, config_mod.defaultConfig());
    defer engine.deinit();

    try testing.expect(engine.nextDeadline() == null);
}

test "engine core boundary has no platform-specific type leakage" {
    const testing = std.testing;
    const forbidden = [_][]const u8{
        "epoll_event",
        "xdp_desc",
        "rte_mbuf",
        "io_uring",
        "sockaddr",
        "netlink",
        "ifreq",
    };
    const core_files = [_][]const u8{
        @embedFile("config.zig"),
        @embedFile("deadline.zig"),
        @embedFile("engine.zig"),
        @embedFile("engine_rx.zig"),
        @embedFile("engine_time.zig"),
        @embedFile("engine_tx.zig"),
        @embedFile("event.zig"),
        @embedFile("handles.zig"),
        @embedFile("resource.zig"),
        @embedFile("traits.zig"),
        @embedFile("types.zig"),
        @embedFile("validation.zig"),
    };
    for (core_files) |content| {
        for (forbidden) |needle| {
            try testing.expect(std.mem.indexOf(u8, content, needle) == null);
        }
    }
}

test "engine enforces udp session hard limit" {
    const testing = std.testing;

    var cfg = config_mod.defaultConfig();
    cfg.tables.max_udp_sessions = 1;

    var engine = try Engine.init(testing.allocator, cfg);
    defer engine.deinit();

    _ = try engine.openUdp(5353);
    try testing.expectError(types.Error.NoMem, engine.openUdp(5354));
}

test "engine enforces tcp connection hard limit" {
    const testing = std.testing;

    var cfg = config_mod.defaultConfig();
    cfg.tables.max_tcp_conn = 1;

    var engine = try Engine.init(testing.allocator, cfg);
    defer engine.deinit();

    _ = try engine.connect(0xC0A80102, 443);
    _ = engine.pollEvent();
    try testing.expectError(types.Error.NoMem, engine.connect(0xC0A80103, 443));
}

test "engine enforces listener hard limit" {
    const testing = std.testing;

    var cfg = config_mod.defaultConfig();
    cfg.tables.max_listeners = 1;

    var engine = try Engine.init(testing.allocator, cfg);
    defer engine.deinit();

    _ = try engine.listen(8080);
    _ = engine.pollEvent();
    try testing.expectError(types.Error.NoMem, engine.listen(8081));
}

test "engine enforces configured event queue capacity" {
    const testing = std.testing;

    var cfg = config_mod.defaultConfig();
    cfg.tables.max_events = 1;

    var engine = try Engine.init(testing.allocator, cfg);
    defer engine.deinit();

    try engine.pushEvent(.{ .typ = .connected });
    try testing.expectError(types.Error.NoMem, engine.pushEvent(.{ .typ = .recv_ready }));
}

test "engine tx ring applies backpressure when configured depth is full" {
    const testing = std.testing;

    var cfg = config_mod.defaultConfig();
    cfg.tables.max_pending_tx = 1;

    var engine = try Engine.init(testing.allocator, cfg);
    defer engine.deinit();

    const conn = try engine.openUdp(5353);
    _ = engine.pollEvent();

    _ = try engine.sendTo(conn, 0xC0A80102, 53, "a");
    _ = engine.pollEvent();
    _ = try engine.sendTo(conn, 0xC0A80102, 53, "b");
    _ = engine.pollEvent();

    try testing.expectEqual(@as(u64, 1), engine.getStats().tx_dropped_queue_full);
}

test "engine abort releases tcp rtx and ooo buffers" {
    const testing = std.testing;

    var engine = try Engine.init(testing.allocator, config_mod.defaultConfig());
    defer engine.deinit();

    const baseline = engine.pool.available();
    const conn = try engine.connect(0xC0A80102, 443);
    _ = engine.pollEvent();
    drainTxForTest(&engine);

    const session = engine.sessions.getByConnHandle(conn) orelse return error.TestUnexpectedResult;
    const rtx_pkt = try engine.pool.alloc(0, 0);
    rtx_pkt.data_len = 32;
    rtx_pkt.next = null;
    session.tcp_ctrl.rtx_list = rtx_pkt;

    const ooo_pkt = try engine.pool.alloc(0, 0);
    ooo_pkt.data_len = 48;
    ooo_pkt.next = null;
    session.tcp_ctrl.ooo_list = ooo_pkt;
    session.tcp_ctrl.ooo_bytes = 48;

    try engine.abort(conn);
    _ = engine.pollEvent();
    drainTxForTest(&engine);

    try testing.expectEqual(baseline, engine.pool.available());
}

test "engine close drains rx ring buffers and pool usage returns" {
    const testing = std.testing;

    var engine = try Engine.init(testing.allocator, config_mod.defaultConfig());
    defer engine.deinit();

    const baseline = engine.pool.available();
    const conn = try engine.openUdp(5353);
    _ = engine.pollEvent();

    const frame = [_]u8{
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55,
        0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb,
        0x08, 0x00, 0x45, 0x00, 0x00, 0x20,
        0x00, 0x00, 0x00, 0x00, 0x40, 0x11,
        0x00, 0x00, 0xc0, 0xa8, 0x01, 0x01,
        0xc0, 0xa8, 0x01, 0x02, 0x12, 0x34,
        0x14, 0xe9, 0x00, 0x0c, 0x00, 0x00,
        'd',  'n',  's',  '!',
    };
    try ingestOneForTest(&engine, frame[0..]);
    _ = engine.pollEvent();

    try engine.close(conn);
    _ = engine.pollEvent();
    drainTxForTest(&engine);

    try testing.expectEqual(baseline, engine.pool.available());
}
