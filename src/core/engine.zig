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
///   `init(allocator, cfg)`, `deinit()`, `ingestFrame(frame)`, `advance(now)`, `pollEvent()`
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
const types = @import("types.zig");
const config_mod = @import("config.zig");
const handles = @import("handles.zig");
const event_mod = @import("event.zig");
const deadline_mod = @import("deadline.zig");
const timer_mod = @import("../timer/timer.zig");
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
/// - Engine 只在 `ingestFrame()` 调用期间读取
/// - 调用返回后，Engine 不得继续持有该切片
pub const PacketView = struct {
    data: []const u8,
};

const MAX_PENDING_EVENTS = 64;

/// 协议核心引擎
/// Protocol core engine
pub const Engine = struct {
    allocator: std.mem.Allocator,
    cfg: Config,
    sessions: SessionTable,
    timer: Timer,
    conn_rx_queues: []deliver_mod.ConnRxQueue,
    stats: Stats = .{},
    pending_events: [MAX_PENDING_EVENTS]Event = undefined,
    pending_event_head: usize = 0,
    pending_event_count: usize = 0,
    pending_tx: ?TxFrameMeta = null,
    pending_tx_data: [1500]u8 = undefined,
    deadline: Deadline = null,
    last_now_ns: u64 = 0,

    /// 初始化协议引擎
    /// Initialize protocol engine
    pub fn init(allocator: std.mem.Allocator, cfg: Config) types.Error!Engine {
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

        return Engine{
            .allocator = allocator,
            .cfg = cfg,
            .sessions = sessions,
            .timer = timer,
            .conn_rx_queues = conn_rx_queues,
            .stats = .{},
            .pending_events = undefined,
            .pending_event_head = 0,
            .pending_event_count = 0,
            .pending_tx = null,
            .pending_tx_data = undefined,
            .deadline = null,
            .last_now_ns = 0,
        };
    }

    /// 释放协议引擎资源
    /// Deinitialize protocol engine
    pub fn deinit(self: *Engine) void {
        deliver_mod.clearAllQueues(self.allocator, self.conn_rx_queues);
        self.allocator.free(self.conn_rx_queues);
        self.timer.deinit();
        self.sessions.deinit();
    }

    // ═══════════════════════════════════════════════════════════════════════════
    // MARK: - RX 路径（接收 / 帧解析 / 会话分发）
    // 实现逻辑在 engine_rx.zig；本节仅为薄包装 + 事件推送
    // ═══════════════════════════════════════════════════════════════════════════

    /// 输入一帧数据（借用语义）
    /// Ingest one frame (borrowed semantics)
    ///
    /// 所有权说明：
    /// - `frame` 为 borrowed input
    /// - Engine 不跨调用持有 RX frame 内存
    pub fn ingestFrame(self: *Engine, frame: PacketView) types.Error!void {
        if (frame.data.len == 0) {
            self.stats.rx_dropped_invalid_frame += 1;
            return types.Error.Invalid;
        }

        self.stats.rx_frames += 1;

        var l2_buf = rx_impl.borrowedBuffer(frame.data);
        const eth_view = try ethernet.parse(&l2_buf);
        var l3_buf = rx_impl.subBuffer(&l2_buf, eth_view.payload_offset, eth_view.payload_len);

        switch (eth_view.hdr.ether_type) {
            ethernet.ETHER_TYPE_IPV4 => {
                const ip4 = try ipv4_mod.parse(&l3_buf);
                var l4_buf = rx_impl.subBuffer(&l3_buf, ip4.payload_offset, ip4.payload_len);
                switch (ip4.hdr.proto) {
                    @intFromEnum(types.Proto.udp) => return self.handleUdpRx(.ipv4, &l4_buf),
                    @intFromEnum(types.Proto.tcp) => return self.handleTcpRx(.ipv4, &l4_buf),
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
                const ip6 = try ipv6_mod.parse(&l3_buf);
                var l4_buf = rx_impl.subBuffer(&l3_buf, ip6.payload_offset, ip6.payload_len);
                switch (ip6.hdr.next_header) {
                    ipv6_mod.IPV6_NEXT_UDP => return self.handleUdpRx(.ipv6, &l4_buf),
                    ipv6_mod.IPV6_NEXT_TCP => return self.handleTcpRx(.ipv6, &l4_buf),
                    ipv6_mod.IPV6_NEXT_ICMPV6 => return self.handleIcmpv6Rx(&l4_buf),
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
        return self.sessions.createUdpHandle(local_port);
    }

    /// 创建IPv6 UDP连接句柄
    /// Create an IPv6 UDP connection handle
    pub fn openUdp6(self: *Engine, local_port: types.Port) types.Error!ConnHandle {
        return self.sessions.createUdpHandleV6(local_port);
    }

    /// 创建监听器
    /// Create a listener
    pub fn listen(self: *Engine, local_port: types.Port) types.Error!ListenerHandle {
        const listener = try self.sessions.createTcpListenerHandle(local_port);
        return listener;
    }

    /// 创建IPv6监听器
    /// Create an IPv6 listener
    pub fn listen6(self: *Engine, local_port: types.Port) types.Error!ListenerHandle {
        const listener = try self.sessions.createTcpListenerHandleV6(local_port);
        return listener;
    }

    /// 接受连接
    /// Accept a pending connection
    pub fn accept(self: *Engine, listener: ListenerHandle) types.Error!ConnHandle {
        const session = self.sessions.getByListenerHandle(listener) orelse return types.Error.NotFound;
        const conn = switch (session.addr_family) {
            .ipv4 => try self.sessions.createAcceptedTcpHandle(session.key.local_port),
            .ipv6 => try self.sessions.createAcceptedTcpHandleV6(session.key.local_port),
        };
        return conn;
    }

    /// 发起连接
    /// Create an outgoing connection
    pub fn connect(self: *Engine, remote_ip: types.Ipv4Addr, remote_port: types.Port) types.Error!ConnHandle {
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
        });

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
        });

        try self.pushEvent(.{
            .typ = .connected,
            .conn = conn,
            .l3_proto = self.sessionL3Proto(session),
            .l4_proto = self.sessionL4Proto(session),
        });
        return conn;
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
        const tcp_flags: u8 = if (l4_proto == .tcp)
            (if (session.state == .connecting) tcp_mod.TCP_FLAG_SYN else tcp_mod.TCP_FLAG_ACK)
        else
            0;
        const frame_len: u16 = ethernet.ETH_HDR_SIZE + ip_header_len + l4_header_len + payload_len;

        if (payload_len > self.pending_tx_data.len) return types.Error.NoMem;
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
            .tcp_flags = tcp_flags,
        });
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

        if (payload_len > self.pending_tx_data.len) return types.Error.NoMem;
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
        });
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

        if (payload_len > self.pending_tx_data.len) return types.Error.NoMem;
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
        });
        try self.pushEvent(.{
            .typ = .send_ready,
            .conn = conn,
            .l3_proto = .ipv6,
            .l4_proto = .udp,
            .writable_bytes = payload_len,
        });

        return data.len;
    }

    /// 接收应用数据
    /// Receive application data
    pub fn recv(self: *Engine, conn: ConnHandle, out: []u8) types.Error!usize {
        _ = self.sessions.getByConnHandle(conn) orelse return types.Error.NotFound;

        const peeked = deliver_mod.peekFromConn(self.conn_rx_queues, conn) orelse return types.Error.WouldBlock;
        if (peeked.data.len > out.len) return types.Error.NoMem;

        const entry = deliver_mod.recvFromConn(self.conn_rx_queues, conn) orelse return types.Error.WouldBlock;
        defer self.allocator.free(entry.data);

        @memcpy(out[0..entry.data.len], entry.data);
        return entry.data.len;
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
        });

        self.sessions.close(session.socket_id);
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
        });

        self.sessions.close(session.socket_id);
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

    /// 查看待发送帧元数据
    /// Peek pending TX frame metadata
    pub fn peekTx(self: *const Engine) ?TxFrameMeta {
        return self.pending_tx;
    }

    /// 将下一个待发送帧写入调用方提供的缓冲区
    /// Serialize the next pending TX frame into caller-owned buffer
    ///
    /// 所有权说明：
    /// - `out` 由调用方拥有
    /// - 当前最小实现会写入协议头骨架与零值 payload
    /// - 后续实现应用真实协议状态替换这些占位字段
    pub fn writeNextTx(self: *Engine, out: []u8) types.Error!usize {
        const meta = self.pending_tx orelse return types.Error.NotFound;
        const written = try tx_impl.serializeTx(out, meta, self.pending_tx_data[0..meta.payload_len], self.cfg);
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

    fn handleUdpRx(self: *Engine, l3_proto: EventL3Proto, buf: *buffer_mod.Buffer) types.Error!void {
        const rx_ctx = rx_impl.RxCtx{ .sessions = &self.sessions, .tx_meta = &self.pending_tx };
        const result = try rx_impl.handleUdp(rx_ctx, l3_proto, buf);
        if (result.matched_conn) |conn| {
            const payload = buffer_mod.sliceConst(buf)[udp_mod.UDP_HDR_SIZE .. udp_mod.UDP_HDR_SIZE + result.payload_len];
            try deliver_mod.enqueueToConn(self.allocator, self.conn_rx_queues, conn, payload);
        }
        try self.pushEvent(.{
            .typ = .recv_ready,
            .conn = result.matched_conn,
            .l3_proto = l3_proto,
            .l4_proto = .udp,
            .readable_bytes = result.payload_len,
        });
    }

    fn handleTcpRx(self: *Engine, l3_proto: EventL3Proto, buf: *buffer_mod.Buffer) types.Error!void {
        const rx_ctx = rx_impl.RxCtx{ .sessions = &self.sessions, .tx_meta = &self.pending_tx };
        const result = try rx_impl.handleTcp(rx_ctx, l3_proto, buf);
        if (result.matched_conn != null and result.payload_len > 0) {
            const tcp = try tcp_mod.parse(buf);
            const payload = buffer_mod.sliceConst(buf)[tcp.payload_offset .. tcp.payload_offset + tcp.payload_len];
            try deliver_mod.enqueueToConn(self.allocator, self.conn_rx_queues, result.matched_conn.?, payload);
        }
        try self.pushEvent(.{
            .typ = result.event_type,
            .conn = result.matched_conn,
            .listener = result.matched_listener,
            .l3_proto = l3_proto,
            .l4_proto = .tcp,
            .readable_bytes = result.payload_len,
        });
    }

    fn handleIcmpv6Rx(self: *Engine, buf: *buffer_mod.Buffer) types.Error!void {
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
        if (self.pending_event_count >= MAX_PENDING_EVENTS) return types.Error.NoMem;
        const tail = (self.pending_event_head + self.pending_event_count) % MAX_PENDING_EVENTS;
        self.pending_events[tail] = ev;
        self.pending_event_count += 1;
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

    fn setPendingTx(self: *Engine, meta: TxFrameMeta) void {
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

    try engine.ingestFrame(.{ .data = &frame });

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

    try engine.ingestFrame(.{ .data = &frame });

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

    try engine.ingestFrame(.{ .data = &frame });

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

    try engine.ingestFrame(.{ .data = &frame });

    const ev = engine.pollEvent() orelse return error.TestUnexpectedResult;
    try testing.expectEqual(EventType.recv_ready, ev.typ);
    try testing.expect(ev.conn != null);
    try testing.expectEqual(conn.slot, ev.conn.?.slot);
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

    try engine.ingestFrame(.{ .data = &frame });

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

    try engine.ingestFrame(.{ .data = &frame });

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

    try engine.ingestFrame(.{ .data = &frame });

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

    try engine.ingestFrame(.{ .data = &frame });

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

    try engine.ingestFrame(.{ .data = &frame });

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

    try engine.ingestFrame(.{ .data = &frame });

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

    try engine.ingestFrame(.{ .data = &frame });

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

    try engine.ingestFrame(.{ .data = &frame });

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

test "engine openUdp allocates udp connection handle" {
    const testing = std.testing;

    var engine = try Engine.init(testing.allocator, config_mod.defaultConfig());
    defer engine.deinit();

    const conn = try engine.openUdp(5353);
    try testing.expect(conn.isValid());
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

test "engine recv reads from connection delivery queue" {
    const testing = std.testing;

    var engine = try Engine.init(testing.allocator, config_mod.defaultConfig());
    defer engine.deinit();

    const conn = try engine.connect(0xC0A80102, 443);
    _ = engine.pollEvent();

    try deliver_mod.enqueueToConn(testing.allocator, engine.conn_rx_queues, conn, "hello");

    var out: [16]u8 = undefined;
    const n = try engine.recv(conn, out[0..]);

    try testing.expectEqual(@as(usize, 5), n);
    try testing.expectEqualSlices(u8, "hello", out[0..5]);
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

    try testing.expectError(types.Error.Invalid, engine.ingestFrame(.{ .data = "" }));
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

    engine.setPendingTx(.{
        .frame_len = 42,
        .payload_len = 0,
        .l3_proto = .ipv4,
        .l4_proto = .udp,
        .src_port = 5353,
        .dst_port = 53,
        .tcp_flags = 0,
    });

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

    engine.setPendingTx(.{
        .frame_len = 54,
        .payload_len = 0,
        .l3_proto = .ipv4,
        .l4_proto = .tcp,
        .src_port = 12345,
        .dst_port = 80,
        .tcp_flags = tcp_mod.TCP_FLAG_SYN,
    });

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
    });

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
    });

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
