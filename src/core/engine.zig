/// 协议核心引擎边界
/// Protocol core engine boundary
///
/// 说明：
/// - 这是当前仓库收边界后的目标 public API 入口
/// - 当前仅提供最小可编译骨架，不实现完整协议逻辑
/// - 后续协议模块应逐步围绕该边界收敛

const std = @import("std");
const types = @import("types.zig");
const config_mod = @import("config.zig");
const handles = @import("handles.zig");
const event_mod = @import("event.zig");
const deadline_mod = @import("deadline.zig");
const timer_mod = @import("../timer/timer.zig");
const session_table_mod = @import("../session/table.zig");
const deliver_mod = @import("../session/deliver.zig");
const buffer_mod = @import("../mem/buffer.zig");
const ethernet = @import("../l2/ethernet.zig");
const ipv4_mod = @import("../l3/ipv4.zig");
const ipv6_mod = @import("../l3/ipv6.zig");
const udp_mod = @import("../udp/udp.zig");
const tcp_mod = @import("../tcp/tcp.zig");
const icmpv6_mod = @import("../l3/icmpv6.zig");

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
    stats: Stats = .{},
    pending_events: [MAX_PENDING_EVENTS]Event = undefined,
    pending_event_count: usize = 0,
    pending_tx: ?TxFrameMeta = null,
    deadline: Deadline = null,

    /// 初始化协议引擎
    /// Initialize protocol engine
    pub fn init(allocator: std.mem.Allocator, cfg: Config) types.Error!Engine {
        try config_mod.validate(&cfg);
        return Engine{
            .allocator = allocator,
            .cfg = cfg,
            .sessions = try SessionTable.init(allocator),
            .timer = try Timer.init(allocator),
            .stats = .{},
            .pending_events = undefined,
            .pending_event_count = 0,
            .pending_tx = null,
            .deadline = null,
        };
    }

    /// 释放协议引擎资源
    /// Deinitialize protocol engine
    pub fn deinit(self: *Engine) void {
        self.timer.deinit();
        self.sessions.deinit();
    }

    /// 输入一帧数据（借用语义）
    /// Ingest one frame (borrowed semantics)
    ///
    /// 所有权说明：
    /// - `frame` 为 borrowed input
    /// - Engine 不跨调用持有 RX frame 内存
    pub fn ingestFrame(self: *Engine, frame: PacketView) types.Error!void {
        if (frame.data.len == 0) return types.Error.Invalid;

        self.stats.rx_frames += 1;

        var l2_buf = self.borrowedBuffer(frame.data);
        const eth_view = try ethernet.parse(&l2_buf);
        var l3_buf = self.subBuffer(&l2_buf, eth_view.payload_offset, eth_view.payload_len);

        switch (eth_view.hdr.ether_type) {
            ethernet.ETHER_TYPE_IPV4 => {
                const ip4 = try ipv4_mod.parse(&l3_buf);
                var l4_buf = self.subBuffer(&l3_buf, ip4.payload_offset, ip4.payload_len);
                switch (ip4.hdr.proto) {
                    @intFromEnum(types.Proto.udp) => return self.handleUdpPlaceholder(.ipv4, &l4_buf),
                    @intFromEnum(types.Proto.tcp) => return self.handleTcpPlaceholder(.ipv4, &l4_buf),
                    else => {
                        try self.pushEvent(.{
                            .typ = .err,
                            .l3_proto = .ipv4,
                            .err = types.Error.NotSupported,
                        });
                        return types.Error.NotSupported;
                    },
                }
            },
            ethernet.ETHER_TYPE_IPV6 => {
                const ip6 = try ipv6_mod.parse(&l3_buf);
                var l4_buf = self.subBuffer(&l3_buf, ip6.payload_offset, ip6.payload_len);
                switch (ip6.hdr.next_header) {
                    ipv6_mod.IPV6_NEXT_UDP => return self.handleUdpPlaceholder(.ipv6, &l4_buf),
                    ipv6_mod.IPV6_NEXT_TCP => return self.handleTcpPlaceholder(.ipv6, &l4_buf),
                    ipv6_mod.IPV6_NEXT_ICMPV6 => return self.handleIcmpv6Placeholder(&l4_buf),
                    else => {
                        try self.pushEvent(.{
                            .typ = .err,
                            .l3_proto = .ipv6,
                            .err = types.Error.NotSupported,
                        });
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
                return types.Error.NotSupported;
            },
        }
    }

    /// 推进协议时间
    /// Advance protocol time
    pub fn advance(self: *Engine, now_ns: u64) types.Error!void {
        var evs: [16]timer_mod.Event = undefined;
        const count = self.timer.poll(now_ns, evs[0..]);

        var i: usize = 0;
        while (i < count) : (i += 1) {
            switch (evs[i]) {
                .custom => |v| {
                    try self.pushEvent(.{
                        .typ = .send_ready,
                        .writable_bytes = @intCast(v),
                    });
                },
                else => {
                    try self.pushEvent(.{
                        .typ = .err,
                        .err = types.Error.NotSupported,
                    });
                },
            }
        }

        self.deadline = self.timer.nextDeadline();
    }

    /// 获取下一次需要推进的 deadline
    /// Get the next deadline requiring advancement
    pub fn nextDeadline(self: *const Engine) Deadline {
        return self.deadline;
    }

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
        try self.pushEvent(.{
            .typ = .accept_ready,
            .listener = listener,
            .l3_proto = .ipv4,
            .l4_proto = .tcp,
        });
        return listener;
    }

    /// 创建IPv6监听器
    /// Create an IPv6 listener
    pub fn listen6(self: *Engine, local_port: types.Port) types.Error!ListenerHandle {
        const listener = try self.sessions.createTcpListenerHandleV6(local_port);
        try self.pushEvent(.{
            .typ = .accept_ready,
            .listener = listener,
            .l3_proto = .ipv6,
            .l4_proto = .tcp,
        });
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
        try self.pushEvent(.{
            .typ = .connected,
            .conn = conn,
            .listener = listener,
            .l3_proto = self.sessionL3Proto(session),
            .l4_proto = self.sessionL4Proto(session),
        });
        return conn;
    }

    /// 发起连接
    /// Create an outgoing connection
    pub fn connect(self: *Engine, remote_ip: types.Ipv4Addr, remote_port: types.Port) types.Error!ConnHandle {
        const conn = try self.sessions.connectTcpHandle(remote_ip, remote_port);
        const session = self.sessions.getByConnHandle(conn) orelse return types.Error.NotFound;
        try self.pushEvent(.{
            .typ = .connected,
            .conn = conn,
            .l3_proto = self.sessionL3Proto(session),
            .l4_proto = self.sessionL4Proto(session),
        });
        return conn;
    }

    /// 发起IPv6连接
    /// Create an outgoing IPv6 connection
    pub fn connect6(self: *Engine, remote_port: types.Port) types.Error!ConnHandle {
        const conn = try self.sessions.connectTcpHandleV6(remote_port);
        const session = self.sessions.getByConnHandle(conn) orelse return types.Error.NotFound;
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

        self.setPendingTx(.{
            .frame_len = frame_len,
            .payload_len = payload_len,
            .l3_proto = l3_proto,
            .l4_proto = l4_proto,
            .src_port = session.key.local_port,
            .dst_port = session.key.remote_port,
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

    /// 接收应用数据
    /// Receive application data
    pub fn recv(self: *Engine, conn: ConnHandle, out: []u8) types.Error!usize {
        _ = self.sessions.getByConnHandle(conn) orelse return types.Error.NotFound;

        const entry = deliver_mod.recvFromConn(conn) orelse return types.Error.WouldBlock;
        const data = buffer_mod.slice(entry.buf);
        const payload_start = entry.payload_off;
        const payload_end = payload_start + entry.payload_len;

        if (entry.payload_len > out.len) return types.Error.NoMem;

        @memcpy(out[0..entry.payload_len], data[payload_start..payload_end]);
        return entry.payload_len;
    }

    /// 关闭连接
    /// Close a connection
    pub fn close(self: *Engine, conn: ConnHandle) types.Error!void {
        const session = self.sessions.getByConnHandle(conn) orelse return types.Error.NotFound;
        const l3_proto = self.sessionL3Proto(session);
        const l4_proto = self.sessionL4Proto(session);
        self.sessions.close(session.socket_id);
        deliver_mod.clearConnQueue(conn);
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
        self.sessions.close(session.socket_id);
        deliver_mod.clearConnQueue(conn);
        self.pending_tx = null;
        try self.pushEvent(.{
            .typ = .reset,
            .conn = conn,
            .l3_proto = l3_proto,
            .l4_proto = l4_proto,
        });
    }

    /// 轮询一个事件
    /// Poll one event
    pub fn pollEvent(self: *Engine) ?Event {
        if (self.pending_event_count == 0) return null;

        const ev = self.pending_events[0];
        if (self.pending_event_count > 1) {
            std.mem.copyForwards(Event, self.pending_events[0 .. self.pending_event_count - 1], self.pending_events[1..self.pending_event_count]);
        }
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
        if (out.len < meta.frame_len) return types.Error.NoMem;

        var buf = buffer_mod.Buffer{
            .data = out.ptr,
            .head = @intCast(out.len),
            .len = 0,
            .capacity = @intCast(out.len),
            .owner_core = 0,
            .refcnt = 1,
            .flags = .{},
        };
        buffer_mod.clear(&buf);

        if (meta.payload_len > 0) {
            const start = out.len - meta.payload_len;
            @memset(out[start..], 0);
            buf.head = @intCast(start);
            buf.len = meta.payload_len;
        }

        const l4_len: u16 = switch (meta.l4_proto orelse return types.Error.NotSupported) {
            .udp => blk: {
                try udp_mod.write(&buf, .{
                    .src_port = meta.src_port,
                    .dst_port = meta.dst_port,
                    .length = udp_mod.UDP_HDR_SIZE + meta.payload_len,
                    .checksum = 0,
                });
                break :blk udp_mod.UDP_HDR_SIZE;
            },
            .tcp => blk: {
                try tcp_mod.write(&buf, .{
                    .src_port = meta.src_port,
                    .dst_port = meta.dst_port,
                    .seq_num = 0,
                    .ack_num = 0,
                    .data_offset_flags = tcp_mod.buildOffsetFlags(5, meta.tcp_flags),
                    .window = 65535,
                    .checksum = 0,
                    .urgent_ptr = 0,
                });
                break :blk tcp_mod.TCP_HDR_MIN_SIZE;
            },
            .icmpv6 => return types.Error.NotSupported,
        };

        const ether_type: u16 = switch (meta.l3_proto) {
            .ipv4 => blk: {
                try ipv4_mod.write(&buf, ipv4_mod.buildHeader(self.cfg.iface.ip, 0, switch (meta.l4_proto.?) {
                    .udp => @intFromEnum(types.Proto.udp),
                    .tcp => @intFromEnum(types.Proto.tcp),
                    .icmpv6 => return types.Error.NotSupported,
                }, l4_len + meta.payload_len));
                break :blk ethernet.ETHER_TYPE_IPV4;
            },
            .ipv6 => blk: {
                try ipv6_mod.write(&buf, ipv6_mod.buildHeader(self.cfg.ipv6_addr orelse [_]u8{0} ** 16, [_]u8{0} ** 16, switch (meta.l4_proto.?) {
                    .udp => ipv6_mod.IPV6_NEXT_UDP,
                    .tcp => ipv6_mod.IPV6_NEXT_TCP,
                    .icmpv6 => ipv6_mod.IPV6_NEXT_ICMPV6,
                }, l4_len + meta.payload_len));
                break :blk ethernet.ETHER_TYPE_IPV6;
            },
            .arp => return types.Error.NotSupported,
        };

        try ethernet.buildFrame(&buf, [_]u8{0} ** 6, self.cfg.iface.mac, ether_type);

        self.pending_tx = null;
        self.stats.tx_frames += 1;
        return buf.len;
    }

    /// 获取统计信息
    /// Get engine statistics
    pub fn getStats(self: *const Engine) Stats {
        return self.stats;
    }

    fn handleUdpPlaceholder(self: *Engine, l3_proto: EventL3Proto, buf: *buffer_mod.Buffer) types.Error!void {
        const udp = try udp_mod.parse(buf);
        const family: @import("../session/types.zig").AddressFamily = switch (l3_proto) {
            .ipv4, .arp => .ipv4,
            .ipv6 => .ipv6,
        };
        const matched = self.sessions.findUdpByLocalPortFamily(udp.hdr.dst_port, family);
        try self.pushEvent(.{
            .typ = .recv_ready,
            .conn = if (matched) |session| session.connHandle() else null,
            .l3_proto = l3_proto,
            .l4_proto = .udp,
            .readable_bytes = udp.payload_len,
        });
    }

    fn handleTcpPlaceholder(self: *Engine, l3_proto: EventL3Proto, buf: *buffer_mod.Buffer) types.Error!void {
        const tcp = try tcp_mod.parse(buf);
        const family: @import("../session/types.zig").AddressFamily = switch (l3_proto) {
            .ipv4, .arp => .ipv4,
            .ipv6 => .ipv6,
        };
        if ((tcp.flags & tcp_mod.TCP_FLAG_RST) != 0) {
            const matched = self.sessions.findTcpConnByLocalPortFamily(tcp.hdr.dst_port, family);
            try self.pushEvent(.{
                .typ = .reset,
                .conn = if (matched) |session| session.connHandle() else null,
                .l3_proto = l3_proto,
                .l4_proto = .tcp,
                .readable_bytes = tcp.payload_len,
            });
            return;
        }

        if ((tcp.flags & tcp_mod.TCP_FLAG_FIN) != 0) {
            const matched = self.sessions.findTcpConnByLocalPortFamily(tcp.hdr.dst_port, family);
            try self.pushEvent(.{
                .typ = .closed,
                .conn = if (matched) |session| session.connHandle() else null,
                .l3_proto = l3_proto,
                .l4_proto = .tcp,
                .readable_bytes = tcp.payload_len,
            });
            return;
        }

        const matched = self.sessions.findTcpConnByLocalPort(tcp.hdr.dst_port);

        if ((tcp.flags & tcp_mod.TCP_FLAG_SYN) != 0 and (tcp.flags & tcp_mod.TCP_FLAG_ACK) != 0) {
            try self.pushEvent(.{
                .typ = .connected,
                .conn = if (matched) |session| session.connHandle() else null,
                .l3_proto = l3_proto,
                .l4_proto = .tcp,
                .readable_bytes = tcp.payload_len,
            });
            return;
        }

        if ((tcp.flags & tcp_mod.TCP_FLAG_SYN) != 0) {
            if (self.sessions.findTcpListenerByLocalPortFamily(tcp.hdr.dst_port, family)) |listener_session| {
                try self.pushEvent(.{
                    .typ = .accept_ready,
                    .listener = listener_session.listenerHandle(),
                    .l3_proto = l3_proto,
                    .l4_proto = .tcp,
                    .readable_bytes = tcp.payload_len,
                });
                return;
            }
        }

        const event_type: EventType = if (tcp.payload_len > 0)
            .recv_ready
        else if ((tcp.flags & tcp_mod.TCP_FLAG_ACK) != 0)
            .connected
        else
            .recv_ready;
        try self.pushEvent(.{
            .typ = event_type,
            .conn = if (matched) |session| session.connHandle() else null,
            .l3_proto = l3_proto,
            .l4_proto = .tcp,
            .readable_bytes = tcp.payload_len,
        });
    }

    fn handleIcmpv6Placeholder(self: *Engine, buf: *buffer_mod.Buffer) types.Error!void {
        _ = try icmpv6_mod.parse(buf);
        try self.pushEvent(.{
            .typ = .recv_ready,
            .l3_proto = .ipv6,
            .l4_proto = .icmpv6,
            .readable_bytes = buf.len,
        });
    }

    fn pushEvent(self: *Engine, ev: Event) types.Error!void {
        if (self.pending_event_count >= MAX_PENDING_EVENTS) return types.Error.NoMem;
        self.pending_events[self.pending_event_count] = ev;
        self.pending_event_count += 1;
    }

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

    fn scheduleCustomDeadline(self: *Engine, deadline_ns: u64, value: u64) types.Error!void {
        _ = try self.timer.schedule(deadline_ns, .{ .custom = value });
        self.deadline = self.timer.nextDeadline();
    }

    fn borrowedBuffer(self: *Engine, data: []const u8) buffer_mod.Buffer {
        _ = self;
        return .{
            .data = @constCast(data.ptr),
            .head = 0,
            .len = @intCast(data.len),
            .capacity = @intCast(data.len),
            .owner_core = 0,
            .refcnt = 1,
            .flags = .{},
        };
    }

    fn subBuffer(self: *Engine, buf: *const buffer_mod.Buffer, offset: u16, len: u16) buffer_mod.Buffer {
        _ = self;
        return .{
            .data = buf.data,
            .head = buf.head + offset,
            .len = len,
            .capacity = buf.capacity,
            .owner_core = buf.owner_core,
            .refcnt = buf.refcnt,
            .flags = buf.flags,
        };
    }
};

test "engine ingestFrame accepts minimal IPv4 TCP ethernet frame" {
    const testing = std.testing;

    var engine = try Engine.init(testing.allocator, config_mod.defaultConfig());
    defer engine.deinit();

    const frame = [_]u8{
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55,
        0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb,
        0x08, 0x00,
        0x45, 0x00, 0x00, 0x28,
        0x00, 0x00, 0x00, 0x00,
        0x40, 0x06, 0x00, 0x00,
        0xc0, 0xa8, 0x01, 0x01,
        0xc0, 0xa8, 0x01, 0x02,
        0x00, 0x50, 0x30, 0x39,
        0x00, 0x00, 0x00, 0x01,
        0x00, 0x00, 0x00, 0x00,
        0x50, 0x10, 0xff, 0xff,
        0x00, 0x00, 0x00, 0x00,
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
        0x08, 0x00,
        0x45, 0x00, 0x00, 0x20,
        0x00, 0x00, 0x00, 0x00,
        0x40, 0x11, 0x00, 0x00,
        0xc0, 0xa8, 0x01, 0x01,
        0xc0, 0xa8, 0x01, 0x02,
        0x12, 0x34, 0x14, 0xe9,
        0x00, 0x0c, 0x00, 0x00,
        'd', 'n', 's', '!',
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
        0x08, 0x00,
        0x45, 0x00, 0x00, 0x28,
        0x00, 0x00, 0x00, 0x00,
        0x40, 0x06, 0x00, 0x00,
        0xc0, 0xa8, 0x01, 0x01,
        0xc0, 0xa8, 0x01, 0x02,
        0x12, 0x34, 0x1f, 0x90,
        0x00, 0x00, 0x00, 0x01,
        0x00, 0x00, 0x00, 0x00,
        0x50, 0x02, 0xff, 0xff,
        0x00, 0x00, 0x00, 0x00,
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
        0x08, 0x00,
        0x45, 0x00, 0x00, 0x28,
        0x00, 0x00, 0x00, 0x00,
        0x40, 0x06, 0x00, 0x00,
        0xc0, 0xa8, 0x01, 0x01,
        0xc0, 0xa8, 0x01, 0x02,
        0x12, 0x34, 0x1f, 0x90,
        0x00, 0x00, 0x00, 0x01,
        0x00, 0x00, 0x00, 0x02,
        0x50, 0x12, 0xff, 0xff,
        0x00, 0x00, 0x00, 0x00,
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
        0x08, 0x00,
        0x45, 0x00, 0x00, 0x2d,
        0x00, 0x00, 0x00, 0x00,
        0x40, 0x06, 0x00, 0x00,
        0xc0, 0xa8, 0x01, 0x01,
        0xc0, 0xa8, 0x01, 0x02,
        0x12, 0x34, 0x1f, 0x90,
        0x00, 0x00, 0x00, 0x01,
        0x00, 0x00, 0x00, 0x02,
        0x50, 0x10, 0xff, 0xff,
        0x00, 0x00, 0x00, 0x00,
        'h', 'e', 'l', 'l', 'o',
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
        0x08, 0x00,
        0x45, 0x00, 0x00, 0x28,
        0x00, 0x00, 0x00, 0x00,
        0x40, 0x06, 0x00, 0x00,
        0xc0, 0xa8, 0x01, 0x01,
        0xc0, 0xa8, 0x01, 0x02,
        0x12, 0x34, 0x1f, 0x90,
        0x00, 0x00, 0x00, 0x01,
        0x00, 0x00, 0x00, 0x02,
        0x50, 0x10, 0xff, 0xff,
        0x00, 0x00, 0x00, 0x00,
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
        0x08, 0x00,
        0x45, 0x00, 0x00, 0x28,
        0x00, 0x00, 0x00, 0x00,
        0x40, 0x06, 0x00, 0x00,
        0xc0, 0xa8, 0x01, 0x01,
        0xc0, 0xa8, 0x01, 0x02,
        0x12, 0x34, 0x1f, 0x90,
        0x00, 0x00, 0x00, 0x01,
        0x00, 0x00, 0x00, 0x02,
        0x50, 0x01, 0xff, 0xff,
        0x00, 0x00, 0x00, 0x00,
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
        0x08, 0x00,
        0x45, 0x00, 0x00, 0x28,
        0x00, 0x00, 0x00, 0x00,
        0x40, 0x06, 0x00, 0x00,
        0xc0, 0xa8, 0x01, 0x01,
        0xc0, 0xa8, 0x01, 0x02,
        0x12, 0x34, 0x1f, 0x90,
        0x00, 0x00, 0x00, 0x01,
        0x00, 0x00, 0x00, 0x02,
        0x50, 0x04, 0xff, 0xff,
        0x00, 0x00, 0x00, 0x00,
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
        0x08, 0x06,
        0x00, 0x01, 0x08, 0x00,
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

    const conn = try engine.connect6(443);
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

    var data: [64]u8 = undefined;
    var buf = buffer_mod.Buffer{
        .data = &data,
        .head = 64,
        .len = 0,
        .capacity = 64,
        .owner_core = 0,
        .refcnt = 1,
        .flags = .{},
    };

    try buffer_mod.copyFrom(&buf, "hello");
    deliver_mod.tcpHandle(conn, &buf, 0, 5);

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

    var data: [64]u8 = undefined;
    var buf = buffer_mod.Buffer{
        .data = &data,
        .head = 64,
        .len = 0,
        .capacity = 64,
        .owner_core = 0,
        .refcnt = 1,
        .flags = .{},
    };

    try buffer_mod.copyFrom(&buf, "bye");
    deliver_mod.tcpHandle(conn, &buf, 0, 3);
    try testing.expect(deliver_mod.queueLenConn(conn) > 0);

    try engine.close(conn);
    try testing.expectEqual(@as(u16, 0), deliver_mod.queueLenConn(conn));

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
