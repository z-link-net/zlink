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
const session_table_mod = @import("../session/table.zig");
const deliver_mod = @import("../session/deliver.zig");
const buffer_mod = @import("../mem/buffer.zig");
const ethernet = @import("../l2/ethernet.zig");
const ipv4_mod = @import("../l3/ipv4.zig");
const ipv6_mod = @import("../l3/ipv6.zig");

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
                switch (ip4.hdr.proto) {
                    @intFromEnum(types.Proto.udp) => {
                        try self.pushEvent(.{
                            .typ = .recv_ready,
                            .l3_proto = .ipv4,
                            .l4_proto = .udp,
                            .readable_bytes = ip4.payload_len,
                        });
                        return;
                    },
                    @intFromEnum(types.Proto.tcp) => {
                        try self.pushEvent(.{
                            .typ = .recv_ready,
                            .l3_proto = .ipv4,
                            .l4_proto = .tcp,
                            .readable_bytes = ip4.payload_len,
                        });
                        return;
                    },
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
                switch (ip6.hdr.next_header) {
                    ipv6_mod.IPV6_NEXT_UDP => {
                        try self.pushEvent(.{
                            .typ = .recv_ready,
                            .l3_proto = .ipv6,
                            .l4_proto = .udp,
                            .readable_bytes = ip6.payload_len,
                        });
                        return;
                    },
                    ipv6_mod.IPV6_NEXT_TCP => {
                        try self.pushEvent(.{
                            .typ = .recv_ready,
                            .l3_proto = .ipv6,
                            .l4_proto = .tcp,
                            .readable_bytes = ip6.payload_len,
                        });
                        return;
                    },
                    ipv6_mod.IPV6_NEXT_ICMPV6 => {
                        try self.pushEvent(.{
                            .typ = .recv_ready,
                            .l3_proto = .ipv6,
                            .l4_proto = .icmpv6,
                            .readable_bytes = ip6.payload_len,
                        });
                        return;
                    },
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
        _ = now_ns;
        self.deadline = null;
    }

    /// 获取下一次需要推进的 deadline
    /// Get the next deadline requiring advancement
    pub fn nextDeadline(self: *const Engine) Deadline {
        return self.deadline;
    }

    /// 创建监听器
    /// Create a listener
    pub fn listen(self: *Engine, local_port: types.Port) types.Error!ListenerHandle {
        const listener = try self.sessions.createTcpListenerHandle(local_port);
        try self.pushEvent(.{
            .typ = .accept_ready,
            .listener = listener,
        });
        return listener;
    }

    /// 接受连接
    /// Accept a pending connection
    pub fn accept(self: *Engine, listener: ListenerHandle) types.Error!ConnHandle {
        _ = self;
        _ = listener;
        return types.Error.NotSupported;
    }

    /// 发起连接
    /// Create an outgoing connection
    pub fn connect(self: *Engine, remote_ip: types.Ipv4Addr, remote_port: types.Port) types.Error!ConnHandle {
        const conn = try self.sessions.connectTcpHandle(remote_ip, remote_port);
        try self.pushEvent(.{
            .typ = .connected,
            .conn = conn,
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
        _ = self.sessions.getByConnHandle(conn) orelse return types.Error.NotFound;
        if (data.len == 0) return types.Error.Invalid;

        const payload_len: u16 = @intCast(data.len);
        const frame_len: u16 = 14 + 20 + 20 + payload_len;
        self.setPendingTx(.{
            .frame_len = frame_len,
            .l3_proto = .ipv4,
            .l4_proto = .tcp,
        });
        try self.pushEvent(.{
            .typ = .send_ready,
            .conn = conn,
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
        self.sessions.close(session.socket_id);
        deliver_mod.clearConnQueue(conn);
        try self.pushEvent(.{
            .typ = .closed,
            .conn = conn,
        });
    }

    /// 中止连接
    /// Abort a connection
    pub fn abort(self: *Engine, conn: ConnHandle) types.Error!void {
        _ = self;
        _ = conn;
        return types.Error.NotSupported;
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
    /// - 未来实现应仅写入调用方提供的缓冲区，不持有该内存
    pub fn writeNextTx(self: *Engine, out: []u8) types.Error!usize {
        const meta = self.pending_tx orelse return types.Error.NotFound;
        if (out.len < meta.frame_len) return types.Error.NoMem;

        @memset(out[0..meta.frame_len], 0);
        self.pending_tx = null;
        self.stats.tx_frames += 1;
        return meta.frame_len;
    }

    /// 获取统计信息
    /// Get engine statistics
    pub fn getStats(self: *const Engine) Stats {
        return self.stats;
    }

    fn pushEvent(self: *Engine, ev: Event) types.Error!void {
        if (self.pending_event_count >= MAX_PENDING_EVENTS) return types.Error.NoMem;
        self.pending_events[self.pending_event_count] = ev;
        self.pending_event_count += 1;
    }

    fn setPendingTx(self: *Engine, meta: TxFrameMeta) void {
        self.pending_tx = meta;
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
        0x45, 0x00, 0x00, 0x14,
        0x00, 0x00, 0x00, 0x00,
        0x40, 0x06, 0x00, 0x00,
        0xc0, 0xa8, 0x01, 0x01,
        0xc0, 0xa8, 0x01, 0x02,
    };

    try engine.ingestFrame(.{ .data = &frame });

    const ev = engine.pollEvent() orelse return error.TestUnexpectedResult;
    try testing.expectEqual(EventType.recv_ready, ev.typ);
    try testing.expectEqual(EventL3Proto.ipv4, ev.l3_proto.?);
    try testing.expectEqual(EventL4Proto.tcp, ev.l4_proto.?);
    try testing.expectEqual(@as(u32, 20), ev.readable_bytes);
    try testing.expectEqual(@as(u64, 1), engine.getStats().rx_frames);
}

test "engine ingestFrame accepts minimal IPv6 UDP ethernet frame" {
    const testing = std.testing;

    var engine = try Engine.init(testing.allocator, config_mod.defaultConfig());
    defer engine.deinit();

    var frame: [14 + 40]u8 = [_]u8{0} ** (14 + 40);
    frame[12] = 0x86;
    frame[13] = 0xdd;
    frame[14] = 0x60;
    frame[20] = 17;

    try engine.ingestFrame(.{ .data = &frame });

    const ev = engine.pollEvent() orelse return error.TestUnexpectedResult;
    try testing.expectEqual(EventType.recv_ready, ev.typ);
    try testing.expectEqual(EventL3Proto.ipv6, ev.l3_proto.?);
    try testing.expectEqual(EventL4Proto.udp, ev.l4_proto.?);
    try testing.expectEqual(@as(u32, 40), ev.readable_bytes);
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
    try testing.expect(meta.l4_proto != null);
    try testing.expectEqual(types.Proto.tcp, meta.l4_proto.?);

    const ev = engine.pollEvent() orelse return error.TestUnexpectedResult;
    try testing.expectEqual(EventType.send_ready, ev.typ);
    try testing.expect(ev.conn != null);
    try testing.expectEqual(@as(u32, 7), ev.writable_bytes);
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
        .frame_len = 32,
        .l3_proto = .ipv4,
        .l4_proto = .udp,
    });

    const meta = engine.peekTx() orelse return error.TestUnexpectedResult;
    try testing.expectEqual(@as(u16, 32), meta.frame_len);

    var out: [64]u8 = undefined;
    const written = try engine.writeNextTx(out[0..]);
    try testing.expectEqual(@as(usize, 32), written);
    try testing.expect(engine.peekTx() == null);
    try testing.expectEqual(@as(u64, 1), engine.getStats().tx_frames);
}

test "engine nextDeadline defaults to null" {
    const testing = std.testing;

    var engine = try Engine.init(testing.allocator, config_mod.defaultConfig());
    defer engine.deinit();

    try testing.expect(engine.nextDeadline() == null);
}
