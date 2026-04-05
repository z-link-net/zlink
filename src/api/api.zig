/// ZLink 兼容 API 层
/// ZLink compatibility API layer
///
/// 功能说明：
/// - 这是面向当前代码的过渡封装层（Compatibility Layer）
/// - 保留旧的 runtime 风格调用接口，避免立即打断历史路径
/// - 同时暴露少量 handle-oriented 兼容接口
/// - 【冻结/FROZEN】禁止在兼容层新增新的主能力接口。只允许做迁移封装。
/// - 【优先级】新代码应强制优先使用 `src/core/engine.zig` 提供的 `Engine` 主边界。

const core_types = @import("../core/types.zig");
const engine_mod = @import("../core/engine.zig");
const worker_ctx = @import("../core/worker_ctx.zig");
const session = @import("../session/types.zig");
const deliver = @import("../session/deliver.zig");
const buffer = @import("../mem/buffer.zig");
const udp_mod = @import("../udp/udp.zig");
const tcp_mod = @import("../tcp/tcp.zig");
const tcp_state = @import("../tcp/state.zig");

/// 稳定 Engine 类型
/// Stable Engine type
pub const Engine = engine_mod.Engine;

/// 借用的输入帧视图
/// Borrowed packet view
pub const PacketView = engine_mod.PacketView;

/// 协议事件
/// Protocol event
pub const Event = engine_mod.Event;

/// 事件类型
/// Event type
pub const EventType = engine_mod.EventType;

/// 事件中的三层协议提示
/// Event L3 protocol hint
pub const EventL3Proto = engine_mod.EventL3Proto;

/// 事件中的四层协议提示
/// Event L4 protocol hint
pub const EventL4Proto = engine_mod.EventL4Proto;

/// 待发送帧元数据
/// Pending TX frame metadata
pub const TxFrameMeta = engine_mod.TxFrameMeta;

/// 协议统计
/// Protocol statistics
pub const Stats = engine_mod.Stats;

/// Deadline
/// Deadline type
pub const Deadline = engine_mod.Deadline;

/// 过渡期套接字ID类型
/// Transitional socket ID type
pub const SocketId = session.SocketId;

/// 稳定连接句柄
/// Stable connection handle
pub const ConnHandle = session.ConnHandle;

/// 稳定监听器句柄
/// Stable listener handle
pub const ListenerHandle = session.ListenerHandle;

/// 对外地址
/// External address type
pub const SockAddr = session.SockAddr;

/// 套接字选项
/// Socket options
pub const SockOpt = session.SockOpt;

/// 新主边界：Engine-first wrappers
/// New primary boundary: Engine-first wrappers
pub fn initEngine(allocator: @import("std").mem.Allocator, cfg: engine_mod.Config) core_types.Error!Engine {
    return Engine.init(allocator, cfg);
}

/// 输入借用帧到 Engine
/// Ingest a borrowed frame into Engine
pub fn engineIngestFrame(engine: *Engine, frame: PacketView) core_types.Error!void {
    return engine.ingestFrame(frame);
}

/// 推进 Engine 时间
/// Advance Engine time
pub fn engineAdvance(engine: *Engine, now_ns: u64) core_types.Error!void {
    return engine.advance(now_ns);
}

/// 获取下一次 deadline
/// Get next Engine deadline
pub fn engineNextDeadline(engine: *const Engine) Deadline {
    return engine.nextDeadline();
}

/// 轮询一个 Engine 事件
/// Poll one Engine event
pub fn enginePollEvent(engine: *Engine) ?Event {
    return engine.pollEvent();
}

/// 批量轮询 Engine 事件
/// Poll multiple Engine events
pub fn enginePollEvents(engine: *Engine, out: []Event) usize {
    return engine.pollEvents(out);
}

/// 查看待发送帧元数据
/// Peek pending TX metadata from Engine
pub fn enginePeekTx(engine: *const Engine) ?TxFrameMeta {
    return engine.peekTx();
}

/// 写出下一个待发送帧
/// Serialize next pending TX frame from Engine
pub fn engineWriteNextTx(engine: *Engine, out: []u8) core_types.Error!usize {
    return engine.writeNextTx(out);
}

/// 获取 Engine 统计
/// Get Engine statistics
pub fn engineGetStats(engine: *const Engine) Stats {
    return engine.getStats();
}

/// 创建 UDP 句柄（Engine 主边界）
/// Open UDP handle through Engine
pub fn engineOpenUdp(engine: *Engine, local_port: core_types.Port) core_types.Error!ConnHandle {
    return engine.openUdp(local_port);
}

/// 创建 IPv6 UDP 句柄（Engine 主边界）
/// Open IPv6 UDP handle through Engine
pub fn engineOpenUdp6(engine: *Engine, local_port: core_types.Port) core_types.Error!ConnHandle {
    return engine.openUdp6(local_port);
}

/// 创建 TCP 监听器（Engine 主边界）
/// Create TCP listener through Engine
pub fn engineListen(engine: *Engine, local_port: core_types.Port) core_types.Error!ListenerHandle {
    return engine.listen(local_port);
}

/// 创建 IPv6 TCP 监听器（Engine 主边界）
/// Create IPv6 TCP listener through Engine
pub fn engineListen6(engine: *Engine, local_port: core_types.Port) core_types.Error!ListenerHandle {
    return engine.listen6(local_port);
}

/// 接受连接（Engine 主边界）
/// Accept connection through Engine
pub fn engineAccept(engine: *Engine, listener: ListenerHandle) core_types.Error!ConnHandle {
    return engine.accept(listener);
}

/// 发起 IPv4 TCP 连接（Engine 主边界）
/// Connect IPv4 TCP through Engine
pub fn engineConnect(engine: *Engine, remote_ip: core_types.Ipv4Addr, remote_port: core_types.Port) core_types.Error!ConnHandle {
    return engine.connect(remote_ip, remote_port);
}

/// 发起 IPv6 TCP 连接（Engine 主边界）
/// Connect IPv6 TCP through Engine
pub fn engineConnect6(engine: *Engine, remote_port: core_types.Port) core_types.Error!ConnHandle {
    return engine.connect6(remote_port);
}

/// 发送数据（Engine 主边界）
/// Send through Engine
pub fn engineSend(engine: *Engine, conn: ConnHandle, data: []const u8) core_types.Error!usize {
    return engine.send(conn, data);
}

pub fn engineSendTo(engine: *Engine, sock: core_types.SocketId, dst_ip: core_types.Ipv4Addr, dst_port: core_types.Port, payload: []const u8) core_types.Error!usize {
    return engine.sendTo(sock, dst_ip, dst_port, payload);
}

/// 接收数据（Engine 主边界）
/// Receive through Engine
pub fn engineRecv(engine: *Engine, conn: ConnHandle, out: []u8) core_types.Error!usize {
    return engine.recv(conn, out);
}

/// 关闭连接（Engine 主边界）
/// Close connection through Engine
pub fn engineClose(engine: *Engine, conn: ConnHandle) core_types.Error!void {
    return engine.close(conn);
}

/// 中止连接（Engine 主边界）
/// Abort connection through Engine
pub fn engineAbort(engine: *Engine, conn: ConnHandle) core_types.Error!void {
    return engine.abort(conn);
}

/// 旧 runtime 风格兼容接口
/// Legacy runtime-style compatibility APIs
///
/// 说明：
/// - 以下接口服务于历史 `WorkerCtx + socket-like` 路径
/// - 不建议作为新代码入口继续扩展
/// - 新代码应优先使用上面的 Engine-first wrappers

/// 打开UDP套接字
/// Open UDP socket
/// 兼容接口：返回过渡期 SocketId
pub fn udpOpen(ctx: *worker_ctx.WorkerCtx, local_port: core_types.Port) core_types.Error!SocketId {
    return ctx.sessions.createUdp(local_port);
}

/// 打开UDP连接句柄
/// Open UDP connection handle
pub fn udpOpenHandle(ctx: *worker_ctx.WorkerCtx, local_port: core_types.Port) core_types.Error!ConnHandle {
    return ctx.sessions.createUdpHandle(local_port);
}

/// 关闭UDP套接字
/// Close UDP socket
pub fn udpClose(ctx: *worker_ctx.WorkerCtx, sock: SocketId) void {
    ctx.sessions.close(sock);
    deliver.clearQueue(sock);
}

/// 通过连接句柄关闭UDP连接
/// Close UDP connection by handle
pub fn udpCloseHandle(ctx: *worker_ctx.WorkerCtx, conn: ConnHandle) void {
    if (!conn.isValid()) return;
    ctx.sessions.close(@intCast(conn.slot));
    deliver.clearConnQueue(conn);
}

/// UDP发送数据
/// UDP send data
pub fn udpSendTo(
    ctx: *worker_ctx.WorkerCtx,
    sock: SocketId,
    dst_ip: core_types.Ipv4Addr,
    dst_port: core_types.Port,
    payload: []const u8,
) core_types.Error!void {
    return udp_mod.sendTo(ctx, sock, dst_ip, dst_port, payload);
}

/// UDP接收数据
/// UDP receive data
pub fn udpRecv(ctx: *worker_ctx.WorkerCtx, sock: SocketId, out: []u8) core_types.Error!usize {
    _ = ctx;

    const entry = deliver.recvFromQueue(sock) orelse return core_types.Error.WouldBlock;

    const data = buffer.slice(entry.buf);
    const payload_start = entry.payload_off;
    const payload_end = payload_start + entry.payload_len;

    if (entry.payload_len > out.len) {
        return core_types.Error.NoMem;
    }

    @memcpy(out[0..entry.payload_len], data[payload_start..payload_end]);

    return entry.payload_len;
}

/// 通过连接句柄接收UDP数据
/// UDP receive data by connection handle
pub fn udpRecvHandle(ctx: *worker_ctx.WorkerCtx, conn: ConnHandle, out: []u8) core_types.Error!usize {
    _ = ctx;

    const entry = deliver.recvFromConn(conn) orelse return core_types.Error.WouldBlock;

    const data = buffer.slice(entry.buf);
    const payload_start = entry.payload_off;
    const payload_end = payload_start + entry.payload_len;

    if (entry.payload_len > out.len) {
        return core_types.Error.NoMem;
    }

    @memcpy(out[0..entry.payload_len], data[payload_start..payload_end]);

    return entry.payload_len;
}

/// 创建TCP监听套接字
/// Create TCP listening socket
/// 兼容接口：返回过渡期 SocketId
pub fn tcpListen(ctx: *worker_ctx.WorkerCtx, local_port: core_types.Port) core_types.Error!SocketId {
    const sock = try ctx.sessions.createTcpListener(local_port);
    try tcp_mod.listen(ctx, sock);
    return sock;
}

/// 创建TCP监听句柄
/// Create TCP listening handle
pub fn tcpListenHandle(ctx: *worker_ctx.WorkerCtx, local_port: core_types.Port) core_types.Error!ListenerHandle {
    const listener = try ctx.sessions.createTcpListenerHandle(local_port);
    try tcp_mod.listen(ctx, @intCast(listener.slot));
    return listener;
}

/// 关闭TCP套接字
/// Close TCP socket
pub fn tcpClose(ctx: *worker_ctx.WorkerCtx, sock: SocketId) void {
    ctx.sessions.close(sock);
    deliver.clearQueue(sock);
}

/// 通过连接句柄关闭TCP连接
/// Close TCP connection by handle
pub fn tcpCloseHandle(ctx: *worker_ctx.WorkerCtx, conn: ConnHandle) void {
    if (!conn.isValid()) return;
    ctx.sessions.close(@intCast(conn.slot));
    deliver.clearConnQueue(conn);
}

/// TCP连接
/// TCP connect
/// 兼容接口：返回过渡期 SocketId
pub fn tcpConnect(ctx: *worker_ctx.WorkerCtx, dst_ip: core_types.Ipv4Addr, dst_port: core_types.Port) core_types.Error!SocketId {
    const sock = try ctx.sessions.connectTcp(dst_ip, dst_port);
    try tcp_mod.connect(ctx, sock);
    return sock;
}

/// 创建TCP连接句柄
/// Create TCP connection handle
pub fn tcpConnectHandle(ctx: *worker_ctx.WorkerCtx, dst_ip: core_types.Ipv4Addr, dst_port: core_types.Port) core_types.Error!ConnHandle {
    const conn = try ctx.sessions.connectTcpHandle(dst_ip, dst_port);
    try tcp_mod.connect(ctx, @intCast(conn.slot));
    return conn;
}

/// TCP发送数据
/// TCP send data
pub fn tcpSend(ctx: *worker_ctx.WorkerCtx, sock: SocketId, data: []const u8) core_types.Error!usize {
    return tcp_mod.send(ctx, sock, data);
}

/// TCP接收数据
/// TCP receive data
pub fn tcpRecv(ctx: *worker_ctx.WorkerCtx, sock: SocketId, out: []u8) core_types.Error!usize {
    return tcp_mod.recv(ctx, sock, out);
}

/// 获取套接字接收队列长度
/// Get socket receive queue length
pub fn getRxQueueLen(sock: SocketId) u16 {
    return deliver.queueLen(sock);
}

/// 通过连接句柄获取接收队列长度
/// Get receive queue length by connection handle
pub fn getRxQueueLenHandle(conn: ConnHandle) u16 {
    return deliver.queueLenConn(conn);
}

/// 检查套接字是否有数据可读
/// Check if socket has data to read
pub fn hasData(sock: SocketId) bool {
    return deliver.queueLen(sock) > 0;
}

/// 通过连接句柄检查是否有数据可读
/// Check if connection has readable data
pub fn hasDataHandle(conn: ConnHandle) bool {
    return deliver.queueLenConn(conn) > 0;
}

/// 获取TCP连接状态
/// Get TCP connection state
pub fn getTcpState(tcb: *const tcp_state.Tcb) tcp_state.State {
    return tcb.state;
}

/// 检查TCP连接是否已建立
/// Check if TCP connection is established
pub fn isTcpConnected(tcb: *const tcp_state.Tcb) bool {
    return tcb.state == .established;
}

/// 检查TCP是否可以发送数据
/// Check if TCP can send data
pub fn canTcpSend(tcb: *const tcp_state.Tcb) bool {
    return tcp_state.canSend(tcb);
}

/// 检查TCP是否可以接收数据
/// Check if TCP can receive data
pub fn canTcpRecv(tcb: *const tcp_state.Tcb) bool {
    return tcp_state.canRecv(tcb);
}

/// 获取TCP状态名称
/// Get TCP state name
pub fn getTcpStateName(tcb: *const tcp_state.Tcb) []const u8 {
    return tcp_state.stateName(tcb.state);
}

/// 初始化工作上下文
/// Initialize worker context
///
/// 注意：
/// - 这是历史 runtime 路径的兼容辅助函数
/// - 新主边界应优先使用 `core/engine.zig` 中的 Engine
pub fn initWorkerCtx(
    id: core_types.CoreId,
    cfg: *const @import("../core/config.zig").Config,
    pool: *@import("../mem/pool.zig").Pool,
    netif: *@import("../netif/netif.zig").NetIf,
    sessions: *@import("../session/table.zig").SessionTable,
    timer: *@import("../timer/timer.zig").Timer,
) worker_ctx.WorkerCtx {
    return worker_ctx.WorkerCtx{
        .id = id,
        .cfg = cfg,
        .pool = pool,
        .netif = netif,
        .sessions = sessions,
        .timer = timer,
        .arp_cache = @import("../l2/arp.zig").ArpCache.init(),
        .iface = @import("../l3/iface.zig").Iface{
            .mac = [_]u8{0} ** 6,
            .ip = 0,
            .netmask = 0,
            .gw = null,
            .mtu = 1500,
        },
    };
}

/// 运行事件循环一次（legacy runtime path）
/// Run event loop once (legacy runtime path)
pub fn runOnce(ctx: *worker_ctx.WorkerCtx) core_types.Error!void {
    return @import("../core/loop.zig").runOnce(ctx);
}

/// 运行事件循环（legacy runtime path）
/// Run event loop (legacy runtime path)
pub fn run(ctx: *worker_ctx.WorkerCtx) !void {
    return @import("../core/loop.zig").run(ctx);
}
