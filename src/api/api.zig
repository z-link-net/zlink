/// ZLink 兼容 API 层
/// ZLink compatibility API layer
///
/// 功能说明：
/// - 这是面向当前代码的过渡封装层
/// - 保留旧的 runtime 风格调用接口
/// - 同时开始暴露 handle-oriented 兼容接口
/// - 长期目标是被 Engine 边界替代，而不是继续扩展为 runtime 主入口

const core_types = @import("../core/types.zig");
const worker_ctx = @import("../core/worker_ctx.zig");
const session = @import("../session/types.zig");
const deliver = @import("../session/deliver.zig");
const buffer = @import("../mem/buffer.zig");
const udp_mod = @import("../udp/udp.zig");
const tcp_mod = @import("../tcp/tcp.zig");
const tcp_state = @import("../tcp/state.zig");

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
            .name = [_]u8{0} ** 16,
            .mac = [_]u8{0} ** 6,
            .ip = 0,
            .netmask = 0,
            .gateway = 0,
            .mtu = 1500,
        },
    };
}

/// 运行事件循环一次
/// Run event loop once
pub fn runOnce(ctx: *worker_ctx.WorkerCtx) core_types.Error!void {
    return @import("../core/loop.zig").runOnce(ctx);
}

/// 运行事件循环
/// Run event loop
pub fn run(ctx: *worker_ctx.WorkerCtx) !void {
    return @import("../core/loop.zig").run(ctx);
}
