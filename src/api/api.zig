/// ZLink API层 - 用户接口
/// ZLink API layer - user interface
///
/// 功能说明：
/// - 提供套接字操作接口
/// - 支持UDP和TCP协议
/// - 封装底层实现细节

const core_types = @import("../core/types.zig");
const worker_ctx = @import("../core/worker_ctx.zig");
const session = @import("../session/types.zig");
const deliver = @import("../session/deliver.zig");
const udp_mod = @import("../udp/udp.zig");
const tcp_mod = @import("../tcp/tcp.zig");
const tcp_state = @import("../tcp/state.zig");
const tcp_output = @import("../tcp/output.zig");

/// 套接字ID类型
/// Socket ID type
pub const SocketId = session.SocketId;

/// 套接字类型
/// Socket type
pub const SocketType = enum(u8) {
    /// TCP套接字
    tcp = 0,
    /// UDP套接字
    udp = 1,
};

/// 套接字地址
/// Socket address
pub const SockAddr = session.SockAddr;

/// 套接字选项
/// Socket options
pub const SockOpt = session.SockOpt;

/// 打开UDP套接字
/// Open UDP socket
pub fn udpOpen(ctx: *worker_ctx.WorkerCtx, local_port: core_types.Port) core_types.Error!SocketId {
    return ctx.sessions.createUdp(local_port);
}

/// 关闭UDP套接字
/// Close UDP socket
pub fn udpClose(ctx: *worker_ctx.WorkerCtx, sock: SocketId) void {
    ctx.sessions.close(sock);
    deliver.clearQueue(sock);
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

    const data = deliver.slice(entry.buf);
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
pub fn tcpListen(ctx: *worker_ctx.WorkerCtx, local_port: core_types.Port) core_types.Error!SocketId {
    const sock = try ctx.sessions.createTcpListener(local_port);
    try tcp_mod.listen(ctx, sock);
    return sock;
}

/// 关闭TCP套接字
/// Close TCP socket
pub fn tcpClose(ctx: *worker_ctx.WorkerCtx, sock: SocketId) void {
    ctx.sessions.close(sock);
    deliver.clearQueue(sock);
}

/// TCP连接
/// TCP connect
pub fn tcpConnect(ctx: *worker_ctx.WorkerCtx, dst_ip: core_types.Ipv4Addr, dst_port: core_types.Port) core_types.Error!SocketId {
    const sock = try ctx.sessions.connectTcp(dst_ip, dst_port);
    try tcp_mod.connect(ctx, sock);
    return sock;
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

/// 检查套接字是否有数据可读
/// Check if socket has data to read
pub fn hasData(sock: SocketId) bool {
    return deliver.queueLen(sock) > 0;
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
