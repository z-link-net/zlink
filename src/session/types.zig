//! 会话与句柄类型定义模块。
///
/// 功能说明：
/// - 定义协议核心库稳定句柄类型
/// - 定义会话标识符与查找键
/// - 定义 Engine / Event 边界使用的公共类型基础
const std = @import("std");
const builtin = @import("builtin");
const core = @import("../core/types.zig");

// 移除全局哈希种子逻辑，已迁移至 SessionTable 实例管理

/// 句柄槽位索引
/// 处理槽索引
pub const HandleIndex = u32;

/// 句柄世代计数
/// 处理代际计数器
pub const HandleGeneration = u32;

/// 连接句柄
/// 连接的稳定外部句柄
pub const ConnHandle = struct {
    slot: HandleIndex,
    generation: HandleGeneration,

    /// 返回无效连接句柄（slot=0, generation=0）
    pub fn invalid() ConnHandle {
        return .{ .slot = 0, .generation = 0 };
    }

    /// 检查连接句柄是否有效（slot != 0）
    pub fn isValid(self: ConnHandle) bool {
        return self.slot != 0;
    }
};

/// 监听器句柄
/// 监听器的稳定外部句柄
pub const ListenerHandle = struct {
    slot: HandleIndex,
    generation: HandleGeneration,

    /// 返回无效监听器句柄（slot=0, generation=0）
    pub fn invalid() ListenerHandle {
        return .{ .slot = 0, .generation = 0 };
    }

    /// 检查监听器句柄是否有效（slot != 0）
    pub fn isValid(self: ListenerHandle) bool {
        return self.slot != 0;
    }
};

/// 套接字 ID
/// 套接字标识符
pub const SocketId = u32;

/// 协议控制块 ID
/// PCB 标识符
pub const PcbId = u32;

/// 无效的套接字ID
/// 无效套接字 ID
pub const SOCKET_ID_INVALID: SocketId = 0;

/// 无效的PCB ID
/// 无效 PCB ID
pub const PCB_ID_INVALID: PcbId = 0;

/// 地址族
/// 地址族
pub const AddressFamily = enum(u8) {
    ipv4,
    ipv6,
};

/// IPv4 会话键
/// IPv4 会话键
pub const PcbKeyV4 = struct {
    proto: core.Proto,
    local_ip: core.Ipv4Addr,
    local_port: core.Port,
    remote_ip: core.Ipv4Addr,
    remote_port: core.Port,
};

/// IPv6 会话键
/// IPv6 会话键
pub const PcbKeyV6 = struct {
    proto: core.Proto,
    local_ip: core.Ipv6Addr,
    local_port: core.Port,
    remote_ip: core.Ipv6Addr,
    remote_port: core.Port,
};

/// 会话键兼容结构
/// 现有表使用的过渡会话键结构
pub const PcbKey = struct {
    proto: core.Proto,
    family: AddressFamily = .ipv4,
    local_ip: core.Ipv4Addr,
    local_port: core.Port,
    remote_ip: core.Ipv4Addr,
    remote_port: core.Port,
};

/// 对外地址结构
/// 外部地址结构
pub const SockAddr = core.SockAddr;

/// 引擎导出的事件类型
/// 引擎导出的事件类型
///
/// 事件触发条件 / Event Trigger Conditions:
///
/// accept_ready: TCP 监听器收到 SYN 包，有新连接待接受
///   - 触发: RX 路径收到 SYN 包且匹配监听器
///   - 后续: 调用 accept() 获取连接句柄
///   - 协议: TCP only
///
/// connected: TCP 连接已建立
///   - 触发: 客户端收到 SYN-ACK 并发送 ACK，或服务端 accept() 后收到 ACK
///   - 后续: 可调用 recv() / send()
///   - 协议: TCP only
///
/// recv_ready: 有数据可读
///   - 触发: RX 路径收到数据包且匹配已有连接
///   - 后续: 调用 recv() 读取数据
///   - 协议: TCP / UDP
///
/// send_ready: 可发送数据
///   - 触发: TX 路径完成帧序列化
///   - 后续: 调用 writeNextTx() 获取帧数据
///   - 协议: TCP / UDP
///
/// closed: 连接已关闭
///   - 触发: RX 路径收到 FIN 包，或调用 close() 后发送 FIN
///   - 后续: 连接句柄失效
///   - 协议: TCP only
///
/// reset: 连接被重置
///   - 触发: RX 路径收到 RST 包
///   - 后续: 连接句柄失效
///   - 协议: TCP only
///
/// err: 错误发生
///   - 触发: 协议解析失败、校验和错误等
///   - 后续: 检查 err 字段获取具体错误
///   - 协议: 所有
pub const EventType = enum(u8) {
    accept_ready,
    connected,
    recv_ready,
    send_ready,
    closed,
    reset,
    err,
};

/// 事件中的三层协议提示
/// 事件对应的 L3 协议提示
pub const EventL3Proto = enum(u8) {
    arp,
    ipv4,
    ipv6,
};

/// 事件中的四层协议提示
/// 事件对应的 L4 协议提示
pub const EventL4Proto = enum(u8) {
    udp,
    tcp,
    icmpv6,
};

/// 引擎事件
/// 稳定引擎事件结构
pub const Event = struct {
    typ: EventType,
    conn: ?ConnHandle = null,
    listener: ?ListenerHandle = null,
    l3_proto: ?EventL3Proto = null,
    l4_proto: ?EventL4Proto = null,
    readable_bytes: u32 = 0,
    writable_bytes: u32 = 0,
    err: ?core.Error = null,
};

/// 待发送逻辑帧元数据
/// 挂起的逻辑 TX 帧元数据
pub const TxFrameMeta = struct {
    frame_len: u16,
    payload_len: u16,
    tx_ol_flags: u64 = 0,
    l3_proto: EventL3Proto,
    l4_proto: ?EventL4Proto = null,
    src_port: core.Port = 0,
    dst_port: core.Port = 0,
    dst_ip: ?core.Ipv4Addr = null,
    dst_ip6: ?core.Ipv6Addr = null,
    tcp_flags: u8 = 0,
    tcp_seq_num: u32 = 0,
    tcp_ack_num: u32 = 0,
    /// TCP 选项区长度（字节，必须 4 字节对齐；0 表示无选项）
    /// 仅控制帧（SYN）使用；数据帧恒为 0。
    /// 选项内容不随 meta 传递：SYN 选项完全由 Config 决定（engine_helpers.synOptionLayout），
    /// 由 serializeTx 在写出时按同一份配置生成，避免热路径结构体背上 40 字节选项区。
    tcp_opt_len: u8 = 0,
    /// RFC 3168 IP 层 ECN 字段（默认 not_ect）
    ip_ecn: core.EcnField = .not_ect,
    /// 已解析的目标 MAC：非 null 时 serializeTx 直接使用，跳过 ARP 查找
    dst_mac: ?core.MacAddr = null,
};

/// 协议核心统计信息
/// 协议引擎统计
pub const Stats = struct {
    rx_frames: u64 = 0,
    tx_frames: u64 = 0,
    dropped_frames: u64 = 0,
    udp_datagrams: u64 = 0,
    tcp_segments: u64 = 0,
    rx_dropped_unsupported_proto: u64 = 0,
    rx_dropped_invalid_frame: u64 = 0,
    rx_dropped_checksum_fail: u64 = 0,
    tx_dropped_queue_full: u64 = 0,
    pool_alloc_failures: u64 = 0,
    rx_ring_alloc_failures: u64 = 0,
    session_lookup_hits: u64 = 0,
    session_lookup_misses: u64 = 0,
    listener_lookup_hits: u64 = 0,
    listener_lookup_misses: u64 = 0,
    session_inserts: u64 = 0,
    session_evictions: u64 = 0,
    max_exact_collision_chain: u32 = 0,
    max_listener_collision_chain: u32 = 0,
    avg_exact_bucket_depth_x100: u32 = 0,
    avg_listener_bucket_depth_x100: u32 = 0,
    tx_ring_depth: u32 = 0,
    event_queue_depth: u32 = 0,
    event_queue_dropped: u64 = 0,
    rx_queue_dropped: u64 = 0,
    rx_queue_cleared_packets: u64 = 0,
    reassembly_dropped: u64 = 0,
    pool_available_2048: u32 = 0,
    pool_available_512: u32 = 0,
    pool_available_256: u32 = 0,
    tcp_flow_cache_hits: u64 = 0,
    tcp_flow_cache_misses: u64 = 0,
    tcp_flow_cache_cross_shard_drops: u64 = 0,
    tcp_rx_unknown_data_drops: u64 = 0,
    tcp_last_flow_hits: u64 = 0,
    udp_flow_cache_hits: u64 = 0,
    udp_flow_cache_misses: u64 = 0,

    // ============================================================================
    // 逐级诊断计数器 (Pipeline Stage Diagnostics)
    // ============================================================================
    // RX → TCP → Deliver → App → Send → TX → Complete
    stage_rx_tcp_input: u64 = 0, // TCP 段进入处理 (有 payload 的 TCP 包)
    stage_rx_tcp_payload: u64 = 0, // TCP 有效载荷包
    stage_rx_tcp_syn: u64 = 0, // TCP SYN 段到达
    tcp_dropped_dos_syn_rate_limit: u64 = 0, // DoS 防护：SYN 速率限制丢弃
    tcp_dropped_dos_conn_per_ip: u64 = 0, // DoS 防护：每 IP 连接数超限丢弃
    tcp_dropped_dos_syn_cookie_disabled: u64 = 0, // DoS 防护：SYN Cookie 开关关闭丢弃
    udp_dropped_dos_rate_limit: u64 = 0, // DoS 防护：UDP 速率限制丢弃
    icmp_dropped_dos_rate_limit: u64 = 0, // DoS 防护：ICMP 速率限制丢弃
    stage_deliver_ok: u64 = 0, // 成功 deliver 到 conn_rx_queue
    stage_deliver_drop_clone: u64 = 0, // clonePayloadToStableBuffer 失败
    stage_deliver_drop_queue: u64 = 0, // enqueuePacketToConn 失败 (队列满)
    // P2 阶段B 栈内软聚合（GRO）取证计数（仅 cfg.offload.rx_gro 为真时累加）。
    gro_merge_runs: u64 = 0, // 命中聚合的运行数（合并 >=2 段）
    gro_merged_segs: u64 = 0, // 被聚合合并的段总数（含每运行末端）
    rx_dropped_batch_fail: u64 = 0, // processFrameBatch 返回错误 (handleTcpRx 失败等)
    rx_dropped_frame_fail: u64 = 0, // processFrame fallback 返回错误
    // 诊断：payload 已接受但 queueReadableBytes==0 的不产生读事件采样节流
    payload_no_readable_log_tick: u64 = 0,
    rx_dropped_udp_deliver: u64 = 0, // UDP deliver 路径失败 (clone/queue)
    stage_tx_ring_push_ok: u64 = 0, // tx_ring.push 成功
    stage_tx_ring_push_fail: u64 = 0, // tx_ring.push 失败 (队列满)
    stage_send_wouldblock: u64 = 0, // engine.send 返回 WouldBlock (cwnd/wnd=0)
    // ============================================================================
    // ICMP 差错生成 (ZL-05)
    // ============================================================================
    icmp_errors_sent: u64 = 0, // 成功入 tx_ring 的 ICMP 差错报文数
    icmp_errors_suppressed: u64 = 0, // 被限速或 RFC 不应答规则抑制的差错数
    icmp_errors_dropped: u64 = 0, // 生成失败（长度/内存）或 tx_ring 满丢弃的差错数
    // ============================================================================
    // 用户态 TSO（软件 GSO）统计 (历史任务7)
    // ============================================================================
    tcp_tso_sends: u64 = 0, // 命中 TSO 分段路径的 send 调用次数
    tcp_tso_segments: u64 = 0, // 由此产生的 TX 分段（MSS 帧）总数

    // ============================================================================
    // TX send 子阶段耗时 (ns) — 由 engine_session_api.send 累计
    // ============================================================================
    // 原子计数器，支持多线程（多个 IO worker 共享同一 engine）并发累加
    send_session_lookup_ns: std.atomic.Value(u64) = std.atomic.Value(u64).init(0),
    send_cwnd_ns: std.atomic.Value(u64) = std.atomic.Value(u64).init(0),
    send_queue_tx_ns: std.atomic.Value(u64) = std.atomic.Value(u64).init(0),
    send_alloc_packet_ns: std.atomic.Value(u64) = std.atomic.Value(u64).init(0),
    send_build_frame_ns: std.atomic.Value(u64) = std.atomic.Value(u64).init(0),
    send_finalize_tx_ns: std.atomic.Value(u64) = std.atomic.Value(u64).init(0),
    send_tx_push_ns: std.atomic.Value(u64) = std.atomic.Value(u64).init(0),
    send_finalize_lookup_ns: std.atomic.Value(u64) = std.atomic.Value(u64).init(0),
    send_finalize_enqueue_ns: std.atomic.Value(u64) = std.atomic.Value(u64).init(0),
    send_finalize_timer_ns: std.atomic.Value(u64) = std.atomic.Value(u64).init(0),
    send_push_event_ns: std.atomic.Value(u64) = std.atomic.Value(u64).init(0),

    // ============================================================================
    // send 耗时分布 (P0-DIST 2026-08-02)
    // ============================================================================
    send_qt_fast: std.atomic.Value(u64) = std.atomic.Value(u64).init(0),
    send_qt_med: std.atomic.Value(u64) = std.atomic.Value(u64).init(0),
    send_qt_slow: std.atomic.Value(u64) = std.atomic.Value(u64).init(0),
};

/// TCP连接状态
/// TCP 连接状态
pub const TcpState = enum(u8) {
    /// 关闭状态
    closed = 0,
    /// 监听状态
    listen = 1,
    /// SYN已发送
    syn_sent = 2,
    /// SYN已接收
    syn_received = 3,
    /// 已建立连接
    established = 4,
    /// 主动关闭，FIN已发送
    fin_wait_1 = 5,
    /// 主动关闭，等待对方FIN
    fin_wait_2 = 6,
    /// 被动关闭，等待应用关闭
    close_wait = 7,
    /// 被动关闭，LAST-ACK状态
    closing = 8,
    /// 主动关闭，等待最后的ACK
    last_ack = 9,
    /// 被动关闭，等待2MSL
    time_wait = 10,
};

/// 会话状态
/// 会话状态
pub const SessionState = enum(u8) {
    /// 未使用
    unused = 0,
    /// 正在绑定
    binding = 1,
    /// 已绑定
    bound = 2,
    /// 正在连接
    connecting = 3,
    /// 已连接
    connected = 4,
    /// 正在关闭
    closing = 5,
    /// 已关闭
    closed = 6,
};

/// 会话条目
/// 会话条目
pub const SessionEntry = struct {
    /// 会话ID
    id: SocketId,
    /// 会话键
    key: PcbKey,
    /// 会话状态
    state: SessionState,
    /// TCP状态 (仅TCP使用)
    tcp_state: TcpState,
    /// 下一个期望的序列号
    next_seq: u32,
    /// 下一个期望的确认号
    next_ack: u32,
    /// 接收窗口大小
    recv_window: u16,
    /// 发送窗口大小
    send_window: u16,
};

/// 套接字选项
/// 套接字选项
pub const SockOpt = struct {
    /// 接收缓冲区大小
    recv_buf_size: u32 = 65536,
    /// 发送缓冲区大小
    send_buf_size: u32 = 65536,
    /// 接收超时(毫秒)
    recv_timeout: u32 = 0,
    /// 发送超时(毫秒)
    send_timeout: u32 = 0,
    /// 是否启用TCP_NODELAY
    tcp_nodelay: bool = false,
    /// 是否启用SO_REUSEADDR
    reuse_addr: bool = false,
    /// 是否启用SO_REUSEPORT
    reuse_port: bool = false,
    /// Keepalive 选项：是否开启保活探测
    keepalive: bool = false,
    /// Keepalive 选项：空闲触发时间(毫秒)
    keepalive_idle_ms: u32 = 7200000, // 默认 2 小时
    /// Keepalive 选项：探测间隔(毫秒)
    keepalive_intvl_ms: u32 = 75000, // 默认 75 秒
    /// Keepalive 选项：最大探测次数
    keepalive_probes: u8 = 9, // 默认 9 次
};

/// 计算会话键的哈希值
/// 计算会话键哈希值
pub fn hashKey(key: PcbKey) u32 {
    var h: u32 = @as(u32, @intFromEnum(key.proto)) *% 0xcc9e2d51;
    h = std.math.rotl(u32, h, 15);
    h = h *% 0x1b873593;

    inline for (.{ key.local_ip, key.remote_ip, (@as(u32, key.local_port) << 16) | key.remote_port }) |val| {
        var k = val *% 0xcc9e2d51;
        k = std.math.rotl(u32, k, 15);
        k = k *% 0x1b873593;
        h ^= k;
        h = std.math.rotl(u32, h, 13);
        h = h *% 5 +% 0xe6546b64;
    }

    h ^= 5;
    h ^= h >> 16;
    h = h *% 0x85ebca6b;
    h ^= h >> 13;
    h = h *% 0xc2b2ae35;
    h ^= h >> 16;
    return h;
}

const hash_has_sse42 = builtin.cpu.arch == .x86_64 and
    std.Target.x86.featureSetHas(builtin.cpu.features, .sse4_2);

inline fn crc32cU64(crc_in: u64, value: u64) u64 {
    var crc = crc_in;
    asm volatile ("crc32q %[v], %[crc]"
        : [crc] "+r" (crc)
        : [v] "r" (value),
    );
    return crc;
}

/// CRC32C 单指令链等价实现（SSE4.2 可用时）；输入布局与原 64 位混合完全一致。
inline fn hashKeyWithSeedCrc32c(lo: u64, hi: u64, s: u64) u32 {
    var crc: u64 = 0xFFFFFFFF;
    crc = crc32cU64(crc, lo);
    crc = crc32cU64(crc, hi);
    crc = crc32cU64(crc, s);
    return ~@as(u32, @truncate(crc));
}

inline fn hashKeyWithSeedMultiply(lo: u64, hi: u64, s: u64) u32 {
    var a = (lo ^ s) *% 0x517cc1b727220a95;
    const b = (hi ^ s) *% 0x6c62272e07bb0142;
    a ^= b;
    a ^= a >> 31;
    a *%= 0x9e3779b97f4a7c15;
    a ^= a >> 27;
    return @as(u32, @intCast(a & 0xFFFFFFFF));
}

pub inline fn hashKeyWithSeed(key: PcbKey, seed: [16]u8) u32 {
    const family_bits: u64 = switch (key.family) {
        .ipv4 => 0,
        .ipv6 => 1,
    };
    const proto_bits: u64 = switch (key.proto) {
        .tcp => 1,
        .udp => 2,
        .icmp => 3,
        else => 0,
    };
    const lo: u64 = (@as(u64, key.local_ip) << 32) | key.remote_ip;
    const hi: u64 = (@as(u64, key.local_port) << 48) | (@as(u64, key.remote_port) << 32) | (family_bits << 8) | proto_bits;
    const s: u64 = @as(u64, seed[0]) | (@as(u64, seed[1]) << 8) |
        (@as(u64, seed[2]) << 16) | (@as(u64, seed[3]) << 24) |
        (@as(u64, seed[4]) << 32) | (@as(u64, seed[5]) << 40) |
        (@as(u64, seed[6]) << 48) | (@as(u64, seed[7]) << 56);
    if (comptime hash_has_sse42) return hashKeyWithSeedCrc32c(lo, hi, s);
    return hashKeyWithSeedMultiply(lo, hi, s);
}

/// 比较两个会话键是否相等
/// 比较两个会话键是否相等
pub fn keyEqual(a: PcbKey, b: PcbKey) bool {
    return a.proto == b.proto and
        a.family == b.family and
        a.local_ip == b.local_ip and
        a.local_port == b.local_port and
        a.remote_ip == b.remote_ip and
        a.remote_port == b.remote_port;
}

test "types: session key hash" {
    const testing = @import("std").testing;

    const key1 = PcbKey{
        .proto = .tcp,
        .family = .ipv4,
        .local_ip = 0xC0A80101,
        .local_port = 80,
        .remote_ip = 0xC0A80102,
        .remote_port = 12345,
    };

    const key2 = PcbKey{
        .proto = .tcp,
        .family = .ipv4,
        .local_ip = 0xC0A80101,
        .local_port = 80,
        .remote_ip = 0xC0A80102,
        .remote_port = 12345,
    };

    const key3 = PcbKey{
        .proto = .udp,
        .family = .ipv4,
        .local_ip = 0xC0A80101,
        .local_port = 80,
        .remote_ip = 0xC0A80102,
        .remote_port = 12345,
    };

    const key4 = PcbKey{
        .proto = .tcp,
        .family = .ipv6,
        .local_ip = 0xC0A80101,
        .local_port = 80,
        .remote_ip = 0xC0A80102,
        .remote_port = 12345,
    };

    try testing.expect(keyEqual(key1, key2));
    try testing.expect(!keyEqual(key1, key3));
    try testing.expect(!keyEqual(key1, key4));
    try testing.expectEqual(hashKey(key1), hashKey(key2));
}


test "types: flow hash spread across 4 shard high bits and key fields" {
    const testing = @import("std").testing;
    const seed = [16]u8{ 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16 };
    var shard_counts = [_]u32{0} ** 4;
    var base_hash: u32 = undefined;
    for (0..4096) |i| {
        const key = PcbKey{
            .proto = .tcp,
            .family = .ipv4,
            .local_ip = 0x0a000001,
            .local_port = 8080,
            .remote_ip = 0x0a010000 | @as(u32, @intCast(i)),
            .remote_port = @intCast(20000 + (i % 40000)),
        };
        const h = hashKeyWithSeed(key, seed);
        if (i == 0) base_hash = h;
        const shard = (h >> 30) & 3;
        shard_counts[shard] += 1;
    }
    for (shard_counts) |count| {
        try testing.expect(count >= 900 and count <= 1200);
    }
    const base_key = PcbKey{
        .proto = .tcp,
        .family = .ipv4,
        .local_ip = 0x0a000001,
        .local_port = 8080,
        .remote_ip = 0x0a010000,
        .remote_port = 20000,
    };
    try testing.expectEqual(base_hash, hashKeyWithSeed(base_key, seed));
    var changed = base_key;
    changed.proto = .udp;
    try testing.expect(hashKeyWithSeed(changed, seed) != base_hash);
    changed = base_key;
    changed.remote_port += 1;
    try testing.expect(hashKeyWithSeed(changed, seed) != base_hash);
    changed = base_key;
    changed.local_ip ^= 1;
    try testing.expect(hashKeyWithSeed(changed, seed) != base_hash);
}
