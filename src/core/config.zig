//! 配置模块。
///
/// 功能说明：
/// - 定义协议核心库的配置边界
/// - 不包含 backend / worker / runtime 配置
/// - 仅保留 Engine 需要的资源、协议与地址参数
const types = @import("types.zig");
const iface = @import("../l3/iface.zig");
const session_table_mod = @import("../session/table.zig");
const engine_helpers = @import("engine_helpers.zig");
const event_mod = @import("event.zig");
const deliver_mod = @import("../session/deliver.zig");
const pool_mod = @import("../mem/pool.zig");
const spsc_ring_mod = @import("../mem/spsc_ring.zig");
const timer_mod = @import("../timer/timer.zig");
const dos_protection = @import("dos_protection.zig");

const ACTUAL_POOL_MAX_BUFFERS: u32 = pool_mod.POOL_SIZE_2048 + pool_mod.POOL_SIZE_512 + pool_mod.POOL_SIZE_256;
const ACTUAL_POOL_MAX_BUFFER_SIZE: u16 = pool_mod.BUFFER_SIZE_2048;

/// 内存配置
/// 内存配置
pub const MemoryConfig = struct {
    /// 缓冲区大小（字节）。实际 slab 尺寸固定为 2048（`pool.BUFFER_SIZE_2048`），
    /// 本字段只作为 `packet_headroom` 校验基准与范围约束，不改变 slab 尺寸
    buffer_size: u16 = ACTUAL_POOL_MAX_BUFFER_SIZE,
    /// 缓冲区总量（个）。固定 slab 实现下必须等于三级池之和
    /// `pool_size_2048 + pool_size_512 + pool_size_256`，`validate()` 不匹配即拒绝
    max_buffers: u32 = ACTUAL_POOL_MAX_BUFFERS,
    /// 启动即预分配的数量（个）。固定 slab 实现是“全量预分配”，
    /// 因此必须等于 `max_buffers`，`validate()` 不匹配即拒绝
    prealloc_buffers: u32 = ACTUAL_POOL_MAX_BUFFERS,
    /// 各级 Slab 的大小
    pool_size_2048: u32 = pool_mod.POOL_SIZE_2048,
    pool_size_512: u32 = pool_mod.POOL_SIZE_512,
    pool_size_256: u32 = pool_mod.POOL_SIZE_256,
    /// 包头预留空间（headroom）
    packet_headroom: u16 = 128,
};

/// 表容量配置
/// 表大小配置
pub const TableConfig = struct {
    /// 最大 TCP 连接数
    max_tcp_conn: u32 = if (@import("builtin").is_test) 1024 else session_table_mod.DEFAULT_MAX_SESSIONS,
    /// 最大 UDP 会话数
    max_udp_sessions: u32 = if (@import("builtin").is_test) 1024 else session_table_mod.DEFAULT_MAX_SESSIONS,
    /// 最大监听器数量
    max_listeners: u32 = 4096,
    /// 最大 Accept 队列挂起长度
    max_pending_accepts: u32 = 256,
    /// 最大挂起发送项数量（真实驱动 TX ring 容量与发送路径背压上限，必须为 2 的幂）
    /// 当前 `engine_helpers.ringCapacity()` 直接返回该值。
    max_pending_tx: u32 = 4096,
    /// 单连接最大乱序缓冲字节数
    max_ooo_bytes: u32 = 1 * 1024 * 1024,
    /// 单连接最大 RX 队列缓冲帧数（真实驱动 deliver queue 容量，必须为 2 的幂）
    /// 该值控制 `session/deliver.zig` 中每连接软件 RX queue 的容量上限。
    max_rx_frames_per_conn: u32 = 1024,
    /// 连接 RX Ring 默认容量（真实驱动 SpscRing 分配，必须为 2 的幂）
    /// 该值只控制高性能 RX ring 容量，不代表 deliver queue 容量。
    default_ring_capacity: u32 = 1024,
    /// 最大 ARP 缓存条目数
    max_arp_entries: u32 = 1024,
    /// 最大 IPv6 邻居缓存条目数
    max_ndp_entries: u32 = 1024,
    /// 最大事件队列长度（真实驱动运行时可入队事件上限，必须为 2 的幂）
    /// 当前实际容量 = min(max_events, engine_helpers.MAX_PENDING_EVENTS)。
    max_events: u32 = 8192,
    /// 启用 RX flow cache
    enable_rx_flow_cache: bool = true,
    /// UDP 会话空闲超时（纳秒），默认 30s
    udp_idle_timeout_ns: u64 = 30 * 1000 * 1000 * 1000,
    /// 定时器容量（必须是 2 的幂次，默认 4096 减少冷启动页故障）
    /// 对于高连接数场景可调大到 16384 或 65536
    timer_capacity: u32 = 4096,
};

/// 协议计时配置
/// 协议定时器配置
pub const TimerConfig = struct {
    /// TCP 最大段生存时间(MSL)，TIME_WAIT = 2MSL
    tcp_msl_ms: u32 = 30000,
    /// 是否开启 TIME_WAIT 端口快速复用 (类似于 Linux tcp_tw_reuse)
    tcp_tw_reuse: bool = true,
    /// TCP 初始超时时间(毫秒)
    tcp_init_rto_ms: u32 = 200,
    /// ARP 缓存过期时间(毫秒)
    arp_cache_timeout_ms: u32 = 60000,
    /// IPv6 邻居缓存过期时间(毫秒)
    ndp_cache_timeout_ms: u32 = 60000,
    /// TCP persist 探测定时器间隔(毫秒)
    tcp_persist_interval_ms: u32 = 1000,
};

/// IP 分片重组配置
pub const ReassemblyConfig = struct {
    /// IPv4 最大重组条目数
    ipv4_max_entries: usize = 1024,
    /// IPv4 重组超时时间（纳秒）
    ipv4_timeout_ns: u64 = 30 * 1000 * 1000 * 1000,
    /// IPv6 最大重组条目数
    ipv6_max_entries: usize = 1024,
    /// IPv6 重组超时时间（纳秒）
    ipv6_timeout_ns: u64 = 30 * 1000 * 1000 * 1000,
};

/// 主配置结构
/// 主引擎配置
pub const Config = struct {
    /// 本地链路与 IPv4 配置
    iface: iface.Iface,
    /// 可选本地 IPv6 地址
    ipv6_addr: ?types.Ipv6Addr = null,
    /// 内存配置
    memory: MemoryConfig = .{},
    /// 表容量配置
    tables: TableConfig = .{},
    /// 协议计时配置
    timers: TimerConfig = .{},
    /// 拥塞控制与 TCP 选项
    tcp: TcpConfig = .{},
    /// IP 分片重组配置
    reassembly: ReassemblyConfig = .{},
    /// 可选哈希种子 (如果为 null 则由平台随机生成)
    hash_seed: ?[16]u8 = null,
    /// 启用调试模式
    debug_mode: bool = false,
    /// 单线程模式：如果为 true，则 Engine 和 App 在同一线程，内部 SpscRing 将移除原子操作
    single_threaded: bool = true,
    /// 硬件卸载配置
    offload: OffloadConfig = .{},
    /// 零拷贝模式 (为 true 时接收使用 UMEM 零拷贝，否则拷贝到匿名内存以完全切断生命周期)
    zero_copy: bool = false,
    /// DoS 防护配置（SYN/UDP/ICMP 速率、半开上限、每 IP 连接数、SYN Cookie 开关）
    dos: dos_protection.DosProtectionConfig = .{},
};

/// 硬件卸载配置
/// 硬件卸载配置
pub const OffloadConfig = struct {
    /// 开启 RX 校验和检查卸载
    rx_checksum: bool = true,
    /// 开启 TX IP 校验和计算卸载
    tx_ip_checksum: bool = true,
    /// 开启 TX TCP 校验和计算卸载
    tx_tcp_checksum: bool = true,
    /// 开启 TX UDP 校验和计算卸载
    tx_udp_checksum: bool = true,
    /// 开启 TSO (TCP Segmentation Offload)
    tx_tso: bool = false,
    /// 开启 RX 聚合（阶段 A：网卡 RSC/GRO；阶段 B：栈内软聚合），默认关，经 A/B 后开启
    rx_gro: bool = false,
};

/// TCP 乱序重组模式
pub const OooMode = enum {
    /// 传统单链表 (O(N) 复杂度，适合轻量级环境)
    list,
    /// 方案 1: 快速插槽 (O(1) 快速处理微乱序)
    fast_slots,
    /// 方案 3: 分段位图 (高性能零拷贝，适合重负载)
    bitmap_segmented,
};

/// TCP 相关协议参数配置
pub const TcpConfig = struct {
    /// 初始拥塞窗口大小 (MSS倍数)
    init_cwnd_segments: u32 = 10,
    /// 默认 TCP 最大报文段大小 (MSS)
    default_mss: u16 = 1460,
    /// 接收窗口缩放因子 (Window Scaling)
    rcv_wscale: u8 = 7,
    /// 是否开启 SACK 支持
    enable_sack: bool = true,
    /// 开启 Nagle 算法 (禁用则等价于 TCP_NODELAY)
    enable_nagle: bool = false,
    /// TCP 最大重传次数
    max_retrans: u8 = 5,
    /// TCP 控制报文默认窗口
    default_ctrl_window: u16 = 65535,
    /// TCP 最大接收窗口上限（字节），默认 1MB (1048576)。
    /// 与 tables.max_rx_frames_per_conn 解耦：
    /// 后者控制每连接物理 ConnRxQueue 的项数（节省内存），前者控制通告给对端的接收窗口大小。
    max_rx_window_bytes: u32 = 1048576,
    /// 是否启用 RX fast path
    rx_fastpath_enabled: bool = true,
    /// TCP 乱序重组模式选择
    ooo_mode: OooMode = .bitmap_segmented,
    /// 是否开启延迟 ACK (ACK 聚合/捎带确认，减少纯 ACK 报文对 TX Ring 和中断的消耗)
    enable_delayed_ack: bool = true,
    /// 强化捎带确认：抑制"TX 环为空即立即发独立纯 ACK"的自适应启发式。
    ///
    /// 该启发式假设"TX 环空 = 响应即将发出"，对协议栈与应用同进程的部署成立；
    /// 但当应用与协议栈跨进程（如 zlstackd + zlwebserver user-direct）时不成立：
    /// ACK 决策点上响应还在应用的 SHM 管道里（毫秒级之后），TX 环必然为空，
    /// 于是每个请求都额外发一个独立纯 ACK。实测 user-direct H1 为 0.573 个纯 ACK/请求、
    /// TX 包数 +57%；打开本开关后降为 0.000（与内核栈一致），H1 QPS +16.5%。
    ///
    /// 打开后仍保留两条立即 ACK 路径：`unacked_pkts >= 2`（RFC 1122 的
    /// "每 2 个满段必须 ACK"）与 `rcv_wnd == 0`（零窗口探测）；其余推迟的确认由
    /// `delayed_ack_timeout_ms` 上限定时器兜底（到期补发纯 ACK，满足 RFC 1122
    /// §4.2.3.2 的 ≤500ms 上限），不再依赖对端重传。
    defer_pure_ack: bool = false,
    /// 延迟 ACK 上限超时（毫秒，RFC 1122 §4.2.3.2 规定延迟 ACK 不得超过 500ms）。
    /// 仅在 shouldFlushAckNow 判定推迟 ACK 时挂单飞定时器：单段到达后若响应迟迟
    /// 未发出（无法搭载 ACK）且无后续段，到期由定时器补发 ACK，不再依赖对端重传。
    /// 默认 40ms（与 Linux TCP_DELACK_MIN 一致）。
    delayed_ack_timeout_ms: u32 = 40,
    /// TX 内联 payload 上限（字节）
    tx_inline_payload_cap: u16 = 1500,
    /// ICMPv4 Echo 回复限速窗口大小（每 window_frames 帧采样一次）
    icmp_rate_window_frames: u32 = 1024,
    /// ICMPv4 Echo 回复预算（0=禁用预算限制）
    icmp_rate_budget_frames: u32 = 512,
    /// SYN Cookie 时间槽大小 (秒)
    syn_cookie_slot_seconds: u64 = 64,
    /// 可被接受的 SYN Cookie 时间槽数量深度
    syn_cookie_accepted_slots: u32 = 2,
    /// 是否启用 RFC 5961 接收校验（窗口外 ACK/RST 走 challenge ACK + 限速），默认关，A/B 后开启
    enable_rfc5961: bool = false,
    /// RFC 5961 challenge ACK 每连接速率上限（个/秒），0 表示不限速
    challenge_ack_rate_per_s: u32 = 100,
    /// 是否启用 PRR (RFC 6937) 恢复期收敛，默认关（需 on_ack_info 可用）
    enable_prr: bool = false,
    /// 是否启用 TLP (RFC 8375) 尾丢弃探测，默认关
    enable_tlp: bool = false,
    /// TLP 最大连续探测次数（超出升级为 RTO 处理）
    tlp_max_probes: u8 = 2,
    /// 栈内软聚合单次最大合并段数（0 表示禁用软聚合）
    gro_max_merge_segs: u16 = 8,
};

/// 默认配置
/// 默认配置
pub fn defaultConfig() Config {
    return Config{
        .iface = iface.Iface{
            .mac = [_]u8{0} ** 6,
            .ip = 0,
            .netmask = 0,
            .gw = null,
            .mtu = 1500,
        },
        .ipv6_addr = null,
        .memory = .{},
        .tables = .{},
        .timers = .{},
        .tcp = .{},
        .reassembly = .{},
        .debug_mode = false,
        .dos = .{},
    };
}

/// 验证配置有效性
/// 校验配置
pub fn validate(cfg: *const Config) types.Error!void {
    // 内存配置验证
    if (cfg.memory.buffer_size < 64 or cfg.memory.buffer_size > 65535) return types.Error.Invalid;
    if (cfg.memory.max_buffers == 0) return types.Error.Invalid;
    if (cfg.memory.max_buffers > 1048576) return types.Error.Invalid; // 最大 1M 缓冲区
    // 固定 slab 实现下，三级池之和就是真实的缓冲区总量；`max_buffers` 必须与之一致，
    // 否则“配置宣称的容量”与“真实分配的池”就是两个数（fix-plan ZL-16 / F-20）
    const slab_total = @as(u64, cfg.memory.pool_size_2048) + cfg.memory.pool_size_512 + cfg.memory.pool_size_256;
    if (slab_total == 0) return types.Error.Invalid;
    if (@as(u64, cfg.memory.max_buffers) != slab_total) return types.Error.Invalid;
    // slab 是启动即全量预分配，`prealloc_buffers` 只能是全量
    if (cfg.memory.prealloc_buffers != cfg.memory.max_buffers) return types.Error.Invalid;
    if (cfg.memory.packet_headroom >= cfg.memory.buffer_size) return types.Error.Invalid;

    // 表容量验证 - 使用范围验证
    if (cfg.tables.max_tcp_conn == 0) return types.Error.Invalid;
    if (cfg.tables.max_tcp_conn > 1048576) return types.Error.Invalid; // 合理的上限
    if (cfg.tables.max_udp_sessions == 0) return types.Error.Invalid;
    if (cfg.tables.max_udp_sessions > 1048576) return types.Error.Invalid;
    if (cfg.tables.max_listeners == 0) return types.Error.Invalid;
    if (cfg.tables.max_listeners > 1048576) return types.Error.Invalid;
    if (cfg.tables.max_pending_accepts == 0) return types.Error.Invalid;
    if (cfg.tables.max_pending_accepts > 1048576) return types.Error.Invalid;
    if (cfg.tables.max_events == 0) return types.Error.Invalid;
    if (cfg.tables.max_events > 1048576) return types.Error.Invalid;
    if ((cfg.tables.max_events & (cfg.tables.max_events - 1)) != 0) return types.Error.Invalid;
    if (cfg.tables.max_pending_tx == 0) return types.Error.Invalid;
    if ((cfg.tables.max_pending_tx & (cfg.tables.max_pending_tx - 1)) != 0) return types.Error.Invalid; // 必须为 2 的幂
    if (cfg.tables.max_ooo_bytes == 0) return types.Error.Invalid;
    if (cfg.tables.max_rx_frames_per_conn == 0) return types.Error.Invalid;
    if ((cfg.tables.max_rx_frames_per_conn & (cfg.tables.max_rx_frames_per_conn - 1)) != 0) return types.Error.Invalid;
    // ConnRxQueue.initWithAllocator 的容量形参是 u16：满足 2 的幂的前提下
    // 上限只能取 32768，65536 会通过上面的检查却在引擎初始化处 @intCast 溢出
    if (cfg.tables.max_rx_frames_per_conn > 32768) return types.Error.Invalid;
    if (cfg.tables.default_ring_capacity == 0) return types.Error.Invalid;
    if ((cfg.tables.default_ring_capacity & (cfg.tables.default_ring_capacity - 1)) != 0) return types.Error.Invalid;
    if (cfg.tables.default_ring_capacity > cfg.tables.max_rx_frames_per_conn) return types.Error.Invalid;

    // 计时器验证
    if (cfg.timers.tcp_persist_interval_ms == 0) return types.Error.Invalid;
    if (cfg.timers.tcp_init_rto_ms == 0) return types.Error.Invalid;
    if (cfg.timers.arp_cache_timeout_ms == 0) return types.Error.Invalid;
    if (cfg.timers.ndp_cache_timeout_ms == 0) return types.Error.Invalid;

    // TCP 配置验证
    if (cfg.tcp.init_cwnd_segments == 0) return types.Error.Invalid;
    // Nagle 算法在发送路径上未实现（当前总是立即发送，等价 TCP_NODELAY）。
    // 开成 true 会静默无效，因此直接拒绝而不是让配置说谎
    if (cfg.tcp.enable_nagle) return types.Error.NotSupported;
    // 延迟 ACK 上限：RFC 1122 §4.2.3.2 要求不得超过 500ms，且 0 会使定时即时触发无意义
    if (cfg.tcp.delayed_ack_timeout_ms == 0 or cfg.tcp.delayed_ack_timeout_ms > 500) return types.Error.Invalid;
    if (cfg.tcp.max_retrans == 0) return types.Error.Invalid;
    if (cfg.tcp.rcv_wscale > 14) return types.Error.Invalid;
    if (cfg.tcp.tx_inline_payload_cap == 0) return types.Error.Invalid;
    if (cfg.tcp.tx_inline_payload_cap > 9000) return types.Error.Invalid;
    if (cfg.tcp.default_ctrl_window == 0) return types.Error.Invalid;
    if (cfg.tcp.max_rx_window_bytes == 0) return types.Error.Invalid;
    if (cfg.tcp.icmp_rate_window_frames == 0) return types.Error.Invalid;
    if (cfg.tcp.icmp_rate_budget_frames > cfg.tcp.icmp_rate_window_frames) return types.Error.Invalid;

    // 定时器容量必须是 2 的幂，且不得超过时间轮硬上限
    // （initWithCapacity 内部仅用 std.debug.assert 约束，ReleaseFast 下不生效）
    if (cfg.tables.timer_capacity == 0) return types.Error.Invalid;
    if ((cfg.tables.timer_capacity & (cfg.tables.timer_capacity - 1)) != 0) return types.Error.Invalid;
    if (cfg.tables.timer_capacity > timer_mod.MAX_TIMERS) return types.Error.Invalid;

    // 重组与 SYN Cookie 验证
    if (cfg.reassembly.ipv4_max_entries == 0 or cfg.reassembly.ipv4_max_entries > 65536) return types.Error.Invalid;
    if (cfg.reassembly.ipv4_timeout_ns == 0) return types.Error.Invalid;
    if (cfg.reassembly.ipv6_max_entries == 0 or cfg.reassembly.ipv6_max_entries > 65536) return types.Error.Invalid;
    if (cfg.reassembly.ipv6_timeout_ns == 0) return types.Error.Invalid;
    if (cfg.tcp.syn_cookie_slot_seconds == 0) return types.Error.Invalid;
    if (cfg.tcp.syn_cookie_accepted_slots == 0) return types.Error.Invalid;

    // 网络接口验证
    if (cfg.iface.mtu < 64 or cfg.iface.mtu > 9000) return types.Error.Invalid;
}

/// 计算大于等于 value 的最小 2 的幂（与 `SessionTable.nextPow2AtLeast` 同口径）
/// 入参已由 `validate()` 限定在 1..1048576，不会溢出
fn nextPow2AtLeast(value: u32) u32 {
    if (value <= 1) return 1;
    var p: u32 = 1;
    while (p < value) : (p <<= 1) {}
    return p;
}

/// 计算所需内存大小
/// 计算所需内存大小
///
/// 口径（2026-10-31，fix-plan ZL-08/ZL-09）：
/// - 句柄槽位与 `SessionTable.totalHandleSlots()` 一致：
///   `nextPow2(max_tcp_conn) + nextPow2(max_udp_sessions) + 1`。
///   监听器从同一批 TCP 槽位分配，不额外增加 `max_listeners`（旧公式高估）。
/// - 会话内存按真实结构体尺寸（热条目 + 冷数据）估算；旧的 1024 B/连接是低估。
/// - accept backlog 每监听器一份、首包时才分配，但必须计入预算。
/// - 不含 `RouteTable` 的 64 MiB DXR 一级表（首次 `addRoute` 时才分配）。
pub fn calculateMemorySize(cfg: *const Config) u64 {
    const buffer_mem = @as(u64, pool_mod.BUFFER_SIZE_2048) * @as(u64, cfg.memory.pool_size_2048) +
        @as(u64, pool_mod.BUFFER_SIZE_512) * @as(u64, cfg.memory.pool_size_512) +
        @as(u64, pool_mod.BUFFER_SIZE_256) * @as(u64, cfg.memory.pool_size_256);

    const tcp_slots = nextPow2AtLeast(cfg.tables.max_tcp_conn);
    const udp_slots = nextPow2AtLeast(cfg.tables.max_udp_sessions);
    const session_mem = @as(u64, tcp_slots) * (@sizeOf(session_table_mod.TcpSessionEntry) + @sizeOf(session_table_mod.TcpSession)) +
        @as(u64, udp_slots) * (@sizeOf(session_table_mod.UdpSessionEntry) + @sizeOf(session_table_mod.UdpSession));
    const listener_mem = @as(u64, cfg.tables.max_listeners) * 128;
    const arp_mem = @as(u64, cfg.tables.max_arp_entries) * 64;
    const ndp_mem = @as(u64, cfg.tables.max_ndp_entries) * 96;

    const event_capacity = @as(u64, @intCast(@min(cfg.tables.max_events, engine_helpers.MAX_PENDING_EVENTS)));
    const event_mem = event_capacity * @sizeOf(event_mod.Event);

    // accept backlog：惰性分配，但按最坏情况计入（每个监听器最多 max_pending_accepts 项）
    const backlog_capacity = @min(@as(u64, cfg.tables.max_pending_accepts), @as(u64, session_table_mod.TcpSession.MAX_PENDING_ACCEPTS));
    const backlog_mem = @as(u64, cfg.tables.max_listeners) * backlog_capacity * @sizeOf(session_table_mod.TcpSession.PendingAccept);

    const handle_slots = @as(u64, tcp_slots) + @as(u64, udp_slots) + 1;
    const rx_queue_mem = handle_slots * @as(u64, cfg.tables.max_rx_frames_per_conn) * @sizeOf(deliver_mod.RxEntry);
    const rx_ring_ptr_mem = handle_slots * @sizeOf(?*u8);
    const rx_ring_storage_mem = handle_slots * @sizeOf(spsc_ring_mod.SpscRing);
    const rx_ring_mem = @as(u64, cfg.tables.max_tcp_conn) * @as(u64, cfg.tables.default_ring_capacity) * @sizeOf(?*u8);
    const tx_ring_mem = @as(u64, cfg.tables.max_pending_tx) * @sizeOf(?*u8);

    return buffer_mem + session_mem + listener_mem + arp_mem + ndp_mem + event_mem + backlog_mem +
        rx_queue_mem + rx_ring_ptr_mem + rx_ring_storage_mem + rx_ring_mem + tx_ring_mem + 1048576;
}

test "config: config validation" {
    const testing = @import("std").testing;

    var cfg = defaultConfig();
    try validate(&cfg);

    cfg.tables.max_tcp_conn = 0;
    try testing.expectError(types.Error.Invalid, validate(&cfg));

    cfg = defaultConfig();
    cfg.memory.buffer_size = 32;
    try testing.expectError(types.Error.Invalid, validate(&cfg));

    cfg = defaultConfig();
    cfg.memory.prealloc_buffers = 0;
    try testing.expectError(types.Error.Invalid, validate(&cfg));

    cfg = defaultConfig();
    cfg.tables.max_pending_tx = 0;
    try testing.expectError(types.Error.Invalid, validate(&cfg));

    cfg = defaultConfig();
    cfg.tables.max_pending_tx = 3;
    try testing.expectError(types.Error.Invalid, validate(&cfg));

    cfg = defaultConfig();
    cfg.tables.max_ooo_bytes = 0;
    try testing.expectError(types.Error.Invalid, validate(&cfg));

    cfg = defaultConfig();
    cfg.memory.packet_headroom = cfg.memory.buffer_size;
    try testing.expectError(types.Error.Invalid, validate(&cfg));

    cfg = defaultConfig();
    cfg.tables.default_ring_capacity = 1000;
    try testing.expectError(types.Error.Invalid, validate(&cfg));

    cfg = defaultConfig();
    cfg.tables.max_rx_frames_per_conn = 1000;
    try testing.expectError(types.Error.Invalid, validate(&cfg));

    cfg = defaultConfig();
    cfg.tables.default_ring_capacity = 2048;
    cfg.tables.max_rx_frames_per_conn = 1024;
    try testing.expectError(types.Error.Invalid, validate(&cfg));

    // 2 的幂但超出 u16 形参容量
    cfg = defaultConfig();
    cfg.tables.max_rx_frames_per_conn = 65536;
    try testing.expectError(types.Error.Invalid, validate(&cfg));

    // 2 的幂但超出时间轮硬上限
    cfg = defaultConfig();
    cfg.tables.timer_capacity = 131072;
    try testing.expectError(types.Error.Invalid, validate(&cfg));

    cfg = defaultConfig();
    cfg.timers.tcp_persist_interval_ms = 0;
    try testing.expectError(types.Error.Invalid, validate(&cfg));

    cfg = defaultConfig();
    cfg.tcp.tx_inline_payload_cap = 10000;
    try testing.expectError(types.Error.Invalid, validate(&cfg));

    cfg = defaultConfig();
    cfg.tcp.icmp_rate_budget_frames = cfg.tcp.icmp_rate_window_frames + 1;
    try testing.expectError(types.Error.Invalid, validate(&cfg));

    cfg = defaultConfig();
    cfg.iface.mtu = 63;
    try testing.expectError(types.Error.Invalid, validate(&cfg));

    cfg = defaultConfig();
    cfg.iface.mtu = 9001;
    try testing.expectError(types.Error.Invalid, validate(&cfg));

    // 固定 slab：max_buffers 必须等于三级池之和，prealloc_buffers 必须等于 max_buffers
    cfg = defaultConfig();
    cfg.memory.max_buffers += 1;
    try testing.expectError(types.Error.Invalid, validate(&cfg));

    cfg = defaultConfig();
    cfg.memory.prealloc_buffers -= 1;
    try testing.expectError(types.Error.Invalid, validate(&cfg));

    // Nagle 未实现：开成 true 必须显式拒绝，而不是静默无效
    cfg = defaultConfig();
    cfg.tcp.enable_nagle = true;
    try testing.expectError(types.Error.NotSupported, validate(&cfg));

    // 延迟 ACK 上限：默认 40ms，RFC 1122 §4.2.3.2 要求 ≤500ms 且不能为 0
    cfg = defaultConfig();
    try testing.expectEqual(@as(u32, 40), cfg.tcp.delayed_ack_timeout_ms);
    try validate(&cfg);
    cfg.tcp.delayed_ack_timeout_ms = 500;
    try validate(&cfg);
    cfg.tcp.delayed_ack_timeout_ms = 0;
    try testing.expectError(types.Error.Invalid, validate(&cfg));
    cfg.tcp.delayed_ack_timeout_ms = 501;
    try testing.expectError(types.Error.Invalid, validate(&cfg));
}

test "config: config validation flexible ranges" {
    // 测试灵活配置范围 - 允许不同缓冲区大小
    var cfg = defaultConfig();
    cfg.tables.max_tcp_conn = 1000; // 不再限制为 MAX_SESSIONS
    try validate(&cfg);

    cfg = defaultConfig();
    cfg.tables.max_udp_sessions = 50000; // 允许更大范围
    try validate(&cfg);

    cfg = defaultConfig();
    cfg.tcp.tx_inline_payload_cap = 9000; // 支持 Jumbo Frame
    try validate(&cfg);
}

test "config: memory calculation" {
    const testing = @import("std").testing;

    var cfg = defaultConfig();
    const mem_size = calculateMemorySize(&cfg);

    try testing.expect(mem_size > 0);

    var cfg_more_rx_queue = cfg;
    cfg_more_rx_queue.tables.max_rx_frames_per_conn *= 2;
    try testing.expect(calculateMemorySize(&cfg_more_rx_queue) > mem_size);

    var cfg_more_events = cfg;
    cfg_more_events.tables.max_events = 16384;
    try testing.expect(calculateMemorySize(&cfg_more_events) > mem_size);

    var cfg_more_tx = cfg;
    cfg_more_tx.tables.max_pending_tx *= 2;
    try testing.expect(calculateMemorySize(&cfg_more_tx) > mem_size);
}

test "config: calculateMemorySize counts accept backlog and real session structs" {
    const testing = @import("std").testing;

    const base = defaultConfig();
    const base_mem = calculateMemorySize(&base);

    // backlog 项：每监听器一份，68 B × min(max_pending_accepts, 65536)
    var more_pending = base;
    more_pending.tables.max_pending_accepts = base.tables.max_pending_accepts + 100;
    const pending_delta = calculateMemorySize(&more_pending) - base_mem;
    try testing.expectEqual(
        @as(u64, base.tables.max_listeners) * 100 * @sizeOf(session_table_mod.TcpSession.PendingAccept),
        pending_delta,
    );

    // max_listeners 不再额外增加句柄槽位（旧公式高估），只多出 listener_mem + backlog
    var more_listeners = base;
    more_listeners.tables.max_listeners = base.tables.max_listeners * 2;
    const listener_delta = calculateMemorySize(&more_listeners) - base_mem;
    const expected_per_listener = @as(u64, 128) +
        @as(u64, base.tables.max_pending_accepts) * @sizeOf(session_table_mod.TcpSession.PendingAccept);
    try testing.expectEqual(@as(u64, base.tables.max_listeners) * expected_per_listener, listener_delta);
}
