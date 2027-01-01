//! TCP 会话表模块。
///
/// 功能说明：
/// - 定义 TCP 会话表的热/冷数据类型（TcpSessionEntry / TcpSession）
/// - 实现 TCP 特定的会话查找函数和 PCB 索引管理
/// - 支持 IPv6 精确连接哈希表（独立哈希，避免 IPv4/IPv6 互相干扰）
/// - 提供句柄生成、PCB 索引/去索引等辅助函数
const std = @import("std");
const core = @import("../core/types.zig");
const types = @import("types.zig");
const common = @import("common.zig");
const tcp_mod = @import("../l4/tcp/tcp.zig");
const buffer_mod = @import("../mem/buffer.zig");
const scoreboard_mod = @import("../l4/tcp/tcp_scoreboard.zig");
const bbr_mod = @import("../cc/bbr.zig");
const bbr2_mod = @import("../cc/bbr2.zig");
const newreno_mod = @import("../l4/tcp/cc_newreno.zig");
const cubic_mod = @import("../l4/tcp/cc_cubic.zig");
const traits_mod = @import("../core/traits.zig");

/// TCP 会话热数据（每次数据包处理都需要访问）
pub const TcpSessionEntry = struct {
    /// 最后接收数据的时间戳 (ns)
    last_rx_ns: u64 = 0,
    /// 句柄索引
    slot_index: types.HandleIndex = 0,
    /// 套接字 ID
    socket_id: types.SocketId = 0,
    /// PCB ID（用于定时器查找）
    pcb_id: types.PcbId = 0,
    /// 连接代数（句柄验证）
    conn_generation: types.HandleGeneration = 0,
    /// 监听器代数（句柄验证）
    listener_generation: types.HandleGeneration = 0,
    /// 等待连接链表 next 指针
    next_pending: u32 = common.INVALID_IDX,
    /// 哈希冲突链表 next 指针
    next: u32 = common.INVALID_IDX,
    /// 监听器链表 next 指针
    next_listener: u32 = common.INVALID_IDX,
    /// PCB 五元组键
    key: types.PcbKey = .{ .proto = .tcp, .family = .ipv4, .local_ip = 0, .local_port = 0, .remote_ip = 0, .remote_port = 0 },
    /// 地址族（IPv4/IPv6）
    addr_family: types.AddressFamily = .ipv4,
    /// 引擎内部会话状态
    state: common.SessionState = .closed,
    /// TCP 协议状态
    tcp_state: types.TcpState = .closed,
    /// 快速路径掩码（用于快速匹配期望的序列号）
    fast_path_mask: u32 = 0,
    /// 快速路径期望序列号
    fast_path_expected: u32 = 0,
    /// 会话是否在使用中
    in_use: bool = false,

    // TCP 控制块热字段（P1-2: 每次数据包处理直接访问，消除冷结构 cache miss）
    /// 未确认的最小序列号（最老的未确认字节）
    snd_una: u32 = 0,
    /// 下一个要发送的序列号
    snd_nxt: u32 = 0,
    /// 发送窗口大小
    snd_wnd: u32 = 0,
    /// RFC 5961 §4：发送窗口右边界高水位
    snd_hiwat: u32 = 0,
    /// 期望接收的下一个序列号
    rcv_nxt: u32 = 0,
    /// 接收窗口大小
    rcv_wnd: u32 = 0,
    /// 最后确认的序列号
    last_ack: u32 = 0,
    /// Duplicate ACK 计数
    dup_ack_cnt: u8 = 0,
    /// 发送窗口缩放因子
    snd_wscale: u8 = 0,
    /// 接收窗口缩放因子
    rcv_wscale: u8 = 0,
    /// 是否启用窗口缩放
    wscale_ok: bool = false,
    /// 对端通告的 MSS（0 = 未协商，按本端 MSS 处理）
    peer_mss: u16 = 0,
    /// 实际发送分段上限（= min(本端 MSS, peer_mss)）
    snd_mss: u16 = 0,
    /// 未确认报文计数（延时 ACK 判定）
    unacked_pkts: u8 = 0,
    /// 是否存在乱序数据（快速路径检查避免读取冷结构 ooo_bytes）
    has_ooo: bool = false,
    /// RFC 3168 ECN 支持协商状态
    ecn_enabled: bool = false,
    /// 接收端收到 CE 标记后需要向发送方回显 ECE 标志
    ecn_echo: bool = false,

    /// 生成连接句柄
    pub fn connHandle(self: *const TcpSessionEntry) types.ConnHandle {
        return .{ .slot = self.slot_index, .generation = self.conn_generation };
    }

    /// 生成监听器句柄
    pub fn listenerHandle(self: *const TcpSessionEntry) types.ListenerHandle {
        return .{ .slot = self.slot_index, .generation = self.listener_generation };
    }
};

/// 等待接受连接的回调信息
pub const PendingAccept = struct {
    local_ip: u32 = 0,
    local_ip6: [16]u8 = [_]u8{0} ** 16,
    remote_ip: u32 = 0,
    remote_ip6: [16]u8 = [_]u8{0} ** 16,
    remote_port: u16 = 0,
    rcv_nxt: u32 = 0,
    /// 服务器的发送序列号（ISN + 1），从 SYN Cookie ACK 的 ack_num 恢复
    snd_nxt: u32 = 0,
    peer_mac: [6]u8 = [_]u8{0} ** 6,
    /// 收到该 SYN 的 AF_XDP queue id，用于 accept 时设置 session.rx_queue_id
    rx_queue_id: u16 = 0,
    /// 已预建 session 的 conn handle（SYN Cookie 纯 ACK 路径）（P0-FIX 2026-08-04）。
    conn_id: @import("../session/types.zig").ConnHandle = .{ .slot = 0, .generation = 0 },
    ecn_enabled: bool = false,
};

/// 最大等待接受连接数 (单连接维度的backlog槽位数，解耦后支持 65536)
pub const GLOBAL_MAX_PENDING_ACCEPTS: u32 = 65536;
pub const TablePendingAccept = PendingAccept;

/// TCP 会话冷数据（仅在连接建立/关闭时访问，或低频访问的字段）
pub const TcpSession = struct {
    pub const PendingAccept = TablePendingAccept;
    pub const MAX_PENDING_ACCEPTS = GLOBAL_MAX_PENDING_ACCEPTS;

    /// 未确认的最小序列号（最老的未确认字节）
    snd_una: u32 = 0,
    /// 下一个要发送的序列号
    snd_nxt: u32 = 0,
    /// 发送窗口大小
    snd_wnd: u32 = 0,
    /// RFC 5961 §4：发送窗口右边界高水位（snd_una + snd_wnd 的历史最大值），
    /// 用于判定新通告窗口是否扩展了右边界，防止离路伪造 ACK 将窗口恶意缩小。
    snd_hiwat: u32 = 0,
    /// RFC 5961：challenge ACK 速率限制——当前统计窗口起始时间（ns）
    challenge_win_start_ns: u64 = 0,
    /// RFC 5961：当前统计窗口内已发送的 challenge ACK 数
    challenge_cnt: u32 = 0,
    /// 期望接收的下一个序列号
    rcv_nxt: u32 = 0,
    /// 接收窗口大小
    rcv_wnd: u32 = 0,
    /// 最后确认的序列号
    last_ack: u32 = 0,
    /// Duplicate ACK 计数
    dup_ack_cnt: u8 = 0,
    /// 重传计数
    retrans_count: u8 = 0,
    /// 是否已发送快速重传
    fast_retx_sent: bool = false,
    /// 连接是否已被应用层 accept 获取（主动打开或 accept 后置为 true）
    is_accepted: bool = false,
    /// 是否已计入 DosProtector 的每 IP 连接计数（关闭时精确释放）
    dos_per_ip_counted: bool = false,
    /// 是否启用 SACK
    sack_permitted: bool = false,
    /// RFC 3168 ECN 支持协商状态（三次握手均通告 ECN）
    ecn_enabled: bool = false,
    /// 接收端收到 CE 标记后需要向发送方回显 ECE 标志
    ecn_echo: bool = false,
    /// 发送端收到 ECE 标志后已降低发送速率，需要在后续数据报文中设置 CWR 标志通知对端
    cwr_needed: bool = false,
    /// 重传超时时间 (ns)
    rto: u64 = 0,
    /// 平滑 RTT
    srtt: u32 = 0,
    /// RTT 方差
    rttvar: u32 = 0,
    /// 接收到的 SACK 块数组
    recv_sack_blocks: [4]tcp_mod.SackBlock = [_]tcp_mod.SackBlock{.{ .left = 0, .right = 0 }} ** 4,
    /// SACK 块数量
    recv_sack_blocks_len: u8 = 0,
    /// 会话专属拥塞控制算法类型（支持 per-connection 独立 CC 状态）
    cc_algo: traits_mod.AlgorithmId = .noop,
    /// BBR 算法实例（per-connection）
    bbr: bbr_mod.Bbr = undefined,
    /// BBRv2 算法实例（per-connection，M4）
    bbr2: bbr2_mod.Bbr2 = undefined,
    /// CUBIC 算法实例（per-connection）
    cubic: cubic_mod.Cubic = undefined,
    /// NewReno 算法实例（per-connection）
    newreno: newreno_mod.NewReno = undefined,
    /// RFC 6675 SACK 记分板
    scoreboard: scoreboard_mod.Scoreboard = scoreboard_mod.Scoreboard.init(),
    /// 重传链表头
    rtx_list: ?*buffer_mod.PacketBuf = null,
    /// 重传链表尾
    rtx_tail: ?*buffer_mod.PacketBuf = null,
    /// 当前 RTO 重传定时器 ID（0 = 未挂）用于单飞语义：重新调度前先取消旧定时器，
    /// 避免每个 ACK 都重复挂一个相同 pcb 的重传定时器（93 conn → timer heap 1400 的根因）。
    rtx_timer_id: u32 = 0,
    /// TLP (RFC 8375) 尾探定时器 ID（0 = 未挂），与 rtx_timer_id 同单飞模式：
    /// 重新调度前先取消旧 id。仅在 cfg.tcp.enable_tlp 时挂载（默认关）。
    tlp_timer_id: u32 = 0,
    /// 当前尾丢探测周期内已发送的 TLP 探测次数（收到推进 ACK 时清零）。
    tlp_probes_sent: u8 = 0,
    /// 延时 ACK 上限定时器 ID（0 = 未挂）。RFC 1122 §4.2.3.2 要求延迟 ACK
    /// 不得超过 500ms：单段到达但响应尚未发出（无法搭载 ACK）时，到期必须补发。
    delayed_ack_timer_id: u32 = 0,
    /// 乱序链表头
    ooo_list: ?*buffer_mod.PacketBuf = null,
    /// 乱序数据总字节数
    ooo_bytes: u32 = 0,
    /// 快速乱序槽位（8 个固定槽位）
    ooo_slots: [8]?*buffer_mod.PacketBuf = [_]?*buffer_mod.PacketBuf{null} ** 8,
    /// 位图乱序槽位占用标记
    ooo_bitmap: u64 = 0,
    /// 位图乱序基索引
    ooo_bitmap_base: u8 = 0,
    /// 位图乱序数据槽位（64 个槽位）
    ooo_bitmap_slots: [64]?*buffer_mod.PacketBuf = [_]?*buffer_mod.PacketBuf{null} ** 64,
    /// 最近收到的 TSval
    ts_recent: u32 = 0,
    /// TS_recent 更新时间戳
    ts_recent_update: u64 = 0,
    /// Keepalive 探测次数
    keepalive_probe_count: u8 = 0,
    /// 未确认的报文数量
    unacked_pkts: u32 = 0,
    /// 是否启用时间戳选项
    ts_enabled: bool = false,
    /// 是否启用窗口缩放
    wscale_ok: bool = false,
    /// 发送窗口缩放因子
    snd_wscale: u8 = 0,
    /// 接收窗口缩放因子
    rcv_wscale: u8 = 0,
    /// 对端通告的 MSS（0 = 未协商，按本端 MSS 处理）
    peer_mss: u16 = 0,
    /// 实际发送分段上限（= min(本端 MSS, peer_mss)）
    snd_mss: u16 = 0,
    /// 对端 MAC 地址（用于二层转发）
    dst_mac: [6]u8 = [_]u8{0} ** 6,
    /// 对端 IPv6 地址
    remote_ip6: [16]u8 = [_]u8{0} ** 16,
    /// 监听器专属 Backlog 缓冲切片 (仅作为监听器且有入向连接时按需惰性分配)
    backlog: ?[]TablePendingAccept = null,
    /// Backlog 环容量（首次入队时按 max_pending_accepts 定容；0 表示尚未分配）
    backlog_capacity: u32 = 0,
    /// 等待接受连接环头指针
    pending_accept_head: u32 = 0,
    /// 等待接受连接环长度
    pending_accept_len: u32 = 0,
    /// 待处理 accept 控制可能被 App 控制路径触碰，
    /// 同时协议 worker 正在移除 cookie 表项。
    pending_accept_lock: std.atomic.Value(bool) = std.atomic.Value(bool).init(false),
    /// 待处理连接的本地 IP
    pending_local_ip: u32 = 0,
    /// 待处理连接的远程 IP
    pending_remote_ip: u32 = 0,
    /// 待处理连接的远程 IPv6
    pending_remote_ip6: [16]u8 = [_]u8{0} ** 16,
    /// 待处理连接的远程端口
    pending_remote_port: u16 = 0,
    /// 待处理连接的接收序列号
    pending_rcv_nxt: u32 = 0,
    /// 待处理连接的对端 MAC
    pending_peer_mac: [6]u8 = [_]u8{0} ** 6,
    /// 是否有待处理连接
    pending_valid: bool = false,
    /// ACK 报文模板
    ack_template: [54]u8 = [_]u8{0} ** 54,
    /// ACK 模板是否有效
    ack_template_valid: bool = false,
    /// ACK 模板头部预留空间
    ack_template_headroom: u16 = 0,
    /// 收到该连接包的 AF_XDP 队列 ID
    rx_queue_id: u16 = 0,
    /// 位于 SessionTable.ipv4_wildcard_slots 中的位置下标（common.INVALID_IDX 表示未入通配表，用于 O(1) 清收）
    wildcard_slot_pos: u32 = common.INVALID_IDX,

    // 临时诊断字段（ZLSTACK_TCP_SESSION_TRACE=1 时更新；冷数据，默认清零）
    dbg_last_rx_payload_ns: u64 = 0,
    dbg_last_rx_seq: u32 = 0,
    dbg_last_rx_flags: u8 = 0,
    dbg_last_rx_len: u16 = 0,
    dbg_last_send_payload_ns: u64 = 0,
    dbg_last_ack_ns: u64 = 0,
    dbg_last_event_ns: u64 = 0,
    dbg_rx_payloads: u32 = 0,
    dbg_dup_rx: u32 = 0,
    dbg_acks: u32 = 0,
    dbg_sends: u32 = 0,
    dbg_events: u32 = 0,

    pub fn deinit(self: *TcpSession) void {
        if (self.backlog) |slice| {
            std.heap.page_allocator.free(slice);
            self.backlog = null;
        }
    }

    fn getBacklogSlice(self: *const TcpSession) ?[]TablePendingAccept {
        return self.backlog;
    }

    fn ensureBacklogSlice(self: *TcpSession, max_limit: u32) ?[]TablePendingAccept {
        if (self.backlog == null) {
            const capacity = std.math.clamp(max_limit, 1, GLOBAL_MAX_PENDING_ACCEPTS);
            self.backlog = std.heap.page_allocator.alloc(TablePendingAccept, capacity) catch return null;
            @memset(self.backlog.?, TablePendingAccept{});
            self.backlog_capacity = capacity;
        }
        return self.backlog;
    }

    /// 环取模基数（与 ensureBacklogSlice 分配的容量保持一致）
    fn backlogRingCapacity(self: *const TcpSession) u32 {
        return if (self.backlog_capacity == 0) GLOBAL_MAX_PENDING_ACCEPTS else self.backlog_capacity;
    }

    /// 初始化连接级专属拥塞控制算法实例
    /// 参数 init_cwnd_segments: 来自 `cfg.tcp.init_cwnd_segments`，作为 CC 初始拥塞窗口（传 0 时用算法内置默认值）
    pub fn initCc(self: *TcpSession, algo: traits_mod.AlgorithmId, mss: u32, now_ns: u64, init_cwnd_segments: u32) void {
        self.cc_algo = algo;
        switch (algo) {
            .bbr => {
                self.bbr = bbr_mod.Bbr.initWithCwnd(mss, init_cwnd_segments, now_ns);
            },
            .newreno => {
                self.newreno = newreno_mod.NewReno.initWithCwnd(mss, init_cwnd_segments);
            },
            .cubic => {
                self.cubic = cubic_mod.Cubic.initWithCwnd(mss, init_cwnd_segments);
            },
            .bbr2 => {
                self.bbr2 = bbr2_mod.Bbr2.initWithCwnd(mss, init_cwnd_segments, now_ns);
            },
            // .bbr2 的真实实例化在 M4 接入（cc/bbr2.zig）；现阶段回退到引擎级 fallback
            .noop, .custom => {},
        }
    }

    /// 获取连接专属拥塞控制接口（若为 .noop 或未初始化，回退到 fallback 默认实例）
    pub fn getCc(self: *TcpSession, fallback: traits_mod.CongestionControl) traits_mod.CongestionControl {
        return switch (self.cc_algo) {
            .bbr => self.bbr.interface(),
            .cubic => self.cubic.interface(),
            .newreno => self.newreno.interface(),
            .bbr2 => self.bbr2.interface(),
            // .bbr2 在 M4 接入前回退到引擎级 fallback
            .noop, .custom => fallback,
        };
    }

    /// 仅清零复用旧槽位时必须重置的指针与标志字段，避免全量 memset。
    pub fn reset(self: *TcpSession) void {
        self.cc_algo = .noop;
        self.dos_per_ip_counted = false;
        self.rtx_list = null;
        self.rtx_tail = null;
        self.rtx_timer_id = 0;
        self.tlp_timer_id = 0;
        self.tlp_probes_sent = 0;
        self.delayed_ack_timer_id = 0;
        self.scoreboard.reset();
        self.ooo_list = null;
        self.ooo_bytes = 0;
        self.recv_sack_blocks_len = 0;
        @memset(std.mem.asBytes(&self.ooo_slots), 0);
        self.ooo_bitmap = 0;
        self.ooo_bitmap_base = 0;
        @memset(std.mem.asBytes(&self.ooo_bitmap_slots), 0);
        self.pending_accept_len = 0;
        self.pending_accept_head = 0;
        // 历史任务10-FIX 2026-09-09: 惰性池化后新槽位的 cold 内存此前未被
        // 全量清零，必须显式复位 pending_accept_lock，否则 spinlock 初值
        // 为未定义内存，cmpxchgWeak(false,...) 永不成功 → 无限自旋。
        self.pending_accept_lock.store(false, .release);
        // 历史任务10-FIX 2026-09-09: 序列号字段必须归零。
        // 原 init @memset(cold,0) 保证了 rcv_nxt/snd_nxt/snd_una 初值为 0，
        // 惰性池化后新槽位为未定义内存；pending-accept 播种逻辑依赖
        // "== 0 表示未初始化"（table.zig createAcceptedTcpHandle 补种），
        // 垃圾值会导致三次握手 ACK 无法正确建立连接（WouldBlock 回归）。
        self.rcv_nxt = 0;
        self.snd_nxt = 0;
        self.snd_una = 0;

        self.pending_valid = false;
        self.ack_template_valid = false;
        self.fast_retx_sent = false;
        self.sack_permitted = false;
        self.ts_enabled = false;
        self.wscale_ok = false;
        // MSS 协商结果随握手刷新，新连接不得复用上一代的 snd_mss。
        self.peer_mss = 0;
        self.snd_mss = 0;
        self.dup_ack_cnt = 0;
        self.retrans_count = 0;
        self.keepalive_probe_count = 0;
        self.unacked_pkts = 0;
        // RFC 5961 状态复位（snd_wnd/rcv_wnd 由握手重新播种，此处仅清高水位与限速计数）
        self.snd_hiwat = 0;
        self.challenge_win_start_ns = 0;
        self.challenge_cnt = 0;
    }

    /// 在不修改监听器队列的情况下，检查是否已排队
    /// 等价的待处理 accept。
    pub fn hasPendingAccept(self: *const TcpSession, pending: TablePendingAccept) bool {
        const mutable = @constCast(self);
        mutable.lockPendingAccept();
        defer mutable.unlockPendingAccept();
        const pool = self.getBacklogSlice() orelse return false;
        var i: u32 = 0;
        while (i < self.pending_accept_len) : (i += 1) {
            const idx = (self.pending_accept_head + i) % self.backlogRingCapacity();
            const p = pool[idx];
            if (p.remote_port == pending.remote_port and p.local_ip == pending.local_ip and p.remote_ip == pending.remote_ip and
                std.mem.eql(u8, &p.remote_ip6, &pending.remote_ip6)) return true;
        }
        return false;
    }

    /// 检查是否排队了任何待处理 accept。
    pub fn hasAnyPendingAccept(self: *const TcpSession) bool {
        const mutable = @constCast(self);
        mutable.lockPendingAccept();
        defer mutable.unlockPendingAccept();
        return self.pending_accept_len > 0;
    }

    /// 将待接受连接信息入队（用于 listen 场景回调通知）
    pub fn enqueuePendingAccept(self: *TcpSession, pending: TablePendingAccept, max_limit: u32) bool {
        self.lockPendingAccept();
        defer self.unlockPendingAccept();
        const pool = self.ensureBacklogSlice(max_limit) orelse return false;

        const limit = @min(max_limit, self.backlogRingCapacity());
        if (self.pending_accept_len >= limit) return false;

        const idx = (self.pending_accept_head + self.pending_accept_len) % self.backlogRingCapacity();
        pool[idx] = pending;
        self.pending_accept_len += 1;
        return true;
    }

    /// 出队等待接受连接信息
    pub fn popPendingAccept(self: *TcpSession) ?TablePendingAccept {
        self.lockPendingAccept();
        defer self.unlockPendingAccept();
        if (self.pending_accept_len == 0) return null;
        const pool = self.getBacklogSlice() orelse return null;
        const idx = self.pending_accept_head;
        const pending = pool[idx];
        self.pending_accept_head = (self.pending_accept_head + 1) % self.backlogRingCapacity();
        self.pending_accept_len -= 1;
        if (self.pending_accept_len == 0) self.pending_accept_head = 0;
        return pending;
    }

    /// 搜索并移除特定的待接受连接信息，使用与末尾交换替代 O(n) 前移。
    /// 由于 pending accept 无顺序要求，换尾删除可避免 ~128 次平均 memmove。
    /// 重复条目只可能由同一 tuple 的近期重传产生（SYN 路径不再（P0-PERF）
    /// enqueue pending accept），因此从尾部（最近入队）反向搜索有界窗口即可
    /// O(1) 命中；未命中时回落到全量线性扫描，保证语义不变。
    pub fn removePendingAccept(self: *TcpSession, family: types.AddressFamily, local_ip: u32, remote_ip: u32, remote_ip6: [16]u8, remote_port: u16) bool {
        self.lockPendingAccept();
        defer self.unlockPendingAccept();
        if (self.pending_accept_len == 0) return false;
        const pool = self.getBacklogSlice() orelse return false;

        const window: u32 = 8;
        const scan_count = @min(self.pending_accept_len, window);
        var back: u32 = 0;
        while (back < scan_count) : (back += 1) {
            const i = self.pending_accept_len - 1 - back;
            const idx = (self.pending_accept_head + i) % self.backlogRingCapacity();
            const p = pool[idx];
            if (p.remote_port == remote_port) {
                var match = false;
                if (family == .ipv4) {
                    if (p.local_ip == local_ip and p.remote_ip == remote_ip) {
                        match = true;
                    }
                } else {
                    if (std.mem.eql(u8, &p.remote_ip6, &remote_ip6)) {
                        match = true;
                    }
                }
                if (match) return self.removePendingAcceptAt(pool, i);
            }
        }
        // 回退：过期表项早于窗口的罕见情况。
        var i: u32 = 0;
        while (i < self.pending_accept_len - scan_count) : (i += 1) {
            const idx = (self.pending_accept_head + i) % self.backlogRingCapacity();
            const p = pool[idx];
            if (p.remote_port == remote_port) {
                var match = false;
                if (family == .ipv4) {
                    if (p.local_ip == local_ip and p.remote_ip == remote_ip) {
                        match = true;
                    }
                } else {
                    if (std.mem.eql(u8, &p.remote_ip6, &remote_ip6)) {
                        match = true;
                    }
                }
                if (match) return self.removePendingAcceptAt(pool, i);
            }
        }
        return false;
    }

    fn lockPendingAccept(self: *TcpSession) void {
        while (self.pending_accept_lock.cmpxchgWeak(false, true, .acquire, .monotonic) != null) {
            std.atomic.spinLoopHint();
        }
    }

    fn unlockPendingAccept(self: *TcpSession) void {
        self.pending_accept_lock.store(false, .release);
    }

    fn removePendingAcceptAt(self: *TcpSession, pool: []TablePendingAccept, i: u32) bool {
        const last_idx = (self.pending_accept_head + self.pending_accept_len - 1) % self.backlogRingCapacity();
        const idx = (self.pending_accept_head + i) % self.backlogRingCapacity();
        if (i != self.pending_accept_len - 1) {
            pool[idx] = pool[last_idx];
        }
        self.pending_accept_len -= 1;
        if (self.pending_accept_len == 0) self.pending_accept_head = 0;
        return true;
    }
};

/// IPv6 TCP 精确连接哈希表
/// 独立于 IPv4 的哈希表，避免 IPv4/IPv6 互相干扰
pub const TcpProtocolTableV6 = struct {
    allocator: std.mem.Allocator,
    buckets: []u32,
    mask: u32,

    /// 初始化 IPv6 哈希表
    pub fn init(allocator: std.mem.Allocator, size: u32) !TcpProtocolTableV6 {
        const buckets = try allocator.alloc(u32, size);
        @memset(buckets, common.INVALID_IDX);
        return .{ .allocator = allocator, .buckets = buckets, .mask = size - 1 };
    }

    /// 释放 IPv6 哈希表
    pub fn deinit(self: *TcpProtocolTableV6) void {
        self.allocator.free(self.buckets);
    }

    /// 计算 IPv6 连接的哈希值
    pub fn hashKey(self: *const TcpProtocolTableV6, key: types.PcbKeyV6, seed: [16]u8) u32 {
        var h = std.hash.Wyhash.init(0);
        h.update(std.mem.asBytes(&key.proto));
        h.update(&key.local_ip);
        h.update(std.mem.asBytes(&key.local_port));
        h.update(&key.remote_ip);
        h.update(std.mem.asBytes(&key.remote_port));
        h.update(&seed);
        return @as(u32, @intCast(h.final() & self.mask));
    }

    /// 绑定 TCP 会话到哈希表，建立五元组索引
    pub fn bind(self: *TcpProtocolTableV6, hot: []TcpSessionEntry, session: *TcpSessionEntry, key: types.PcbKeyV6, seed: [16]u8) void {
        const h1 = self.hashKey(key, seed);
        const slot_idx = @as(u32, @intCast((@intFromPtr(session) - @intFromPtr(hot.ptr)) / @sizeOf(TcpSessionEntry)));
        session.next = common.INVALID_IDX;

        var idx = self.buckets[h1];
        while (idx != common.INVALID_IDX) {
            if (idx == slot_idx) return;
            idx = hot[idx].next;
        }

        session.next = self.buckets[h1];
        self.buckets[h1] = slot_idx;
    }

    /// 从哈希表中解绑 TCP 会话，移除五元组索引
    pub fn unbind(self: *TcpProtocolTableV6, hot: []TcpSessionEntry, session: *TcpSessionEntry, key: types.PcbKeyV6, seed: [16]u8) void {
        const h1 = self.hashKey(key, seed);
        const slot_idx = @as(u32, @intCast((@intFromPtr(session) - @intFromPtr(hot.ptr)) / @sizeOf(TcpSessionEntry)));

        var cur_idx = &self.buckets[h1];
        while (cur_idx.* != common.INVALID_IDX) {
            if (cur_idx.* == slot_idx) {
                cur_idx.* = hot[slot_idx].next;
                session.next = common.INVALID_IDX;
                return;
            }
            cur_idx = &hot[cur_idx.*].next;
        }
        session.next = common.INVALID_IDX;
    }

    /// 根据五元组查找 TCP 会话
    pub fn find(self: *const TcpProtocolTableV6, hot: []TcpSessionEntry, cold: []TcpSession, key: types.PcbKeyV6, seed: [16]u8) ?*TcpSessionEntry {
        const h1 = self.hashKey(key, seed);
        var idx = self.buckets[h1];
        while (idx != common.INVALID_IDX) {
            const s = &hot[idx];
            if (s.in_use and s.addr_family == .ipv6 and s.key.local_port == key.local_port and s.key.remote_port == key.remote_port and std.mem.eql(u8, cold[idx].remote_ip6[0..], key.remote_ip[0..])) {
                return s;
            }
            idx = s.next;
        }
        return null;
    }

    /// 获取最大冲突链长度（哈希碰撞统计）
    pub fn getMaxCollisionChainLength(self: *const TcpProtocolTableV6, hot: []TcpSessionEntry) u32 {
        var max_chain: u32 = 0;
        for (self.buckets) |head_idx| {
            var depth: u32 = 0;
            var idx = head_idx;
            var guard: usize = 0;
            while (idx != common.INVALID_IDX and guard < hot.len) : (guard += 1) {
                if (idx >= hot.len) break;
                depth += 1;
                idx = hot[idx].next;
            }
            if (depth > max_chain) max_chain = depth;
        }
        return max_chain;
    }

    /// 获取哈希桶平均深度 × 100（用于负载因子监控）
    pub fn getAverageBucketDepthX100(self: *const TcpProtocolTableV6, hot: []TcpSessionEntry) u32 {
        var total_depth: u64 = 0;
        var non_empty: u64 = 0;
        for (self.buckets) |head_idx| {
            var depth: u32 = 0;
            var idx = head_idx;
            var guard: usize = 0;
            while (idx != common.INVALID_IDX and guard < hot.len) : (guard += 1) {
                if (idx >= hot.len) break;
                depth += 1;
                idx = hot[idx].next;
            }
            if (depth > 0) {
                total_depth += depth;
                non_empty += 1;
            }
        }
        return if (non_empty == 0) 0 else @intCast((total_depth * 100) / non_empty);
    }
};

/// TCP 协议表包装
pub const TcpTable = struct {
    /// 内部的泛型协议表实例
    inner: common.ProtocolTable(.tcp, TcpSessionEntry, TcpSession),

    /// 初始化 TCP 协议表
    pub fn init(allocator: std.mem.Allocator, size: u32, max_sessions: u32) !TcpTable {
        return TcpTable{
            .inner = try common.ProtocolTable(.tcp, TcpSessionEntry, TcpSession).init(allocator, size, max_sessions),
        };
    }

    /// 释放 UDP 会话表占用的所有内存
    pub fn deinit(self: *TcpTable) void {
        self.inner.deinit();
    }

    /// 获取指定索引的 UDP 会话条目
    pub fn getEntry(self: *TcpTable, idx: u32) *TcpSessionEntry {
        return &self.inner.hot[idx];
    }

    /// 获取指定索引的 UDP 会话控制块
    pub fn getCtrl(self: *TcpTable, idx: u32) *TcpSession {
        return &self.inner.cold[idx];
    }

    /// 根据四元组查找 UDP 会话
    pub fn find(self: *const TcpTable, key: types.PcbKey, seed: [16]u8) ?*TcpSessionEntry {
        return self.inner.find(key, seed);
    }

    /// 分配新的 UDP 会话槽位
    pub fn alloc(self: *TcpTable) !u32 {
        return self.inner.alloc();
    }

    /// 释放 UDP 会话槽位
    pub fn free(self: *TcpTable, idx: u32) void {
        self.inner.free(idx);
    }

    /// 绑定 UDP 会话到哈希表
    pub fn bind(self: *TcpTable, session: *TcpSessionEntry, h1: u32) void {
        self.inner.bind(session, h1);
    }

    /// 计算 UDP 会话键的哈希值
    pub fn hashKey(self: *const TcpTable, key: types.PcbKey, seed: [16]u8) u32 {
        return self.inner.hashKey(key, seed);
    }

    /// 根据连接句柄查找 TCP 会话
    pub fn getByConnHandle(self: *const TcpTable, conn: types.ConnHandle) ?*TcpSessionEntry {
        if (conn.slot == 0 or conn.slot > self.inner.hot.len) return null;
        const s = &self.inner.hot[conn.slot - 1];
        if (s.in_use and s.conn_generation == conn.generation) {
            @prefetch(&self.inner.cold[conn.slot - 1], .{ .rw = .read, .locality = 3, .cache = .data });
            return s;
        }
        return null;
    }

    /// 根据监听器句柄查找监听器会话
    pub fn getByListenerHandle(self: *const TcpTable, listener: types.ListenerHandle) ?*TcpSessionEntry {
        if (listener.slot == 0 or listener.slot > self.inner.hot.len) return null;
        const s = &self.inner.hot[listener.slot - 1];
        if (s.in_use and s.listener_generation == listener.generation) return s;
        return null;
    }
};

/// 索引 PCB ID → 槽位映射（开放寻址法，支持墓碑标记删除）
pub fn indexTcpPcb(pcb_index: []u32, session: *const TcpSessionEntry) void {
    if (session.pcb_id == types.PCB_ID_INVALID) return;

    const slot_idx = session.slot_index - 1;
    const mask: u32 = @as(u32, @intCast(pcb_index.len - 1));
    var pos = session.pcb_id & mask;
    var first_tombstone: u32 = common.INVALID_IDX;
    var probes: usize = 0;
    while (probes < pcb_index.len) : (probes += 1) {
        const existing = pcb_index[pos];
        if (existing == common.INVALID_IDX) {
            const target = if (first_tombstone != common.INVALID_IDX) first_tombstone else pos;
            pcb_index[target] = slot_idx;
            return;
        }
        if (existing == common.TOMBSTONE_IDX) {
            if (first_tombstone == common.INVALID_IDX) first_tombstone = pos;
        } else if (existing == slot_idx) {
            return;
        }
        pos = (pos + 1) & mask;
    }

    if (first_tombstone != common.INVALID_IDX) pcb_index[first_tombstone] = slot_idx;
}

/// 移除 PCB ID 索引（backward-shift 删除，不产生墓碑）
/// 长时间连接 churn 下墓碑累积会让线性探测退化为 O(table_size)；删除后把后续
/// 探测链上仍能回移到空洞的条目前移，保持空槽终止条件。
pub fn removeTcpPcbIndex(pcb_index: []u32, tcp_hot: []const TcpSessionEntry, pcb_id: types.PcbId, slot_idx: u32) void {
    if (pcb_id == types.PCB_ID_INVALID) return;

    const mask: u32 = @as(u32, @intCast(pcb_index.len - 1));
    var pos = pcb_id & mask;
    var probes: usize = 0;
    while (probes < pcb_index.len) : (probes += 1) {
        const existing = pcb_index[pos];
        if (existing == common.INVALID_IDX) return;
        if (existing == slot_idx) {
            var hole = pos;
            var j = (pos + 1) & mask;
            var shift_guard: usize = 0;
            while (shift_guard < pcb_index.len) : (shift_guard += 1) {
                const next_slot = pcb_index[j];
                if (next_slot == common.INVALID_IDX) break;
                if (next_slot != common.TOMBSTONE_IDX and next_slot < tcp_hot.len) {
                    const home = tcp_hot[next_slot].pcb_id & mask;
                    const dist_j = (j -% home) & mask;
                    const dist_hole = (j -% hole) & mask;
                    if (dist_j >= dist_hole) {
                        pcb_index[hole] = next_slot;
                        hole = j;
                    }
                }
                j = (j + 1) & mask;
            }
            pcb_index[hole] = common.INVALID_IDX;
            return;
        }
        pos = (pos + 1) & mask;
    }
}

/// 根据 PCB ID 查找 TCP 会话（使用开放寻址哈希查找）
pub fn getByPcb(pcb_index: []const u32, tcp_hot: []const TcpSessionEntry, pcb_id: types.PcbId) ?*TcpSessionEntry {
    if (pcb_id == types.PCB_ID_INVALID) return null;
    const mask: u32 = @as(u32, @intCast(pcb_index.len - 1));
    var pos = pcb_id & mask;
    var probes: usize = 0;
    while (probes < pcb_index.len) : (probes += 1) {
        const slot_idx = pcb_index[pos];
        if (slot_idx == common.INVALID_IDX) return null;
        if (slot_idx != common.TOMBSTONE_IDX and slot_idx < tcp_hot.len) {
            const s = &tcp_hot[slot_idx];
            if (s.in_use and s.pcb_id == pcb_id) return @constCast(s);
        }
        pos = (pos + 1) & mask;
    }
    return null;
}

test "tcp_table: PendingAccept backlog 按 max_pending_accepts 定容" {
    const testing = std.testing;
    const p = TablePendingAccept{ .remote_port = 1234 };

    // 默认配置 256 → 256×68B ≈ 17 KiB（此前固定 65536 项 ≈ 4.25 MiB）
    var small = TcpSession{};
    defer small.deinit();
    try testing.expect(small.enqueuePendingAccept(p, 4));
    try testing.expectEqual(@as(u32, 4), small.backlog_capacity);
    try testing.expectEqual(@as(usize, 4), small.backlog.?.len);
    try testing.expect(small.enqueuePendingAccept(p, 4));
    try testing.expect(small.enqueuePendingAccept(p, 4));
    try testing.expect(small.enqueuePendingAccept(p, 4));
    // 达到配置上限后拒绝，而不是越界写入
    try testing.expect(!small.enqueuePendingAccept(p, 4));
    try testing.expectEqual(@as(u32, 4), small.pending_accept_len);

    // max_limit 大于已分配容量时按实际容量截断，不会越界写入
    var large = TcpSession{};
    defer large.deinit();
    try testing.expect(large.enqueuePendingAccept(p, 8));
    try testing.expectEqual(@as(u32, 8), large.backlog_capacity);
    var i: u32 = 1;
    while (i < 8) : (i += 1) try testing.expect(large.enqueuePendingAccept(p, 8));
    try testing.expect(!large.enqueuePendingAccept(p, 1024));
    try testing.expectEqual(@as(u32, 8), large.pending_accept_len);
    try testing.expectEqual(@as(usize, 8), large.backlog.?.len);
}


test "tcp_table: PCB 索引 backward-shift 删除不累积墓碑且保持探测链" {
    const testing = std.testing;
    const group = struct {
        fn run() !void {
            const n: usize = 8;
            var hot = [_]TcpSessionEntry{.{}} ** n;
            var pcb_index = [_]u32{common.INVALID_IDX} ** n;

            // 构造同一 home 槽的探测链（pcb_id 相差表长）
            const ids = [_]u32{ 1, 1 + n, 1 + 2 * n, 2, 2 + n };
            for (ids, 0..) |id, i| {
                hot[i].pcb_id = id;
                hot[i].in_use = true;
                hot[i].slot_index = @intCast(i + 1);
                indexTcpPcb(&pcb_index, &hot[i]);
            }

            // 删除链中间条目后，后续条目仍可被查找
            removeTcpPcbIndex(&pcb_index, &hot, ids[1], 1);
            hot[1].in_use = false;
            for (ids, 0..) |id, i| {
                if (i == 1) continue;
                const found = getByPcb(&pcb_index, &hot, id) orelse return error.MissingBeforeCompaction;
                try testing.expectEqual(@as(u32, @intCast(i)), found.slot_index - 1);
            }
            try testing.expect(getByPcb(&pcb_index, &hot, ids[1]) == null);

            // 反复删除/插入后表中不应留下 TOMBSTONE，探测长度保持有界
            var next_id: u32 = 1 + 3 * n;
            for (0..200) |step| {
                const idx = step % ids.len;
                if (hot[idx].in_use) {
                    removeTcpPcbIndex(&pcb_index, &hot, hot[idx].pcb_id, @intCast(idx));
                    hot[idx].in_use = false;
                }
                hot[idx].pcb_id = next_id;
                hot[idx].in_use = true;
                hot[idx].slot_index = @intCast(idx + 1);
                next_id += 1;
                indexTcpPcb(&pcb_index, &hot[idx]);
                for (&pcb_index) |slot| {
                    if (slot == common.TOMBSTONE_IDX) return error.TombstoneCreated;
                }
                for (hot) |h| {
                    if (!h.in_use) continue;
                    _ = getByPcb(&pcb_index, &hot, h.pcb_id) orelse return error.LostAfterChurn;
                }
            }
        }
    };
    try group.run();
}

test "tcp_table: PCB index long collision cluster delete/reinsert stress" {
    const testing = std.testing;
    const n: usize = 64;
    var hot = [_]TcpSessionEntry{.{}} ** n;
    var pcb_index = [_]u32{common.INVALID_IDX} ** n;

    // 32 个 key 全部映射到同一个 home 槽（pcb_id 相差 64）
    for (0..32) |k| {
        const pcb_id: u32 = 1 + @as(u32, @intCast(k)) * @as(u32, @intCast(n));
        hot[k].pcb_id = pcb_id;
        hot[k].slot_index = @intCast(k + 1);
        hot[k].in_use = true;
        indexTcpPcb(&pcb_index, &hot[k]);
    }
    try testing.expectEqual(@as(usize, 32), countNonEmpty(&pcb_index));

    // 交替删除偶数槽，验证删除链中间条目后剩余条目全部可查且无墓碑
    for (0..32) |k| {
        if (k % 2 == 0) {
            const pcb_id = hot[k].pcb_id;
            removeTcpPcbIndex(&pcb_index, &hot, pcb_id, @intCast(k));
            hot[k].in_use = false;
        }
    }
    for (&pcb_index) |slot| try testing.expect(slot != common.TOMBSTONE_IDX);
    for (0..32) |k| {
        if (k % 2 == 0) {
            try testing.expect(getByPcb(&pcb_index, &hot, hot[k].pcb_id) == null);
        } else {
            const got = getByPcb(&pcb_index, &hot, hot[k].pcb_id) orelse return error.LookupFailed;
            try testing.expectEqual(@as(u32, @intCast(k)), got.slot_index - 1);
        }
    }

    // 删除剩余条目并反复插入/删除，最终表必须回到全空且无墓碑
    for (0..32) |k| {
        if (k % 2 == 1) {
            removeTcpPcbIndex(&pcb_index, &hot, hot[k].pcb_id, @intCast(k));
            hot[k].in_use = false;
        }
    }
    try testing.expectEqual(@as(usize, 0), countNonEmpty(&pcb_index));
    var next_id: u32 = 1 + 32 * @as(u32, @intCast(n));
    for (0..200) |step| {
        const slot: usize = step % 32;
        if (hot[slot].in_use) {
            removeTcpPcbIndex(&pcb_index, &hot, hot[slot].pcb_id, @intCast(slot));
            hot[slot].in_use = false;
        }
        hot[slot].pcb_id = next_id;
        hot[slot].slot_index = @intCast(slot + 1);
        hot[slot].in_use = true;
        next_id += 1;
        indexTcpPcb(&pcb_index, &hot[slot]);
        for (&pcb_index) |idx| try testing.expect(idx != common.TOMBSTONE_IDX);
        const got = getByPcb(&pcb_index, &hot, hot[slot].pcb_id) orelse return error.LostAfterChurn;
        try testing.expectEqual(@as(u32, @intCast(slot)), got.slot_index - 1);
    }
}

fn countNonEmpty(pcb_index: []const u32) usize {
    var c: usize = 0;
    for (pcb_index) |s| {
        if (s != common.INVALID_IDX and s != common.TOMBSTONE_IDX) c += 1;
    }
    return c;
}
