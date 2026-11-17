/// ARP协议模块
/// ARP (Address Resolution Protocol) module
///
/// 功能说明：
/// - IP地址到MAC地址的解析
/// - ARP缓存管理
/// - ARP请求/响应处理
///
/// 协议格式 (28字节):
/// +------+------+------+------+------+
/// | HType| PType| HLen | PLen | Oper |
/// +------+------+------+------+------+
/// | Sender HA (6B)    | Sender PA (4B)|
/// +------+------+------+------+------+
/// | Target HA (6B)    | Target PA (4B)|
/// +------+------+------+------+------+
const std = @import("std");
const core = @import("../core/types.zig");
const mem = @import("../mem/buffer.zig");
const spsc_ring_mod = @import("../mem/spsc_ring.zig");
const iface_mod = @import("../l3/iface.zig");
const ethernet = @import("ethernet.zig");

/// ARP操作码
/// ARP operation codes
pub const ARP_OP_REQUEST: u16 = 1;
pub const ARP_OP_REPLY: u16 = 2;

/// ARP缓存最大条目数
/// Maximum ARP cache entries
pub const ARP_CACHE_SIZE = 1024;

/// ARP缓存超时时间 (纳秒, 30秒)
/// ARP cache timeout (nanoseconds, 30 seconds)
pub const ARP_CACHE_TIMEOUT_NS = 30 * 1000 * 1000 * 1000;

/// pending_queue 最大挂起包数，防止无界增长耗尽 packet pool
/// Maximum pending packets per ARP entry to prevent unbounded growth
pub const MAX_PENDING_PACKETS: u8 = 64;

/// ARP 状态
/// ARP state
pub const ArpState = enum {
    /// 未完成：已发出请求，等待响应
    incomplete,
    /// 可达：地址映射已验证有效
    reachable,
    /// 过期：需验证后才可使用
    stale,
    /// 延迟：过期后短暂等待确认
    delay,
    /// 探测：正在发送探测报文
    probe,
};

/// ARP 缓存条目
/// ARP cache entry
pub const ArpEntry = struct {
    /// IP 地址
    ip: core.Ipv4Addr,
    /// MAC 地址
    mac: core.MacAddr,
    /// ARP 状态
    state: ArpState,
    /// 最后更新时间（纳秒）
    updated_at: u64,

    // 挂起队列：当处于 incomplete 时，暂存待发送的 PacketBuf
    /// 挂起的待发送数据包链表
    pending_queue: ?*mem.PacketBuf,
    /// 重试次数
    retries: u8,

    // 兼容旧接口
    /// 条目是否有效
    valid: bool,
    /// 过期时间（纳秒）
    expires_at_ns: u64,
};

/// ARP头结构
/// ARP header structure
pub const ArpHdr = extern struct {
    /// 硬件类型 (1=以太网)
    htype: u16,
    /// 协议类型 (0x0800=IPv4)
    ptype: u16,
    /// 硬件地址长度 (6)
    hlen: u8,
    /// 协议地址长度 (4)
    plen: u8,
    /// 操作码 (1=请求, 2=响应)
    oper: u16,
    /// 发送方硬件地址
    sha: core.MacAddr,
    /// 发送方协议地址
    spa: core.Ipv4Addr,
    /// 目标硬件地址
    tha: core.MacAddr,
    /// 目标协议地址
    tpa: core.Ipv4Addr,
};

/// ARP缓存
/// ARP cache
/// pending_queue 释放回调类型
/// Callback type for freeing pending PacketBuf when an ARP entry is evicted/expired/removed
pub const PendingFreeFn = *const fn (ctx: *anyopaque, pkt: *mem.PacketBuf) void;

pub const ArpCache = struct {
    allocator: std.mem.Allocator,
    capacity: u32,
    /// 缓存条目
    entries: []ArpEntry,
    /// 链表头指针，用于哈希桶冲突解决
    buckets: []?u32,
    /// LRU 链表，维护访问顺序，头为最新访问，尾为最久未访问
    lru_head: ?u32,
    lru_tail: ?u32,
    /// LRU 链表前向/后向指针数组
    lru_prev: []?u32,
    lru_next: []?u32,
    /// 哈希冲突链表指针数组
    next: []?u32,
    /// 空闲槽位头指针
    free_head: ?u32,
    /// 空闲槽位链表
    free_next: []?u32,
    /// 条目数量
    count: u32,
    /// 条目老化时间（纳秒），由 `cfg.timers.arp_cache_timeout_ms` 注入；默认 RFC 建议的 30s
    timeout_ns: u64 = ARP_CACHE_TIMEOUT_NS,
    /// pending_queue 释放回调，由 Engine 注入（pool.free）。
    /// 为 null 时（测试场景）pending 包直接丢弃不释放。
    pending_free_fn: ?PendingFreeFn = null,
    /// 传递给 pending_free_fn 的上下文指针（通常是 *Pool）
    pending_free_ctx: ?*anyopaque = null,

    /// 初始化ARP缓存
    pub fn init(allocator: std.mem.Allocator, capacity: u32) core.Error!ArpCache {
        const entries = allocator.alloc(ArpEntry, capacity) catch return core.Error.NoMem;
        errdefer allocator.free(entries);
        const buckets = allocator.alloc(?u32, capacity) catch return core.Error.NoMem;
        errdefer allocator.free(buckets);
        const lru_prev = allocator.alloc(?u32, capacity) catch return core.Error.NoMem;
        errdefer allocator.free(lru_prev);
        const lru_next = allocator.alloc(?u32, capacity) catch return core.Error.NoMem;
        errdefer allocator.free(lru_next);
        const next = allocator.alloc(?u32, capacity) catch return core.Error.NoMem;
        errdefer allocator.free(next);
        const free_next = allocator.alloc(?u32, capacity) catch return core.Error.NoMem;
        errdefer allocator.free(free_next);

        @memset(buckets, null);
        @memset(lru_prev, null);
        @memset(lru_next, null);
        @memset(next, null);

        for (entries, 0..) |*entry, i| {
            entry.valid = false;
            free_next[i] = if (i + 1 < capacity) @intCast(i + 1) else null;
        }

        return ArpCache{
            .allocator = allocator,
            .capacity = capacity,
            .entries = entries,
            .buckets = buckets,
            .lru_head = null,
            .lru_tail = null,
            .lru_prev = lru_prev,
            .lru_next = lru_next,
            .next = next,
            .free_head = 0,
            .free_next = free_next,
            .count = 0,
            .timeout_ns = ARP_CACHE_TIMEOUT_NS,
            .pending_free_fn = null,
            .pending_free_ctx = null,
        };
    }

    /// 设置条目老化时间（纳秒）；传 0 时回退到默认 30s
    pub fn setTimeoutNs(self: *ArpCache, timeout_ns: u64) void {
        self.timeout_ns = if (timeout_ns == 0) ARP_CACHE_TIMEOUT_NS else timeout_ns;
    }

    /// 注入 pending_queue 释放回调（由 Engine 在初始化后调用）
    pub fn setPendingFreeFn(self: *ArpCache, ctx: *anyopaque, free_fn: PendingFreeFn) void {
        self.pending_free_ctx = ctx;
        self.pending_free_fn = free_fn;
    }

    /// 释放指定 entry 的 pending_queue 链表上的所有 PacketBuf
    fn freePendingQueue(self: *ArpCache, entry: *ArpEntry) void {
        var curr = entry.pending_queue;
        entry.pending_queue = null;
        while (curr) |pkt| {
            const next = pkt.next;
            pkt.next = null;
            if (self.pending_free_fn) |free_fn| {
                if (self.pending_free_ctx) |ctx| {
                    free_fn(ctx, pkt);
                }
            }
            curr = next;
        }
    }

    /// 释放 ARP 缓存占用的所有内存
    pub fn deinit(self: *ArpCache) void {
        self.allocator.free(self.entries);
        self.allocator.free(self.buckets);
        self.allocator.free(self.lru_prev);
        self.allocator.free(self.lru_next);
        self.allocator.free(self.next);
        self.allocator.free(self.free_next);
    }

    /// 哈希函数
    fn hash(self: *const ArpCache, ip: core.Ipv4Addr) u32 {
        var h = ip;
        h ^= h >> 16;
        h *%= 0x85ebca6b;
        h ^= h >> 13;
        h *%= 0xc2b2ae35;
        h ^= h >> 16;
        return h % self.capacity;
    }

    /// 更新 LRU 链表（将节点移动到头部）
    fn updateLru(self: *ArpCache, idx: u32) void {
        // 如果已经是头节点，无需移动
        if (self.lru_head == idx) return;

        // 从当前位置摘除
        const prev = self.lru_prev[idx];
        const next = self.lru_next[idx];

        if (prev) |p| self.lru_next[p] = next;
        if (next) |n| self.lru_prev[n] = prev;

        if (self.lru_tail == idx) {
            self.lru_tail = prev;
        }

        // 插入到头部
        self.lru_prev[idx] = null;
        self.lru_next[idx] = self.lru_head;

        if (self.lru_head) |h| {
            self.lru_prev[h] = idx;
        }
        self.lru_head = idx;

        if (self.lru_tail == null) {
            self.lru_tail = idx;
        }
    }

    /// 从 LRU 链表中移除
    fn removeLru(self: *ArpCache, idx: u32) void {
        const prev = self.lru_prev[idx];
        const next = self.lru_next[idx];

        if (prev) |p| self.lru_next[p] = next else self.lru_head = next;
        if (next) |n| self.lru_prev[n] = prev else self.lru_tail = prev;

        self.lru_prev[idx] = null;
        self.lru_next[idx] = null;
    }

    /// 根据 IP 查找槽位索引及前驱（用于链表操作）
    fn findSlot(self: *ArpCache, ip: core.Ipv4Addr) ?struct { idx: u32, prev: ?u32 } {
        const h = self.hash(ip);
        var curr = self.buckets[h];
        var prev: ?u32 = null;

        while (curr) |idx| {
            if (self.entries[idx].valid and self.entries[idx].ip == ip) {
                return .{ .idx = idx, .prev = prev };
            }
            prev = idx;
            curr = self.next[idx];
        }
        return null;
    }

    /// 获取 ARP 条目并更新 LRU（将节点移动到链表头部）
    /// 参数 ip: 目标 IP 地址
    /// 返回: 指向 ARP 条目的指针，未找到则返回 null
    pub fn get(self: *ArpCache, ip: core.Ipv4Addr) ?*ArpEntry {
        if (self.findSlot(ip)) |res| {
            self.updateLru(res.idx);
            return &self.entries[res.idx];
        }
        return null;
    }

    /// 只读查找（不更新 LRU），TX 热路径使用
    /// Read-only lookup without LRU promotion, for use in hot TX path.
    pub fn getNoLru(self: *const ArpCache, ip: core.Ipv4Addr) ?*const ArpEntry {
        const h = self.hash(ip);
        var curr = self.buckets[h];
        while (curr) |idx| {
            if (self.entries[idx].valid and self.entries[idx].ip == ip) {
                return &self.entries[idx];
            }
            curr = self.next[idx];
        }
        return null;
    }

    /// 收到 ARP Reply 时的回放处理
    /// 更新 ARP 条目并将挂起的待发送数据包发往发送队列
    /// 参数 ip: 目标 IP 地址
    /// 参数 mac: 目标 MAC 地址
    /// 参数 now_ns: 当前时间（纳秒）
    /// 参数 local_mac: 本地 MAC 地址
    /// 参数 tx_ring: 发送环形队列
    pub fn onArpReply(self: *ArpCache, ip: core.Ipv4Addr, mac: core.MacAddr, now_ns: u64, local_mac: core.MacAddr, tx_ring: *spsc_ring_mod.SpscRing) void {
        if (self.get(ip)) |entry| {
            entry.mac = mac;
            entry.state = .reachable;
            entry.updated_at = now_ns;

            var curr = entry.pending_queue;
            entry.pending_queue = null;

            while (curr) |pkt| {
                const next = pkt.next;
                pkt.next = null;
                if (pkt.data_len >= ethernet.ETH_HDR_SIZE) {
                    const data = mem.slice(pkt);
                    @memcpy(data[0..6], &mac);
                    @memcpy(data[6..12], &local_mac);
                }
                _ = tx_ring.push(pkt);
                curr = next;
            }
        }
    }
    /// 查找 ARP 条目（带过期检查）
    /// 参数 ip: 目标 IP 地址
    /// 参数 now_ns: 当前时间（纳秒）
    /// 返回: 目标 MAC 地址，过期或未找到则返回 null
    pub fn lookup(self: *ArpCache, ip: core.Ipv4Addr, now_ns: u64) ?core.MacAddr {
        if (self.findSlot(ip)) |res| {
            const entry = &self.entries[res.idx];
            if (now_ns < entry.expires_at_ns) {
                self.updateLru(res.idx);
                return entry.mac;
            }
            // 过期
            // P0-1: 释放 pending_queue 上的所有 PacketBuf
            self.freePendingQueue(entry);
            entry.valid = false;
            entry.state = .stale;
            self.removeNode(res.idx, res.prev, self.hash(ip));
            self.count -= 1;
        }
        return null;
    }

    /// 获取或创建 incomplete 条目
    /// 如果条目不存在则创建一个状态为 incomplete 的新条目
    /// 参数 ip: 目标 IP 地址
    /// 参数 now_ns: 当前时间（纳秒）
    /// 返回: 指向 ARP 条目的指针
    pub fn getOrCreateIncomplete(self: *ArpCache, ip: core.Ipv4Addr, now_ns: u64) *ArpEntry {
        if (self.findSlot(ip)) |res| {
            self.updateLru(res.idx);
            return &self.entries[res.idx];
        }

        const idx = self.allocSlot();
        const entry = &self.entries[idx];
        entry.ip = ip;
        entry.mac = [_]u8{0} ** 6;
        entry.expires_at_ns = now_ns + self.timeout_ns;
        entry.valid = true;
        entry.state = .incomplete;
        entry.updated_at = now_ns;
        entry.pending_queue = null;
        entry.retries = 0;

        self.insertNode(idx, self.hash(ip));
        self.count += 1;
        return entry;
    }

    /// 挂起报文到 ARP 条目
    /// 当目标 IP 处于 unreachable 状态时，将数据包暂存到挂起队列
    /// 参数 ip: 目标 IP 地址
    /// 参数 pkt: 待发送的数据包
    pub fn queuePacket(self: *ArpCache, ip: core.Ipv4Addr, pkt: *mem.PacketBuf) void {
        if (self.get(ip)) |entry| {
            if (entry.state != .reachable) {
                // P0-2: 限制 pending_queue 长度，防止无界增长耗尽 packet pool
                var count: u8 = 0;
                var c = entry.pending_queue;
                while (c) |p| : (c = p.next) {
                    count +%= 1;
                    if (count >= MAX_PENDING_PACKETS) break;
                }
                if (count >= MAX_PENDING_PACKETS) {
                    // 队列已满，丢弃最旧的包（链表尾部）
                    if (entry.pending_queue) |head| {
                        // LIFO 链表：头部最新，尾部最旧。找到倒数第二个节点。
                        var prev_node: ?*mem.PacketBuf = null;
                        var curr_node = head;
                        while (curr_node.next) |next_node| {
                            prev_node = curr_node;
                            curr_node = next_node;
                        }
                        // curr_node 是尾部，释放它
                        if (prev_node) |pn| {
                            pn.next = null;
                        } else {
                            // 只有一个节点
                            entry.pending_queue = null;
                        }
                        curr_node.next = null;
                        if (self.pending_free_fn) |free_fn| {
                            if (self.pending_free_ctx) |ctx| {
                                free_fn(ctx, curr_node);
                            }
                        }
                    }
                }
                // 新包插入头部（LIFO）
                pkt.next = entry.pending_queue;
                entry.pending_queue = pkt;
            }
        }
    }

    /// 添加ARP条目
    /// 如果条目已存在则更新，否则分配新槽位
    /// 参数 ip: IP 地址
    /// 参数 mac: MAC 地址
    /// 参数 now_ns: 当前时间（纳秒）
    pub fn insert(self: *ArpCache, ip: core.Ipv4Addr, mac: core.MacAddr, now_ns: u64) void {
        if (self.findSlot(ip)) |res| {
            const entry = &self.entries[res.idx];
            entry.mac = mac;
            entry.expires_at_ns = now_ns + self.timeout_ns;
            entry.state = .reachable;
            entry.updated_at = now_ns;
            self.updateLru(res.idx);
            return;
        }

        const idx = self.allocSlot();
        const entry = &self.entries[idx];
        entry.ip = ip;
        entry.mac = mac;
        entry.expires_at_ns = now_ns + self.timeout_ns;
        entry.valid = true;
        entry.state = .reachable;
        entry.updated_at = now_ns;
        entry.pending_queue = null;
        entry.retries = 0;

        self.insertNode(idx, self.hash(ip));
        self.count += 1;
    }

    /// 插入永久 ARP 条目（例如从内核 preloaded 的局域网网关/邻居）
    pub fn insertPermanent(self: *ArpCache, ip: core.Ipv4Addr, mac: core.MacAddr) void {
        if (self.findSlot(ip)) |res| {
            const entry = &self.entries[res.idx];
            entry.mac = mac;
            entry.expires_at_ns = std.math.maxInt(u64) / 2;
            entry.state = .reachable;
            entry.updated_at = 0;
            self.updateLru(res.idx);
            return;
        }

        const idx = self.allocSlot();
        const entry = &self.entries[idx];
        entry.ip = ip;
        entry.mac = mac;
        entry.expires_at_ns = std.math.maxInt(u64) / 2;
        entry.valid = true;
        entry.state = .reachable;
        entry.updated_at = 0;
        entry.pending_queue = null;
        entry.retries = 0;

        self.insertNode(idx, self.hash(ip));
        self.count += 1;
    }

    /// 删除ARP条目
    /// 参数 ip: 要删除的 IP 地址
    pub fn remove(self: *ArpCache, ip: core.Ipv4Addr) void {
        if (self.findSlot(ip)) |res| {
            // P0-1: 释放 pending_queue 上的所有 PacketBuf
            self.freePendingQueue(&self.entries[res.idx]);
            self.entries[res.idx].valid = false;
            self.removeNode(res.idx, res.prev, self.hash(ip));
            self.count -= 1;
        }
    }

    /// 分配一个空闲槽位，如果满了则淘汰 LRU 尾部
    fn allocSlot(self: *ArpCache) u32 {
        if (self.free_head) |idx| {
            self.free_head = self.free_next[idx];
            return idx;
        }

        // 满载，淘汰 LRU tail
        // SAFETY: lru_tail 为 null 仅在表为空（count==0）时发生，
        // 但 allocSlot 仅在 free_head 为 null（无空闲槽位）时调用，
        // 此时 count 必然 > 0，因此 lru_tail 必有值。
        // 改为安全 fallback 避免极端竞态下 crash。
        const evict_idx = self.lru_tail orelse {
            std.log.err("ARP allocSlot: lru_tail is null despite full free list (count={d})", .{self.count});
            return 0;
        };
        const entry = &self.entries[evict_idx];
        // P0-1: 释放被驱逐条目的 pending_queue
        self.freePendingQueue(entry);
        const h = self.hash(entry.ip);

        var curr = self.buckets[h];
        var prev: ?u32 = null;
        while (curr) |c| {
            if (c == evict_idx) {
                self.removeNode(evict_idx, prev, h);
                self.count -= 1;
                return evict_idx;
            }
            prev = c;
            curr = self.next[c];
        }
        // LRU tail 在哈希桶中未找到——数据结构不一致，安全返回而非 crash
        std.log.err("ARP allocSlot: evict_idx={d} not found in hash bucket", .{evict_idx});
        return evict_idx;
    }

    /// 将节点插入哈希表和 LRU 链表头
    fn insertNode(self: *ArpCache, idx: u32, h: u32) void {
        self.next[idx] = self.buckets[h];
        self.buckets[h] = idx;
        self.updateLru(idx);
    }

    /// 从哈希表和 LRU 链表中移除节点，并放回 free list
    fn removeNode(self: *ArpCache, idx: u32, prev: ?u32, h: u32) void {
        if (prev) |p| {
            self.next[p] = self.next[idx];
        } else {
            self.buckets[h] = self.next[idx];
        }
        self.next[idx] = null;

        self.removeLru(idx);

        self.free_next[idx] = self.free_head;
        self.free_head = idx;
    }

    /// 垃圾回收：清理过期条目
    /// 参数 now_ns: 当前时间（纳秒）
    pub fn gc(self: *ArpCache, now_ns: u64) void {
        var idx = self.lru_tail;
        while (idx) |i| {
            const entry = &self.entries[i];
            if (entry.valid and now_ns > entry.expires_at_ns) {
                const prev_lru = self.lru_prev[i];
                // P0-1: 释放过期条目的 pending_queue
                self.freePendingQueue(entry);
                entry.valid = false;
                const h = self.hash(entry.ip);
                var curr = self.buckets[h];
                var prev: ?u32 = null;
                while (curr) |c| {
                    if (c == i) {
                        self.removeNode(i, prev, h);
                        self.count -= 1;
                        break;
                    }
                    prev = c;
                    curr = self.next[c];
                }
                idx = prev_lru;
            } else {
                break;
            }
        }
    }
};

/// 解析ARP头
/// Parse ARP header from buffer
pub fn parse(buf: *mem.PacketBuf) core.Error!ArpHdr {
    if (buf.data_len < 28) return core.Error.Invalid;

    const data = mem.slice(buf);

    const htype = std.mem.readInt(u16, data[0..2][0..2], .big);
    const ptype = std.mem.readInt(u16, data[2..4][0..2], .big);
    const hlen = data[4];
    const plen = data[5];
    if (htype != 1 or ptype != ethernet.ETHER_TYPE_IPV4 or hlen != 6 or plen != 4) return core.Error.Invalid;
    const oper = std.mem.readInt(u16, data[6..8][0..2], .big);

    var sha: core.MacAddr = undefined;
    @memcpy(&sha, data[8..14]);
    const spa = std.mem.readInt(u32, data[14..18][0..4], .big);

    var tha: core.MacAddr = undefined;
    @memcpy(&tha, data[18..24]);
    const tpa = std.mem.readInt(u32, data[24..28][0..4], .big);

    return ArpHdr{
        .htype = htype,
        .ptype = ptype,
        .hlen = hlen,
        .plen = plen,
        .oper = oper,
        .sha = sha,
        .spa = spa,
        .tha = tha,
        .tpa = tpa,
    };
}

/// 写入ARP请求
/// Write ARP request to buffer
pub fn writeRequest(buf: *mem.Buffer, iface: iface_mod.Iface, target_ip: core.Ipv4Addr) core.Error!void {
    const hdr_space = try mem.prepend(buf, 28);

    std.mem.writeInt(u16, hdr_space[0..2], 1, .big); // htype
    std.mem.writeInt(u16, hdr_space[2..4], 0x0800, .big); // ptype
    hdr_space[4] = 6; // hlen
    hdr_space[5] = 4; // plen
    std.mem.writeInt(u16, hdr_space[6..8], ARP_OP_REQUEST, .big); // oper

    @memcpy(hdr_space[8..14], &iface.mac);
    std.mem.writeInt(u32, hdr_space[14..18], iface.ip, .big);

    const tha = [_]u8{ 0, 0, 0, 0, 0, 0 };
    @memcpy(hdr_space[18..24], &tha);
    std.mem.writeInt(u32, hdr_space[24..28], target_ip, .big);
}

/// 写入ARP响应
/// Write ARP reply to buffer
pub fn writeReply(buf: *mem.Buffer, iface: iface_mod.Iface, target_mac: core.MacAddr, target_ip: core.Ipv4Addr) core.Error!void {
    const hdr_space = try mem.prepend(buf, 28);

    std.mem.writeInt(u16, hdr_space[0..2], 1, .big); // htype
    std.mem.writeInt(u16, hdr_space[2..4], 0x0800, .big); // ptype
    hdr_space[4] = 6; // hlen
    hdr_space[5] = 4; // plen
    std.mem.writeInt(u16, hdr_space[6..8], ARP_OP_REPLY, .big); // oper

    @memcpy(hdr_space[8..14], &iface.mac);
    std.mem.writeInt(u32, hdr_space[14..18], iface.ip, .big);

    @memcpy(hdr_space[18..24], &target_mac);
    std.mem.writeInt(u32, hdr_space[24..28], target_ip, .big);
}

test "arp: arp header parse" {
    const testing = std.testing;

    var data: [64]u8 = undefined;
    var buf = mem.PacketBuf{
        .buf_addr = &data,
        .data_off = 64,
        .data_len = 0,
        .buf_len = 64,
        .owner_core = 0,
        .refcnt = 1,
        .ol_flags = 0,
        .l2_len = 0,
        .l3_len = 0,
        .l4_len = 0,
    };

    const iface = iface_mod.Iface{
        .mac = core.MacAddr{ 0x00, 0x11, 0x22, 0x33, 0x44, 0x55 },
        .ip = 0xC0A80101,
        .netmask = 0xFFFFFF00,
        .gw = 0xC0A801FE,
        .mtu = 1500,
    };

    try writeRequest(&buf, iface, 0xC0A80102);
    try testing.expectEqual(@as(u16, 28), buf.data_len);

    const hdr = try parse(&buf);
    try testing.expectEqual(@as(u16, 1), hdr.htype);
    try testing.expectEqual(@as(u16, 0x0800), hdr.ptype);
    try testing.expectEqual(@as(u8, 6), hdr.hlen);
    try testing.expectEqual(@as(u8, 4), hdr.plen);
    try testing.expectEqual(ARP_OP_REQUEST, hdr.oper);

    // Ethernet/IPv4 field lengths must be checked before reading SPA/SHA.
    const header = mem.slice(&buf);
    for ([_]usize{ 1, 2, 4, 5 }) |offset| {
        const original = header[offset];
        header[offset] ^= 1;
        try testing.expectError(core.Error.Invalid, parse(&buf));
        header[offset] = original;
    }
}

test "arp: arp cache operations" {
    const testing = std.testing;

    var cache = try ArpCache.init(testing.allocator, 1024);
    defer cache.deinit();
    const mac = core.MacAddr{ 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF };
    const ip: core.Ipv4Addr = 0xC0A80101;

    cache.insert(ip, mac, 0);

    const result = cache.lookup(ip, 1000);
    try testing.expect(result != null);
    try testing.expectEqualSlices(u8, &mac, &result.?);

    cache.remove(ip);
    const result2 = cache.lookup(ip, 1000);
    try testing.expect(result2 == null);
}

test "arp: arp cache honors configured aging timeout" {
    const testing = std.testing;

    var cache = try ArpCache.init(testing.allocator, 16);
    defer cache.deinit();

    // 未配置时沿用模块默认 30s
    try testing.expectEqual(ARP_CACHE_TIMEOUT_NS, cache.timeout_ns);

    // cfg.timers.arp_cache_timeout_ms 注入后，条目按新老化时间过期
    cache.setTimeoutNs(2 * std.time.ns_per_s);
    const ip: core.Ipv4Addr = 0x0A000002;
    const mac = core.MacAddr{ 0x02, 0, 0, 0, 0, 0x02 };
    cache.insert(ip, mac, 0);

    try testing.expect(cache.lookup(ip, std.time.ns_per_s) != null);
    try testing.expect(cache.lookup(ip, 2 * std.time.ns_per_s + 1) == null);

    // 传 0 回退到默认值，避免配置异常把缓存变成永久有效
    cache.setTimeoutNs(0);
    try testing.expectEqual(ARP_CACHE_TIMEOUT_NS, cache.timeout_ns);
}
