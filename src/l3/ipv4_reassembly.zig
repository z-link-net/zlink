/// IPv4 分片重组模块
/// IPv4 fragmentation reassembly module
///
/// 功能说明：
/// - 支持 IPv4 数据包分片重组
/// - 处理乱序到达的分片
/// - 检测重复分片和重叠分片
/// - 超时机制，自动清理过期重组条目
/// - 防 DoS 攻击保护
const std = @import("std");
const core = @import("../core/types.zig");
const mem = @import("../mem/buffer.zig");
const ipv4 = @import("ipv4.zig");
const pool_mod = @import("../mem/pool.zig");
const Fragment = struct {
    pkt: *mem.PacketBuf,
    node: std.DoublyLinkedList.Node = .{},
};

/// IP 分片重组条目
/// IP fragmentation reassembly entry
pub const ReassemblyEntry = struct {
    /// 重组键（源/目标 IP + 标识符 + 协议）
    key: ReassemblyKey,
    /// 分片链表
    fragments: std.DoublyLinkedList = .{},
    /// 重组后的总负载长度（确定尾分片后设置）
    total_len: ?u16 = null,
    /// 条目过期时间（纳秒）
    expires_ns: u64,

    /// 释放该条目及所有分片占用的资源
    pub fn deinit(self: *ReassemblyEntry, allocator: std.mem.Allocator, pool: *pool_mod.Pool) void {
        while (self.fragments.popFirst()) |node| {
            const fragment: *Fragment = @fieldParentPtr("node", node);
            pool.free(fragment.pkt);
            allocator.destroy(fragment);
        }
    }
};

/// 分片重组键
/// 用于唯一标识一个 IP 数据报的所有分片
pub const ReassemblyKey = struct {
    /// 源 IP 地址
    src: core.Ipv4Addr,
    /// 目标 IP 地址
    dst: core.Ipv4Addr,
    /// 数据报标识符
    id: u16,
    /// 上层协议号
    proto: u8,

        /// 比较两个 IPv4 分片重组键是否相等
    pub fn eql(self: ReassemblyKey, other: ReassemblyKey) bool {
        return self.src == other.src and self.dst == other.dst and self.id == other.id and self.proto == other.proto;
    }
};

/// 重组哈希上下文
pub const ReassemblyHashContext = struct {
    /// 随机种子
    seed: u64,
    /// 计算重组键的哈希值
    pub fn hash(self: ReassemblyHashContext, key: ReassemblyKey) u64 {
        var h = std.hash.Wyhash.init(self.seed);
        h.update(std.mem.asBytes(&key.src));
        h.update(std.mem.asBytes(&key.dst));
        h.update(std.mem.asBytes(&key.id));
        h.update(std.mem.asBytes(&key.proto));
        return h.final();
    }
        /// 比较两个 IPv4 分片重组键是否相等（非泛型版本）
    pub fn eql(self: ReassemblyHashContext, a: ReassemblyKey, b: ReassemblyKey) bool {
        _ = self;
        return a.eql(b);
    }
};

/// 分片丢弃原因
pub const ReassemblyDropReason = enum {
    /// 超过最大条目数
    capacity,
    /// 尾分片冲突
    conflicting_tail,
    /// 分片重叠
    overlap,
    /// 重组失败
    reassemble_error,
    /// 无效长度
    invalid_length,
};

/// IP 重组管理器
/// IP reassembly manager
pub const ReassemblyBuffer = struct {
    allocator: std.mem.Allocator,
    /// 重组条目哈希表
    entries: std.HashMap(ReassemblyKey, *ReassemblyEntry, ReassemblyHashContext, 80),
    /// 最大并发重组条目数
    max_entries: usize = 1024,
    /// 重组超时时间（默认 30 秒）
    timeout_ns: u64 = 30 * std.time.ns_per_s, // 30 seconds default
    /// 丢弃计数
    dropped: u64 = 0,

    /// 初始化重组管理器
    pub fn init(allocator: std.mem.Allocator, max_entries: usize, timeout_ns: u64) ReassemblyBuffer {
        var seed: u64 = 0;
        _ = std.os.linux.getrandom(std.mem.asBytes(&seed).ptr, @sizeOf(u64), 0);
        return .{
            .allocator = allocator,
            .entries = std.HashMap(ReassemblyKey, *ReassemblyEntry, ReassemblyHashContext, 80).initContext(allocator, .{ .seed = seed }),
            .max_entries = max_entries,
            .timeout_ns = timeout_ns,
        };
    }

    /// 释放重组管理器及所有条目
    pub fn deinit(self: *ReassemblyBuffer, pool: *pool_mod.Pool) void {
        var it = self.entries.valueIterator();
        while (it.next()) |entry| {
            entry.*.deinit(self.allocator, pool);
            self.allocator.destroy(entry.*);
        }
        self.entries.deinit();
    }

    /// 记录丢弃事件
    pub fn noteDrop(self: *ReassemblyBuffer, _: ReassemblyDropReason) void {
        self.dropped += 1;
    }

    /// 获取丢弃总计
    pub fn droppedCount(self: *const ReassemblyBuffer) u64 {
        return self.dropped;
    }

    /// 添加一个分片（消费 pkt 所有权）
    /// Add a fragment (consumes pkt ownership)
    /// 返回重组后的完整数据包（如果重组完成），否则返回 null
    pub fn addFragment(self: *ReassemblyBuffer, pkt: *mem.PacketBuf, now_ns: u64, pool: *pool_mod.Pool) core.Error!?*mem.PacketBuf {
        const view = try ipv4.parse(pkt);
        const key = ReassemblyKey{
            .src = view.hdr.src,
            .dst = view.hdr.dst,
            .id = view.hdr.id,
            .proto = view.hdr.proto,
        };

        const offset = ipv4.fragmentOffset(&view.hdr);
        const more = ipv4.moreFragments(&view.hdr);
        const end_u32 = @as(u32, offset) + view.payload_len;
        if (end_u32 > std.math.maxInt(u16)) {
            self.noteDrop(.invalid_length);
            pool.free(pkt);
            return null;
        }
        const end: u16 = @intCast(end_u32);

        const entry = self.entries.get(key) orelse blk: {
            if (self.entries.count() >= self.max_entries) {
                self.noteDrop(.capacity);
                var oldest_key: ?ReassemblyKey = null;
                var oldest_expires: u64 = std.math.maxInt(u64);
                var it = self.entries.iterator();
                while (it.next()) |kv| {
                    if (kv.value_ptr.*.expires_ns < oldest_expires) {
                        oldest_expires = kv.value_ptr.*.expires_ns;
                        oldest_key = kv.key_ptr.*;
                    }
                }
                if (oldest_key) |ok| {
                    if (self.entries.get(ok)) |old_entry| {
                        self.dropEntry(ok, old_entry, pool);
                    }
                }
            }
            const new_entry = self.allocator.create(ReassemblyEntry) catch return core.Error.NoMem;
            new_entry.* = .{
                .key = key,
                .expires_ns = now_ns + self.timeout_ns,
            };
            self.entries.put(key, new_entry) catch {
                self.allocator.destroy(new_entry);
                return core.Error.NoMem;
            };
            break :blk new_entry;
        };

        entry.expires_ns = now_ns + self.timeout_ns;

        if (!more) {
            if (entry.total_len) |existing_total| {
                if (existing_total != end) {
                    // 冲突的尾分片，丢弃整个重组条目
                    self.noteDrop(.conflicting_tail);
                    pool.free(pkt);
                    self.dropEntry(key, entry, pool);
                    return null;
                }
            } else {
                entry.total_len = end;
            }
        }

        switch (try self.insertFragment(entry, pkt, offset, end)) {
            .inserted => {},
            .duplicate => {
                pool.free(pkt);
                return null;
            },
            .overlap => {
                self.noteDrop(.overlap);
                pool.free(pkt);
                // DO NOT drop the entire entry to prevent DoS vector
                return null;
            },
        }

        // 检查是否重组完成
        if (self.isComplete(entry)) {
            const result = self.reassemble(entry, pool) catch {
                // 重组失败时释放本条目，避免长期占用与重复超时
                self.noteDrop(.reassemble_error);
                self.dropEntry(key, entry, pool);
                return null;
            };
            self.dropEntry(key, entry, pool);
            return result;
        }

        return null;
    }

    const InsertResult = enum {
        inserted,
        duplicate,
        overlap,
    };

    fn insertFragment(self: *ReassemblyBuffer, entry: *ReassemblyEntry, pkt: *mem.PacketBuf, offset: u16, end: u16) core.Error!InsertResult {
        var prev: ?*std.DoublyLinkedList.Node = null;
        var curr = entry.fragments.first;

        while (curr) |c| : (curr = c.next) {
            const curr_fragment: *Fragment = @fieldParentPtr("node", c);
            const c_view = ipv4.parse(curr_fragment.pkt) catch return .overlap;
            const c_offset = ipv4.fragmentOffset(&c_view.hdr);

            if (offset == c_offset) return .duplicate;
            if (offset < c_offset) {
                if (end > c_offset) return .overlap;
                break;
            }

            prev = c;
        }

        if (prev) |p| {
            const prev_fragment: *Fragment = @fieldParentPtr("node", p);
            const p_view = ipv4.parse(prev_fragment.pkt) catch return .overlap;
            const p_offset = ipv4.fragmentOffset(&p_view.hdr);
            const p_end: u16 = @intCast(@as(u32, p_offset) + p_view.payload_len);
            if (p_end > offset) return .overlap;
        }

        const fragment = self.allocator.create(Fragment) catch return core.Error.NoMem;
        fragment.* = .{
            .pkt = pkt,
            .node = .{},
        };

        if (curr) |c| {
            entry.fragments.insertBefore(c, &fragment.node);
        } else {
            entry.fragments.append(&fragment.node);
        }

        return .inserted;
    }

    fn isComplete(_: *ReassemblyBuffer, entry: *const ReassemblyEntry) bool {
        const total = entry.total_len orelse return false;
        var expected: u32 = 0;
        var curr = entry.fragments.first;
        while (curr) |c| : (curr = c.next) {
            const fragment: *Fragment = @fieldParentPtr("node", c);
            const c_view = ipv4.parse(fragment.pkt) catch return false;
            const c_offset = ipv4.fragmentOffset(&c_view.hdr);
            if (c_offset != expected) return false;
            expected += c_view.payload_len;
            if (expected > total) return false;
        }
        return expected == total;
    }

    fn reassemble(_: *ReassemblyBuffer, entry: *ReassemblyEntry, pool: *pool_mod.Pool) core.Error!*mem.PacketBuf {
        const total_payload_len = entry.total_len.?;

        // 获取第一个分片的头作为模板
        const first_node = entry.fragments.first.?;
        const first_fragment: *Fragment = @fieldParentPtr("node", first_node);
        const first_view = try ipv4.parse(first_fragment.pkt);
        const header_len = first_view.payload_offset;
        const total_len_u32 = @as(u32, header_len) + total_payload_len;
        if (total_len_u32 > std.math.maxInt(u16)) return core.Error.NoMem;
        const total_len: u16 = @intCast(total_len_u32);

        // 分配一个新的大缓冲区
        const result = try pool.alloc(0, total_len);
        errdefer pool.free(result);

        // 设置分配后的数据包有效数据偏移和长度
        result.data_off = pool.packet_headroom;
        result.data_len = total_len;

        // 复制头
        const head_data = mem.slice(first_fragment.pkt)[0..header_len];
        const out = result.buf_addr[result.data_off .. result.data_off + total_len];
        @memcpy(out[0..header_len], head_data);

        // 更新头字段（网络字节序）
        std.mem.writeInt(u16, out[2..4], total_len, .big);
        std.mem.writeInt(u16, out[6..8], 0, .big); // 清除分片标志和偏移

        // 重新计算校验和
        out[10] = 0;
        out[11] = 0;
        const checksum = ipv4.computeChecksumBytes(out[0..header_len]);
        std.mem.writeInt(u16, out[10..12], checksum, .big);

        // 复制所有分片的负载
        var curr = entry.fragments.first;
        while (curr) |c| : (curr = c.next) {
            const fragment: *Fragment = @fieldParentPtr("node", c);
            const c_view = try ipv4.parse(fragment.pkt);
            const payload = mem.slice(fragment.pkt)[c_view.payload_offset .. c_view.payload_offset + c_view.payload_len];
            const frag_offset = ipv4.fragmentOffset(&c_view.hdr);
            const dst_start = @as(usize, header_len) + frag_offset;
            @memcpy(out[dst_start .. dst_start + payload.len], payload);
        }

        result.data_len = total_len;
        return result;
    }

    fn dropEntry(self: *ReassemblyBuffer, key: ReassemblyKey, entry: *ReassemblyEntry, pool: *pool_mod.Pool) void {
        _ = self.entries.remove(key);
        entry.deinit(self.allocator, pool);
        self.allocator.destroy(entry);
    }

    /// 垃圾回收：清理所有超时的重组条目
    /// 参数 now_ns: 当前时间（纳秒）
    /// 参数 pool: 内存池指针
    pub fn gc(self: *ReassemblyBuffer, now_ns: u64, pool: *pool_mod.Pool) void {
        var expired_keys = std.ArrayList(ReassemblyKey).empty;
        defer expired_keys.deinit(self.allocator);

        var it = self.entries.iterator();
        while (it.next()) |kv| {
            if (now_ns > kv.value_ptr.*.expires_ns) {
                expired_keys.append(self.allocator, kv.key_ptr.*) catch break;
            }
        }
        for (expired_keys.items) |key| {
            if (self.entries.get(key)) |entry| {
                self.dropEntry(key, entry, pool);
            }
        }
    }
};

fn makeIpv4Fragment(
    pool: *pool_mod.Pool,
    src: core.Ipv4Addr,
    dst: core.Ipv4Addr,
    id: u16,
    proto: u8,
    offset_bytes: u16,
    more_fragments: bool,
    payload: []const u8,
) !*mem.PacketBuf {
    var pkt = try pool.alloc(0, @intCast(payload.len + ipv4.IPV4_HDR_MIN_SIZE));
    pkt.data_off = 128;
    pkt.data_len = 0;
    pkt.next = null;

    try mem.append(pkt, payload);
    var hdr = ipv4.buildHeader(src, dst, proto, @intCast(payload.len));
    hdr.id = id;
    hdr.flags_frag = (offset_bytes / 8) & 0x1FFF;
    if (more_fragments) hdr.flags_frag |= 0x2000;
    try ipv4.write(pkt, hdr);
    return pkt;
}

test "ipv4_reassembly: ipv4 reassembly handles out-of-order fragments" {
    const testing = std.testing;
    var pool = try pool_mod.Pool.init(testing.allocator, 0);
    defer pool.deinit();

    var reassembly = ReassemblyBuffer.init(testing.allocator, 1024, 30 * std.time.ns_per_s);
    defer reassembly.deinit(&pool);

    const frag2 = try makeIpv4Fragment(&pool, 0xC0A80101, 0xC0A80102, 0x1234, 17, 8, false, "IJKL");
    const frag1 = try makeIpv4Fragment(&pool, 0xC0A80101, 0xC0A80102, 0x1234, 17, 0, true, "ABCDEFGH");

    try testing.expect((try reassembly.addFragment(frag2, 1, &pool)) == null);
    const full = (try reassembly.addFragment(frag1, 2, &pool)) orelse return error.TestUnexpectedResult;
    defer pool.free(full);

    const view = try ipv4.parse(full);
    try testing.expectEqual(@as(u16, 12), view.payload_len);
    try testing.expect(!ipv4.isFragmented(&view.hdr));
    try testing.expectEqualStrings("ABCDEFGHIJKL", mem.slice(full)[view.payload_offset .. view.payload_offset + view.payload_len]);
}

test "ipv4_reassembly: ipv4 reassembly drops overlap and allows clean retry" {
    const testing = std.testing;
    var pool = try pool_mod.Pool.init(testing.allocator, 0);
    defer pool.deinit();

    var reassembly = ReassemblyBuffer.init(testing.allocator, 1024, 30 * std.time.ns_per_s);
    defer reassembly.deinit(&pool);

    // 'a' is 16 bytes long, offset 0
    const a = try makeIpv4Fragment(&pool, 0xC0A80101, 0xC0A80102, 0x2233, 6, 0, true, "ABCDEFGHIJKLMNOP");
    // 'b' is 12 bytes long, offset 8. It overlaps with the second half of 'a'.
    // Use more=true so it doesn't set total_len (avoiding conflicting_tail later).
    const b = try makeIpv4Fragment(&pool, 0xC0A80101, 0xC0A80102, 0x2233, 6, 8, true, "IJKLMNOPQRST");

    // 'a' inserted successfully
    try testing.expect((try reassembly.addFragment(a, 1, &pool)) == null);
    // 'b' is an overlap, it drops the fragment but keeps the entry.
    try testing.expect((try reassembly.addFragment(b, 2, &pool)) == null);

    // Now we send 'c' (offset 8, len 8) but with more=true, pretending it's the middle fragment?
    // Wait, the test is "drops overlap and allows clean retry". 
    // If 'b' dropped, the entry is still there. We can send a non-overlapping tail fragment.
    // Let's send 'd' (offset 16, len 8) as the tail to complete the packet.
    const d = try makeIpv4Fragment(&pool, 0xC0A80101, 0xC0A80102, 0x2233, 6, 16, false, "QRSTUVWX");

    const full = (try reassembly.addFragment(d, 4, &pool)) orelse return error.TestUnexpectedResult;
    defer pool.free(full);

    const view = try ipv4.parse(full);
    try testing.expectEqual(@as(u16, 24), view.payload_len);
    try testing.expectEqualStrings("ABCDEFGHIJKLMNOPQRSTUVWX", mem.slice(full)[view.payload_offset .. view.payload_offset + view.payload_len]);
}
