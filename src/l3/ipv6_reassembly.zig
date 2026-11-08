/// IPv6 分片重组模块
/// IPv6 fragmentation reassembly module
///
/// 功能说明：
/// - 支持 IPv6 分片扩展头（Fragment Header）重组
/// - 处理乱序到达的 IPv6 分片
/// - 检测重复分片和重叠分片
/// - 超时机制，自动清理过期重组条目
const std = @import("std");
const core = @import("../core/types.zig");
const mem = @import("../mem/buffer.zig");
const ipv6 = @import("ipv6.zig");
const pool_mod = @import("../mem/pool.zig");

const Fragment = struct {
    pkt: *mem.PacketBuf,
    node: std.DoublyLinkedList.Node = .{},
    meta_offset: u16 = 0,
    meta_end: u16 = 0,
    meta_payload_offset: u16 = 0,
    meta_payload_len: u16 = 0,
};

/// IPv6 分片重组键
/// 用于唯一标识一个 IPv6 数据报的所有分片
pub const ReassemblyKey = struct {
    /// 源 IPv6 地址
    src: core.Ipv6Addr,
    /// 目标 IPv6 地址
    dst: core.Ipv6Addr,
    /// 分片标识符
    id: u32,

    /// 比较两个 IPv6 分片重组键是否相等
    pub fn eql(self: ReassemblyKey, other: ReassemblyKey) bool {
        return ipv6AddrsEqual(self.src, other.src) and ipv6AddrsEqual(self.dst, other.dst) and self.id == other.id;
    }
};

/// IPv6 重组哈希上下文
pub const ReassemblyHashContext = struct {
    /// 随机种子
    seed: u64,
    /// 计算重组键的哈希值
    pub fn hash(self: ReassemblyHashContext, key: ReassemblyKey) u64 {
        var h = std.hash.Wyhash.init(self.seed);
        h.update(&key.src);
        h.update(&key.dst);
        h.update(std.mem.asBytes(&key.id));
        return h.final();
    }
    /// 比较两个 IPv6 分片重组键是否相等（非泛型版本）
    pub fn eql(self: ReassemblyHashContext, a: ReassemblyKey, b: ReassemblyKey) bool {
        _ = self;
        return a.eql(b);
    }
};

fn makeIpv6Fragment(
    pool: *pool_mod.Pool,
    src: core.Ipv6Addr,
    dst: core.Ipv6Addr,
    frag_id: u32,
    next_header: u8,
    frag_offset: u16,
    more: bool,
    payload: []const u8,
) !*mem.PacketBuf {
    const unfrag_hdr_len = ipv6.IPV6_HDR_SIZE;
    const total_pkt_len = unfrag_hdr_len + ipv6.IPV6_FRAG_HDR_SIZE + payload.len;
    var pkt = try pool.alloc(0, @intCast(total_pkt_len));
    pkt.data_off = 128;
    pkt.data_len = 0;
    pkt.next = null;

    try mem.append(pkt, payload);

    const frag_hdr_space = try mem.prepend(pkt, ipv6.IPV6_FRAG_HDR_SIZE);
    frag_hdr_space[0] = next_header;
    frag_hdr_space[1] = 0;
    const frag_off_raw = (frag_offset & 0x1FFF) << 3 | (@as(u16, @intFromBool(more)) & 1);
    std.mem.writeInt(u16, frag_hdr_space[2..4], frag_off_raw, .big);
    std.mem.writeInt(u32, frag_hdr_space[4..8], frag_id, .big);

    const hdr = ipv6.buildHeader(src, dst, ipv6.IPV6_NEXT_FRAGMENT, @intCast(ipv6.IPV6_FRAG_HDR_SIZE + payload.len));
    try ipv6.write(pkt, hdr);

    return pkt;
}

test "ipv6_reassembly: ipv6 reassembly handles out-of-order fragments" {
    const testing = std.testing;
    var pool = try pool_mod.Pool.init(testing.allocator, 0);
    defer pool.deinit();

    var reassembly = ReassemblyBuffer.init(testing.allocator, 1024, 30 * std.time.ns_per_s);
    defer reassembly.deinit(&pool);

    const src: core.Ipv6Addr = [_]u8{ 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 };
    const dst: core.Ipv6Addr = [_]u8{ 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2 };

    const frag2 = try makeIpv6Fragment(&pool, src, dst, 0x1234, ipv6.IPV6_NEXT_UDP, 8, false, "IJKL");
    const frag1 = try makeIpv6Fragment(&pool, src, dst, 0x1234, ipv6.IPV6_NEXT_UDP, 0, true, "ABCDEFGH");

    const frag1_data = mem.slice(frag1);
    const payload_off1: u16 = ipv6.IPV6_HDR_SIZE + ipv6.IPV6_FRAG_HDR_SIZE;
    const payload_len1: u16 = 8;

    const frag2_data = mem.slice(frag2);
    const payload_off2: u16 = ipv6.IPV6_HDR_SIZE + ipv6.IPV6_FRAG_HDR_SIZE;
    const payload_len2: u16 = 4;

    const frag_hdr2 = try ipv6.parseFragHdr(frag2_data, ipv6.IPV6_HDR_SIZE);
    try testing.expect((try reassembly.addFragment(frag2, frag_hdr2.frag_offset, frag_hdr2.more, frag_hdr2.id, frag_hdr2.next_header, src, dst, payload_off2, payload_len2, 1, &pool)) == null);

    const frag_hdr1 = try ipv6.parseFragHdr(frag1_data, ipv6.IPV6_HDR_SIZE);
    const full = (try reassembly.addFragment(frag1, frag_hdr1.frag_offset, frag_hdr1.more, frag_hdr1.id, frag_hdr1.next_header, src, dst, payload_off1, payload_len1, 2, &pool)) orelse return error.TestUnexpectedResult;
    defer pool.free(full);

    const full_data = mem.slice(full);
    try testing.expectEqual(ipv6.IPV6_NEXT_UDP, full_data[6]);
    const payload_start: usize = ipv6.IPV6_HDR_SIZE;
    try testing.expectEqualSlices(u8, "ABCDEFGHIJKL", full_data[payload_start .. payload_start + 12]);
}

test "ipv6_reassembly: ipv6 reassembly gc drops expired entries" {
    const testing = std.testing;
    var pool = try pool_mod.Pool.init(testing.allocator, 0);
    defer pool.deinit();

    const timeout_ns: u64 = 1_000;
    var reassembly = ReassemblyBuffer.init(testing.allocator, 8, timeout_ns);
    defer reassembly.deinit(&pool);

    const src: core.Ipv6Addr = [_]u8{ 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 };
    const dst: core.Ipv6Addr = [_]u8{ 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2 };

    // 只送首片（M=1），条目不会完成，应一直留在表里直到 gc。
    const frag1 = try makeIpv6Fragment(&pool, src, dst, 0x4321, ipv6.IPV6_NEXT_UDP, 0, true, "ABCDEFGH");
    try testing.expect((try reassembly.addFragment(frag1, 0, true, 0x4321, ipv6.IPV6_NEXT_UDP, src, dst, ipv6.IPV6_HDR_SIZE + ipv6.IPV6_FRAG_HDR_SIZE, 8, 1, &pool)) == null);
    try testing.expectEqual(@as(usize, 1), reassembly.entries.count());

    // 未过期：gc 不动
    reassembly.gc(1 + timeout_ns, &pool);
    try testing.expectEqual(@as(usize, 1), reassembly.entries.count());

    // 过期：条目与分片包一起释放（泄漏由 testing.allocator 兜底检出）
    reassembly.gc(1 + timeout_ns + 1, &pool);
    try testing.expectEqual(@as(usize, 0), reassembly.entries.count());
}

test "ipv6_reassembly: ipv6 reassembly evicts oldest entry when max_entries reached" {
    const testing = std.testing;
    var pool = try pool_mod.Pool.init(testing.allocator, 0);
    defer pool.deinit();

    var reassembly = ReassemblyBuffer.init(testing.allocator, 1, 30 * std.time.ns_per_s);
    defer reassembly.deinit(&pool);

    const src: core.Ipv6Addr = [_]u8{ 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 };
    const dst: core.Ipv6Addr = [_]u8{ 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2 };
    const payload_off = ipv6.IPV6_HDR_SIZE + ipv6.IPV6_FRAG_HDR_SIZE;

    const first = try makeIpv6Fragment(&pool, src, dst, 0x1111, ipv6.IPV6_NEXT_UDP, 0, true, "ABCDEFGH");
    _ = try reassembly.addFragment(first, 0, true, 0x1111, ipv6.IPV6_NEXT_UDP, src, dst, payload_off, 8, 1, &pool);
    const second = try makeIpv6Fragment(&pool, src, dst, 0x2222, ipv6.IPV6_NEXT_UDP, 0, true, "IJKLMNOP");
    _ = try reassembly.addFragment(second, 0, true, 0x2222, ipv6.IPV6_NEXT_UDP, src, dst, payload_off, 8, 2, &pool);

    // 第二个流到达时已到上限，最旧（0x1111）被淘汰，只留一条。
    try testing.expectEqual(@as(usize, 1), reassembly.entries.count());
    try testing.expect(!reassembly.entries.contains(.{ .src = src, .dst = dst, .id = 0x1111 }));
    try testing.expect(reassembly.entries.contains(.{ .src = src, .dst = dst, .id = 0x2222 }));
}

fn ipv6AddrsEqual(a: core.Ipv6Addr, b: core.Ipv6Addr) bool {
    for (a, b) |byte_a, byte_b| {
        if (byte_a != byte_b) return false;
    }
    return true;
}

/// IPv6 分片重组条目
pub const ReassemblyEntry = struct {
    /// 重组键
    key: ReassemblyKey,
    /// 分片链表
    fragments: std.DoublyLinkedList = .{},
    /// 最终上层协议号（来自第一个分片的分片扩展头）
    next_header: u8,
    /// 重组后的总负载长度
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

/// IPv6 重组管理器
pub const ReassemblyBuffer = struct {
    allocator: std.mem.Allocator,
    /// 重组条目哈希表
    entries: std.HashMap(ReassemblyKey, *ReassemblyEntry, ReassemblyHashContext, 80),
    /// 最大并发重组条目数
    max_entries: usize = 1024,
    /// 重组超时时间（默认 30 秒）
    timeout_ns: u64 = 30 * std.time.ns_per_s,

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

    /// 添加 IPv6 分片到重组缓冲区，返回重组状态
    pub fn addFragment(self: *ReassemblyBuffer, pkt: *mem.PacketBuf, frag_offset_from_hdr: u16, more: bool, frag_id: u32, next_header: u8, src: core.Ipv6Addr, dst: core.Ipv6Addr, payload_offset: u16, payload_len: u16, now_ns: u64, pool: *pool_mod.Pool) core.Error!?*mem.PacketBuf {
        const key = ReassemblyKey{
            .src = src,
            .dst = dst,
            .id = frag_id,
        };

        const offset = frag_offset_from_hdr;
        const end_u32 = @as(u32, offset) + payload_len;
        if (end_u32 > std.math.maxInt(u16)) {
            pool.free(pkt);
            return null;
        }
        const end: u16 = @intCast(end_u32);

        const entry = self.entries.get(key) orelse blk: {
            if (self.entries.count() >= self.max_entries) {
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
                .next_header = next_header,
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
                    pool.free(pkt);
                    self.dropEntry(key, entry, pool);
                    return null;
                }
            } else {
                entry.total_len = end;
            }
        }

        switch (try self.insertFragment(entry, pkt, offset, end, payload_offset, payload_len)) {
            .inserted => {},
            .duplicate => {
                pool.free(pkt);
                return null;
            },
            .overlap => {
                pool.free(pkt);
                // DO NOT drop the entire entry to prevent DoS vector
                return null;
            },
        }

        if (self.isComplete(entry)) {
            const result = self.reassemble(entry, pool) catch {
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

    const FragMeta = struct {
        offset: u16,
        end: u16,
        payload_offset: u16,
        payload_len: u16,
    };

    fn insertFragment(self: *ReassemblyBuffer, entry: *ReassemblyEntry, pkt: *mem.PacketBuf, offset: u16, end: u16, payload_offset: u16, payload_len: u16) core.Error!InsertResult {
        var prev: ?*std.DoublyLinkedList.Node = null;
        var curr = entry.fragments.first;

        while (curr) |c| : (curr = c.next) {
            const curr_fragment: *Fragment = @fieldParentPtr("node", c);
            const c_meta = getFragMeta(curr_fragment);
            if (offset == c_meta.offset) return .duplicate;
            if (offset < c_meta.offset) {
                if (end > c_meta.offset) return .overlap;
                break;
            }
            prev = c;
        }

        if (prev) |p| {
            const prev_fragment: *Fragment = @fieldParentPtr("node", p);
            const p_meta = getFragMeta(prev_fragment);
            if (p_meta.end > offset) return .overlap;
        }

        const fragment = self.allocator.create(Fragment) catch return core.Error.NoMem;
        fragment.* = .{
            .pkt = pkt,
            .node = .{},
            .meta_offset = offset,
            .meta_end = end,
            .meta_payload_offset = payload_offset,
            .meta_payload_len = payload_len,
        };

        if (curr) |c| {
            entry.fragments.insertBefore(c, &fragment.node);
        } else {
            entry.fragments.append(&fragment.node);
        }

        return .inserted;
    }

    fn getFragMeta(fragment: *const Fragment) FragMeta {
        return .{
            .offset = fragment.meta_offset,
            .end = fragment.meta_end,
            .payload_offset = fragment.meta_payload_offset,
            .payload_len = fragment.meta_payload_len,
        };
    }

    fn isComplete(_: *ReassemblyBuffer, entry: *const ReassemblyEntry) bool {
        const total = entry.total_len orelse return false;
        var expected: u32 = 0;
        var curr = entry.fragments.first;
        while (curr) |c| : (curr = c.next) {
            const fragment: *Fragment = @fieldParentPtr("node", c);
            const meta = getFragMeta(fragment);
            if (meta.offset != expected) return false;
            expected += meta.payload_len;
            if (expected > total) return false;
        }
        return expected == total;
    }

    fn reassemble(_: *ReassemblyBuffer, entry: *ReassemblyEntry, pool: *pool_mod.Pool) core.Error!*mem.PacketBuf {
        const total_payload_len = entry.total_len.?;

        const first_node = entry.fragments.first.?;
        const first_fragment: *Fragment = @fieldParentPtr("node", first_node);
        const first_meta = getFragMeta(first_fragment);
        const first_data = mem.slice(first_fragment.pkt);

        if (first_meta.payload_offset < ipv6.IPV6_FRAG_HDR_SIZE) return core.Error.Invalid;
        const unfrag_headers_len = first_meta.payload_offset - ipv6.IPV6_FRAG_HDR_SIZE;
        const total_len_u32 = @as(u32, unfrag_headers_len) + total_payload_len;
        if (total_len_u32 > std.math.maxInt(u16)) return core.Error.NoMem;
        const total_len: u16 = @intCast(total_len_u32);

        const result = try pool.alloc(0, total_len);
        errdefer pool.free(result);

        result.data_off = pool.packet_headroom;
        result.data_len = total_len;

        const out = result.buf_addr[result.data_off .. result.data_off + total_len];

        @memcpy(out[0..unfrag_headers_len], first_data[0..unfrag_headers_len]);

        std.mem.writeInt(u16, out[4..6], total_payload_len, .big);
        out[6] = entry.next_header;

        var curr = entry.fragments.first;
        while (curr) |c| : (curr = c.next) {
            const fragment: *Fragment = @fieldParentPtr("node", c);
            const meta = getFragMeta(fragment);
            const frag_data = mem.slice(fragment.pkt);
            const payload = frag_data[meta.payload_offset .. meta.payload_offset + meta.payload_len];
            const dst_start = @as(usize, unfrag_headers_len) + meta.offset;
            @memcpy(out[dst_start .. dst_start + payload.len], payload);
        }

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
