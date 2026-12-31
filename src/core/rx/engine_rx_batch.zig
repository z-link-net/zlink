//! Engine 批量帧处理流水线。
/// 引擎批量帧处理流水线（向量化批路径）
const std = @import("std");
const types = @import("../types.zig");
const batch_mod = @import("../batch.zig");
const buffer_mod = @import("../../mem/buffer.zig");
const pool_mod = @import("../../mem/pool.zig");
const session_table_mod = @import("../../session/table.zig");
const engine_stats = @import("../engine_stats.zig");
const ipv4_mod = @import("../../l3/ipv4.zig");
const tcp_mod = @import("../../l4/tcp/tcp.zig");
const udp_mod = @import("../../l4/udp/udp.zig");
const tcp_impl = @import("../tcp/engine_tcp.zig");
const deliver_mod = @import("../../session/deliver.zig");
const session_api = @import("../engine_session_api.zig");
const FastParser = @import("engine_rx_parser.zig").FastParser;
const engine_rx_frame = @import("engine_rx_frame.zig");
const filterActiveTcpSession = engine_rx_frame.filterActiveTcpSession;
const TcpRxFlowCache = @import("../engine_flow_cache.zig").TcpRxFlowCache;

pub var mutated_rx_fallback_diag = std.atomic.Value(u32).init(0);
pub var ingest_tcp_diag = std.atomic.Value(u32).init(0);

pub fn clonePayloadToStableBuffer(pool: *pool_mod.Pool, pkt: *buffer_mod.PacketBuf) !*buffer_mod.PacketBuf {
    const header_copy: u16 = if (pkt.data_off >= 28) 28 else 0;
    const stable = try pool.alloc(pool.owner_core, pkt.data_len + header_copy);
    errdefer pool.free(stable);
    const src_slice = pkt.buf_addr[pkt.data_off - header_copy .. pkt.data_off + pkt.data_len];
    try buffer_mod.copyFrom(stable, src_slice);
    stable.data_off += header_copy;
    stable.data_len = pkt.data_len;
    stable.l2_len = pkt.l2_len;
    stable.l3_len = pkt.l3_len;
    stable.l4_len = pkt.l4_len;
    stable.seq = pkt.seq;
    return stable;
}

/// P2 阶段B 软聚合运行长度探测：从 start 起返回可合并的最大连续段数（>=1）。
/// 聚合前提：同一四元组（src/dst ip + src/dst port，per-core 下唯一映射一个 TCP 会话）、
/// seq 首尾相接、ack_num 恒定、纯 ACK 数据段（无 SYN/FIN/RST、无 TS/SACK、payload>0），
/// 并受 gro_max_merge_segs 与批内边界约束。任一条件不满足立即停止扩展；返回 1 表示不聚合。
/// 说明：这是"乐观"探测——不依赖 Stage2c 的会话指针（SYN-cookie/accept 会话在此可能未
/// 命中）；每段仍经 handleTcpRx 自行解析会话并做快/慢路径命中判定，未命中者各走完整路径。
fn groDetectRunLen(
    metas: []const FastParser.TcpParseResult,
    is_udp: []const bool,
    start: usize,
    count: usize,
    valid_mask: u64,
    skip_mask: u64,
    max_segs: u16,
) usize {
    if (max_segs == 0) return 1;
    const control = tcp_mod.TCP_FLAG_SYN | tcp_mod.TCP_FLAG_FIN | tcp_mod.TCP_FLAG_RST;
    const base = metas[start];
    const bm = base.meta;
    if (bm.payload_len == 0) return 1;
    if ((bm.flags & control) != 0) return 1;
    if ((bm.flags & tcp_mod.TCP_FLAG_ACK) == 0) return 1;
    if (bm.tsval != null or bm.sack_blocks_len != 0) return 1;
    const cap: usize = @min(@as(usize, max_segs), count - start);
    if (cap < 2) return 1;
    var run: usize = 1;
    var expect_seq: u32 = bm.seq_num +% bm.payload_len;
    while (run < cap) {
        const idx = start + run;
        if ((valid_mask >> @as(u6, @intCast(idx))) & 1 == 0) break;
        if ((skip_mask >> @as(u6, @intCast(idx))) & 1 != 0) break;
        if (is_udp[idx]) break;
        const cur = metas[idx];
        if (cur.src_ip != base.src_ip or cur.dst_ip != base.dst_ip) break;
        const mm = cur.meta;
        if (mm.src_port != bm.src_port or mm.dst_port != bm.dst_port) break;
        if (mm.payload_len == 0) break;
        if ((mm.flags & control) != 0) break;
        if ((mm.flags & tcp_mod.TCP_FLAG_ACK) == 0) break;
        if (mm.tsval != null or mm.sack_blocks_len != 0) break;
        if (mm.ack_num != bm.ack_num) break;
        if (mm.seq_num != expect_seq) break;
        expect_seq +%= mm.payload_len;
        run += 1;
    }
    return run;
}

/// 批量处理帧（向量化处理语义 - `BATCH_SEGMENT_LIMIT` 报文流水线）
pub fn processFrameBatch(self: anytype, frames: []const *buffer_mod.PacketBuf, processed_count: *usize) types.Error!void {
    processed_count.* = 0;
    const debug_mode = self.cfg.debug_mode;
    const batch_t0 = self.probeNow(debug_mode);
    const count = @min(frames.len, batch_mod.BATCH_SEGMENT_LIMIT);

    // 1. 数据预取阶段 (Stage 1: Data Prefetch)
    for (frames[0..count]) |pkt| {
        @prefetch(pkt.buf_addr + pkt.data_off, .{ .cache = .data, .rw = .read, .locality = 3 });
    }

    var metas: [batch_mod.BATCH_SEGMENT_LIMIT]FastParser.TcpParseResult = undefined;
    var valid_mask: u64 = 0;
    var tcp_ptrs: [batch_mod.BATCH_SEGMENT_LIMIT]?*session_table_mod.TcpSessionEntry = undefined;
    var udp_ptrs: [batch_mod.BATCH_SEGMENT_LIMIT]?*session_table_mod.UdpSessionEntry = undefined;
    var is_udp: [batch_mod.BATCH_SEGMENT_LIMIT]bool = undefined;
    var l3_offs: [batch_mod.BATCH_SEGMENT_LIMIT]u8 = undefined;

    // 2a. 批量解析阶段 (Stage 2a: Batch Parse)
    for (frames[0..count], 0..) |pkt, i| {
        const data = pkt.buf_addr + pkt.data_off;
        if (pkt.data_len >= 34) {
            var eth_type = std.mem.readInt(u16, data[12..14], .big);
            var l3_off: usize = 14;

            if (eth_type == 0x8100) {
                if (pkt.data_len >= 38) {
                    eth_type = std.mem.readInt(u16, data[16..18], .big);
                    l3_off = 18;
                }
            }

            if (eth_type == 0x0800) {
                const ip_data = data[l3_off..];
                const proto = ip_data[9];

                const tcp_diag_sample = if (debug_mode and proto == 6) ingest_tcp_diag.fetchAdd(1, .monotonic) else 16;
                if (debug_mode and proto == 6 and tcp_diag_sample < 16) {
                    std.log.debug("INGEST_TCP_DIAG preparse self=0x{x} idx={} off={} len={} eth=0x{x} ip=0x{x} proto={} bytes={x}", .{
                        @intFromPtr(self),                                       i, pkt.data_off, pkt.data_len, eth_type, ip_data[0], proto,
                        data[0..@min(@as(usize, pkt.data_len), @as(usize, 64))],
                    });
                }

                if (!self.cfg.offload.rx_checksum or (pkt.ol_flags & buffer_mod.OL_RX_CSUM_OK) == 0) {
                    const original_data_len = pkt.data_len;
                    if (l3_off > original_data_len) {
                        self.stats.rx_dropped_invalid_frame += 1;
                        continue;
                    }
                    const saved_off = pkt.data_off;
                    const saved_len = pkt.data_len;
                    pkt.data_off = saved_off + @as(u16, @intCast(l3_off));
                    pkt.data_len = @intCast(original_data_len - l3_off);
                    const cs_ok = ipv4_mod.verifyChecksum(pkt);
                    pkt.data_off = saved_off;
                    pkt.data_len = saved_len;
                    if (!cs_ok) {
                        if (tcp_diag_sample < 16) std.log.debug("INGEST_TCP_DIAG ip_checksum_fail self=0x{x} idx={} len={}", .{ @intFromPtr(self), i, pkt.data_len });
                        self.stats.rx_dropped_invalid_frame += 1;
                        continue;
                    }
                    if (proto == 6 or proto == 17) {
                        const src_ip_v4 = std.mem.readInt(u32, ip_data[12..16], .big);
                        const dst_ip_v4 = std.mem.readInt(u32, ip_data[16..20], .big);
                        const l4_off: u16 = @intCast(l3_off + @as(u16, (ip_data[0] & 0x0F)) * 4);
                        if (l4_off > original_data_len) {
                            self.stats.rx_dropped_invalid_frame += 1;
                            continue;
                        }
                        const saved_off2 = pkt.data_off;
                        const saved_len2 = pkt.data_len;
                        pkt.data_off = saved_off2 + l4_off;
                        pkt.data_len = @intCast(original_data_len - l4_off);
                        const l4_cs_ok = if (proto == 6)
                            tcp_mod.verifyChecksumIpv4(pkt, src_ip_v4, dst_ip_v4)
                        else
                            udp_mod.verifyChecksumIpv4(pkt, src_ip_v4, dst_ip_v4);
                        pkt.data_off = saved_off2;
                        pkt.data_len = saved_len2;
                        if (!l4_cs_ok) {
                            if (tcp_diag_sample < 16) std.log.debug("INGEST_TCP_DIAG tcp_checksum_fail self=0x{x} idx={} len={}", .{ @intFromPtr(self), i, pkt.data_len });
                            self.stats.rx_dropped_checksum_fail += 1;
                            continue;
                        }
                    }
                }

                if (proto == 6) {
                    const tcp_parse_t0 = self.probeNow(debug_mode);
                    const fast_l3_shift = l3_off - 14;
                    const fast_data_len = if (pkt.data_len >= fast_l3_shift) pkt.data_len - fast_l3_shift else 0;
                    if (FastParser.parseTcpIpv4AVX512(data + fast_l3_shift, fast_data_len, self.sessions.hash_seed)) |res| {
                        self.probeAdd(debug_mode, &self.perf_probe.tcp_parse_ns, tcp_parse_t0);
                        metas[i] = res;
                        valid_mask |= (@as(u64, 1) << @as(u6, @intCast(i)));
                        is_udp[i] = false;
                        l3_offs[i] = @intCast(l3_off);
                    } else if (FastParser.parseTcpIpv4Generic(data, pkt.data_len, self.sessions.hash_seed)) |res| {
                        self.probeAdd(debug_mode, &self.perf_probe.tcp_parse_ns, tcp_parse_t0);
                        metas[i] = res;
                        valid_mask |= (@as(u64, 1) << @as(u6, @intCast(i)));
                        is_udp[i] = false;
                        l3_offs[i] = @intCast(l3_off);
                    } else {
                        std.log.warn("FastParser FAIL on TCP frame: idx={} len={} data_off={}", .{ i, pkt.data_len, pkt.data_off });
                    }
                } else if (proto == 17) {
                    const src_ip = std.mem.readInt(u32, ip_data[12..16], .big);
                    const dst_ip = std.mem.readInt(u32, ip_data[16..20], .big);
                    const src_port = std.mem.readInt(u16, ip_data[20..22], .big);
                    const dst_port = std.mem.readInt(u16, ip_data[22..24], .big);
                    valid_mask |= (@as(u64, 1) << @as(u6, @intCast(i)));
                    is_udp[i] = true;
                    l3_offs[i] = @intCast(l3_off);
                    var peer_mac: [6]u8 = undefined;
                    @memcpy(&peer_mac, data[6..12]);
                    metas[i] = .{
                        .src_ip = src_ip,
                        .dst_ip = dst_ip,
                        .meta = .{
                            .src_port = src_port,
                            .dst_port = dst_port,
                            .seq_num = 0,
                            .ack_num = 0,
                            .window = 0,
                            .flags = 0,
                            .hlen = 8,
                            .payload_len = 0,
                            .flow_hash = 0,
                        },
                        .peer_mac = peer_mac,
                    };
                }
            }
        }
    }

    // 2b. 会话表预取阶段 (Stage 2b: Hash Table Prefetch)
    {
        var pf_mask = valid_mask;
        while (pf_mask != 0) {
            const idx = @ctz(pf_mask);
            pf_mask &= pf_mask - 1;
            if (is_udp[idx]) continue;
            if (self.rx.tcp_rx_flow_cache.sets.len > 0) {
                const m = &metas[idx];
                const set_idx = TcpRxFlowCache.flowHash(m.src_ip, m.dst_ip, m.meta.src_port, m.meta.dst_port, self.rx.tcp_rx_flow_cache.mask);
                const set_ptr = &self.rx.tcp_rx_flow_cache.sets[set_idx];
                @prefetch(set_ptr, .{ .cache = .data, .rw = .read, .locality = 2 });
            } else {
                const pf_hash = metas[idx].meta.flow_hash;
                if (pf_hash != 0) {
                    const pf_shard = self.sessions.tcp.getShard(pf_hash);
                    @prefetch(pf_shard, .{ .cache = .data, .rw = .read, .locality = 2 });
                    const pf_h1 = pf_hash & pf_shard.mask;
                    @prefetch(&pf_shard.buckets[pf_h1 & ~@as(u32, 3)], .{ .cache = .data, .rw = .read, .locality = 2 });
                    const pf_g1_idx = (pf_h1 / 8) % pf_shard.level1_groups.len;
                    @prefetch(&pf_shard.level1_groups[pf_g1_idx], .{ .cache = .data, .rw = .read, .locality = 2 });
                }
            }
        }
    }

    // 2c. 会话查找阶段 (Stage 2c: Session Lookup)
    {
        var lk_mask = valid_mask;
        while (lk_mask != 0) {
            const idx = @ctz(lk_mask);
            lk_mask &= lk_mask - 1;
            const m = &metas[idx];
            if (is_udp[idx]) {
                udp_ptrs[idx] = if (self.rx.udp_rx_flow_cache.lookup(m.dst_ip, m.meta.dst_port, m.src_ip, m.meta.src_port)) |cached_conn| blk: {
                    self.stats.udp_flow_cache_hits += 1;
                    break :blk self.sessions.getByUdpConnHandle(cached_conn);
                } else blk: {
                    const shared_result = if (self.shared_flow_lookup_fn) |fn_ptr|
                        fn_ptr(self.shared_flow_lookup_ctx.?, m.src_ip, m.dst_ip, m.meta.src_port, m.meta.dst_port)
                    else
                        null;

                    if (shared_result) |res| {
                        if (res.shard_idx == self.shard_idx) {
                            self.stats.udp_flow_cache_hits += 1;
                            self.rx.udp_rx_flow_cache.insert(m.dst_ip, m.meta.dst_port, m.src_ip, m.meta.src_port, res.conn);
                            break :blk self.sessions.getByUdpConnHandle(res.conn);
                        } else {
                            self.stats.udp_flow_cache_misses += 1;
                            break :blk self.sessions.findUdpByTupleFamily(m.dst_ip, m.meta.dst_port, m.src_ip, m.meta.src_port, .ipv4);
                        }
                    } else {
                        self.stats.udp_flow_cache_misses += 1;
                        break :blk self.sessions.findUdpByTupleFamily(m.dst_ip, m.meta.dst_port, m.src_ip, m.meta.src_port, .ipv4);
                    }
                };
            } else {
                udp_ptrs[idx] = null;
                const lookup_t0 = self.probeNow(debug_mode);
                if (self.rx.last_flow_conn.isValid() and
                    self.rx.last_flow_src_ip == m.src_ip and
                    self.rx.last_flow_dst_ip == m.dst_ip and
                    self.rx.last_flow_src_port == m.meta.src_port and
                    self.rx.last_flow_dst_port == m.meta.dst_port)
                {
                    self.stats.tcp_last_flow_hits += 1;
                    tcp_ptrs[idx] = filterActiveTcpSession(self.sessions.getByConnHandle(self.rx.last_flow_conn));
                    self.probeAdd(debug_mode, &self.perf_probe.session_lookup_last_flow_hit_ns, lookup_t0);
                    if (tcp_impl.probeEnabled() and debug_mode) self.perf_probe.session_lookup_last_flow_hit_calls += 1;
                } else {
                    const lookup_key_t0 = self.probeNow(debug_mode);
                    const cached_conn_opt = self.rx.tcp_rx_flow_cache.lookup(m.src_ip, m.dst_ip, m.meta.src_port, m.meta.dst_port);
                    self.probeAdd(debug_mode, &self.perf_probe.session_lookup_cache_key_build_ns, lookup_key_t0);
                    if (tcp_impl.probeEnabled() and debug_mode) self.perf_probe.session_lookup_cache_key_build_calls += 1;
                    const cache_lookup_t0 = self.probeNow(debug_mode);
                    if (cached_conn_opt) |cached_conn| {
                        self.rx.last_flow_conn = cached_conn;
                        self.rx.last_flow_src_ip = m.src_ip;
                        self.rx.last_flow_dst_ip = m.dst_ip;
                        self.rx.last_flow_src_port = m.meta.src_port;
                        self.rx.last_flow_dst_port = m.meta.dst_port;
                        self.stats.tcp_flow_cache_hits += 1;
                        tcp_ptrs[idx] = filterActiveTcpSession(self.sessions.getByConnHandle(cached_conn));
                        self.probeAdd(debug_mode, &self.perf_probe.session_lookup_cache_hit_ns, cache_lookup_t0);
                        if (tcp_impl.probeEnabled() and debug_mode) self.perf_probe.session_lookup_cache_hit_calls += 1;
                        self.probeAdd(debug_mode, &self.perf_probe.session_lookup_cache_hash_probe_ns, cache_lookup_t0);
                        if (tcp_impl.probeEnabled() and debug_mode) self.perf_probe.session_lookup_cache_hash_probe_calls += 1;
                    } else {
                        const shared_result = if (self.shared_flow_lookup_fn) |fn_ptr|
                            fn_ptr(self.shared_flow_lookup_ctx.?, m.src_ip, m.dst_ip, m.meta.src_port, m.meta.dst_port)
                        else
                            null;

                        if (shared_result) |res| {
                            if (res.shard_idx == self.shard_idx) {
                                self.stats.tcp_flow_cache_hits += 1;
                                self.rx.tcp_rx_flow_cache.insert(m.src_ip, m.dst_ip, m.meta.src_port, m.meta.dst_port, res.conn);
                                self.rx.last_flow_conn = res.conn;
                                self.rx.last_flow_src_ip = m.src_ip;
                                self.rx.last_flow_dst_ip = m.dst_ip;
                                self.rx.last_flow_src_port = m.meta.src_port;
                                self.rx.last_flow_dst_port = m.meta.dst_port;
                                tcp_ptrs[idx] = self.sessions.getByConnHandle(res.conn);
                                self.probeAdd(debug_mode, &self.perf_probe.session_lookup_cache_hit_ns, cache_lookup_t0);
                                if (tcp_impl.probeEnabled() and debug_mode) self.perf_probe.session_lookup_cache_hit_calls += 1;
                                self.probeAdd(debug_mode, &self.perf_probe.session_lookup_cache_hash_probe_ns, cache_lookup_t0);
                                if (tcp_impl.probeEnabled() and debug_mode) self.perf_probe.session_lookup_cache_hash_probe_calls += 1;
                            } else {
                                self.stats.tcp_flow_cache_misses += 1;
                                self.stats.tcp_flow_cache_cross_shard_drops += 1;
                                const table_probe_t0 = self.probeNow(debug_mode);
                                tcp_ptrs[idx] = blk3: {
                                    const local = self.sessions.findTcpConnForPacketFamily(m.dst_ip, m.meta.dst_port, m.src_ip, m.meta.src_port, .ipv4, m.meta.flow_hash);
                                    if (local) |s| {
                                        if (filterActiveTcpSession(s)) |act| {
                                            const conn = act.connHandle();
                                            self.rx.tcp_rx_flow_cache.insert(m.src_ip, m.dst_ip, m.meta.src_port, m.meta.dst_port, conn);
                                            self.rx.last_flow_conn = conn;
                                            self.rx.last_flow_src_ip = m.src_ip;
                                            self.rx.last_flow_dst_ip = m.dst_ip;
                                            self.rx.last_flow_src_port = m.meta.src_port;
                                            self.rx.last_flow_dst_port = m.meta.dst_port;
                                            break :blk3 act;
                                        }
                                    }
                                    if (self.shared_session_lookup_fn) |fn_ptr| {
                                        if (fn_ptr(self.shared_session_lookup_ctx.?, m.dst_ip, m.meta.dst_port, m.src_ip, m.meta.src_port, 6, m.meta.flow_hash)) |ss_result| {
                                            if (ss_result.shard_idx == self.shard_idx) {
                                                self.stats.tcp_flow_cache_hits += 1;
                                                self.rx.tcp_rx_flow_cache.insert(m.src_ip, m.dst_ip, m.meta.src_port, m.meta.dst_port, ss_result.conn);
                                                self.rx.last_flow_conn = ss_result.conn;
                                                self.rx.last_flow_src_ip = m.src_ip;
                                                self.rx.last_flow_dst_ip = m.dst_ip;
                                                self.rx.last_flow_src_port = m.meta.src_port;
                                                self.rx.last_flow_dst_port = m.meta.dst_port;
                                                if (self.sessions.getByConnHandle(ss_result.conn)) |s| break :blk3 filterActiveTcpSession(s);
                                            }
                                            self.stats.tcp_flow_cache_misses += 1;
                                            if (ss_result.shard_idx != self.shard_idx) self.stats.tcp_flow_cache_cross_shard_drops += 1;
                                        }
                                    }
                                    break :blk3 null;
                                };
                                self.probeAdd(debug_mode, &self.perf_probe.session_lookup_table_probe_ns, table_probe_t0);
                                if (tcp_impl.probeEnabled() and debug_mode) self.perf_probe.session_lookup_table_probe_calls += 1;
                                self.probeAdd(debug_mode, &self.perf_probe.session_lookup_cache_miss_ns, cache_lookup_t0);
                                if (tcp_impl.probeEnabled() and debug_mode) self.perf_probe.session_lookup_cache_miss_calls += 1;
                                self.probeAdd(debug_mode, &self.perf_probe.session_lookup_cache_hash_probe_ns, cache_lookup_t0);
                                if (tcp_impl.probeEnabled() and debug_mode) self.perf_probe.session_lookup_cache_hash_probe_calls += 1;
                            }
                        } else {
                            self.stats.tcp_flow_cache_misses += 1;
                            const table_probe_t0 = self.probeNow(debug_mode);
                            tcp_ptrs[idx] = blk4: {
                                const local = self.sessions.findTcpConnForPacketFamily(m.dst_ip, m.meta.dst_port, m.src_ip, m.meta.src_port, .ipv4, m.meta.flow_hash);
                                if (local) |s| {
                                    if (filterActiveTcpSession(s)) |act| {
                                        const conn = act.connHandle();
                                        self.rx.tcp_rx_flow_cache.insert(m.src_ip, m.dst_ip, m.meta.src_port, m.meta.dst_port, conn);
                                        self.rx.last_flow_conn = conn;
                                        self.rx.last_flow_src_ip = m.src_ip;
                                        self.rx.last_flow_dst_ip = m.dst_ip;
                                        self.rx.last_flow_src_port = m.meta.src_port;
                                        self.rx.last_flow_dst_port = m.meta.dst_port;
                                        break :blk4 act;
                                    }
                                }
                                if (self.shared_session_lookup_fn) |fn_ptr| {
                                    if (fn_ptr(self.shared_session_lookup_ctx.?, m.dst_ip, m.meta.dst_port, m.src_ip, m.meta.src_port, 6, m.meta.flow_hash)) |ss_result| {
                                        if (ss_result.shard_idx == self.shard_idx) {
                                            self.stats.tcp_flow_cache_hits += 1;
                                            self.rx.tcp_rx_flow_cache.insert(m.src_ip, m.dst_ip, m.meta.src_port, m.meta.dst_port, ss_result.conn);
                                            self.rx.last_flow_conn = ss_result.conn;
                                            self.rx.last_flow_src_ip = m.src_ip;
                                            self.rx.last_flow_dst_ip = m.dst_ip;
                                            self.rx.last_flow_src_port = m.meta.src_port;
                                            self.rx.last_flow_dst_port = m.meta.dst_port;
                                            if (self.sessions.getByConnHandle(ss_result.conn)) |s| break :blk4 filterActiveTcpSession(s);
                                        }
                                        self.stats.tcp_flow_cache_misses += 1;
                                        if (ss_result.shard_idx != self.shard_idx) self.stats.tcp_flow_cache_cross_shard_drops += 1;
                                    }
                                }
                                break :blk4 null;
                            };
                            self.probeAdd(debug_mode, &self.perf_probe.session_lookup_table_probe_ns, table_probe_t0);
                            if (tcp_impl.probeEnabled() and debug_mode) self.perf_probe.session_lookup_table_probe_calls += 1;
                            self.probeAdd(debug_mode, &self.perf_probe.session_lookup_cache_miss_ns, cache_lookup_t0);
                            if (tcp_impl.probeEnabled() and debug_mode) self.perf_probe.session_lookup_cache_miss_calls += 1;
                            self.probeAdd(debug_mode, &self.perf_probe.session_lookup_cache_hash_probe_ns, cache_lookup_t0);
                            if (tcp_impl.probeEnabled() and debug_mode) self.perf_probe.session_lookup_cache_hash_probe_calls += 1;
                        }
                    }
                }
            }
        }
    }

    // 2d. 未命中诊断：有效 TCP 非 SYN 数据包找不到会话计数
    {
        var um = valid_mask;
        while (um != 0) {
            const idx2 = @ctz(um);
            um &= um - 1;
            if (is_udp[idx2]) continue;
            if (tcp_ptrs[idx2] == null) {
                if ((metas[idx2].meta.flags & 0x02) == 0) {
                    self.stats.tcp_rx_unknown_data_drops += 1;
                    if (std.c.getenv("ZLSTACK_RX_DROP_TRACE") != null) {
                        const m2 = &metas[idx2];
                        var lin_hits: u32 = 0;
                        var lin_slot: u32 = 0;
                        var lin_state: u8 = 0;
                        var lin_tcp_state: u8 = 0;
                        for (self.sessions.tcp.hot, 0..) |*sess, si| {
                            if (!sess.in_use) continue;
                            if (sess.key.local_ip == m2.dst_ip and sess.key.local_port == m2.meta.dst_port and
                                sess.key.remote_ip == m2.src_ip and sess.key.remote_port == m2.meta.src_port)
                            {
                                lin_hits += 1;
                                lin_slot = @intCast(si);
                                lin_state = @intFromEnum(sess.state);
                                lin_tcp_state = @intFromEnum(sess.tcp_state);
                                break;
                            }
                        }
                        std.log.warn("TCP_RX_UNKNOWN_DROP|shard={d}|src={d}.{d}.{d}.{d}:{d}|dst={d}.{d}.{d}.{d}:{d}|flags=0x{x}|seq={d}|ack={d}|flow_hash={d}|lin_hits={d}|lin_slot={d}|lin_state={d}|lin_tcp={d}", .{
                            self.shard_idx,
                            @as(u8, @truncate(m2.src_ip >> 24)), @as(u8, @truncate(m2.src_ip >> 16)), @as(u8, @truncate(m2.src_ip >> 8)), @as(u8, @truncate(m2.src_ip)),
                            m2.meta.src_port,
                            @as(u8, @truncate(m2.dst_ip >> 24)), @as(u8, @truncate(m2.dst_ip >> 16)), @as(u8, @truncate(m2.dst_ip >> 8)), @as(u8, @truncate(m2.dst_ip)),
                            m2.meta.dst_port, m2.meta.flags, m2.meta.seq_num, m2.meta.ack_num, m2.meta.flow_hash,
                            lin_hits, lin_slot, lin_state, lin_tcp_state,
                        });
                    }
                }
            }
        }
    }

    // 3. TcpSession 预取阶段 (Stage 3: Session Prefetch)
    var j: usize = 0;
    while (j < count) : (j += 1) {
        if ((valid_mask >> @as(u6, @intCast(j))) & 1 != 0) {
            const m = &metas[j];
            if (is_udp[j]) {
                if (udp_ptrs[j] == null) {
                    udp_ptrs[j] = self.sessions.findUdpByLocalPortFamily(m.meta.dst_port, .ipv4);
                }
                tcp_ptrs[j] = null;
            } else {
                udp_ptrs[j] = null;
            }

            if (tcp_ptrs[j]) |s| {
                @prefetch(self.sessions.getTcpCtrl(s), .{ .cache = .data, .rw = .read, .locality = 3 });
            }
        }
    }

    // 4. 批量执行阶段 (Stage 4: Execution & State Machine)
    var skip_mask: u64 = 0;
    if (debug_mode) {
        var di: usize = 0;
        while (di < count) : (di += 1) {
            var dj: usize = di + 1;
            while (dj < count) : (dj += 1) {
                if (frames[di] == frames[dj]) {
                    skip_mask |= (@as(u64, 1) << @intCast(dj));
                }
            }
        }
    }
    j = 0;
    while (j < count) : (j += 1) {
        const pkt = frames[j];
        if ((skip_mask >> @as(u6, @intCast(j))) & 1 != 0) {
            processed_count.* = j + 1;
            continue;
        }
        if ((valid_mask >> @as(u6, @intCast(j))) & 1 != 0) {
            self.stats.rx_frames += 1;
            if (tcp_impl.probeEnabled() and debug_mode) self.perf_probe.packets += 1;

            if (is_udp[j]) {
                const data = pkt.buf_addr + pkt.data_off;
                const ip_total_len = std.mem.readInt(u16, data[16..18], .big);
                const udp_payload_len = if (ip_total_len >= 28) ip_total_len - 28 else 0;

                if (udp_ptrs[j]) |s| {
                    std.log.debug("[RX_BATCH_UDP] shard={} HIT dst_port={} payload_len={}", .{ self.shard_idx, metas[j].meta.dst_port, udp_payload_len });
                    s.last_rx_ns = self.last_now_ns;
                    self.arp_cache.insert(metas[j].src_ip, metas[j].peer_mac, self.last_now_ns);
                    const udp_ctrl = self.sessions.getUdpCtrl(s);
                    udp_ctrl.dst_mac = metas[j].peer_mac;
                    if (self.rx.udp_rx_flow_cache.lookup(metas[j].dst_ip, metas[j].meta.dst_port, metas[j].src_ip, metas[j].meta.src_port) == null) {
                        self.rx.udp_rx_flow_cache.insert(metas[j].dst_ip, metas[j].meta.dst_port, metas[j].src_ip, metas[j].meta.src_port, s.connHandle());
                    }
                    const ip_header_len = (@as(u16, (pkt.buf_addr + pkt.data_off + l3_offs[j])[0]) & 0x0F) * 4;
                    pkt.data_off += l3_offs[j] + ip_header_len + 8;
                    pkt.data_len = udp_payload_len;

                    if (self.cfg.zero_copy) {
                        self.pool.ref(pkt);
                        deliver_mod.enqueuePacketToConn(self.rx.conn_rx_queues, s.connHandle(), pkt) catch |err| {
                            std.log.debug("processFrameBatch: enqueuePacketToConn (udp zc) failed, err={s}, conn_slot={d}", .{ @errorName(err), s.connHandle().slot });
                            self.stats.dropped_frames += 1;
                            self.stats.rx_dropped_udp_deliver += 1;
                            self.pool.free(pkt);
                            self.pool.free(pkt);
                            processed_count.* = j + 1;
                            continue;
                        };
                        self.pool.free(pkt);
                    } else {
                        const stable_pkt = clonePayloadToStableBuffer(self.getPool(), pkt) catch |err| {
                            std.log.debug("processFrameBatch: clonePayloadToStableBuffer (udp) failed, err={s}", .{@errorName(err)});
                            self.stats.dropped_frames += 1;
                            self.stats.rx_dropped_udp_deliver += 1;
                            self.pool.free(pkt);
                            processed_count.* = j + 1;
                            continue;
                        };
                        deliver_mod.enqueuePacketToConn(self.rx.conn_rx_queues, s.connHandle(), stable_pkt) catch |err| {
                            std.log.debug("processFrameBatch: enqueuePacketToConn (udp copy) failed, err={s}, conn_slot={d}", .{ @errorName(err), s.connHandle().slot });
                            self.stats.dropped_frames += 1;
                            self.stats.rx_dropped_udp_deliver += 1;
                            self.pool.free(stable_pkt);
                            self.pool.free(pkt);
                            processed_count.* = j + 1;
                            continue;
                        };
                        self.pool.free(pkt);
                    }

                    session_api.pushEvent(self, .{
                        .typ = .recv_ready,
                        .conn = s.connHandle(),
                        .listener = null,
                        .l3_proto = .ipv4,
                        .l4_proto = .udp,
                        .readable_bytes = udp_payload_len,
                    }) catch |err| {
                        std.log.debug("processFrameBatch: pushEvent recv_ready failed, err={s}", .{@errorName(err)});
                    };
                } else {
                    std.log.debug("[RX_BATCH_UDP] engine=0x{x} shard={} MISS dst_port={} ip_len={} udp_sessions={d} listeners={d}", .{ @intFromPtr(self), self.shard_idx, metas[j].meta.dst_port, ip_total_len, engine_stats.countActiveUdpSessions(&self.sessions), engine_stats.countActiveListeners(&self.sessions) });
                    // 无监听会话 → 回 ICMP Port Unreachable（ZL-05）。
                    // 此处缓冲区尚未被改写：原始 IP 包从 data_off + l3_off 开始，
                    // 长度取 IP 头总长（不能含以太网填充/尾显），再夹到实际帧尾。
                    const inv_start = @as(usize, pkt.data_off) + @as(usize, l3_offs[j]);
                    const inv_end = @min(inv_start + ip_total_len, @as(usize, pkt.data_off) + pkt.data_len);
                    if (ip_total_len >= 28 and inv_end > inv_start) {
                        self.sendIcmpPortUnreachable(.{
                            .ipv4 = .{
                                .src = metas[j].src_ip,
                                .dst = metas[j].dst_ip,
                                .peer_mac = metas[j].peer_mac,
                                // 该字段只供 handleUdpRx 定位原始包；此处已直接给出切片
                                .l3_hdr_len = 0,
                            },
                        }, pkt.buf_addr[inv_start..inv_end]);
                    }
                    self.pool.free(pkt);
                }
            } else {
                const m = &metas[j];
                // P2 阶段B 软聚合：rx_gro 门控（默认关）下探测同流连续有序、ack 恒定、
                // 选项简单的相邻段并合并。每段仍经 handleTcpRx 走完整快/慢路径（复用全部
                // 守卫与缓冲区生命周期），仅非末端段经 gro_suppress_tail 延迟 rcv_wnd/ACK/事件到末端。
                const run: usize = if (self.cfg.offload.rx_gro)
                    groDetectRunLen(&metas, &is_udp, j, count, valid_mask, skip_mask, self.cfg.tcp.gro_max_merge_segs)
                else
                    1;
                if (run >= 2) {
                    self.stats.gro_merge_runs += 1;
                    self.stats.gro_merged_segs += run;
                    self.rx.gro_run_bytes = 0;
                    var k: usize = 0;
                    while (k < run) : (k += 1) {
                        const idx = j + k;
                        self.rx.gro_suppress_tail = (k + 1 < run);
                        const gm = &metas[idx];
                        tcp_impl.handleTcpRx(self, .ipv4, gm.src_ip, gm.dst_ip, gm.peer_mac, frames[idx], gm.meta, tcp_ptrs[idx], null, null) catch |err| {
                            self.rx.gro_suppress_tail = false;
                            self.rx.gro_run_bytes = 0;
                            std.log.debug("processFrameBatch: handleTcpRx (gro) failed, err={s}, dst_port={d}, index={d}", .{ @errorName(err), gm.meta.dst_port, idx });
                            return err;
                        };
                    }
                    // 运行结束强制清零瞬态状态，杜绝跨包/跨会话泄漏（末端未命中快路径时尤其关键）。
                    self.rx.gro_suppress_tail = false;
                    self.rx.gro_run_bytes = 0;
                    processed_count.* = j + run;
                    j += run - 1; // while 尾部 :j+=1 → 指向下一未处理段
                    continue;
                }
                tcp_impl.handleTcpRx(self, .ipv4, m.src_ip, m.dst_ip, m.peer_mac, pkt, m.meta, tcp_ptrs[j], null, null) catch |err| {
                    std.log.debug("processFrameBatch: handleTcpRx (batch tcp) failed, err={s}, dst_port={d}, index={d}", .{ @errorName(err), m.meta.dst_port, j });
                    return err;
                };
            }
        } else {
            if (pkt.data_off > pkt.buf_len or pkt.data_len > pkt.buf_len - pkt.data_off or pkt.data_len < 34) {
                const sample = mutated_rx_fallback_diag.fetchAdd(1, .monotonic);
                if (sample < 8) {
                    std.log.debug("DIAG processFrameBatch: reject non-L2 fallback item j={} data_len={} data_off={} buf_len={} refcnt={} owner_core={} lease_queue={} lease_generation={} lease_id={} free_cb={} free_ctx=0x{x} valid_mask=0x{x} bytes={x}", .{
                        j,
                        pkt.data_len,
                        pkt.data_off,
                        pkt.buf_len,
                        pkt.refcnt,
                        pkt.owner_core,
                        pkt.lease_queue,
                        pkt.lease_generation,
                        pkt.lease_id,
                        pkt.free_cb != null,
                        if (pkt.free_ctx) |ctx| @intFromPtr(ctx) else 0,
                        valid_mask,
                        if (pkt.data_off <= pkt.buf_len)
                            pkt.buf_addr[pkt.data_off .. pkt.data_off + @min(@as(usize, 16), @as(usize, pkt.buf_len - pkt.data_off))]
                        else
                            pkt.buf_addr[0..@min(@as(usize, 16), @as(usize, pkt.buf_len))],
                    });
                }
                self.stats.rx_dropped_invalid_frame += 1;
                self.pool.free(pkt);
            } else {
                const fallback_data_off = pkt.data_off;
                const fallback_data_len = pkt.data_len;
                const fallback_buf_len = pkt.buf_len;
                const fallback_ol_flags = pkt.ol_flags;
                var fallback_header: [64]u8 = [_]u8{0} ** 64;
                const fallback_header_len = @min(@as(usize, fallback_data_len), fallback_header.len);
                if (fallback_data_off <= fallback_buf_len and fallback_header_len <= fallback_buf_len - fallback_data_off) {
                    @memcpy(fallback_header[0..fallback_header_len], pkt.buf_addr[fallback_data_off .. fallback_data_off + fallback_header_len]);
                }
                engine_rx_frame.processFrame(self, pkt) catch |err| {
                    const sample = mutated_rx_fallback_diag.fetchAdd(1, .monotonic);
                    if (sample < 16 and fallback_data_off <= fallback_buf_len and fallback_header_len >= @min(@as(usize, 14), @as(usize, fallback_data_len))) {
                        const eth_type: u16 = if (fallback_data_len >= 14) std.mem.readInt(u16, fallback_header[12..14], .big) else 0;
                        const ip_proto: u8 = if (eth_type == 0x0800 and fallback_data_len >= 24) fallback_header[23] else 0;
                        const ip_total_len: u16 = if (eth_type == 0x0800 and fallback_data_len >= 18) std.mem.readInt(u16, fallback_header[16..18], .big) else 0;
                        const tcp_hlen: u8 = if (eth_type == 0x0800 and ip_proto == 6 and fallback_data_len >= 48)
                            @as(u8, @intCast((std.mem.readInt(u16, fallback_header[46..48], .big) >> 12) * 4))
                        else
                            0;
                        const tcp_flags: u8 = if (eth_type == 0x0800 and ip_proto == 6 and fallback_data_len >= 48)
                            @as(u8, @intCast(std.mem.readInt(u16, fallback_header[46..48], .big) & 0xFF))
                        else
                            0;
                        std.log.debug("DIAG processFrameBatch: fallback failed err={s} data_off={} data_len={} buf_len={} eth_type=0x{x} ip_proto={} ip_total_len={} tcp_hlen={} tcp_flags=0x{x} ol_flags=0x{x} bytes={x}", .{
                            @errorName(err),
                            fallback_data_off,
                            fallback_data_len,
                            fallback_buf_len,
                            eth_type,
                            ip_proto,
                            ip_total_len,
                            tcp_hlen,
                            tcp_flags,
                            fallback_ol_flags,
                            fallback_header[0..fallback_header_len],
                        });
                    } else {
                        std.log.debug("processFrameBatch: processFrame fallback failed, err={s}", .{@errorName(err)});
                    }
                    self.stats.dropped_frames += 1;
                    self.stats.rx_dropped_frame_fail += 1;
                };
            }
        }
        processed_count.* = j + 1;
    }

    if (frames.len > count) {
        var tail_processed: usize = 0;
        processFrameBatch(self, frames[count..], &tail_processed) catch |err| {
            processed_count.* = count + tail_processed;
            return err;
        };
        processed_count.* = frames.len;
    } else {
        processed_count.* = count;
    }

    self.probeAdd(debug_mode, &self.perf_probe.process_frame_batch_ns, batch_t0);
}
