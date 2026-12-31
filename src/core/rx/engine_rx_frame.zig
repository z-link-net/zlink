//! Engine 单帧接收处理与协议分发。
/// 引擎逐帧 RX 处理与协议分发（回退与通用路径）
const std = @import("std");
const types = @import("../types.zig");
const buffer_mod = @import("../../mem/buffer.zig");
const ethernet = @import("../../l2/ethernet.zig");
const ipv4_mod = @import("../../l3/ipv4.zig");
const ipv6_mod = @import("../../l3/ipv6.zig");
const arp_mod = @import("../../l2/arp.zig");
const udp_mod = @import("../../l4/udp/udp.zig");
const tcp_mod = @import("../../l4/tcp/tcp.zig");
const icmpv6_mod = @import("../../l3/icmpv6.zig");
const event_mod = @import("../event.zig");
const session_table_mod = @import("../../session/table.zig");
const tcp_impl = @import("../tcp/engine_tcp.zig");
const FastParser = @import("engine_rx_parser.zig").FastParser;

pub const EventL3Proto = event_mod.EventL3Proto;

fn validArpIp(ip: u32) bool {
    return ip != 0 and (ip >> 24) != 0 and (ip >> 24) < 224;
}

pub inline fn filterActiveTcpSession(entry: ?*session_table_mod.TcpSessionEntry) ?*session_table_mod.TcpSessionEntry {
    if (entry) |s| {
        if (s.tcp_state == .time_wait or s.tcp_state == .closed) return null;
        return s;
    }
    return null;
}

pub fn validateUdpChecksum(self: anytype, l4_buf: *buffer_mod.PacketBuf, l3_proto: EventL3Proto, src_ip_v4: ?types.Ipv4Addr, src_ip_v6: ?types.Ipv6Addr, dst_ip_v4: ?types.Ipv4Addr, dst_ip_v6: ?types.Ipv6Addr) types.Error!void {
    if ((l4_buf.ol_flags & buffer_mod.OL_RX_CSUM_OK) != 0) return;

    const udp = udp_mod.parse(l4_buf) catch {
        self.stats.rx_dropped_checksum_fail += 1;
        try self.pushEvent(.{
            .typ = .err,
            .l3_proto = l3_proto,
            .l4_proto = .udp,
            .err = types.Error.Invalid,
        });
        return types.Error.Invalid;
    };
    if (udp.hdr.checksum == 0) {
        if (l3_proto != .ipv6) return;
        self.stats.rx_dropped_checksum_fail += 1;
        try self.pushEvent(.{
            .typ = .err,
            .l3_proto = l3_proto,
            .l4_proto = .udp,
            .err = types.Error.Invalid,
        });
        return types.Error.Invalid;
    }

    const l4_data = buffer_mod.sliceConst(l4_buf);
    const checksum_bytes = l4_data[0..udp.hdr.length];

    const checksum_valid = switch (l3_proto) {
        .ipv4 => blk: {
            const computed = udp_mod.checksumIpv4(src_ip_v4.?, dst_ip_v4.?, udp.hdr.length, checksum_bytes);
            break :blk computed == 0xFFFF;
        },
        .ipv6 => blk: {
            const computed = udp_mod.checksumIpv6(src_ip_v6.?, dst_ip_v6.?, udp.hdr.length, checksum_bytes);
            break :blk computed == 0xFFFF;
        },
        else => true,
    };

    if (checksum_valid) return;

    self.stats.rx_dropped_checksum_fail += 1;
    try self.pushEvent(.{
        .typ = .err,
        .l3_proto = l3_proto,
        .l4_proto = .udp,
        .err = types.Error.Invalid,
    });
    return types.Error.Invalid;
}

pub fn validateUdpChecksumIpv4(self: anytype, l4_buf: *buffer_mod.PacketBuf, src_ip: types.Ipv4Addr, dst_ip: types.Ipv4Addr) types.Error!void {
    return validateUdpChecksum(self, l4_buf, .ipv4, src_ip, null, dst_ip, null);
}

pub fn validateUdpChecksumIpv6(self: anytype, l4_buf: *buffer_mod.PacketBuf, src_ip: types.Ipv6Addr, dst_ip: types.Ipv6Addr) types.Error!void {
    return validateUdpChecksum(self, l4_buf, .ipv6, null, src_ip, null, dst_ip);
}

pub fn validateIcmpv6Checksum(self: anytype, l4_buf: *buffer_mod.PacketBuf, src_ip: types.Ipv6Addr, dst_ip: types.Ipv6Addr) types.Error!void {
    if ((l4_buf.ol_flags & buffer_mod.OL_RX_CSUM_OK) != 0) return;

    const hdr = try icmpv6_mod.parse(l4_buf);
    if (hdr.checksum == 0) {
        self.stats.rx_dropped_checksum_fail += 1;
        try self.pushEvent(.{
            .typ = .err,
            .l3_proto = .ipv6,
            .l4_proto = .icmpv6,
            .err = types.Error.Invalid,
        });
        return types.Error.Invalid;
    }

    const computed = icmpv6_mod.checksumIpv6(src_ip, dst_ip, buffer_mod.sliceConst(l4_buf));
    if (computed == 0xFFFF) return;

    self.stats.rx_dropped_checksum_fail += 1;
    try self.pushEvent(.{
        .typ = .err,
        .l3_proto = .ipv6,
        .l4_proto = .icmpv6,
        .err = types.Error.Invalid,
    });
    return types.Error.Invalid;
}

/// RX 错误日志可被攻击者触发：大量畸形帧或错误校验和
/// 不能演变成日志洪泛。预算按 IO 线程和每秒窗口
/// 计算；计数器存放在线程本地存储中，使热路径
/// 永远不会触碰共享缓存行。
threadlocal var rx_warn_window_ns: u64 = 0;
threadlocal var rx_warn_window_lines: u32 = 0;

const rx_warn_lines_per_second: u32 = 32;

inline fn rxWarnAllowed(now_ns: u64) bool {
    if (now_ns -% rx_warn_window_ns >= std.time.ns_per_s) {
        rx_warn_window_ns = now_ns;
        rx_warn_window_lines = 0;
    }
    if (rx_warn_window_lines >= rx_warn_lines_per_second) return false;
    rx_warn_window_lines += 1;
    return true;
}

fn rxWarn(self: anytype, comptime fmt: []const u8, args: anytype) void {
    if (!rxWarnAllowed(self.last_now_ns)) return;
    std.log.warn(fmt, args);
}

/// 重组器只重建 L3 头（见 l3/ipv4_reassembly.zig、l3/ipv6_reassembly.zig 的 reassemble），
/// 而 processFrame 入口按 L2 帧解析：这里把二层头写回 headroom，让重组包能走常规分发。
fn resealL2Header(pkt: *buffer_mod.PacketBuf, eth: ethernet.EthHdr, ether_type: u16) bool {
    if (pkt.data_off < 14) return false;
    const new_off = pkt.data_off - 14;
    if (new_off + pkt.data_len + 14 > pkt.buf_len) return false;

    pkt.data_off = new_off;
    pkt.data_len += 14;

    const dst = pkt.buf_addr[new_off..];
    @memcpy(dst[0..6], &eth.dst);
    @memcpy(dst[6..12], &eth.src);
    std.mem.writeInt(u16, dst[12..14], ether_type, .big);
    return true;
}

/// 处理单帧（内部）
pub fn processFrame(self: anytype, l2_buf: *buffer_mod.PacketBuf) types.Error!void {
    const debug_mode = self.cfg.debug_mode;
    const frame_t0 = self.probeNow(debug_mode);
    defer self.probeAdd(debug_mode, &self.perf_probe.process_frame_ns, frame_t0);
    self.stats.rx_frames += 1;
    if (tcp_impl.probeEnabled() and debug_mode) self.perf_probe.packets += 1;

    const data_ptr = l2_buf.buf_addr + l2_buf.data_off;

    // 阶段 0：AVX-512 硬件快路径（可选）
    if (l2_buf.data_len >= 64) {
        if (FastParser.parseTcpIpv4AVX512(data_ptr, l2_buf.data_len, self.sessions.hash_seed)) |res| {
            const l3_t0 = self.probeNow(debug_mode);
            tcp_impl.handleTcpRx(self, .ipv4, res.src_ip, res.dst_ip, res.peer_mac, l2_buf, res.meta, null, null, null) catch |err| {
                rxWarn(self, "processFrame: handleTcpRx (avx512 fast) failed, err={s}", .{@errorName(err)});
                self.pool.free(l2_buf);
                return err;
            };
            self.probeAdd(debug_mode, &self.perf_probe.l3_parse_ns, l3_t0);
            return;
        }
    }

    if (l2_buf.data_len >= 54) {
        // 阶段 1：通用统一快路径
        const eth_type = std.mem.readInt(u16, data_ptr[12..14], .big);
        if (eth_type == 0x0800) { // IPv4
            const ip_ver_ihl = data_ptr[14];
            const ip_proto = data_ptr[23];
            if (ip_ver_ihl == 0x45 and ip_proto == 6) { // IPv4 (No Options) + TCP
                const ip_total_len = std.mem.readInt(u16, data_ptr[16..18], .big);
                if (ip_total_len >= 40 and @as(usize, 14) + @as(usize, ip_total_len) <= @as(usize, l2_buf.data_len)) {
                    const tcp_off = 14 + 20;
                    const tcp_flags_raw = std.mem.readInt(u16, data_ptr[tcp_off + 12 .. tcp_off + 14], .big);
                    const tcp_hlen = @as(u8, @intCast((tcp_flags_raw >> 12) & 0xF)) * 4;
                    const tcp_flags = @as(u8, @intCast(tcp_flags_raw & 0xFF));
                    const has_ctrl = (tcp_flags & (tcp_mod.TCP_FLAG_SYN | tcp_mod.TCP_FLAG_FIN | tcp_mod.TCP_FLAG_RST)) != 0;

                    if (!has_ctrl and tcp_hlen == 20) {
                        const src_ip = std.mem.readInt(u32, data_ptr[26..30], .big);
                        const dst_ip = std.mem.readInt(u32, data_ptr[30..34], .big);
                        const src_port = std.mem.readInt(u16, data_ptr[tcp_off .. tcp_off + 2], .big);
                        const dst_port = std.mem.readInt(u16, data_ptr[tcp_off + 2 .. tcp_off + 4], .big);
                        const seq_num = std.mem.readInt(u32, data_ptr[tcp_off + 4 .. tcp_off + 8], .big);
                        const ack_num = std.mem.readInt(u32, data_ptr[tcp_off + 8 .. tcp_off + 12], .big);

                        var peer_mac: types.MacAddr = undefined;
                        @memcpy(&peer_mac, data_ptr[6..12]);

                        const flow_hash = @import("../../session/types.zig").hashKeyWithSeed(.{
                            .proto = .tcp,
                            .local_ip = dst_ip,
                            .local_port = dst_port,
                            .remote_ip = src_ip,
                            .remote_port = src_port,
                        }, self.sessions.hash_seed);
                        self.sessions.prefetchByHash(flow_hash);

                        const l3_t0 = self.probeNow(debug_mode);
                        const dispatch_generic_t0 = self.probeNow(debug_mode);
                        const meta = tcp_impl.TcpParsedMeta{
                            .src_port = src_port,
                            .dst_port = dst_port,
                            .seq_num = seq_num,
                            .ack_num = ack_num,
                            .window = std.mem.readInt(u16, data_ptr[tcp_off + 14 .. tcp_off + 16], .big),
                            .flags = tcp_flags,
                            .hlen = 20,
                            .payload_len = if (ip_total_len > 40) ip_total_len - 40 else 0,
                            .flow_hash = flow_hash,
                        };

                        const lookup_t0 = self.probeNow(debug_mode);
                        const fast_session = if (self.rx.last_flow_conn.isValid() and
                            self.rx.last_flow_src_ip == src_ip and
                            self.rx.last_flow_dst_ip == dst_ip and
                            self.rx.last_flow_src_port == src_port and
                            self.rx.last_flow_dst_port == dst_port)
                        blk: {
                            self.stats.tcp_last_flow_hits += 1;
                            self.probeAdd(debug_mode, &self.perf_probe.session_lookup_last_flow_hit_ns, lookup_t0);
                            if (tcp_impl.probeEnabled() and debug_mode) self.perf_probe.session_lookup_last_flow_hit_calls += 1;
                            break :blk filterActiveTcpSession(self.sessions.getByConnHandle(self.rx.last_flow_conn));
                        } else blk: {
                            const lookup_key_t0 = self.probeNow(debug_mode);
                            const cached_conn_opt = self.rx.tcp_rx_flow_cache.lookup(src_ip, dst_ip, src_port, dst_port);
                            self.probeAdd(debug_mode, &self.perf_probe.session_lookup_cache_key_build_ns, lookup_key_t0);
                            if (tcp_impl.probeEnabled() and debug_mode) self.perf_probe.session_lookup_cache_key_build_calls += 1;
                            const cache_lookup_t0 = self.probeNow(debug_mode);
                            if (cached_conn_opt) |cached_conn| {
                                self.rx.last_flow_conn = cached_conn;
                                self.rx.last_flow_src_ip = src_ip;
                                self.rx.last_flow_dst_ip = dst_ip;
                                self.rx.last_flow_src_port = src_port;
                                self.rx.last_flow_dst_port = dst_port;
                                self.stats.tcp_flow_cache_hits += 1;
                                self.probeAdd(debug_mode, &self.perf_probe.session_lookup_cache_hit_ns, cache_lookup_t0);
                                if (tcp_impl.probeEnabled() and debug_mode) self.perf_probe.session_lookup_cache_hit_calls += 1;
                                self.probeAdd(debug_mode, &self.perf_probe.session_lookup_cache_hash_probe_ns, cache_lookup_t0);
                                if (tcp_impl.probeEnabled() and debug_mode) self.perf_probe.session_lookup_cache_hash_probe_calls += 1;
                                break :blk filterActiveTcpSession(self.sessions.getByConnHandle(cached_conn));
                            }
                            // 本地 miss → 尝试共享流缓存 (Phase 2+)
                            {
                                const shared_result = if (self.shared_flow_lookup_fn) |fn_ptr|
                                    fn_ptr(self.shared_flow_lookup_ctx.?, src_ip, dst_ip, src_port, dst_port)
                                else
                                    null;
                                if (shared_result) |res| {
                                    if (res.shard_idx == self.shard_idx) {
                                        self.stats.tcp_flow_cache_hits += 1;
                                        self.rx.tcp_rx_flow_cache.insert(src_ip, dst_ip, src_port, dst_port, res.conn);
                                        self.rx.last_flow_conn = res.conn;
                                        self.rx.last_flow_src_ip = src_ip;
                                        self.rx.last_flow_dst_ip = dst_ip;
                                        self.rx.last_flow_src_port = src_port;
                                        self.rx.last_flow_dst_port = dst_port;
                                        self.probeAdd(debug_mode, &self.perf_probe.session_lookup_cache_hit_ns, cache_lookup_t0);
                                        if (tcp_impl.probeEnabled() and debug_mode) self.perf_probe.session_lookup_cache_hit_calls += 1;
                                        self.probeAdd(debug_mode, &self.perf_probe.session_lookup_cache_hash_probe_ns, cache_lookup_t0);
                                        if (tcp_impl.probeEnabled() and debug_mode) self.perf_probe.session_lookup_cache_hash_probe_calls += 1;
                                        break :blk filterActiveTcpSession(self.sessions.getByConnHandle(res.conn));
                                    } else {
                                        self.stats.tcp_flow_cache_cross_shard_drops += 1;
                                    }
                                }
                            }
                            self.stats.tcp_flow_cache_misses += 1;
                            const table_probe_t0 = self.probeNow(debug_mode);
                            const found = blk2: {
                                const local = self.sessions.findTcpConnForPacketFamily(dst_ip, dst_port, src_ip, src_port, .ipv4, flow_hash);
                                if (local) |s| {
                                    if (filterActiveTcpSession(s)) |act| {
                                        const conn = act.connHandle();
                                        self.rx.tcp_rx_flow_cache.insert(src_ip, dst_ip, src_port, dst_port, conn);
                                        self.rx.last_flow_conn = conn;
                                        self.rx.last_flow_src_ip = src_ip;
                                        self.rx.last_flow_dst_ip = dst_ip;
                                        self.rx.last_flow_src_port = src_port;
                                        self.rx.last_flow_dst_port = dst_port;
                                        break :blk2 act;
                                    }
                                }
                                if (self.shared_session_lookup_fn) |fn_ptr| {
                                    if (fn_ptr(self.shared_session_lookup_ctx.?, dst_ip, dst_port, src_ip, src_port, 6, flow_hash)) |res| {
                                        if (res.shard_idx == self.shard_idx) {
                                            self.stats.tcp_flow_cache_hits += 1;
                                            self.rx.tcp_rx_flow_cache.insert(src_ip, dst_ip, src_port, dst_port, res.conn);
                                            self.rx.last_flow_conn = res.conn;
                                            self.rx.last_flow_src_ip = src_ip;
                                            self.rx.last_flow_dst_ip = dst_ip;
                                            self.rx.last_flow_src_port = src_port;
                                            self.rx.last_flow_dst_port = dst_port;
                                            if (self.sessions.getByConnHandle(res.conn)) |s| break :blk2 filterActiveTcpSession(s);
                                        }
                                        self.stats.tcp_flow_cache_misses += 1;
                                        if (res.shard_idx != self.shard_idx) self.stats.tcp_flow_cache_cross_shard_drops += 1;
                                    }
                                }
                                break :blk2 null;
                            };
                            self.probeAdd(debug_mode, &self.perf_probe.session_lookup_table_probe_ns, table_probe_t0);
                            if (tcp_impl.probeEnabled() and debug_mode) self.perf_probe.session_lookup_table_probe_calls += 1;
                            self.probeAdd(debug_mode, &self.perf_probe.session_lookup_cache_miss_ns, cache_lookup_t0);
                            if (tcp_impl.probeEnabled() and debug_mode) self.perf_probe.session_lookup_cache_miss_calls += 1;
                            self.probeAdd(debug_mode, &self.perf_probe.session_lookup_cache_hash_probe_ns, cache_lookup_t0);
                            if (tcp_impl.probeEnabled() and debug_mode) self.perf_probe.session_lookup_cache_hash_probe_calls += 1;
                            break :blk found;
                        };

                        tcp_impl.handleTcpRx(self, .ipv4, src_ip, dst_ip, peer_mac, l2_buf, meta, fast_session, null, null) catch |err| {
                            rxWarn(self, "processFrame: handleTcpRx (generic fast) failed, err={s}, src_port={d} dst_port={d}", .{ @errorName(err), meta.src_port, meta.dst_port });
                            self.pool.free(l2_buf);
                            return err;
                        };
                        self.probeAdd(debug_mode, &self.perf_probe.l3_parse_ns, l3_t0);
                        self.probeAdd(debug_mode, &self.perf_probe.tcp_dispatch_generic_path_ns, dispatch_generic_t0);
                        if (tcp_impl.probeEnabled() and debug_mode) self.perf_probe.tcp_dispatch_generic_path_calls += 1;
                        return;
                    }
                }
            } else if (ip_ver_ihl == 0x45 and ip_proto == 17) { // IPv4 + UDP
                const ip_total_len = std.mem.readInt(u16, data_ptr[16..18], .big);
                if (ip_total_len >= 28 and @as(usize, 14) + @as(usize, ip_total_len) <= @as(usize, l2_buf.data_len)) {
                    const udp_off = 14 + 20;

                    // ICMP 差错需要原始包地址与对端 MAC（data_ptr 仍指向 L2 头）
                    var peer_mac: types.MacAddr = undefined;
                    @memcpy(&peer_mac, data_ptr[6..12]);
                    const udp_src_ip = std.mem.readInt(u32, data_ptr[26..30], .big);
                    const udp_dst_ip = std.mem.readInt(u32, data_ptr[30..34], .big);

                    const l3_t0 = self.probeNow(debug_mode);
                    l2_buf.data_off += udp_off;
                    l2_buf.data_len = ip_total_len - 20;
                    validateUdpChecksumIpv4(self, l2_buf, udp_src_ip, udp_dst_ip) catch |err| {
                        rxWarn(self, "processFrame: validateUdpChecksumIpv4 (ipv4 fast) failed, err={s}", .{@errorName(err)});
                        self.pool.free(l2_buf);
                        return err;
                    };

                    self.handleUdpRx(l2_buf, .{ .ipv4 = .{
                        .src = udp_src_ip,
                        .dst = udp_dst_ip,
                        .peer_mac = peer_mac,
                        .l3_hdr_len = 20,
                    } }) catch |err| {
                        rxWarn(self, "processFrame: handleUdpRx (ipv4 fast) failed, err={s}", .{@errorName(err)});
                        return err;
                    };
                    self.probeAdd(debug_mode, &self.perf_probe.l3_parse_ns, l3_t0);
                    return;
                }
            }
        }
    }

    const l2_t0 = self.probeNow(debug_mode);
    const eth_view = ethernet.parse(l2_buf) catch |err| {
        rxWarn(self, "processFrame: ethernet.parse failed, err={s}, data_len={d}", .{ @errorName(err), l2_buf.data_len });
        self.pool.free(l2_buf);
        return err;
    };
    self.probeAdd(debug_mode, &self.perf_probe.l2_parse_ns, l2_t0);
    l2_buf.data_off += eth_view.payload_offset;
    l2_buf.data_len = eth_view.payload_len;

    switch (eth_view.hdr.ether_type) {
        ethernet.ETHER_TYPE_IPV4 => {
            const l3_t0 = self.probeNow(debug_mode);
            const ip4 = ipv4_mod.parse(l2_buf) catch |err| {
                rxWarn(self, "processFrame: ipv4_mod.parse failed, err={s}, data_len={d}", .{ @errorName(err), l2_buf.data_len });
                self.pool.free(l2_buf);
                return err;
            };
            self.probeAdd(debug_mode, &self.perf_probe.l3_parse_ns, l3_t0);

            if (ipv4_mod.isFragmented(&ip4.hdr)) {
                if (self.rx.reassembly.addFragment(l2_buf, self.last_now_ns, &self.pool)) |reassembled| {
                    if (reassembled) |full_pkt| {
                        if (!resealL2Header(full_pkt, eth_view.hdr, ethernet.ETHER_TYPE_IPV4)) {
                            self.pool.free(full_pkt);
                            self.stats.rx_dropped_invalid_frame += 1;
                            return types.Error.Invalid;
                        }
                        return processFrame(self, full_pkt);
                    } else {
                        return;
                    }
                } else |err| {
                    rxWarn(self, "processFrame: reassembly.addFragment failed, err={s}", .{@errorName(err)});
                    self.pool.free(l2_buf);
                    self.stats.rx_dropped_invalid_frame += 1;
                    return err;
                }
            }

            l2_buf.data_off += ip4.payload_offset;
            l2_buf.data_len = ip4.payload_len;
            switch (ip4.hdr.proto) {
                @intFromEnum(types.Proto.tcp) => {
                    @branchHint(.likely);
                    const tcp_dispatch_t0 = self.probeNow(debug_mode);
                    defer self.probeAdd(debug_mode, &self.perf_probe.tcp_dispatch_ns, tcp_dispatch_t0);
                    defer self.probeAdd(debug_mode, &self.perf_probe.tcp_dispatch_ctrl_path_ns, tcp_dispatch_t0);
                    if (tcp_impl.probeEnabled() and debug_mode) self.perf_probe.tcp_dispatch_ctrl_path_calls += 1;
                    tcp_impl.handleTcpRx(self, .ipv4, ip4.hdr.src, ip4.hdr.dst, eth_view.hdr.src, l2_buf, null, null, null, null) catch |err| {
                        rxWarn(self, "processFrame: handleTcpRx (ipv4 generic) failed, err={s}", .{@errorName(err)});
                        self.pool.free(l2_buf);
                        return err;
                    };
                    return;
                },
                @intFromEnum(types.Proto.udp) => {
                    validateUdpChecksumIpv4(self, l2_buf, ip4.hdr.src, ip4.hdr.dst) catch |err| {
                        rxWarn(self, "processFrame: validateUdpChecksumIpv4 failed, err={s}", .{@errorName(err)});
                        self.pool.free(l2_buf);
                        return err;
                    };
                    self.arp_cache.insert(ip4.hdr.src, eth_view.hdr.src, self.last_now_ns);
                    return self.handleUdpRx(l2_buf, .{ .ipv4 = .{
                        .src = ip4.hdr.src,
                        .dst = ip4.hdr.dst,
                        .peer_mac = eth_view.hdr.src,
                        .l3_hdr_len = ip4.payload_offset,
                    } });
                },
                1 => {
                    @branchHint(.unlikely);
                    return self.handleIcmpv4Rx(l2_buf, ip4.hdr.src, ip4.hdr.dst, eth_view.hdr.src);
                },
                else => {
                    @branchHint(.unlikely);
                    self.pool.free(l2_buf);
                    try self.pushEvent(.{
                        .typ = .err,
                        .l3_proto = .ipv4,
                        .err = types.Error.NotSupported,
                    });
                    self.stats.rx_dropped_unsupported_proto += 1;
                    return types.Error.NotSupported;
                },
            }
        },
        ethernet.ETHER_TYPE_IPV6 => {
            const t_start = self.probeNow(self.cfg.debug_mode);
            const ip6 = ipv6_mod.parseWithExtensions(l2_buf) catch |err| {
                rxWarn(self, "processFrame: ipv6_mod.parseWithExtensions failed, err={s}, data_len={d}", .{ @errorName(err), l2_buf.data_len });
                self.pool.free(l2_buf);
                return err;
            };
            self.probeAdd(self.cfg.debug_mode, &self.perf_probe.l3_parse_ns, t_start);

            if (ip6.frag) |frag| {
                const reassembled = self.rx.ipv6_reassembly.addFragment(
                    l2_buf,
                    @as(u16, frag.frag_offset) * 8,
                    frag.more,
                    frag.id,
                    ip6.final_next,
                    ip6.view.hdr.src,
                    ip6.view.hdr.dst,
                    ip6.payload_offset,
                    ip6.payload_len,
                    self.last_now_ns,
                    &self.pool,
                ) catch |err| {
                    rxWarn(self, "processFrame: ipv6_reassembly.addFragment failed, err={s}", .{@errorName(err)});
                    self.pool.free(l2_buf);
                    self.stats.rx_dropped_invalid_frame += 1;
                    return err;
                };
                if (reassembled) |full_pkt| {
                    if (!resealL2Header(full_pkt, eth_view.hdr, ethernet.ETHER_TYPE_IPV6)) {
                        self.pool.free(full_pkt);
                        self.stats.rx_dropped_invalid_frame += 1;
                        return types.Error.Invalid;
                    }
                    return processFrame(self, full_pkt);
                }
                return;
            }

            l2_buf.data_off += ip6.payload_offset;
            l2_buf.data_len = ip6.payload_len;
            switch (ip6.final_next) {
                ipv6_mod.IPV6_NEXT_TCP => {
                    @branchHint(.likely);
                    const tcp_dispatch_t0 = self.probeNow(debug_mode);
                    defer self.probeAdd(debug_mode, &self.perf_probe.tcp_dispatch_ns, tcp_dispatch_t0);
                    defer self.probeAdd(debug_mode, &self.perf_probe.tcp_dispatch_ctrl_path_ns, tcp_dispatch_t0);
                    if (tcp_impl.probeEnabled() and debug_mode) self.perf_probe.tcp_dispatch_ctrl_path_calls += 1;
                    tcp_impl.handleTcpRx(self, .ipv6, 0, 0, eth_view.hdr.src, l2_buf, null, null, ip6.view.hdr.src, ip6.view.hdr.dst) catch |err| {
                        rxWarn(self, "processFrame: handleTcpRx (ipv6) failed, err={s}", .{@errorName(err)});
                        self.pool.free(l2_buf);
                        return err;
                    };
                    return;
                },
                ipv6_mod.IPV6_NEXT_UDP => {
                    @branchHint(.likely);
                    validateUdpChecksumIpv6(self, l2_buf, ip6.view.hdr.src, ip6.view.hdr.dst) catch |err| {
                        rxWarn(self, "processFrame: validateUdpChecksumIpv6 failed, err={s}", .{@errorName(err)});
                        self.pool.free(l2_buf);
                        return err;
                    };
                    return self.handleUdpRx(l2_buf, .{ .ipv6 = .{
                        .src = ip6.view.hdr.src,
                        .dst = ip6.view.hdr.dst,
                        .peer_mac = eth_view.hdr.src,
                        .l3_hdr_len = ip6.payload_offset,
                    } });
                },
                ipv6_mod.IPV6_NEXT_ICMPV6 => {
                    @branchHint(.unlikely);
                    validateIcmpv6Checksum(self, l2_buf, ip6.view.hdr.src, ip6.view.hdr.dst) catch |err| {
                        rxWarn(self, "processFrame: validateIcmpv6Checksum failed, err={s}", .{@errorName(err)});
                        self.pool.free(l2_buf);
                        return err;
                    };
                    return self.handleIcmpv6Rx(l2_buf, ip6.view.hdr.src, ip6.view.hdr.dst, eth_view.hdr.src);
                },
                else => {
                    @branchHint(.unlikely);
                    self.pool.free(l2_buf);
                    try self.pushEvent(.{
                        .typ = .err,
                        .l3_proto = .ipv6,
                        .err = types.Error.NotSupported,
                    });
                    self.stats.rx_dropped_unsupported_proto += 1;
                    return types.Error.NotSupported;
                },
            }
        },
        ethernet.ETHER_TYPE_ARP => {
            const arp_hdr = arp_mod.parse(l2_buf) catch {
                self.pool.free(l2_buf);
                return;
            };

            // 绝不从无效或不一致的以太网发送方学习。
            // 发送方 IP 为零仅对地址冲突探测有效；它可以
            // 触发回复，但绝不能创建邻居映射。
            const valid_mac = (arp_hdr.sha[0] & 1) == 0 and
                !std.mem.allEqual(u8, &arp_hdr.sha, 0) and
                std.mem.eql(u8, &arp_hdr.sha, &eth_view.hdr.src);
            const valid_ip = validArpIp(arp_hdr.spa);
            if (!valid_mac or (!valid_ip and !(arp_hdr.oper == arp_mod.ARP_OP_REQUEST and arp_hdr.spa == 0))) {
                self.pool.free(l2_buf);
                return;
            }

            if (arp_hdr.oper == arp_mod.ARP_OP_REQUEST) {
                if (validArpIp(self.cfg.iface.ip) and arp_hdr.tpa == self.cfg.iface.ip) {
                    if (valid_ip) self.arp_cache.insert(arp_hdr.spa, arp_hdr.sha, self.last_now_ns);

                    const reply = self.pool.alloc(self.pool.owner_core, 0) catch {
                        self.pool.free(l2_buf);
                        return;
                    };
                    reply.data_off = self.cfg.memory.packet_headroom;
                    reply.data_len = 0;

                    arp_mod.writeReply(reply, self.cfg.iface, arp_hdr.sha, arp_hdr.spa) catch {
                        self.pool.free(reply);
                        self.pool.free(l2_buf);
                        return;
                    };
                    ethernet.buildFrame(reply, arp_hdr.sha, self.cfg.iface.mac, ethernet.ETHER_TYPE_ARP) catch {
                        self.pool.free(reply);
                        self.pool.free(l2_buf);
                        return;
                    };

                    if (reply.data_len < 60) {
                        const padding = 60 - reply.data_len;
                        if (buffer_mod.tailroom(reply) >= padding) {
                            const old_len = reply.data_len;
                            reply.data_len += padding;
                            @memset(reply.buf_addr[reply.data_off + old_len .. reply.data_off + reply.data_len], 0);
                        }
                    }

                    if (!self.tx.tx_ring.push(reply)) self.pool.free(reply);
                    if (valid_ip) self.replayArpPending(arp_hdr.spa, arp_hdr.sha);
                }
            } else if (arp_hdr.oper == arp_mod.ARP_OP_REPLY) {
                if (validArpIp(self.cfg.iface.ip) and arp_hdr.tpa == self.cfg.iface.ip and std.mem.eql(u8, &arp_hdr.tha, &self.cfg.iface.mac)) {
                    self.arp_cache.insert(arp_hdr.spa, arp_hdr.sha, self.last_now_ns);
                    self.replayArpPending(arp_hdr.spa, arp_hdr.sha);
                }
            }

            self.pool.free(l2_buf);
            return;
        },
        else => {
            self.pool.free(l2_buf);
            try self.pushEvent(.{
                .typ = .err,
                .err = types.Error.NotSupported,
            });
            self.stats.rx_dropped_unsupported_proto += 1;
            return types.Error.NotSupported;
        },
    }
}
