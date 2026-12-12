/// ZLStack + ZLink 纯协议栈 HTTP 服务基准测试
///
/// 使用 zlstack 协议栈和 zlink 协议核心实现的 HTTP 服务端基准测试。
/// 监听 8080 端口，接收 HTTP 请求并返回固定响应（200 OK），
/// 支持批量 accept/recv/send 操作和性能快照采样。
///
/// 环境变量配置：
/// - ZLWEBSERVER_BENCH_SNAPSHOT_DIR: 性能快照输出目录
/// - ZLWEBSERVER_BENCH_SAMPLE_MS: 采样间隔（毫秒）
/// - ZLSTACK_*: zlstack 协议栈配置选项
const std = @import("std");
const zlstack = @import("vendor_zlstack/lib.zig");
const swallowed = @import("../src/utils/swallowed.zig");
const c = @cImport({
    @cInclude("stdlib.h");
});

const MAX_CONNS: usize = 32_768;
const BATCH_SIZE: usize = 64;
const STATS_INTERVAL_NS: i128 = std.time.ns_per_s;

const RESPONSE =
    "HTTP/1.1 200 OK\r\n" ++
    "Content-Type: text/plain\r\n" ++
    "Connection: keep-alive\r\n" ++
    "Content-Length: 19\r\n" ++
    "\r\n" ++
    "zlstack+zlink only\n";

const ConnState = enum(u8) {
    free = 0,
    reading = 1,
    sending = 2,
};

const Conn = struct {
    id: u64 = 0,
    state: ConnState = .free,
    header_match: u8 = 0,
    send_off: usize = 0,
    rx_off: usize = 0,
    rx_buf: [4096]u8 = undefined,
};

const Stats = struct {
    accept_ok: u64 = 0,
    close_ok: u64 = 0,
    recv_ok: u64 = 0,
    recv_wb: u64 = 0,
    recv_bytes: u64 = 0,
    send_ok: u64 = 0,
    send_wb: u64 = 0,
    send_bytes: u64 = 0,
    active_peak: u64 = 0,
    batch_count: u64 = 0,
};

fn monoNowNs() i128 {
    var ts: std.os.linux.timespec = undefined;
    _ = std.os.linux.clock_gettime(.MONOTONIC, &ts);
    return @as(i128, @intCast(ts.sec)) * std.time.ns_per_s + ts.nsec;
}

fn feedHeaderMatcher(state: *u8, buf: []const u8) bool {
    for (buf) |b| {
        switch (state.*) {
            0 => state.* = if (b == '\r') 1 else 0,
            1 => state.* = if (b == '\n') 2 else if (b == '\r') 1 else 0,
            2 => state.* = if (b == '\r') 3 else 0,
            3 => {
                if (b == '\n') {
                    state.* = 0;
                    return true;
                }
                state.* = if (b == '\r') 1 else 0;
            },
            else => state.* = 0,
        }
    }
    return false;
}

fn closeConn(conn: *Conn, stats: *Stats) void {
    zlstack.abi.zig_api.close(conn.id) catch { swallowed.note(.abi_close); };
    conn.state = .free;
    conn.id = 0;
    stats.close_ok += 1;
}

fn acceptBatch(
    listener: u64,
    conns: []Conn,
    free_list: []usize,
    free_len: *usize,
    active_list: []usize,
    active_len: *usize,
    stats: *Stats,
) void {
    var i: usize = 0;
    while (i < BATCH_SIZE) : (i += 1) {
        const conn_id = zlstack.abi.zig_api.accept(listener) catch |err| switch (err) {
            error.WouldBlock => break,
            else => break,
        };

        if (free_len.* == 0) {
            zlstack.abi.zig_api.close(conn_id) catch { swallowed.note(.abi_close); };
            stats.close_ok += 1;
            continue;
        }

        free_len.* -= 1;
        const idx = free_list[free_len.*];

        conns[idx].id = conn_id;
        conns[idx].state = .reading;
        conns[idx].header_match = 0;
        conns[idx].send_off = 0;
        conns[idx].rx_off = 0;

        const pos = active_len.*;
        active_list[pos] = idx;
        active_len.* += 1;

        stats.accept_ok += 1;
        if (active_len.* > stats.active_peak) {
            stats.active_peak = @as(u64, @intCast(active_len.*));
        }
    }
}

fn processBatch(
    conns: []Conn,
    active_list: []usize,
    active_len: *usize,
    free_list: []usize,
    free_len: *usize,
    rr_cursor: *usize,
    stats: *Stats,
) void {
    if (active_len.* == 0) {
        rr_cursor.* = 0;
        return;
    }

    const visit_limit = if (active_len.* < BATCH_SIZE) active_len.* else BATCH_SIZE;
    var visited: usize = 0;
    var pos: usize = if (rr_cursor.* < active_len.*) rr_cursor.* else 0;

    while (visited < visit_limit and active_len.* > 0) : (visited += 1) {
        const idx = active_list[pos];
        var conn = &conns[idx];

        if (conn.state == .free) {
            pos = if (pos + 1 >= active_len.*) 0 else pos + 1;
            continue;
        }

        var should_remove = false;

        switch (conn.state) {
            .reading => {
                const recv_n = zlstack.abi.zig_api.recv(conn.id, conn.rx_buf[conn.rx_off..]) catch |err| blk: {
                    switch (err) {
                        error.WouldBlock => {
                            stats.recv_wb += 1;
                            break :blk @as(usize, 0);
                        },
                        else => {
                            should_remove = true;
                            break :blk @as(usize, 0);
                        },
                    }
                };

                if (!should_remove) {
                    if (recv_n == 0) {
                        stats.recv_wb += 1;
                    } else {
                        stats.recv_ok += 1;
                        stats.recv_bytes += @as(u64, @intCast(recv_n));
                        conn.rx_off += recv_n;

                        if (feedHeaderMatcher(&conn.header_match, conn.rx_buf[0..conn.rx_off])) {
                            conn.state = .sending;
                            conn.send_off = 0;
                        }
                    }
                }
            },

            .sending => {
                const sent = zlstack.abi.zig_api.send(conn.id, RESPONSE[conn.send_off..]) catch |err| blk: {
                    switch (err) {
                        error.WouldBlock => {
                            stats.send_wb += 1;
                            break :blk @as(usize, 0);
                        },
                        else => {
                            should_remove = true;
                            break :blk @as(usize, 0);
                        },
                    }
                };

                if (!should_remove and sent > 0) {
                    conn.send_off += sent;
                    stats.send_ok += 1;
                    stats.send_bytes += @as(u64, @intCast(sent));

                    if (conn.send_off == RESPONSE.len) {
                        conn.state = .reading;
                        conn.header_match = 0;
                        conn.rx_off = 0;
                        conn.send_off = 0;
                    }
                }
            },

            .free => {},
        }

        if (should_remove) {
            closeConn(conn, stats);

            const last_idx = active_len.* - 1;
            if (pos != last_idx) {
                active_list[pos] = active_list[last_idx];
            }
            active_len.* -= 1;

            free_list[free_len.*] = idx;
            free_len.* += 1;

            if (active_len.* == 0) {
                rr_cursor.* = 0;
                return;
            }
            if (pos >= active_len.*) pos = 0;
            continue;
        }

        pos = if (pos + 1 >= active_len.*) 0 else pos + 1;
    }

    rr_cursor.* = pos;
}

const BenchSampler = struct {
    enabled: bool = false,
    interval_ns: i128 = std.time.ns_per_s,
    snapshot_dir: []const u8 = "",
};

fn initBenchSampler() BenchSampler {
    const dir_ptr = std.c.getenv("ZLWEBSERVER_BENCH_SNAPSHOT_DIR") orelse return .{};
    const dir = std.mem.span(dir_ptr);
    if (dir.len == 0) return .{};

    var interval_ms: u64 = 1000;
    if (std.c.getenv("ZLWEBSERVER_BENCH_SAMPLE_MS")) |ms_ptr| {
        interval_ms = std.fmt.parseInt(u64, std.mem.span(ms_ptr), 10) catch 1000;
    }
    if (interval_ms == 0) return .{};

    return .{
        .enabled = true,
        .interval_ns = @as(i128, @intCast(interval_ms)) * std.time.ns_per_ms,
        .snapshot_dir = dir,
    };
}

fn writeBenchSnapshot(cfg: BenchSampler, now_ns: i128, stats: *const Stats, active_len: usize) void {
    if (!cfg.enabled) return;

    const safe_now_ns: i128 = if (now_ns > 0) now_ns else 0;
    const ts_ms: u64 = @intCast(@divTrunc(safe_now_ns, std.time.ns_per_ms));

    var path_buf: [768]u8 = undefined;
    const path = std.fmt.bufPrint(&path_buf, "{s}/snap_{d}.diag", .{ cfg.snapshot_dir, ts_ms }) catch return;

    zlstack.observability.debug_export.writeSnapshot(path) catch return;

    var zpath: [768]u8 = undefined;
    if (path.len + 1 > zpath.len) return;
    @memcpy(zpath[0..path.len], path);
    zpath[path.len] = 0;

    const rc = std.os.linux.open(@ptrCast(&zpath), .{
        .ACCMODE = .WRONLY,
        .APPEND = true,
    }, 0);
    if (std.os.linux.errno(rc) != .SUCCESS) return;
    const fd: i32 = @intCast(rc);
    defer _ = std.os.linux.close(fd);

    var app_buf: [1024]u8 = undefined;
    const app_chunk = std.fmt.bufPrint(
        app_buf[0..],
        "app_accept_calls={d}\n" ++
            "app_close_calls={d}\n" ++
            "app_recv_calls={d}\n" ++
            "app_send_calls={d}\n" ++
            "app_recv_wouldblock={d}\n" ++
            "app_send_wouldblock={d}\n" ++
            "app_bytes_rx={d}\n" ++
            "app_bytes_tx={d}\n" ++
            "app_active={d}\n" ++
            "app_active_peak={d}\n",
        .{
            stats.accept_ok,
            stats.close_ok,
            stats.recv_ok,
            stats.send_ok,
            stats.recv_wb,
            stats.send_wb,
            stats.recv_bytes,
            stats.send_bytes,
            active_len,
            stats.active_peak,
        },
    ) catch return;

    _ = std.os.linux.write(fd, app_chunk.ptr, app_chunk.len);
}

fn setBenchEnv() void {
    _ = c.setenv("ZLSTACK_BACKEND", "af_xdp", 1);
    _ = c.setenv("ZLSTACK_ENABLE_AF_XDP", "1", 1);
    _ = c.setenv("ZLSTACK_AF_XDP_SIM", "0", 1);
    _ = c.setenv("ZLSTACK_AF_XDP_IFACE", "ens18", 1);
    _ = c.setenv("ZLSTACK_AF_XDP_QUEUE", "0", 1);
    _ = c.setenv("ZLSTACK_AF_XDP_BIND_FLAGS", "0", 1);
    _ = c.setenv("ZLSTACK_AF_XDP_TRY_XSK", "1", 1);
    _ = c.setenv("ZLSTACK_AF_XDP_BIND_TRY", "1", 1);
    _ = c.setenv("ZLSTACK_AF_XDP_XSKMAP_PIN", "/sys/fs/bpf/zlstack/xsks_map", 1);
    _ = c.setenv("ZLSTACK_AF_XDP_USE_NEED_WAKEUP", "0", 1);
    _ = c.setenv("ZLSTACK_AFFINITY", "core_local", 1);
    _ = c.setenv("ZLSTACK_WORKERS", "1", 1);
    _ = c.setenv("ZLSTACK_IFACE_IP", "192.168.2.149", 1);
    _ = c.setenv("ZLSTACK_IFACE_NETMASK", "255.255.255.0", 1);
    _ = c.setenv("ZLSTACK_IFACE_MAC", "bc:24:11:98:88:30", 1);
}

pub fn main() !void {
    setBenchEnv();
    _ = zlstack.runtime.init.getOrInit();
    const listener = try zlstack.abi.zig_api.listen(8080);
    std.log.info("zlstack+zlink CONTRACT bench server listening on 0.0.0.0:8080", .{});

    const conns = try std.heap.c_allocator.alloc(Conn, MAX_CONNS);
    defer std.heap.c_allocator.free(conns);
    for (conns) |*conn| conn.* = .{};

    const free_list = try std.heap.c_allocator.alloc(usize, MAX_CONNS);
    defer std.heap.c_allocator.free(free_list);
    var free_len: usize = MAX_CONNS;
    for (0..MAX_CONNS) |i| free_list[i] = MAX_CONNS - 1 - i;

    const active_list = try std.heap.c_allocator.alloc(usize, MAX_CONNS);
    defer std.heap.c_allocator.free(active_list);
    var active_len: usize = 0;
    var rr_cursor: usize = 0;

    var stats = Stats{};
    const bench_sampler = initBenchSampler();
    var last_log_ns = monoNowNs();
    var last_sample_ns: i128 = 0;
    var idle_loops: usize = 0;

    if (bench_sampler.enabled) {
        writeBenchSnapshot(bench_sampler, last_log_ns, &stats, active_len);
        last_sample_ns = last_log_ns;
    }

    while (true) {
        const had_activity = active_len > 0 or idle_loops == 0;
        const wait_timeout: i32 = if (!had_activity) 1 else 0;
        _ = zlstack.abi.zig_api.wait(wait_timeout) catch 0;

        const prev_accept = stats.accept_ok;
        const prev_recv = stats.recv_ok;
        const prev_send = stats.send_ok;
        const prev_close = stats.close_ok;

        acceptBatch(listener, conns, free_list, &free_len, active_list, &active_len, &stats);
        processBatch(conns, active_list, &active_len, free_list, &free_len, &rr_cursor, &stats);

        const curr_accept = stats.accept_ok;
        const curr_recv = stats.recv_ok;
        const curr_send = stats.send_ok;
        const curr_close = stats.close_ok;

        if (curr_accept == prev_accept and
            curr_recv == prev_recv and
            curr_send == prev_send and
            curr_close == prev_close)
        {
            idle_loops += 1;
            const backoff_ms = switch (idle_loops) {
                1...10 => 0,
                11...50 => 1,
                51...200 => 5,
                201...1000 => 10,
                else => 20,
            };
            if (backoff_ms > 0) {
                std.Thread.sleep(backoff_ms);
            } else {
                std.Thread.yield() catch { swallowed.note(.thread_yield); };
            }
        } else {
            idle_loops = 0;
        }

        stats.batch_count += 1;

        const now_ns = monoNowNs();
        if (bench_sampler.enabled and (now_ns - last_sample_ns >= bench_sampler.interval_ns)) {
            writeBenchSnapshot(bench_sampler, now_ns, &stats, active_len);
            last_sample_ns = now_ns;
        }

        if (now_ns - last_log_ns >= STATS_INTERVAL_NS) {
            std.log.info(
                "CONTRACT bench stats active={} peak={} accept={} close={} recv(ok/wb/bytes)={}/{}/{} send(ok/wb/bytes)={}/{}/{} batches={}",
                .{
                    active_len,
                    stats.active_peak,
                    stats.accept_ok,
                    stats.close_ok,
                    stats.recv_ok,
                    stats.recv_wb,
                    stats.recv_bytes,
                    stats.send_ok,
                    stats.send_wb,
                    stats.send_bytes,
                    stats.batch_count,
                },
            );
            last_log_ns = now_ns;
        }
    }
}
