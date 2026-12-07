const std = @import("std");
const builtin = @import("builtin");
const event_mod = @import("../event.zig");
const session_api = @import("../engine_session_api.zig");

/// Emit a TCP event without turning a post-ownership notification failure
/// into a PacketBuf error. TCP delivery resolves buffer ownership before
/// events are emitted, so a full event queue must not reclaim the buffer.
pub fn pushEventBestEffort(self: anytype, ev: event_mod.Event) void {
    session_api.pushEvent(self, ev) catch |err| {
        std.log.debug("handleTcpRx: pushEvent failed after PacketBuf ownership settled, err={s}", .{@errorName(err)});
    };
}

/// Slow-path trace for handleTcpRx: 当 TCP 接收路径单次调用超过阈值时输出 SLOW 日志。
/// 与 PerfProbe 不同，PerfProbe 只在 Debug 模式生效且累计 ns；
/// SlowTrace 在 ReleaseFast 也生效，按单次调用粒度输出，携带 conn_id / tcp_state / packet_len。
pub const SLOW_TCP_RX_THRESHOLD_NS: u64 = 1_000_000; // 1ms

threadlocal var slow_tcp_rx_suppressed: u32 = 0;

pub fn slowTcpRxLog(shard_idx: u16, conn_id: u64, tcp_state: u8, packet_len: u16, tcp_flags: u8, reason: []const u8, elapsed_ns: u64) void {
    // P1-4: ReleaseFast 下跳过 SLOW 日志的 syscall 开销
    if (builtin.mode != .Debug) return;
    // Bypass suppression for long-tail events (>= 10ms) to capture anomalies
    if (elapsed_ns < 10_000_000) {
        slow_tcp_rx_suppressed +%= 1;
        if (slow_tcp_rx_suppressed > 1 and slow_tcp_rx_suppressed < 256) return;
        if (slow_tcp_rx_suppressed >= 256) slow_tcp_rx_suppressed = 0;
    }

    var cpu: u32 = 0;
    _ = std.os.linux.syscall3(std.os.linux.SYS.getcpu, @intFromPtr(&cpu), 0, 0);
    const tid = std.os.linux.gettid();
    // ts 用 clock_gettime MONOTONIC，与 zlstack 的 monotonicNowNs 同源
    var ts_val: std.os.linux.timespec = .{ .sec = 0, .nsec = 0 };
    _ = std.os.linux.clock_gettime(.MONOTONIC, &ts_val);
    const ts_ns: u64 = @as(u64, @intCast(ts_val.sec)) * 1_000_000_000 + @as(u64, @intCast(ts_val.nsec));
    std.log.warn("SLOW: ts={d} tid={d} worker={d} conn={d} stage=handleTcpRx reason={s} elapsed={d}us tcp_state={d} payload={d} flags=0x{x} cpu={d}", .{
        ts_ns, tid, shard_idx, conn_id, reason, elapsed_ns / 1000, tcp_state, packet_len, tcp_flags, cpu,
    });
}
