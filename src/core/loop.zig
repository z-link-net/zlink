const types = @import("types.zig");
const worker_ctx = @import("worker_ctx.zig");

const netif = @import("../netif/netif.zig");
const eth = @import("../l2/ethernet.zig");
const arp = @import("../l2/arp.zig");
const ipv4 = @import("../l3/ipv4.zig");
const ipv6 = @import("../l3/ipv6.zig");
const udp = @import("../udp/udp.zig");
const tcp = @import("../tcp/tcp.zig");

/// 过渡期 runtime helper。
/// Transitional runtime helper.
///
/// 说明：
/// - 【历史包袱/ENCUMBRANCE NOTICE】该文件属于当前仓库中的历史 runtime 方向残留
/// - 【冻结/FROZEN】禁止在其上继续扩充新的事件处理或主边界接口
/// - 它不是协议核心库的推荐 public boundary
/// - 长期应移入面向应用的 runtime 层
/// - 当前仅作为兼容层保留，避免打断现有调用路径

/// 运行一次轮询循环。
/// Run one polling iteration.
///
/// 注意：
/// - 这是过渡期 helper，而非未来 Engine API
/// - 当前 `now_ns` / timer 消费逻辑仍较简化
pub fn runOnce(ctx: *worker_ctx.WorkerCtx) types.Error!void {
    var rx_buf: [64]netif.RxPacket = undefined;
    const n = try ctx.netif.pollRx(rx_buf[0..]);

    var i: usize = 0;
    while (i < n) : (i += 1) {
        const pkt = rx_buf[i];
        const buf = pkt.buf;

        const eh = try eth.parse(buf);
        switch (eh.ether_type) {
            eth.ETHER_TYPE_ARP => {
                try arp.handleRx(ctx, buf);
            },
            eth.ETHER_TYPE_IPV4 => {
                const ip = try ipv4.parse(buf);
                switch (ip.hdr.proto) {
                    @intFromEnum(types.Proto.udp) => try udp.handleRx(ctx, buf, ip),
                    @intFromEnum(types.Proto.tcp) => try tcp.handleRx(ctx, buf, ip),
                    else => {},
                }
            },
            eth.ETHER_TYPE_IPV6 => {
                const ip6 = try ipv6.parse(buf);
                switch (ip6.hdr.next_header) {
                    ipv6.IPV6_NEXT_UDP => try udp.handleRxIpv6(ctx, buf, ip6),
                    ipv6.IPV6_NEXT_TCP => try tcp.handleRxIpv6(ctx, buf, ip6),
                    else => {},
                }
            },
            else => {},
        }
    }

    var evs: [64]@import("../timer/timer.zig").Event = undefined;
    const now_ns: u64 = 0;
    const m = ctx.timer.poll(now_ns, evs[0..]);
    _ = m;

    var freed: [64]*@import("../mem/buffer.zig").Buffer = undefined;
    const k = ctx.netif.pollTxCompletions(freed[0..]);
    var j: usize = 0;
    while (j < k) : (j += 1) {
        ctx.pool.free(freed[j]);
    }
}

/// 持续运行轮询循环。
/// Run the polling loop continuously.
///
/// 注意：
/// - 该函数属于 runtime 风格接口
/// - 后续应由外部项目接管，不应继续作为当前仓库主模型扩展
pub fn run(ctx: *worker_ctx.WorkerCtx) !void {
    while (true) {
        _ = try runOnce(ctx);
    }
}
