const types = @import("types.zig");
const worker_ctx = @import("worker_ctx.zig");

const netif = @import("../netif/netif.zig");
const eth = @import("../l2/ethernet.zig");
const arp = @import("../l2/arp.zig");
const ipv4 = @import("../l3/ipv4.zig");
const ipv6 = @import("../l3/ipv6.zig");
const udp = @import("../udp/udp.zig");
const tcp = @import("../tcp/tcp.zig");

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

pub fn run(ctx: *worker_ctx.WorkerCtx) !void {
    while (true) {
        _ = try runOnce(ctx);
    }
}
