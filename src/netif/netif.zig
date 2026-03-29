const core = @import("../core/types.zig");
const mem = @import("../mem/buffer.zig");

pub const RxPacket = struct {
    buf: *mem.Buffer,
    rss_hash: u32,
    rx_queue: u16,
};

pub const TxPacket = struct {
    buf: *mem.Buffer,
};

pub const NetIf = struct {
    pub fn init(self: *NetIf) core.Error!void {
        _ = self;
        return;
    }

    pub fn pollRx(self: *NetIf, out: []RxPacket) core.Error!usize {
        _ = self;
        _ = out;
        return 0;
    }

    pub fn tx(self: *NetIf, pkt: TxPacket) core.Error!void {
        _ = self;
        _ = pkt;
        return core.Error.NotSupported;
    }

    pub fn pollTxCompletions(self: *NetIf, out_bufs: []*mem.Buffer) usize {
        _ = self;
        _ = out_bufs;
        return 0;
    }

    pub fn shutdown(self: *NetIf) void {
        _ = self;
    }
};
