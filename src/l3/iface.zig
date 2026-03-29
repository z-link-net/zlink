const core = @import("../core/types.zig");

pub const Iface = struct {
    mac: core.MacAddr,
    ip: core.Ipv4Addr,
    netmask: core.Ipv4Addr,
    gw: ?core.Ipv4Addr,
    mtu: u16,
};
