/// 网络接口定义模块
/// Network interface definition module
///
/// 功能说明：
/// - 定义网络接口结构体
/// - 包含 MAC 地址、IP 地址、子网掩码、网关和 MTU
const core = @import("../core/types.zig");

/// 网络接口结构
pub const Iface = struct {
    /// MAC 地址
    mac: core.MacAddr,
    /// IPv4 地址
    ip: core.Ipv4Addr,
    /// 子网掩码
    netmask: core.Ipv4Addr,
    /// 网关地址（可选）
    gw: ?core.Ipv4Addr,
    /// 最大传输单元
    mtu: u16,
};
