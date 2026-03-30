const core = @import("../core/types.zig");
const mem = @import("../mem/buffer.zig");

/// 过渡期 RX 数据包描述。
/// Transitional RX packet descriptor.
///
/// 说明：
/// - 该类型服务于当前仓库中的历史 runtime / backend 路径
/// - 不属于协议核心库未来推荐的稳定 public boundary
pub const RxPacket = struct {
    buf: *mem.Buffer,
    rss_hash: u32,
    rx_queue: u16,
};

/// 过渡期 TX 数据包描述。
/// Transitional TX packet descriptor.
pub const TxPacket = struct {
    buf: *mem.Buffer,
};

/// 过渡期网络接口抽象。
/// Transitional network interface abstraction.
///
/// 说明：
/// - 该抽象更接近第 2 步用户态高性能协议栈项目的 backend 边界
/// - 它保留在当前仓库中仅用于兼容历史 runtime 代码路径
/// - 长期应移出当前核心库项目
pub const NetIf = struct {
    /// 初始化过渡期 backend 抽象。
    /// Initialize the transitional backend abstraction.
    pub fn init(self: *NetIf) core.Error!void {
        _ = self;
        return;
    }

    /// 拉取接收数据包。
    /// Poll receive packets.
    ///
    /// 当前为占位实现，不代表核心库未来接口。
    pub fn pollRx(self: *NetIf, out: []RxPacket) core.Error!usize {
        _ = self;
        _ = out;
        return 0;
    }

    /// 发送一个数据包到 backend。
    /// Transmit one packet to the backend.
    ///
    /// 当前返回 `NotSupported`，用于表明 backend 层不属于本仓库主边界。
    pub fn tx(self: *NetIf, pkt: TxPacket) core.Error!void {
        _ = self;
        _ = pkt;
        return core.Error.NotSupported;
    }

    /// 轮询发送完成的缓冲区。
    /// Poll completed TX buffers.
    pub fn pollTxCompletions(self: *NetIf, out_bufs: []*mem.Buffer) usize {
        _ = self;
        _ = out_bufs;
        return 0;
    }

    /// 关闭过渡期 backend 抽象。
    /// Shutdown the transitional backend abstraction.
    pub fn shutdown(self: *NetIf) void {
        _ = self;
    }
};
