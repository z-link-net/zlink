# zlink 外部接入指南（用户态协议核心）

> 文档状态：draft  
> 适用分支：main  
> 校对范围：`src/lib.zig`、`src/core/engine.zig`、`tests/integration_test.zig`  
> 最近校对时间：2026-05-03T12:00:00Z

## 1. 这份文档解决什么问题

当外部项目要“引用 zlink 并接到自己的 I/O 后端”时，通常有三个问题：

- 依赖怎么引入？
- 收包/发包/事件循环怎么接？
- 资源和 ownership 怎么避免踩坑？

本指南给出最小闭环接法。

## 2. 边界先说清楚

`zlink` 是“协议核心库”，不是完整 runtime。  
也就是说它负责协议状态机，不负责网卡驱动线程、epoll 主循环、进程托管。

外部系统需要提供：

- RX 来源（AF_XDP/TAP/pcap/自定义）
- TX 下发
- 时间推进（`now_ns`）
- 应用事件处理循环
- 平台适配层（`Platform`）：提供随机数、时钟、日志等基础服务

## 3. 外部引用（build 集成）

### 3.1 本地源码依赖（最直接）

在你的 `build.zig` 中把 `zlink` 作为模块导入：

```zig
const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});

    const zlink_mod = b.addModule("zlink", .{
        .root_source_file = b.path("../zlink/src/lib.zig"),
        .target = target,
        .optimize = optimize,
    });

    const app_root = b.createModule(.{
        .root_source_file = b.path("src/main.zig"),
        .target = target,
        .optimize = optimize,
    });
    app_root.addImport("zlink", zlink_mod);

    const exe = b.addExecutable(.{
        .name = "my-app",
        .root_module = app_root,
    });
    b.installArtifact(exe);
}
```

业务代码里直接：

```zig
const zlink = @import("zlink");
```

## 4. 最小接入闭环（RX/TX/Event）

### 4.1 初始化

```zig
var cfg = zlink.defaultConfig();
var engine = try zlink.Engine.initWithFull(
    allocator,
    cfg,
    zlink.traits.noop(), // 拥塞控制算法
    zlink.traits.defaultPlatform(), // 平台适配层
);
defer engine.deinit();
```

### 4.2 RX 注入

当前公开入口是 `ingestBatch(...)`。

```zig
fn ingestOne(engine: *zlink.Engine, frame: []const u8, now_ns: u64) !void {
    const pkt = try engine.pool.alloc(0, @intCast(frame.len));
    errdefer engine.pool.free(pkt);

    // 预留 headroom（和仓库现有集成测试一致）
    pkt.data_off = 128;
    if (frame.len > pkt.buf_len - pkt.data_off) return error.NoMem;

    @memcpy(pkt.buf_addr[pkt.data_off .. pkt.data_off + frame.len], frame);
    pkt.data_len = @intCast(frame.len);

    var arr = [_]*zlink.buffer.PacketBuf{pkt};
    // ingestBatch 接管 pkt 所有权，调用后不要再次 free(pkt)
    engine.ingestBatch(arr[0..], now_ns);
}
```

### 4.3 事件消费 + 应用读写

```zig
while (engine.pollEvent()) |ev| {
    switch (ev.typ) {
        .accept_ready => {
            const conn = try engine.accept(ev.listener.?);
            _ = conn;
        },
        .connected => {},
        .recv_ready => {
            if (ev.conn) |conn| {
                const pkt = try engine.recvPacket(conn);
                defer engine.releaseRxPacket(pkt);
                // 读取 payload: pkt.buf_addr[pkt.data_off .. pkt.data_off + pkt.data_len]
            }
        },
        .send_ready => {},
        .closed => {},
        .reset => {},
        .err => {},
    }
}
```

### 4.4 TX 下发

两种方式：

- 简单集成/测试：`peekTx()` + `writeNextTx()`
- 复杂/高性能路径：`flushTx()` 直接拿 `PacketBuf`

```zig
// 简单模式：兼容序列化接口
while (engine.peekTx()) |_| {
    var out: [1518]u8 = undefined;
    const n = try engine.writeNextTx(out[0..]);
    try backendSendRaw(out[0..n]);
}
```

```zig
// 高性能模式：直接消费 PacketBuf
var out_pkts: [64]*zlink.buffer.PacketBuf = undefined;
const n = engine.flushTx(out_pkts[0..]);
for (out_pkts[0..n]) |pkt| {
    try backendSendPacketBuf(pkt);
    releaseChain(&engine, pkt);
}

fn releaseChain(engine: *zlink.Engine, pkt_head: *zlink.buffer.PacketBuf) void {
    var cur: ?*zlink.buffer.PacketBuf = pkt_head;
    while (cur) |p| {
        const next = p.next;
        engine.pool.free(p);
        cur = next;
    }
}
```

## 5. 外部主循环模板

```zig
while (running) {
    const now_ns = @as(u64, @intCast(std.time.nanoTimestamp()));

    // 1) 拉后端 RX 并注入 engine.ingestBatch(...)
    try pumpRx(&engine, now_ns);

    // 2) 推进协议时间（重传/超时依赖它）
    try engine.advance(now_ns);

    // 3) 消费协议事件（accept/recv/closed/err）
    try pumpEvents(&engine);

    // 4) 下发待发送帧
    try pumpTx(&engine);
}
```

## 6. 常见坑位

- 忘记调用 `advance(now_ns)`：会导致定时器、重传、超时相关行为不触发。
- `recv_ready` 后未 `recvPacket/releaseRxPacket`：会导致 RX 缓冲回收不及时。
- `ingestBatch` 后再次手动 free 同一 `pkt`：会造成 double free 风险。
- 把 `writeNextTx()` 当成高性能主路径：它是兼容接口，更适合测试或简单接入。
- 多线程并发调用同一个 `Engine`：当前不建议。

## 7. 推荐落地顺序

1. 先用 `writeNextTx()` 跑通功能闭环。
2. 再切到 `flushTx()` + `PacketBuf` 直通路径。
3. 最后按场景做批处理、核亲和和参数调优（见 `docs/11_tuning.md`）。

## 8. 对外可调参数（建议暴露）

下面按“启动前可调（Engine 级）”和“连接级参数（Conn 级）”区分。

### 8.1 Engine 级（`Config`，初始化前设置）

示例：

```zig
var cfg = zlink.defaultConfig();
cfg.hash_seed = [_]u8{ 0x12, 0x34, 0x56, 0x78, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 }; // 手动指定哈希种子（可选）
cfg.tables.max_pending_tx = 8192; // 2 的幂
cfg.tables.default_ring_capacity = 2048; // 2 的幂
cfg.timers.tcp_init_rto_ms = 300;
cfg.tcp.tx_inline_payload_cap = 1400; // <= 1500
```

关键字段（推荐给外部配置中心）：

| 类别 | 参数 | 默认值 | 约束/说明 |
|---|---|---:|---|
| `iface` | `iface.mtu` | `1500` | `64..9000` |
| `tables` | `max_tcp_conn` | `MAX_SESSIONS` | `>0` 且 `<= 1048576` |
| `tables` | `max_udp_sessions` | `MAX_SESSIONS` | `>0` 且 `<= 1048576` |
| `tables` | `max_listeners` | `1024` | `>0` 且 `<= 65536` |
| `tables` | `max_pending_tx` | `4096` | 必须是 2 的幂；真实驱动 TX ring 容量与发送背压上限 |
| `tables` | `max_ooo_bytes` | `1048576` | `>0` |
| `tables` | `max_rx_frames_per_conn` | `1024` | 必须是 2 的幂；真实驱动每连接 software RX queue 容量 |
| `tables` | `default_ring_capacity` | `1024` | 必须是 2 的幂；真实驱动 RX ring 容量，且不能超过 `max_rx_frames_per_conn` |
| `tables` | `max_events` | `8192` | 必须是 2 的幂；真实运行时容量 = `min(max_events, MAX_PENDING_EVENTS)` |
| `timers` | `tcp_msl_ms` | `30000` | 影响 TIME_WAIT 长度 |
| `timers` | `tcp_tw_reuse` | `true` | TIME_WAIT 复用开关 |
| `timers` | `tcp_init_rto_ms` | `200` | 建连初始重传超时 |
| `timers` | `tcp_persist_interval_ms` | `1000` | 必须 `>0` |
| `timers` | `arp_cache_timeout_ms` | `60000` | ARP 缓存老化 |
| `timers` | `ndp_cache_timeout_ms` | `60000` | NDP 缓存老化 |
| `tcp` | `init_cwnd_segments` | `10` | 初始拥塞窗口（段） |
| `tcp` | `rcv_wscale` | `7` | 接收窗口缩放 |
| `tcp` | `enable_sack` | `true` | SACK 开关 |
| `tcp` | `enable_nagle` | `false` | `false` 等价低延迟模式 |
| `tcp` | `max_retrans` | `5` | 最大重传次数 |
| `tcp` | `default_ctrl_window` | `65535` | 必须 `>0` |
| `tcp` | `rx_fastpath_enabled` | `true` | RX 快路径开关 |
| `tcp` | `tx_inline_payload_cap` | `1500` | `1..9000` |
| `tcp` | `icmp_rate_window_frames` | `1024` | 必须 `>0` |
| `tcp` | `icmp_rate_budget_frames` | `512` | `<= window_frames` |
| `common` | `hash_seed` | `null` | `null` 表示由平台自动生成随机种子 |
| `common` | `enable_stats` | `true` | 统计开关 |
| `common` | `debug_mode` | `false` | 调试/性能探针开关 |

### 8.2 内存配置 (`MemoryConfig`)

| 参数 | 默认值 | 说明 |
|---|---:|---|
| `memory.packet_headroom` | `128` | 包头预留空间，必须 `< buffer_size` |
| `memory.pool_size_2048` | `16384` | 2048 字节 Slab 数量（主数据包） |
| `memory.pool_size_512` | `4096` | 512 字节 Slab 数量（小包/ACK） |
| `memory.pool_size_256` | `2048` | 256 字节 Slab 数量（控制消息） |

> [!NOTE]
> `memory.buffer_size`、`memory.max_buffers`、`memory.prealloc_buffers` 当前实现要求和内置池总量保持一致；如无特殊需求不建议修改。

### 8.3 Conn 级参数（`SockOpt`）说明

`session/types.zig` 已定义连接参数模型 `SockOpt`（如 `tcp_nodelay`、`keepalive_*`、`recv_buf_size` 等），并且当前 `Engine` 已稳定提供：

- `getSockOpt(conn)`
- `setSockOpt(conn, opt)`

结论：

- 启动前通过 `Config` 调 Engine 级资源与协议参数。
- 运行期通过 `SockOpt` 做连接级热调。
- 不建议把 TCP 内部状态字段直接暴露成可写参数。

## 9. 生产建议参数模板（可直接复制）

### 9.1 Profile A：低延迟优先（内网/同机房）

```zig
var cfg = zlink.defaultConfig();

cfg.tables.max_pending_tx = 8192;
cfg.tables.default_ring_capacity = 1024;
cfg.tables.max_rx_frames_per_conn = 1024;
cfg.tables.max_ooo_bytes = 1 * 1024 * 1024;

cfg.timers.tcp_init_rto_ms = 200;
cfg.timers.tcp_persist_interval_ms = 1000;
cfg.timers.tcp_tw_reuse = true;

cfg.tcp.enable_nagle = false;
cfg.tcp.rx_fastpath_enabled = true;
cfg.tcp.tx_inline_payload_cap = 1500;
cfg.tcp.default_ctrl_window = 65535;
cfg.tcp.icmp_rate_window_frames = 1024;
cfg.tcp.icmp_rate_budget_frames = 512;
```

### 9.2 Profile B：公网稳态优先（抖动/丢包更高）

```zig
var cfg = zlink.defaultConfig();

cfg.tables.max_pending_tx = 8192;
cfg.tables.default_ring_capacity = 2048;
cfg.tables.max_rx_frames_per_conn = 2048;
cfg.tables.max_ooo_bytes = 2 * 1024 * 1024;

cfg.timers.tcp_init_rto_ms = 300;
cfg.timers.tcp_persist_interval_ms = 2000;
cfg.timers.tcp_tw_reuse = true;

cfg.tcp.enable_nagle = true;
cfg.tcp.rx_fastpath_enabled = true;
cfg.tcp.tx_inline_payload_cap = 1400;
cfg.tcp.default_ctrl_window = 32768;
cfg.tcp.icmp_rate_window_frames = 1024;
cfg.tcp.icmp_rate_budget_frames = 256;
```

### 9.3 Profile C：排障对照（行为更保守）

```zig
var cfg = zlink.defaultConfig();

cfg.tables.max_pending_tx = 4096;
cfg.tables.default_ring_capacity = 1024;
cfg.tables.max_rx_frames_per_conn = 1024;
cfg.tables.max_ooo_bytes = 1 * 1024 * 1024;

cfg.timers.tcp_init_rto_ms = 300;
cfg.timers.tcp_persist_interval_ms = 1000;
cfg.timers.tcp_tw_reuse = true;

cfg.tcp.enable_nagle = true;
cfg.tcp.rx_fastpath_enabled = false;
cfg.tcp.tx_inline_payload_cap = 1500;
cfg.tcp.default_ctrl_window = 65535;
cfg.tcp.icmp_rate_window_frames = 1024;
cfg.tcp.icmp_rate_budget_frames = 512;
cfg.debug_mode = true;
```

### 9.4 选型建议

- 延迟敏感 RPC：优先 `Profile A`
- 跨地域/公网：优先 `Profile B`
- 回归比对/问题定位：优先 `Profile C`

### 9.5 上线前检查清单

- `max_pending_tx`、`default_ring_capacity`、`max_rx_frames_per_conn`、`max_events` 必须是 2 的幂
- `default_ring_capacity` 不能超过 `max_rx_frames_per_conn`
- `max_events` 当前实际运行时容量受 `MAX_PENDING_EVENTS = 8192` 钳制
- `tx_inline_payload_cap` 必须 `<= 9000`（支持巨帧）
- `icmp_rate_budget_frames` 必须 `<= icmp_rate_window_frames`
- 压测时至少记录 `p50/p99 延迟 + 丢包率 + CPU`，再决定最终 profile

## 10. 环境变量切换模板（`ZLINK_PROFILE`）

下面示例可直接用于启动时按环境变量选择参数集。

```zig
const std = @import("std");
const zlink = @import("zlink");

pub const ZlinkProfile = enum {
    A, // 低延迟
    B, // 公网稳态
    C, // 排障对照
};

pub fn detectProfile() ZlinkProfile {
    // 约定:
    // - 未设置时默认 A
    // - 非法值时回退 A
    const raw = std.posix.getenv("ZLINK_PROFILE") orelse return .A;
    if (std.mem.eql(u8, raw, "A") or std.mem.eql(u8, raw, "a")) return .A;
    if (std.mem.eql(u8, raw, "B") or std.mem.eql(u8, raw, "b")) return .B;
    if (std.mem.eql(u8, raw, "C") or std.mem.eql(u8, raw, "c")) return .C;
    return .A;
}

pub fn buildConfigByProfile(p: ZlinkProfile) zlink.Config {
    var cfg = zlink.defaultConfig();

    switch (p) {
        .A => {
            cfg.tables.max_pending_tx = 8192;
            cfg.tables.default_ring_capacity = 1024;
            cfg.tables.max_rx_frames_per_conn = 1024;
            cfg.tables.max_ooo_bytes = 1 * 1024 * 1024;

            cfg.timers.tcp_init_rto_ms = 200;
            cfg.timers.tcp_persist_interval_ms = 1000;
            cfg.timers.tcp_tw_reuse = true;

            cfg.tcp.enable_nagle = false;
            cfg.tcp.rx_fastpath_enabled = true;
            cfg.tcp.tx_inline_payload_cap = 1500;
            cfg.tcp.default_ctrl_window = 65535;
            cfg.tcp.icmp_rate_window_frames = 1024;
            cfg.tcp.icmp_rate_budget_frames = 512;
        },
        .B => {
            cfg.tables.max_pending_tx = 8192;
            cfg.tables.default_ring_capacity = 2048;
            cfg.tables.max_rx_frames_per_conn = 2048;
            cfg.tables.max_ooo_bytes = 2 * 1024 * 1024;

            cfg.timers.tcp_init_rto_ms = 300;
            cfg.timers.tcp_persist_interval_ms = 2000;
            cfg.timers.tcp_tw_reuse = true;

            cfg.tcp.enable_nagle = true;
            cfg.tcp.rx_fastpath_enabled = true;
            cfg.tcp.tx_inline_payload_cap = 1400;
            cfg.tcp.default_ctrl_window = 32768;
            cfg.tcp.icmp_rate_window_frames = 1024;
            cfg.tcp.icmp_rate_budget_frames = 256;
        },
        .C => {
            cfg.tables.max_pending_tx = 4096;
            cfg.tables.default_ring_capacity = 1024;
            cfg.tables.max_rx_frames_per_conn = 1024;
            cfg.tables.max_ooo_bytes = 1 * 1024 * 1024;

            cfg.timers.tcp_init_rto_ms = 300;
            cfg.timers.tcp_persist_interval_ms = 1000;
            cfg.timers.tcp_tw_reuse = true;

            cfg.tcp.enable_nagle = true;
            cfg.tcp.rx_fastpath_enabled = false;
            cfg.tcp.tx_inline_payload_cap = 1500;
            cfg.tcp.default_ctrl_window = 65535;
            cfg.tcp.icmp_rate_window_frames = 1024;
            cfg.tcp.icmp_rate_budget_frames = 512;
            cfg.debug_mode = true;
        },
    }

    return cfg;
}

pub fn initEngineWithEnvProfile(
    allocator: std.mem.Allocator,
) !zlink.Engine {
    const p = detectProfile();
    const cfg = buildConfigByProfile(p);
    return zlink.Engine.initWithFull(
        allocator,
        cfg,
        zlink.traits.noop(),
        zlink.traits.defaultPlatform(),
    );
}
```

启动示例：

```bash
ZLINK_PROFILE=A ./your_app
ZLINK_PROFILE=B ./your_app
ZLINK_PROFILE=C ./your_app
```
