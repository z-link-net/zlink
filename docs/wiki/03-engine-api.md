# 03 Engine API 参考

[← 返回 Wiki 首页](Home.md)

> 本章逐一列出 [src/core/engine.zig](../../src/core/engine.zig) 中 `Engine` 的公开方法
> （按源码 `// MARK:` 分区），并给出用途与 notes。所有会话/收发 API 的实际实现集中在
> [src/core/engine_session_api.zig](../../src/core/engine_session_api.zig)（`Engine` 上仅保留薄封装）。
> 完整字段级配置见 [04 配置参考](04-config.md)。

## 1. 构造与生命周期

| 签名 | 说明 |
|------|------|
| `init(allocator, cfg) !Engine` | 默认拥塞控制（noop）+ defaultPlatform |
| `initWithCc(allocator, cfg, cc) !Engine` | 注入 `CongestionControl` vtable（见 [07](07-congestion-control.md)） |
| `initInto(out, allocator, cfg) !void` | out 参数就地初始化（服务于调用方内存布局控制） |
| `initWithFull(allocator, cfg, cc, platform) !Engine` | 完整注入：CC + `traits.Platform` 平台抽象 |
| `initWithFullInto(out, ...)` | 同上，out 参数版本 |
| `initWithFullIntoFromShared(out, ..., shared_net_view, shared_flow_view, shared_session_view, shard_idx, shared_flow_lookup_fn, shared_flow_lookup_ctx, shared_session_lookup_fn, shared_session_lookup_ctx)` | zlstack 共享引擎接缝：注入共享视图、shard 编号与跨 shard 查找回调 |
| `deinit()` | 逆序释放重组缓冲、ARP/NDP 缓存、会话表、流缓存与内存池 |

注意：`init` 会执行 `config.validate`（错误返回 `types.Error.Invalid`），
容量项必须为 2 的幂的约束见 [04](04-config.md) 校验规则表。

## 2. RX 接收路径

| 签名 | 说明 |
|------|------|
| `ingestBatch(frames: []const *PacketBuf, now_ns: u64) void` | **主进料口**：批量接收已分配好的以太网帧缓冲；内部自管边界校验、预取与批处理流水线；失败的帧计入 stats |
| `processFrame(l2_buf: *PacketBuf) !void` | 单帧兼容入口（非批处理场景） |
| `cleanupUnprocessedBatch(frames, processed_count) void` | 归还 `ingestBatch` 后未消费的缓冲（引用计数归还池） |
| `handleUdpRx(l3_proto, buf) !void` | UDP 帧交付（一般由内部路径调用；供后端已分类帧直入） |
| `handleIcmpv4Rx / handleIcmpv6Rx` | ICMP Echo 应答与 NDP 报文处理（内置限速） |
| `replayArpPending(ip, mac)` | ARP 解析成功后重放该 IP 的挂起发送队列 |
| `validateUdpChecksumIpv4/Ipv6`、`validateIcmpv6Checksum` | 软件校验和验证入口（RX 卸载不可用时） |

## 3. 时间推进

| 签名 | 说明 |
|------|------|
| `advance(now_ns) !void` | 推进协议时间，触发到期定时器（内部 = `advanceBounded(_, 16)`） |
| `advanceBounded(now_ns, timer_budget) !void` | 限制单轮处理的定时器事件数（防尾延迟） |
| `advanceWithTimeBudget(now_ns, timer_budget, time_budget_ns) !void` | 附加墙钟时间预算，超时提前返回 |
| `nextDeadline() Deadline` | 下一个最近到期时间（`?u64`），供驱动层计算阻塞超时 |
| `scheduleCustomDeadline(deadline_ns, value) !void` | 注册 `custom` 定时器事件 |

## 4. 会话 API（socket 语义）

### 监听与建连

| 签名 | 说明 |
|------|------|
| `listen(port) !ListenerHandle` / `listen6(port)` | 创建 TCP 监听器（v4/v6），监听器本身也是会话表条目 |
| `accept(listener) !ConnHandle` | 从 accept 队列取出一个已完成握手的连接；配合 `hasPendingAccept(listener)` |
| `connect(remote_ip, remote_port) !ConnHandle` / `connect6` | 主动打开，发送 SYN，返回 `syn_sent` 状态连接 |
| `createAcceptedTcp(local_port) !ConnHandle` | 外部代理握手后手工登记已接受连接（供 zlstack 用户态 TPROXY/迁移场景） |
| `setTcpRecvNext(conn, rcv_nxt) !void` | 配合 `createAcceptedTcp` 设置初始接收序列号 |

### UDP

| 签名 | 说明 |
|------|------|
| `openUdp(local_port) !ConnHandle` / `openUdp6` | 绑定本地 UDP 端口（wildcard 会话） |

### 收发

| 签名 | 说明 |
|------|------|
| `send(conn, data) !usize` | TCP 发送；返回实际入队字节（受 cwnd/rwnd/背压限制，且**单次不超过 `snd_mss`**（= min(本端 MSS, 对端通告 MSS)，见 [06](06-tcp-stack.md) §9.4）；未收完等 `send_ready` 重发） |
| `sendBuf(conn, data_buf) !void` | 零拷贝发送：直接把调用方 `PacketBuf` 挂进重传/发送队列 |
| `sendExternal(conn, out_buf, payload) !usize` | 序列化直出：帧写入调用方缓冲，不占内部 tx_ring；单段上限同样取 `snd_mss` |
| `sendTo(conn, dst_ip, dst_port, data) !usize` / `sendTo6` | UDP 定向发送（可覆盖会话远端四元组） |
| `recvPacket(conn) !*PacketBuf` | 弹出队首接收缓冲（引用计数归调用方，须 `releaseRxPacket` 归还） |
| `recvBatch(conn, out) !usize` | 批量弹出接收缓冲 |
| `hasReadablePackets(conn) bool` | 连接 RX 队列是否非空 |
| `releaseRxPacket(pkt)` | 归还 `recvPacket/recvBatch` 取得的缓冲 |
| `close(conn) !void` | 有序关闭（发 FIN，走 4 次挥手；TCP 进入 TIME_WAIT 语义见 [06](06-tcp-stack.md)） |
| `abort(conn) !void` | 发送 RST 立即拆除 |
| `purgeConn(conn)` | 强制回收：关闭会话、失效流缓存、清空 partial RX 槽与 RX ring/队列（早期文档写作 `purge`，实际方法名是 `purgeConn`） |

### 选项与查询

| 签名 | 说明 |
|------|------|
| `getSockOpt / setSockOpt(conn, ...) !SockOpt` | 套接字选项（含 keepalive 开关等，类型见 [session/types.zig](../../src/session/types.zig)） |
| `getSockName / getPeerName(conn) !SockAddr` | 本地/对端地址 |
| `getTcpState(conn) !TcpState` | 当前 TCP 状态（11 态枚举） |
| `countActiveNonListenerSessions() u32` | 活跃非监听会话数 |
| `getTcpRxQueueId(conn) ?u16` | 连接绑定的驱动 RX queue id（zlstack 多队列路由用） |
| `findSessionByTuple(...) ?SharedFlowResult` | 按 IPv4 四元组查连接（含 shard_idx；共享引擎回调用） |

## 5. TX 与事件

| 签名 | 说明 |
|------|------|
| `flushTx(out_array: []*PacketBuf) usize` | **真实驱动取帧口**：批量 pop tx_ring |
| `peekTx() ?TxFrameMeta` | 查看待序列化逻辑帧元数据（兼容通路） |
| `writeNextTx(out: []u8) !usize` | 序列化一帧到调用方字节缓冲（兼容通路，适合测试） |
| `zlink.setPendingTx(engine, meta, conn)` | **不是 `Engine` 方法**：它是 [lib.zig](../../src/lib.zig)：129 导出的模块级函数（实现在 `engine_session_api.zig`），用于下游设置/替换待发送逻辑帧；勿 import 内部文件 |
| `pushEvent(ev) !void` | 手动注入事件（一般由内部路径调用） |
| `pollEvent() ?Event` / `pollEvents(out) usize` | 拉取事件（单/批） |
| `eventQueueDepth() usize` / `eventQueueDropped() u64` | 事件队列水位与丢弃计数 |
| `txRingDepth() usize` | tx_ring 当前深度（背压观测） |
| `ensureRxRing(slot) !*SpscRing` | 懒分配指定句柄槽位的高性能 RX ring（容量 `default_ring_capacity`） |

## 6. 内存池与诊断

| 签名 | 说明 |
|------|------|
| `allocPacket(size) !*PacketBuf` | 从池分配发送/接收缓冲（带 tx_buf_cache 回收快路径） |
| `allocPacketBatch(size, out) usize` | 批量分配，返回实际数量 |
| `getPool() *Pool` / `getPoolConst()` | 内存池引用（`pool.alloc/free/ref/unref`） |
| `getArpCache()` / `getNdpCache()` | L2/L3 邻居缓存引用 |
| `getDefaultRouter() ?DefaultRouter` | NDP 学到的 IPv6 默认路由器 |
| `hasIpv6() bool` | 是否配置了本地 IPv6 地址 |
| `getStats() Stats` / `getStatsFast()` | 全量/轻量统计快照（字段清单见下） |
| `resetPerfProbe()` / `getPerfProbe() PerfProbe` | 阶段级性能探针复位与读取（[engine_probe.zig](../../src/core/engine_probe.zig)） |
| `perfNowNs() u64` / `probeNow` / `probeAdd` | 探针计时原语 |
| `borrowedBuffer(data)` / `subBuffer(buf, off, len)` | 借用/切片 `Buffer` 视图（零拷贝解析辅助） |
| `setFlowCtrl(ctrl)` | 注入全局流控状态（`FlowCtrlState.global_scale` 背压） |

### Stats 关键字段（[src/session/types.zig](../../src/session/types.zig) `Stats`）

- 吞吐：`rx_frames`、`tx_frames`、`udp_datagrams`、`tcp_segments`、`dropped_frames`
- 丢弃归因：`rx_dropped_unsupported_proto / invalid_frame / checksum_fail`、
  `tx_dropped_queue_full`、`event_queue_dropped`、`rx_queue_dropped`、`reassembly_dropped`
- 分配失败：`pool_alloc_failures`、`rx_ring_alloc_failures`
- 会话表质量：`session_lookup_hits/misses`、`listener_lookup_hits/misses`、
  `session_inserts/evictions`、`max_exact_collision_chain`、`avg_*_bucket_depth_x100`
- 快速路径命中：`tcp_flow_cache_hits/misses`、`udp_flow_cache_hits/misses`、`tcp_last_flow_hits`
- ICMP 差错：`icmp_errors_sent / icmp_errors_suppressed / icmp_errors_dropped`（[13](13-observability.md) §2.2、[08](08-udp-l2l3.md) §6）
- 水位：`tx_ring_depth`、`event_queue_depth`、`pool_available_2048/512/256`
- 流水线逐级诊断（Pipeline Stage Diagnostics）：`stage_rx_tcp_input`、`stage_rx_tcp_payload`、
  `stage_rx_tcp_syn`、`tcp_dropped_dos_syn_rate_limit`、`stage_deliver_ok`、
  `stage_deliver_drop_clone`、`stage_deliver_drop_queue` 等——
  这是 README「扩展准入条件」第 3 条要求的"direct benchmark 必须能解释热路径结果"的数据基础。

## 7. 最小工作流示例

```zig
const zlink = @import("zlink");

var engine = try zlink.Engine.initWithCc(
    allocator, zlink.defaultConfig(), zlink.cc_newreno.NewReno.init(1460).interface());

// 1) 喂帧（后端读到的以太网帧已放入 PacketBuf）
engine.ingestBatch(frames[0..n], now_ns);

// 2) 推进时间 + 拉事件
try engine.advance(now_ns);
while (engine.pollEvent()) |ev| { /* 按 typ 分发 */ }

// 3) 取发送帧并交后端写出
var out: [64]*zlink.buffer.PacketBuf = undefined;
const ntx = engine.flushTx(&out);
// ... 发送 out[0..ntx]，随后 engine.getPool().free(...)

engine.deinit();
```

## 8. 完整 API 索引（78 个 `pub fn`）

> 由 `grep -c 'pub fn [A-Za-z_]' src/core/engine.zig` 核实：**78 个**。
> 分组仅供检索，非稳定性分级；稳定性见 [01](01-overview.md) §5。

### 8.1 初始化与生命周期（10）

| 函数 | 说明 |
|------|------|
| `init(alloc, cfg)` | 默认 CC + 默认 Platform |
| `initWithCc(alloc, cfg, cc)` | 注入拥塞控制 |
| `initInto(out, alloc, cfg)` | 写入调用方提供的 Engine 存储 |
| `initWithFull(alloc, cfg, cc, platform)` | 再注入平台抽象 |
| `initWithFullInto(out, alloc, cfg, cc, platform)` | 组合版 |
| `initWithFullIntoFromShared(...)` | 多 shard 共享视图（详见 [11](11-integration.md) §5） |
| `deinit()` | 释放全部运行时状态 |
| `resetPerfProbe()` / `getPerfProbe()` | 探针复位/读取 |
| `perfNowNs()` | 探针计时基准 |

### 8.2 RX 接收（10）

| 函数 | 说明 |
|------|------|
| `ingestBatch(frames, now_ns)` | 主入口：批量喂帧 |
| `processFrame(buf) !void` | 单帧处理（失败回退路径） |
| `cleanupUnprocessedBatch(frames, processed)` | 归还未处理帧 |
| `handleUdpRx` / `handleIcmpv4Rx` / `handleIcmpv6Rx` | 协议分发入口（内部/测试可用） |
| `validateUdpChecksumIpv4` / `validateUdpChecksumIpv6` / `validateIcmpv6Checksum` | 校验和校验（未卸载时） |
| `replayArpPending(ip, mac)` | ARP 缓存更新后重放挂起包 |

### 8.3 时间推进（5）

| 函数 | 说明 |
|------|------|
| `advance(now_ns) !void` | 推进全部定时器 |
| `advanceBounded(now_ns, budget) !void` | 限制处理数量 |
| `advanceWithTimeBudget(now_ns, budget, ns) !void` | 再限制耗时 |
| `nextDeadline() Deadline` | 下一个到期时间 |
| `scheduleCustomDeadline(deadline_ns, value)` | 注册自定义截止时间 |

### 8.4 监听与连接（11）

| 函数 | 说明 |
|------|------|
| `listen(port)` / `listen6(port)` | 监听（v4/v6） |
| `accept(listener)` / `hasPendingAccept(listener)` | 取连接 / 查挂起 |
| `connect(ip, port)` / `connect6(ip, port)` | 主动连接 |
| `openUdp(port)` / `openUdp6(port)` | 打开 UDP 会话 |
| `createAcceptedTcp(port)` / `setTcpRecvNext(conn, rcv_nxt)` | 外部接管握手的高级入口 |
| `countActiveNonListenerSessions()` | 活跃非监听会话数 |

### 8.5 发送与接收数据（9）

| 函数 | 说明 |
|------|------|
| `sendBuf(conn, buf) !void` | 以 `PacketBuf` 发送（零拷贝友好） |
| `send(conn, data) !usize` | 拷贝发送 |
| `sendExternal(conn, out_buf, payload)` | 外部缓冲构帧 |
| `sendTo(conn, ip, port, data)` / `sendTo6` | UDP 定向发送 |
| `recvPacket(conn) !*PacketBuf` | 取一个接收包（需 `releaseRxPacket`） |
| `recvBatch(conn, out) !usize` | 批量取包 |
| `hasReadablePackets(conn) bool` | 是否可读 |
| `releaseRxPacket(pkt)` | 归还接收包 |

### 8.6 连接终止（3）

| 函数 | 说明 |
|------|------|
| `close(conn)` | 优雅关闭（FIN 流程） |
| `abort(conn)` | 强制关闭（RST） |
| `purgeConn(conn)` | 立即回收会话资源 |

### 8.7 Socket 选项与信息（5）

`getSockOpt` / `setSockOpt` / `getSockName` / `getPeerName` / `getTcpState`。

### 8.8 内存、池与邻居（10）

`allocPacket` / `allocPacketBatch` / `getPool` / `getPoolConst` / `getArpCache` /
`getNdpCache` / `getDefaultRouter` / `hasIpv6` / `borrowedBuffer` / `subBuffer`。

### 8.9 TX 输出与事件（9）

| 函数 | 说明 |
|------|------|
| `flushTx(out) usize` | **真实驱动路径**：取出待发帧 |
| `peekTx() ?TxFrameMeta` | 查看队首元数据 |
| `writeNextTx(out) !usize` | 兼容序列化（测试/简单集成） |
| `txRingDepth() usize` | TX 环深度 |
| `pushEvent(ev) !void` | 注入事件（critical 覆盖规则见 [13](13-observability.md) §5） |
| `pollEvent() ?Event` / `pollEvents(out) usize` | 拉事件 |
| `eventQueueDepth() usize` / `eventQueueDropped() u64` | 事件队列诊断 |

### 8.10 统计、共享与 RX ring（6）

| 函数 | 说明 |
|------|------|
| `getStats()` / `getStatsFast()` | 全量/轻量统计（[13](13-observability.md) §3） |
| `setFlowCtrl(ctrl)` | 注入全局流控（[14](14-dos-flowcontrol.md) §4） |
| `findSessionByTuple(dst_ip, dst_port, src_ip, src_port, flow_hash)` | 共享视图回查 |
| `getTcpRxQueueId(conn) ?u16` | 连接 → 驱动 RX 队列映射 |
| `ensureRxRing(slot) !*SpscRing` | 懒分配每连接高性能 RX ring |

## 9. 延伸阅读

- 统计字段字典：[13](13-observability.md)
- 集成契约与调用顺序：[11](11-integration.md)
- 常见使用错误：[17](17-troubleshooting.md)

---

**上一章**：[02 架构设计](02-architecture.md) ｜ **下一章**：[04 配置参考](04-config.md) ｜ **返回**：[Wiki 首页](Home.md)
