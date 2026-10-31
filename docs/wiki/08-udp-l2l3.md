# 08 UDP 与 L2/L3 协议层

[← 返回 Wiki 首页](Home.md)

## 1. UDP

### 1.1 协议纯函数

[src/l4/udp/udp.zig](../../src/l4/udp/udp.zig)（177 行）：8 字节头 `packed struct`；
`parse/write`；`checksumIpv4/checksumIpv6`（返回折叠后的 16 位，全部 1 表示校验通过）；
`verifyChecksumIpv4`（`OL_RX_CSUM_OK` 短路 → `checksum == 0` 短路 → 计算比对 `0xFFFF`）。

### 1.2 两条接收路径

UDP 的接收不复用同一条代码路径，需要区分（详见 §12）：

- **批处理快路径**（IPv4 UDP，[engine_rx_batch.zig](../../src/core/rx/engine_rx_batch.zig)：185 起）：
  直接从 IPv4 头预解析 src/dst 与端口 → 命中 UDP 会话后交付。
  - `zero_copy=true`：`pool.ref` 后入 `conn_rx_queues`（引用计数零拷贝）；
  - `zero_copy=false`：`clonePayloadToStableBuffer` 复制载荷再入队，随后释放原始 buf；
  - 两种分支都 `pushEvent(.recv_ready, l4_proto=.udp, readable_bytes=udp_payload_len)`；
    入队失败计 `dropped_frames` + `rx_dropped_udp_deliver`。
- **通用路径** `Engine.handleUdpRx`（[engine.zig](../../src/core/engine.zig)：278）：
  `rx_impl.handleUdp` 查会话 → 剥 8 字节头（`data_off += 8`、`data_len = payload_len`）→
  同样按 `zero_copy` 二选一交付。**无论是否命中都会 pushEvent**，未命中时
  `conn = null`（供上层实现端口不可达等策略），因此上层必须能处理 `conn == null` 的
  `recv_ready`。

### 1.3 校验和的两套实现

| 位置 | 触发条件 | 失败后果 |
|---|---|---|
| 批处理快路径 | `!offload.rx_checksum` 或缺少 `OL_RX_CSUM_OK` | IP 头失败 → `rx_dropped_invalid_frame`；L4 失败 → `rx_dropped_checksum_fail`；**不推 `.err` 事件** |
| `validateUdpChecksum`（processFrame） | 同上（先查 `OL_RX_CSUM_OK`，再查 `checksum == 0`） | `rx_dropped_checksum_fail` + `pushEvent(.err, Error.Invalid)` + 返回 `Error.Invalid` |

两处都采用**宽松处理**：IPv4 校验和为 0 表示"未计算"（RFC 768 允许），但
**IPv6 校验和为 0 同样被当作合法跳过**，而 RFC 8200 要求 v6 UDP 校验和必填——
这是当前实现与标准的已知偏差，若要硬校验需在 `validateUdpChecksum` 的 v6 分支单独拒绝 0。

### 1.4 会话与流缓存

- `openUdp/openUdp6` 建 wildcard 会话；`sendTo/sendTo6` 定向发送；
  空闲 `udp_idle_timeout_ns`（默认 30s）后由 advance 周期 GC 增量回收。
- TCP/UDP 共用 8 路组相联流缓存（`FLOW_CACHE_WAYS = 8`，
  [engine_flow_cache.zig](../../src/core/engine_flow_cache.zig)），
  `UdpRxFlowCache` 与 `TcpRxFlowCache` 结构同构，命中/未命中分别计
  `stats.udp_flow_cache_hits/misses`、`stats.tcp_flow_cache_hits/misses`；
  流缓存只缓存"解析结果 + 会话指针"，会话被回收后靠 generation 校验失效。

## 2. Ethernet（[src/l2/ethernet.zig](../../src/l2/ethernet.zig)）

- 14 字节基础头；类型常量 IPv4 `0x0800`、ARP `0x0806`、VLAN `0x8100`、IPv6 `0x86DD`；
- `parse` 返回 `EthView`（零拷贝），`write/build/buildFrame` 构造；
  `isBroadcast/isMulticast/isUnicast` MAC 判定；
- **不处理 VLAN 扩展头链**（源码注释明示，属已知边界）。

## 3. ARP（[src/l2/arp.zig](../../src/l2/arp.zig)，747 行）

- 28 字节 ARP 报文（`extern struct`），REQUEST/REPLY；`parse`、
  `writeRequest/writeReply`（后者需要 `iface` 提供本端 MAC）。
- `ArpCache` = 哈希桶 + **5 状态机**，状态名为
  `incomplete → reachable → stale → delay → probe`（与 NDP 的 NUD 状态一一对应；
  注意**没有** `complete` 这个状态，旧版 Wiki 曾误写）。
  - 容量来自 `cfg.tables.max_arp_entries`（默认 1024）：
    [engine_init.zig](../../src/core/engine_init.zig) 的 `ArpCache.init(alloc, n)`；
  - 老化时间来自 `cfg.timers.arp_cache_timeout_ms`（默认 60000 ms）：`engine_init` 调
    `ArpCache.setTimeoutNs(ms × ns_per_ms)` 写入 `timeout_ns`，3 处 `expires_at_ns` 均按它计算（2026-10-31 接线）；
    未注入时回退模块默认 `ARP_CACHE_TIMEOUT_NS = 30s`，传 0 也回退默认值；
    `insertPermanent` 把 `expires_at_ns` 设为 `maxInt(u64) / 2` 表示永不过期；
- 解析未完成时 `queuePacket` 把待发包挂入 `ArpEntry.pending_queue`，上限
  `MAX_PENDING_PACKETS = 64`（类型是 `u8`，逐包计数）；REPLY 到达后由
  `Engine.replayArpPending`（[engine.zig](../../src/core/engine.zig)：348）批量重放进 tx_ring。
- `onArpReply` 负责刷新映射（含 gratuitous ARP）并可经 tx_ring 回写 REPLY；
  `setPendingFreeFn` 注入池释放回调——entry 淘汰/过期/删除时必须归还 pending 链表上的
  `PacketBuf`，否则会泄漏池块；`arp_timeout` 定时器事件驱动重试与老化，`gc(now_ns)` 做批量清理。

## 4. IPv4（[src/l3/ipv4.zig](../../src/l3/ipv4.zig)）

- 20~60 字节头 `packed struct`；`parse/write/writeRaw`（写路径支持卸载模式跳过校验和）；
- 访问器：`headerLen/version/dscp/ecn/ecnField`（ECN 字段用于 BBRv2 CE 标记）；
  分片判定 `isFragmented/fragmentOffset/moreFragments`；
- 头校验和：`computeChecksum(Bytes)/verifyChecksum`；
- 分片进入重组：`ReassemblyBuffer.addFragment`（见 §8）。

## 5. IPv6（[src/l3/ipv6.zig](../../src/l3/ipv6.zig)）

- 40 字节基本头；next header 常量族（TCP/UDP/ICMPv6/HOPOPT/ROUTING/FRAGMENT/AH/ESP/NONE/DSTOPTS）；
- **引擎走 `parseWithExtensions`**（2026-10-31 接入，见 12 §1.1 F-11）：先 `parse` 基本头，再复用
  `parseExtHeaders`（`IPV6_MAX_EXT_HOPS=8` 防恶意超长链）逐层跳过 {0,43,51,60}，
  输出 `final_next / payload_offset / payload_len / frag`；分片头只记录不展开，交重组层；
- 分片：`next_header=44` 时取 `frag_offset`（**8 字节单位，调用方 ×8 转字节**）、`more`、`id`，
  交 `ipv6_reassembly.addFragment`；重组完成得到裸 L3 包，需先补二层头再回 `processFrame`（见 §10）；
- 扩展头链非法（`hdr_ext_len` 越界、`payload_len` 小于扩展头链）返回 `Invalid`，不会越界读；
  仅当最终协议不在 {TCP,UDP,ICMPv6} 时才 `pool.free` + 推 `.err` + `rx_dropped_unsupported_proto += 1`；
- 近期专项优化了 IPv6 校验和与 SIMD 加速（git `c610175`）。

## 6. ICMPv4 / ICMPv6

- [src/l3/icmpv4.zig](../../src/l3/icmpv4.zig)（235 行）：Echo Request(8)/Reply(0)
  `parseEcho/writeEcho`；差错侧提供 Type 3 Dest Unreachable（Code 3 Port Unreachable、Code 4
  Frag Needed）与 Type 11 Time Exceeded 的常量、`DestUnreachMsg`、`parseDestUnreach`、
  `buildDestUnreach`（回填上限 `ICMPV4_MAX_INVOKING = 548`，即 576 − 20 − 8，符合 RFC 1812）；
  校验和约定为“`checksum()` 返回未取反折叠和，写入时取反”；
- [src/l3/icmpv6.zig](../../src/l3/icmpv6.zig)（1447 行）：类型常量
  `1` Dest Unreachable、`3` Time Exceeded、`128/129` Echo、`133/134` RS/RA、`135/136` NS/NA；
  `handleMsg` 分发解析结果；组播地址常量（ALL_NODES/ALL_ROUTERS）；
  `NeighborCache` 提供 v6 邻居缓存与 `DefaultRouter` 学习（`Engine.getDefaultRouter`）；
  NDP 类型从 [src/l3/ndp.zig](../../src/l3/ndp.zig) re-export。
- **差错报文现已接线**（2026-10-31，ZL-05）：UDP 未命中会话时由引擎回 Port Unreachable。
  - 构造：`engine_icmp.buildUdpPortUnreachableV4/V6`（v4 上限 548 B、v6 上限 1232 B，均按
    `pool.alloc` 的 slab 上限选块）；
  - 调度：`Engine.sendIcmpPortUnreachable(origin, invoking_pkt)` 依次做
    `shouldRateLimitIcmp`（复用 `cfg.tcp.icmp_rate_budget_frames/window_frames`，**未新增配置**）→
    `allowIcmpErrorV4/V6`（RFC 1122/4443 不应答规则）→ 构造 → `tx_ring.push` → 计数；
  - 回填：`UdpRxOrigin` 携带 `l3_hdr_len`，`invokingUdpSlice` 按 `data_off − l3_hdr_len` 取回
    原始 IP 包（v6 含扩展头，即 `payload_offset` 减去 40 B 基本头）；批量路径直接传切片并夹到
    `ip_total_len` 与实际帧尾，避免带入以太网填充；
  - 计数：`Stats.icmp_errors_sent / icmp_errors_suppressed / icmp_errors_dropped`（[13](13-observability.md) §3）；
  - **Time Exceeded 无触发点**：引擎不转发（只做本机终点），无 TTL/Hop-Limit 递减路径，
    `buildTimeExceeded` 保留为将来接转发路径的预留（[12](12-limitations-roadmap.md) §1.1）。

## 7. NDP 邻居发现（[src/l3/ndp.zig](../../src/l3/ndp.zig)）

RFC 4861 完整五状态 NUD 状态机（`NdpState`，枚举值 0~4）：

| 状态 | 含义 | 关键转移 |
|---|---|---|
| `incomplete` | 已发组播 NS，等 NA | 收到 NA → `reachable`；重试 `MAX_MULTICAST_SOLICIT` 次仍无应答 → 失败 |
| `reachable` | 有效期内确定可达 | 超过 `REACHABLE_TIME` → `stale` |
| `stale` | 映射可能过期，仍可用 | 发包 → `delay` 并启动 5s 等待 |
| `delay` | 等上层确认（如 TCP ACK） | 5s 内确认 → `reachable`；超时 → `probe` |
| `probe` | 单播 NS 探测中 | 收到 NA → `reachable`；`MAX_UNICAST_SOLICIT` 次失败 → `incomplete` |

时间常数：`DELAY_FIRST_PROBE_TIME_NS = 5s`、`RETRANS_TIMER_NS = 1s`、
`MAX_MULTICAST_SOLICIT = 3`、`MAX_UNICAST_SOLICIT = 3` 为 RFC 4861 硬编码常数；
`REACHABLE_TIME` 则由配置注入：`cfg.timers.ndp_cache_timeout_ms`（默认 60000 ms）→
`NeighborCache.reachable_time_ns`（7 处 `expires_ns` 均按它计算，2026-10-31 接线） 。
默认 60s 比 RFC 建议的 30s 更长（邻居可达期更宽松）；传 0 回退 30s；
它同时决定 `lookup()` 的命中窗口与 NUD 从 `reachable` 迁出 `stale` 的时刻。
⚠️ [src/l3/ndp.zig](../../src/l3/ndp.zig) 的 `NdpConstants` 是**另一套未被引擎使用**的常数（仅自测引用）；
引擎实际使用的是 [icmpv6.zig](../../src/l3/icmpv6.zig) 内的 `NeighborCache`。

- `computeSolicitedNodeIp / computeSolicitedNodeMac / computeMulticastMac`
  （RFC 4291 §2.7.1、RFC 2464 §7）；
- `NdpCache.lookup`：`reachable` 直接给 MAC；`stale` 先转 `delay` 但仍给 MAC（不阻断转发）；
  `delay/probe` 给 MAC；只有 `incomplete` 返回 `null` 交上层 `onTransmitNeed`
  产出 `NdpAction`（`none / send_multicast_ns / send_unicast_ns / ...`，由调用方写入 tx_ring）；
- `onReceiveNa` 处理 NA（含静默重复检测）、上层正向确认（如 TCP ACK）走
  `onUpperLayerConfirm` 快速拉回 `reachable`；
- `tick(now_ns, actions_buf)` 由定时器驱动，批量产出重发/探测动作并填充动作缓冲；
- 回归测试：[src/l3/ndp_test.zig](../../src/l3/ndp_test.zig)（129 行）。

## 8. 路由表（[src/l3/route.zig](../../src/l3/route.zig)，387 行，**仅 IPv4**）

- **DXR 24-8 LPM**：Level-1 为前 24 位直查表（`dir24: ?[]u32`），Level-2 为后 8 位
  扩展表（`dir8: ArrayList(u32)`），查找 O(1)。
- `dir24` **懒分配**：`init` 时为 `null`，第一次插入非默认路由才 `alloc(u32, 1 << 24)`；
  分配前 `lookup` 直接回落默认路由。
  ⚠️ 按算术 `(1 << 24) × @sizeOf(u32)`，实际是 **64 MiB**（源码注释已于 2026-10-31 从
  误写的“16MB”改正并标注该口径，fix-plan ZL-11）；这是本模块最大的固定内存开销，
  且 `calculateMemorySize()` **不含**该项，多实例按实例数线性放大——嵌入式/小内存场景需先估算再启用。
- `lookup` 的编码约定：`idx24 = ip >> 8`；取出的 `u32` 最高位为 0 → 低 31 位即 `entries`
  下标；为 1 → 低 31 位是 `dir8` 基址，再以 `ip & 0xFF` 偏移取真实下标；结果为 0 表示无匹配。
- 读路径全程 `@atomicLoad(..., .acquire)`，写路径 `@atomicStore(..., .release)`，
  所以 `addRoute/removeRoute` 可以在不阻塞转发的前提下增量热更新（源码标注"RCU 风格"，
  实现上是**原子指针翻转**而非读者延迟回收）。
- `RouteEntry{prefix, mask_len, gateway, iface_idx, metric}`；`gateway == 0` 表示直连；
  `mask_len == 0` 即默认路由，单独记在 `default_route_idx`。

## 9. 接口与重组

- [src/l3/iface.zig](../../src/l3/iface.zig)（21 行）：`Iface{ mac, ip, netmask, gw: ?Ipv4Addr, mtu }`
  （配置校验 64..9000）。
- IPv4 重组 [src/l3/ipv4_reassembly.zig](../../src/l3/ipv4_reassembly.zig)（451 行）与
  IPv6 重组 [ipv6_reassembly.zig](../../src/l3/ipv6_reassembly.zig)（414 行）结构同构：
  - 以 `ReassemblyKey{ src, dst, id: u16, proto: u8 }` 哈希聚合分片；
  - `addFragment` 返回完整包或 `null`（表示继续等待）；
  - 默认参数 `max_entries = 1024`、`timeout_ns = 30s`（`ReassemblyBuffer.init(alloc, max, timeout)`，
    调用方可覆盖）；
  - 处理乱序分片，检测重复/重叠分片；`gc(now_ns)` 按超时清理；
  - 丢弃归因 `stats.reassembly_dropped` + `ReassemblyDropReason` 五分类：
    `capacity`（超条目上限）/ `conflicting_tail`（尾片冲突）/ `overlap`（重叠）/ 
    `reassemble_error` / `invalid_length`。
- **两个版本都已接线**（2026-10-31 补齐 IPv6，见 12 §1.1 F-10/F-11）：`engine_init.zig` 分别按
  `cfg.reassembly.ipv4_*` / `cfg.reassembly.ipv6_*` 实例化 `out.rx.reassembly` 与 `out.rx.ipv6_reassembly`，
  引擎 tick 同时调两边的 `gc(now_ns, &pool)`，`deinit` 一并释放；`reassembly.ipv6_*` 两字段随之生效（[04](04-config.md) §9）。
- **交付契约（曾错一处）**：`reassemble()` 只重建裸 L3 包（`data_off = pool.packet_headroom`），
  而 `processFrame` 入口按 L2 帧解析（`data_ptr[12..14]` 取 ether_type）→ 必须先用 `resealL2Header()`
  在 headroom 里补回 14 B 以太网头再回调 `processFrame`，否则重组包会被当 L2 解析丢弃（F-10）。
- 结论：IPv4 与 IPv6 分片重组均已接入主路径并有端到端用例（IPv4 两片 UDP、IPv6 两片/乱序 UDP）。

## 10. 校验和公共库（[src/l4/checksum.zig](../../src/l4/checksum.zig)）

- `fold`：32 位累加折叠 16 位；`readU16Be` 安全读；
- `checksumIpv4/checksumIpv6`：伪首部 + payload；
- AVX2 SIMD 加速路径（运行时 CPU 特性分派）+ 标量回退；
  TCP/UDP/ICMP 层均复用此模块。

## 11. 输入验证（已收敛到 RX 内联检查）

> **变更（2026-10-31，fix-plan ZL-10 / wiki/12 §1.1 F-21）**：本章早期版本描述的
> `src/core/validation.zig`（`validateFrameLen`、`validateIpv4Header/Ipv6Header/UdpHeader/TcpHeader`、
> `validatePort/Ipv4Addr/Ipv6Addr`，统一返回 `ValidationResult`）是**预留但未启用**的公共校验库，
> 已在 Phase 4 删除。
>
> RX 的真实防线是 `engine_rx_batch.zig` / `engine_rx_frame.zig` 内联的边界检查与长度校验
> （见 19 §2），丢弃计入 `rx_dropped_invalid_frame`（[13](13-observability.md) §2.1）。

## 12. 快路径与慢路径的分工

`ingestBatch` 一次调用可能同时走两条路径，这是本层行为差异的最大来源：

| 维度 | 快路径 `processFrameBatch` | 慢路径 `processFrame` |
|---|---|---|
| 适用帧 | 以太网 + IPv4 + TCP/UDP | 其余全部：IPv6、ARP、ICMP、分片、解析失败帧 |
| 组织方式 | 先攒一组（单轮最多 64 帧）再向量化解析 | 单帧逐包处理 |
| 解析器 | `FastParser.parseTcpIpv4AVX512` → `parseTcpIpv4Generic` 回退 | 标量 `ipv4/ipv6/tcp/udp` 模块的 `parse` |
| 校验和 | 内联 IP + L4（受 `offload.rx_checksum` 门控） | `validateUdpChecksum*` / TCP 对等入口 |
| 失败反馈 | 只计数，不推 `.err` 事件 | UDP 校验失败会 `pushEvent(.err)` |
| 计数口 | `rx_dropped_invalid_frame` / `rx_dropped_checksum_fail` | 同上，额外可见 `Event.err` |

关键结论：慢路径不是"兜底黑名单"，而是**功能全集**——快路径只覆盖"IPv4 + TCP/UDP"这一最常见的组合，
v6、ARP、ICMP 与分片重组都只在慢路径实现。由此推导两条实践结论：

1. 只用 IPv4 TCP 做的基准测试，测到的是快路径上限；
2. 流量里一旦混入 IPv6/ARP，就会按帧比例退回慢路径，吞吐/tail latency 出现台阶式变化
   （排查路径见 [17-troubleshooting.md](17-troubleshooting.md)，帧级时序见
   [19-dataflow-diagrams.md](19-dataflow-diagrams.md) §2）。

---

**上一章**：[07 拥塞控制框架](07-congestion-control.md) ｜ **下一章**：[09 内存与时序子系统](09-memory-timer.md) ｜ **返回**：[Wiki 首页](Home.md)
