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

## 3. ARP（[src/l2/arp.zig](../../src/l2/arp.zig)，716 行）

- 28 字节 ARP 报文（`extern struct`），REQUEST/REPLY；`parse`、
  `writeRequest/writeReply`（后者需要 `iface` 提供本端 MAC）。
- `ArpCache` = 哈希桶 + **5 状态机**，状态名为
  `incomplete → reachable → stale → delay → probe`（与 NDP 的 NUD 状态一一对应；
  注意**没有** `complete` 这个状态，旧版 Wiki 曾误写）。
  - 容量来自 `cfg.tables.max_arp_entries`（默认 1024）：
    [engine_init.zig](../../src/core/engine_init.zig)：144 `ArpCache.init(alloc, n)`；
  - 老化时间用**模块内硬编码** `ARP_CACHE_TIMEOUT_NS = 30s`；
    `insertPermanent` 把 `expires_at_ns` 设为 `maxInt(u64) / 2` 表示永不过期；
  - ⚠️ `cfg.timers.arp_cache_timeout_ms`（默认 60000）目前**只参与配置校验、未传给
    ArpCache**，改它不会改变 ARP 老化时间（已登记于 12 §3.1）。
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
- **引擎只解析基本头**：`ipv6_mod.parse` 返回 `payload_offset` 恒为 40、`next_header` 取首字节原值，
  不做扩展头遍历；`parseExtHeaders`（`IPV6_MAX_EXT_HOPS=8` 防恶意超长链）与 `parseFragHdr`
  目前**仅被单测调用**，未接入 RX 路径；
- 后果：`next_header` 为 0/43/44/51/60 的包落入 `else` 分支 → `pool.free` + 推 `.err`
  （`Error.NotSupported`）+ `rx_dropped_unsupported_proto += 1`，**IPv6 分片包完全不交付**；
  对端 MTU≥1280 时正常流量不受影响，但强制分片或携带 Hop-by-Hop 的场景会整包丢失；
- 近期专项优化了 IPv6 校验和与 SIMD 加速（git `c610175`）。

## 6. ICMPv4 / ICMPv6

- [src/l3/icmpv4.zig](../../src/l3/icmpv4.zig)：Echo Request(8)/Reply(0)
  `parseEcho/writeEcho`；引擎侧 `handleIcmpv4Rx` 应答并限速。
- [src/l3/icmpv6.zig](../../src/l3/icmpv6.zig)（1412 行）：类型常量
  `1` Dest Unreachable、`3` Time Exceeded、`128/129` Echo、`133/134` RS/RA、`135/136` NS/NA；
  `handleMsg` 分发解析结果；组播地址常量（ALL_NODES/ALL_ROUTERS）；
  `NeighborCache` 提供 v6 邻居缓存与 `DefaultRouter` 学习（`Engine.getDefaultRouter`）；
  NDP 类型从 [src/l3/ndp.zig](../../src/l3/ndp.zig) re-export。
- **已实现但未接线**：`buildDestUnreach` / `buildTimeExceeded` 在 L3 层是完整实现
  （按 RFC 4443 回带触发包，`@min(len, 1232)` 截断），并有单元测试覆盖；
  但引擎侧 `engine_icmp.zig` 只调用 `writeEcho`，**不会主动生成这两类差错报文**。
  因此 README 的"部分支持"应理解为：**能应答 Echo、能处理 NDP，不产生差错通告**；
  需要时只需在 `engine_icmp.zig` 接上已有的构造器，无需重写协议层。
- ICMPv4 侧同理：`icmpv4.zig`（94 行）只提供 Echo Request(8)/Reply(0) 的
  `parseEcho/writeEcho`，`handleIcmpv4Rx` 应答并做限速。

## 7. NDP 邻居发现（[src/l3/ndp.zig](../../src/l3/ndp.zig)）

RFC 4861 完整五状态 NUD 状态机（`NdpState`，枚举值 0~4）：

| 状态 | 含义 | 关键转移 |
|---|---|---|
| `incomplete` | 已发组播 NS，等 NA | 收到 NA → `reachable`；重试 `MAX_MULTICAST_SOLICIT` 次仍无应答 → 失败 |
| `reachable` | 有效期内确定可达 | 超过 `REACHABLE_TIME` → `stale` |
| `stale` | 映射可能过期，仍可用 | 发包 → `delay` 并启动 5s 等待 |
| `delay` | 等上层确认（如 TCP ACK） | 5s 内确认 → `reachable`；超时 → `probe` |
| `probe` | 单播 NS 探测中 | 收到 NA → `reachable`；`MAX_UNICAST_SOLICIT` 次失败 → `incomplete` |

时间常数（`NdpConstants`，均在 [src/l3/ndp.zig](../../src/l3/ndp.zig)：27 起，硬编码不读配置）：
`REACHABLE_TIME_NS = 30s`、`DELAY_FIRST_PROBE_TIME_NS = 5s`、
`RETRANS_TIMER_NS = 1s`、`MAX_MULTICAST_SOLICIT = 3`、`MAX_UNICAST_SOLICIT = 3`。
⚠️ `cfg.timers.ndp_cache_timeout_ms`（默认 60000）**全仓无读取点**，属于死字段（同 ARP，见 12 §3.1）。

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
  ⚠️ 源码注释写"16MB"，但按算术 `(1 << 24) × @sizeOf(u32)`，实际是 **64 MiB**——
  这是本模块最大的固定内存开销，嵌入式/小内存场景需先估算再启用。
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
- **接线的不对称**：只有 IPv4 版本被实例化——`engine_init.zig`：169
  `out.rx.reassembly = ipv4_reassembly.ReassemblyBuffer.init(alloc, cfg.reassembly.ipv4_max_entries,
  cfg.reassembly.ipv4_timeout_ns)`；全仓除 `lib.zig`：76 的导出外没有任何 `ipv6_reassembly` 引用，
  `reassembly.ipv6_max_entries` / `ipv6_timeout_ns` 两个配置字段也因此无效（[04](04-config.md) §9）。
- 结论：**IPv4 分片重组已接入主路径**（README 当前限制第 1 条）**，IPv6 分片不重组、直接丢弃**
  （见 §5）。

## 10. 校验和公共库（[src/l4/checksum.zig](../../src/l4/checksum.zig)）

- `fold`：32 位累加折叠 16 位；`readU16Be` 安全读；
- `checksumIpv4/checksumIpv6`：伪首部 + payload；
- AVX2 SIMD 加速路径（运行时 CPU 特性分派）+ 标量回退；
  TCP/UDP/ICMP 层均复用此模块。

## 11. 输入验证（[src/core/validation.zig](../../src/core/validation.zig)）

`validateFrameLen`（≥60，不含 FCS）、`validateIpv4Header/Ipv6Header/UdpHeader/TcpHeader`、
`validatePort/Ipv4Addr/Ipv6Addr`，统一返回 `ValidationResult` 便于丢弃归因。

⚠️ **该模块当前未接入 RX 主路径**：全仓除 `validation.zig` 自身与
`engine_test.zig` 的 `@embedFile` 外没有任何调用点（同 14 §6 记录）。
RX 的真实防线是 `engine_rx_batch.zig` / `engine_rx_frame.zig` 内联的边界检查与长度校验
（见 19 §2），`validation.zig` 属于**预留但未启用的公共校验库**——
不要在安全评审中把它当成"已生效的防护"。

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
