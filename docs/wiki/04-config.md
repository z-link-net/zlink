# 04 配置参考

[← 返回 Wiki 首页](Home.md)

> 全部配置定义于 [src/core/config.zig](../../src/core/config.zig)（`[STABLE]` 边界）。
> 默认值由 `defaultConfig()` 给出；`validateConfig()` 在 `Engine.init` 时强制执行，
> 违规返回 `Error.Invalid`。下表默认值逐一核对自源码。

## 1. Config 顶层结构

| 字段 | 类型 | 默认 | 说明 |
|------|------|------|------|
| `iface` | `l3/iface.Iface` | mac 全 0、ip/netmask 0、gw null、mtu 1500 | 本地链路与 IPv4 配置 |
| `ipv6_addr` | `?Ipv6Addr` | `null` | 本地 IPv6 地址（配置后启用 v6 收发/NDP） |
| `memory` | `MemoryConfig` | 见下 | 缓冲池 |
| `tables` | `TableConfig` | 见下 | 容量与队列 |
| `timers` | `TimerConfig` | 见下 | 协议计时 |
| `tcp` | `TcpConfig` | 见下 | TCP/ICMP 协议参数 |
| `reassembly` | `ReassemblyConfig` | 见下 | IP 分片重组 |
| `hash_seed` | `?[16]u8` | `null` | 会话哈希种子（null 时平台随机，防哈希注入攻击） |
| `debug_mode` | `bool` | `false` | 调试模式 |
| `single_threaded` | `bool` | `true` | Engine 与 App 同线程时移除 SPSC 环原子操作 |
| `offload` | `OffloadConfig` | 见下 | 硬件卸载协商 |
| `zero_copy` | `bool` | `false` | true：接收走 UMEM 零拷贝（引用计数延长生命周期）；false：clone 到稳定缓冲，完全切断与后端的生命周期耦合 |

## 2. MemoryConfig（当前为固定 slab 实现）

| 字段 | 默认 | 约束与实际生效性 |
|------|------|------|
| `buffer_size` | 2048 | ✅ **校验基准**（2026-10-31 定性）：slab 尺寸固定 `BUFFER_SIZE_2048`，本字段只约束 `packet_headroom < buffer_size` |
| `max_buffers` | 98304（三级池总和 32768×3） | ✅ **已接线**（2026-10-31）：`validate()` 强制等于 `pool_size_2048 + pool_size_512 + pool_size_256` |
| `prealloc_buffers` | 同 `max_buffers` | ✅ **已接线**（2026-10-31）：固定 slab 是全量预分配，`validate()` 强制等于 `max_buffers` |
| `pool_size_2048/512/256` | 各 32768 | 三级 slab 容量（[mem/pool.zig](../../src/mem/pool.zig) `DEFAULT_POOL_SIZE_*`） |
| `packet_headroom` | 128 | 必须 < `buffer_size` |

## 3. TableConfig（14 个字段，容量语义实测）

表头第三列是**源码实际的分配动作**，第四列是"声明值 ≠ 实际占用"的偏差。

| 字段 | 默认 | 实际分配（源码路径） | 一致性 |
|---|---|---|---|
| `max_tcp_conn` | 131072（测试构建 1024） | `tcp_slot_count = nextPow2AtLeast(值)`，hot/cold 各分配这么多项；⚠️ **监听器也从同一池 alloc** | ⚠️ 向上取整；可建连接 = 槽位 − 监听器数 |
| `max_udp_sessions` | 131072 | `udp_slot_count = nextPow2AtLeast(值)`；索引桶与 TCP **共用同一个 `table_size`** | ⚠️ 向上取整；UDP 表也按 TCP+UDP 总和×4 分桶 |
| `max_listeners` | 4096 | ✅ 监听器配额：`listen()/listen6()` 用 `countActiveListeners >= 值` 前置拦截；v6 监听器 `PortMap` 覆盖完整 16 位端口空间 | ✅ 监听器仍从 TCP 槽位池 `alloc()`，可建连接数 = `max_tcp_conn` − 监听器数 |
| `max_pending_accepts` | 256 | 入队限长 `min(值, 65536)`；backlog 环**按该值定容**（`std.math.clamp(值, 1, 65536)`，首次入队时 `page_allocator` 分配）| ✅ 内存与配置成比例：≈68 B × 值/监听器（默认 256 → ≈17 KiB；曾固定 65536 项 ≈4.25 MiB）|
| `max_pending_tx` | 4096 | `ringCapacity()` 直接返回该值 → `SpscRing.initWithOpt` 分配 `值×8B` 页对齐区 | ✅ 必须 2 的幂（`validate()` 与运行时双重检查）|
| `max_ooo_bytes` | 1 MiB | 传入 `processRxData`；三种 ooo 模式插入前都做 `ooo_bytes + len > 值` 检查 | ✅ |
| `max_rx_frames_per_conn` | 1024 | 每 handle 一个 `ConnRxQueue`，`alloc(RxEntry, 值)` | ✅ 形参是 **`u16`**（`@intCast`）；`validate()` 自 2026-10-30 起拒绝 **> 32768**（此前只查 2 的幂，65536 会溢出）|
| `default_ring_capacity` | 1024 | `ensureRxRing()` **首次使用时**才 `initWithOpt`，不是启动即按 `max_tcp_conn` 分配 | ✅ 遵循 ≤ `max_rx_frames_per_conn`；内存为按需上界 |
| `max_arp_entries` / `max_ndp_entries` | 1024 / 1024 | `ArpCache.init` 直接 `alloc` 6 个数组×值；`NeighborCache.init` 直接 `alloc` 1 个数组×值 | ✅ |
| `max_events` | 8192 | `eventCapacity() = min(值, 1048576)`，启动时 `prefaultSlice` 触碰全部页 | ✅ |
| `enable_rx_flow_cache` | `true` | 关闭时 capacity 传 0（等价禁用）；开启时按 `max_tcp_conn` / `max_udp_sessions` 建缓存 | ✅ |
| `udp_idle_timeout_ns` | 30s | `engine_timer`：67 做空闲 GC 阈值 | ✅ |
| `timer_capacity` | 4096 | `Timer.initWithCapacity` 直接 `alloc` 6 个数组×值 | ✅ `validate()` 自 2026-10-30 起校验 ≤ `MAX_TIMERS=65536`；`initWithCapacity` 的 `std.debug.assert` 仅作第二道（ReleaseFast 下失效）|

### 3.1 容量语义的四个陷阱

1. **监听器吃 TCP 槽位**。`createTcpListenerHandle()` → `self.tcp.alloc()`，监听器与连接共享
   `tcp_slot_count`。`validate()` 不校验 `max_listeners ≤ max_tcp_conn`，两者都按上限写时
   监听器先占坑，后面新建连接返回 `Error.NoMem`。
2. **accept backlog 的内存曾与配置无关**（**已修复**）。`ensureBacklogSlice()` 在第一个 SYN 入队时
   分配 `clamp(max_pending_accepts, 1, 65536)` 项，单项 `sizeOf(PendingAccept)` 为 67 B、对齐后 68 B；
   默认 256 → **≈17 KiB/监听器**，而此前固定 65536 项（**≈4.25 MiB**）。
   自 2026-10-31 起该项已进入 `calculateMemorySize()`（§8 的 accept backlog 行），
   按上限 65536 配置时仍会线性放大（1000 个监听器 ≈ 4.2 GB）——预估预算时按实际值算。
3. **`max_rx_frames_per_conn` 的 u16 陷阱**（**已修复**）。它经 `@intCast` 传给 `u16` 形参；
   65536 是 2 的幂、曾能过 `validate()`，却超出 `u16` 表示范围。
   安全上限是 **32768**，`validate()` 自 2026-10-30 起对更大值直接返回 `Error.Invalid`。
4. **`timer_capacity` 的上限无人守**（**已修复**）。曾经只要求 2 的幂、不限 ≤ `MAX_TIMERS=65536`，
   而该上限只在 `initWithCapacity` 的 `std.debug.assert` 里、ReleaseFast 下失效。
   现在 `validate()` 先行拦截，assert 退化为第二道防线。

## 4. TimerConfig

| 字段 | 默认 | 说明 |
|------|------|------|
| `tcp_msl_ms` | 30000 | TIME_WAIT = 2MSL |
| `tcp_tw_reuse` | `true` | TIME_WAIT 端口快速复用（类 Linux `tcp_tw_reuse`） |
| `tcp_init_rto_ms` | 200 | TCP 初始 RTO |
| `arp_cache_timeout_ms` | 60000 | ✅ **已接线**（2026-10-31）：注入 `ArpCache.timeout_ns`，3 处 `expires_at_ns` 均按它计算；`gc()` 与 `lookup()` 同步生效。改小即缩短老化，传 0 回退默认 30s（见 [08](08-udp-l2l3.md) §3）|
| `ndp_cache_timeout_ms` | 60000 | ✅ **已接线**（2026-10-31）：映射为 `NeighborCache.reachable_time_ns`（RFC 4861 REACHABLE_TIME），7 处 `expires_ns` 均按它计算。默认 60s 比 RFC 建议的 30s 更长（邻居可达期更宽松）；`DELAY_FIRST_PROBE_TIME_NS`/`RETRANS_TIMER_NS`/探测次数仍为 RFC 常数（见 [08](08-udp-l2l3.md) §7）|
| `tcp_persist_interval_ms` | 1000 | 零窗口探测间隔 |

> 逐字段是否真正生效的对照表见 [06 TCP 栈](06-tcp-stack.md) §9；
> DoS 阈值经 `Config.dos`（`DosProtectionConfig`）提供；其中超时子结构多数仍未接线，速率/开关阈值见 §9 与 [14](14-dos-flowcontrol.md) §2.5。

## 5. TcpConfig（协议参数核心）

| 字段 | 默认 | 说明 |
|------|------|------|
| `init_cwnd_segments` | 10 | ✅ **已接线**（2026-10-31）：经 `TcpSession.initCc(..., init_cwnd_segments)` 进入 `Bbr/Bbr2/NewReno.initWithCwnd`，作为建连时的初始 cwnd（`mss × 段数`）；`ccInit` 重置时复用同一值（见 [06](06-tcp-stack.md) §9.2）|
| `default_mss` | 1460 | ⚠️ **只作 CC 初值**：进 `initCc()` 算 cwnd/速率；分段上限改为 `snd_mss`（= min(本端 MSS, 对端通告 MSS)），本端 MSS 由 `min(iface.mtu−40/60, tx_inline_payload_cap)` 决定（[06](06-tcp-stack.md) §9.4）|
| `rcv_wscale` | 7 | 我方接收窗口的缩放因子（≤14）：`>0` 时 SYN/SYN-ACK 携带 WS 选项，`=0` 时不发 WS 且 `wscale_ok=false`（[06](06-tcp-stack.md) §9.4）|
| `enable_sack` | `true` | SACK 支持（联动 [tcp_scoreboard](../../src/l4/tcp/tcp_scoreboard.zig)）；仅门控 SACK-Permitted 选项，**不再影响 MSS/WS** |
| `enable_nagle` | `false` | ✅ **显式拒绝**（2026-10-31）：发送路径无 Nagle 合流，置 `true` 时 `validate()` 返回 `NotSupported`（不再静默无效） |
| `max_retrans` | 5 | 最大重传次数 |
| `default_ctrl_window` | 65535 | 控制报文（ACK 等）默认通告窗口 |
| `max_rx_window_bytes` | 1 MiB | 通告给对端的接收窗口上限（与 `max_rx_frames_per_conn` 物理帧数解耦） |
| `rx_fastpath_enabled` | `true` | TCP RX 快速路径 |
| `ooo_mode` | `.bitmap_segmented` | 乱序重组模式：`list` / `fast_slots` / `bitmap_segmented`（见 [06](06-tcp-stack.md)） |
| `enable_delayed_ack` | `true` | 延迟 ACK/聚合确认，减少纯 ACK 消耗 TX ring；`false` 强制立即 ACK |
| `delayed_ack_timeout_ms` | `40` | 延迟 ACK 上限定时器（RFC 1122 §4.2.3.2 要求 ≤500ms；校验范围 1..500，0 或 >500 返回 `Invalid`） |
| `defer_pure_ack` | `false` | `true` 时被推迟的 ACK 不再走“TX 环空则立即纯 ACK”启发式，仅由上限定时器/捎带收敛；用于抑制跨进程部署下每请求一个独立纯 ACK（真实承载区间 ACK 仍需搭载 ACK） |
| `tx_inline_payload_cap` | 1500 | `pending_tx` 内联负载上限（≤9000 以支持 jumbo） |
| `icmp_rate_window_frames` / `icmp_rate_budget_frames` | 1024 / 512 | ICMP Echo 应答限速（预算 0 = 不限）；budget ≤ window |
| `syn_cookie_slot_seconds` / `syn_cookie_accepted_slots` | 64 / 2 | SYN Cookie 时间槽与重放容忍深度 |
| `enable_rfc5961` | `false` | RFC 5961 窗口外 ACK/RST challenge ACK（默认关，待 A/B） |
| `challenge_ack_rate_per_s` | 100 | challenge ACK 每连接速率上限（0 不限） |
| `enable_prr` | `false` | RFC 6937 PRR 恢复期收敛（需 CC 提供 `on_ack_info`） |
| `enable_tlp` / `tlp_max_probes` | `false` / 2 | RFC 8375 尾丢弃探测；超出升级 RTO |
| `gro_max_merge_segs` | 8 | 栈内软聚合单次最大合并段数（0 禁用） |

## 6. OffloadConfig 与 ReassemblyConfig

| 字段 | 默认 | 说明 |
|------|------|------|
| `rx_checksum` | `true` | 信任网卡 RX 校验和（`OL_RX_CSUM_OK`） |
| `tx_ip_checksum` / `tx_tcp_checksum` / `tx_udp_checksum` | `true` | TX 校验和卸载标志（写出侧由后端兑现；无卸载时软件回退计算） |
| `tx_tso` | `false` | TCP 分段卸载 |
| `rx_gro` | `false` | RX 聚合（阶段 A 网卡 RSC/GRO，阶段 B 栈内软聚合）；默认关，经 A/B 验证后开启 |
| `reassembly.ipv4_max_entries` | 1024 | ✅ 生效：`engine_init.zig`：169 传给 `ReassemblyBuffer.init` |
| `reassembly.ipv4_timeout_ns` | 30s | ✅ 同上（重组条目超时清理）|
| `reassembly.ipv6_max_entries` / `ipv6_timeout_ns` | 1024 / 30s | ✅ 生效（2026-10-31）：`engine_init.zig` 传给 `Engine.rx.ipv6_reassembly`，tick 调 `gc`；`ipv6_max_entries == 0` 或 > 65536 判 `Invalid`（见 [08](08-udp-l2l3.md) §9）|

## 7. validate() 校验规则汇总

`Engine.init` 前强制检查（全部失败即 `Error.Invalid`）：

- 2 的幂强制：`max_events`、`max_pending_tx`、`max_rx_frames_per_conn`、
  `default_ring_capacity`、`timer_capacity`
- 关系约束：`default_ring_capacity ≤ max_rx_frames_per_conn`、
  `max_buffers = pool_size_2048 + pool_size_512 + pool_size_256`、
  `prealloc_buffers = max_buffers`、`packet_headroom < buffer_size`、
  `icmp_rate_budget_frames ≤ icmp_rate_window_frames`、`rcv_wscale ≤ 14`、
  `64 ≤ mtu ≤ 9000`
- 显式拒绝：`enable_nagle = true` → `Error.NotSupported`（不是 `Invalid`，因为功能本身未实现）
- 范围上限：`max_buffers ≤ 1M`、三类会话表 ≤ 1M、重组条目 ≤ 65536
- 非零强制：所有容量/计时/TCP 窗口类字段

`validate()` 于 2026-10-30 补齐了两条边界（详见 §3.1）：`max_rx_frames_per_conn ≤ 32768`（u16 形参）、
`timer_capacity ≤ MAX_TIMERS=65536`。**仍缺**的是 `max_listeners` 与 `max_tcp_conn` 的大小关系——
两者共用 TCP 槽位，但静态校验难以判断调用方意图，只能由使用方自律（§3.1 陷阱 1）。

## 8. calculateMemorySize() 内存预算模型

[config.zig `calculateMemorySize`](../../src/core/config.zig) 按容量语义逐项估算（字节）：

| 项 | 公式 |
|----|------|
| 缓冲池 | `2048×pool_size_2048 + 512×pool_size_512 + 256×pool_size_256` |
| 会话 | `nextPow2(max_tcp_conn) × (sizeOf(TcpSessionEntry) + sizeOf(TcpSession))` + UDP 同构（`TcpSession` 实测 2488 B）|
| 监听器 | `max_listeners × 128` |
| accept backlog | `max_listeners × min(max_pending_accepts, 65536) × sizeOf(PendingAccept)`（68 B，首包惰性分配）|
| ARP / NDP | `max_arp_entries × 64`、`max_ndp_entries × 96` |
| 事件队列 | `min(max_events, 1M) × sizeOf(Event)` |
| RX queue | `handle_slots × max_rx_frames_per_conn × sizeOf(RxEntry)`（`handle_slots = nextPow2(max_tcp_conn) + nextPow2(max_udp_sessions) + 1`）|
| RX ring 指针/存储 | `handle_slots × (sizeOf(?*u8) + sizeOf(SpscRing))` |
| RX ring 槽位 | `max_tcp_conn × default_ring_capacity × sizeOf(?*u8)`（保守上界：实际按 slot 懒分配）|
| TX ring | `max_pending_tx × sizeOf(?*u8)` |
| 固定余量 | +1 MiB |

> README 明确要求：调整上述容量项时应同步重估内存预算。默认配置下缓冲池独占约
> 32768×(2048+512+256) ≈ 92 MB——大规模会话数场景需按需裁小 `pool_size_*`。
>
> 口径变更（2026-10-31，fix-plan ZL-08②/ZL-09）：① `handle_slots` 已与 `totalHandleSlots()` 同源，
> **不再**叠加 `max_listeners`（旧公式高估）；② 会话项改为真实结构体尺寸，旧的 `1024 B/连接` 是低估；
> ③ accept backlog 已进入公式（旧版漏算）。
> 仍存在的口径差异：预算表用**未取整的配置值**，而会话/定时器/事件实际按 2 的幂分配；
> 另外 `RouteTable` 的 DXR 一级表（`1 << 24` 个 u32 = 64 MiB，首次 `addRoute` 才分配）不在公式内。

## 9. 未接线字段总表（全量 74 字段核验，2026-12-31）

核验方法：提取 `config.zig` 全部字段名，逐个统计 `config.zig` 之外的 `cfg.*` 读取点
（排除注释与同名结构体干扰）。**2026-10-31 Phase 4 后，`config.zig` 里不再存在“完全无读取点”的字段**
（Phase 1~3 已转正 `reassembly.ipv6_*`、`timers.*_cache_timeout_ms`、`tcp.init_cwnd_segments`；
Phase 4 删除了 `enable_stats`，并把剩下 4 个字段接成真实语义）：

| 字段 | 默认 | 现在的作用 | 类型 |
|---|---|---|---|
| `memory.buffer_size` | 2048 | 约束 `packet_headroom < buffer_size`（slab 尺寸固定 2048） | 约束型（设计如此）|
| `memory.max_buffers` | 98304 | `validate()` 强制等于三级池之和 | 约束型（已接线）|
| `memory.prealloc_buffers` | 98304 | `validate()` 强制等于 `max_buffers` | 约束型（已接线）|
| `tcp.enable_nagle` | false | `true` 时 `validate()` 返回 `NotSupported` | 显式拒绝 |
| ~~`enable_stats`~~ | — | **已删除**（统计恒开，字段与 `defaultConfig()` 同步移除） | — |

> 共同规律：旧版的“能过校验但不生效”已不再成立——这 4 个字段要么变成**硬约束**（不一致即启动失败），
> 要么变成**显式失败**（`NotSupported`）。设计上它们仍是“约束型”而非“行为型”字段。
> DoS 阈值经 `Config.dos`（`DosProtectionConfig`）提供；其中速率/开关字段已接线，
> 超时子结构多数字段仍未接线；zlstack 通过 `[zlink] dos_*` 映射其中 8 个字段
> （[14](14-dos-flowcontrol.md) §2.5）。
>
> 逐字段的 A/B 定论见 [fix-plan 附录 A / 附录 C](../fix-plan.md)。

---

**上一章**：[03 Engine API 参考](03-engine-api.md) ｜ **下一章**：[05 会话表与句柄](05-session-table.md) ｜ **返回**：[Wiki 首页](Home.md)
