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
| `enable_stats` | `bool` | `true` | ⚠️ **死字段**：全仓无读取点，统计始终收集（`getStats()` 不受其影响） |
| `debug_mode` | `bool` | `false` | 调试模式 |
| `single_threaded` | `bool` | `true` | Engine 与 App 同线程时移除 SPSC 环原子操作 |
| `offload` | `OffloadConfig` | 见下 | 硬件卸载协商 |
| `zero_copy` | `bool` | `false` | true：接收走 UMEM 零拷贝（引用计数延长生命周期）；false：clone 到稳定缓冲，完全切断与后端的生命周期耦合 |

## 2. MemoryConfig（当前为固定 slab 实现）

| 字段 | 默认 | 约束与实际生效性 |
|------|------|------|
| `buffer_size` | 2048 | ⚠️ **未接线**：仅参与范围校验；池实际用 `BUFFER_SIZE_2048/512/256` 常量 |
| `max_buffers` | 98304（三级池总和 32768×3） | ⚠️ **未接线**：仅参与范围校验（`calculateMemorySize` 也用 `pool_size_*`，不读此值） |
| `prealloc_buffers` | 同 `max_buffers` | ⚠️ **未接线**：`Pool.initWithConfig` 只读 `pool_size_*` 与 `packet_headroom` |
| `pool_size_2048/512/256` | 各 32768 | 三级 slab 容量（[mem/pool.zig](../../src/mem/pool.zig) `DEFAULT_POOL_SIZE_*`） |
| `packet_headroom` | 128 | 必须 < `buffer_size` |

## 3. TableConfig（14 个字段，容量语义实测）

表头第三列是**源码实际的分配动作**，第四列是"声明值 ≠ 实际占用"的偏差。

| 字段 | 默认 | 实际分配（源码路径） | 一致性 |
|---|---|---|---|
| `max_tcp_conn` | 131072（测试构建 1024） | `tcp_slot_count = nextPow2AtLeast(值)`，hot/cold 各分配这么多项；⚠️ **监听器也从同一池 alloc** | ⚠️ 向上取整；可建连接 = 槽位 − 监听器数 |
| `max_udp_sessions` | 131072 | `udp_slot_count = nextPow2AtLeast(值)`；索引桶与 TCP **共用同一个 `table_size`** | ⚠️ 向上取整；UDP 表也按 TCP+UDP 总和×4 分桶 |
| `max_listeners` | 4096 | 只用于 `listener_buckets`（`nextPow2(值×4)`）与 `listener_groups`（`表尺寸/16`）、v6 `PortMap` | ❌ 前两者**无人读取**（仅 alloc/memset/free）；监听器实际配额看 `max_tcp_conn` |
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
   它仍走 `std.heap.page_allocator` 且不计入 `calculateMemorySize()`，所以按上限 65536 配置时
   1000 个监听器仍约 4.2 GB——预算需自行加项（见 §8）。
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
| `arp_cache_timeout_ms` | 60000 | ⚠️ **未接线**：`ArpCache` 用模块内硬编码 30s，改此项无效（见 [08](08-udp-l2l3.md) §3）|
| `ndp_cache_timeout_ms` | 60000 | ⚠️ **死字段**：全仓无读取点，NDP 用 `NdpConstants` 硬编码（见 [08](08-udp-l2l3.md) §7）|
| `tcp_persist_interval_ms` | 1000 | 零窗口探测间隔 |

> 逐字段是否真正生效的对照表见 [06 TCP 栈](06-tcp-stack.md) §9；
> 另需注意 DoS/超时阈值（`DosProtectionConfig`）**不在 `Config` 里**，引擎固定取内置默认值。

## 5. TcpConfig（协议参数核心）

| 字段 | 默认 | 说明 |
|------|------|------|
| `init_cwnd_segments` | 10 | ⚠️ **未接线**：只参与校验；初始 cwnd 由 CC 实现硬编码（NewReno `10×MSS`），见 [06](06-tcp-stack.md) §9.2 |
| `default_mss` | 1460 | ⚠️ **半接线**：只进 `initCc()` 算 cwnd/速率；分段用 `iface.mtu-40`，SYN 的 MSS 选项写死 1460（[06](06-tcp-stack.md) §9.4）|
| `rcv_wscale` | 7 | 我方通告的缩放因子（≤14）；⚠️ **被动打开时对端 WS 被忽略**，且 `enable_sack=false` 时不再通告 WS（[06](06-tcp-stack.md) §9.4）|
| `enable_sack` | `true` | SACK 支持（联动 [tcp_scoreboard](../../src/l4/tcp/tcp_scoreboard.zig)）；⚠️ 同时门控 SYN-ACK 的 MSS/WS/SACK 整块选项，关闭会连带失去窗口缩放 |
| `enable_nagle` | `false` | ⚠️ **死字段**：仅定义与校验，引擎收发路径无读取点（不存在 Nagle 合流） |
| `max_retrans` | 5 | 最大重传次数 |
| `default_ctrl_window` | 65535 | 控制报文（ACK 等）默认通告窗口 |
| `max_rx_window_bytes` | 1 MiB | 通告给对端的接收窗口上限（与 `max_rx_frames_per_conn` 物理帧数解耦） |
| `rx_fastpath_enabled` | `true` | TCP RX 快速路径 |
| `ooo_mode` | `.bitmap_segmented` | 乱序重组模式：`list` / `fast_slots` / `bitmap_segmented`（见 [06](06-tcp-stack.md)） |
| `enable_delayed_ack` | `true` | 延迟 ACK/聚合确认，减少纯 ACK 消耗 TX ring |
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
| `reassembly.ipv6_max_entries` / `ipv6_timeout_ns` | 1024 / 30s | ⚠️ **未接线**：仅参与校验；引擎**未实例化 IPv6 重组缓冲**（`ipv6_reassembly` 仅在 lib.zig 导出，见 [08](08-udp-l2l3.md) §9）|

## 7. validate() 校验规则汇总

`Engine.init` 前强制检查（全部失败即 `Error.Invalid`）：

- 2 的幂强制：`max_events`、`max_pending_tx`、`max_rx_frames_per_conn`、
  `default_ring_capacity`、`timer_capacity`
- 关系约束：`default_ring_capacity ≤ max_rx_frames_per_conn`、
  `prealloc_buffers ≤ max_buffers`、`packet_headroom < buffer_size`、
  `icmp_rate_budget_frames ≤ icmp_rate_window_frames`、`rcv_wscale ≤ 14`、
  `64 ≤ mtu ≤ 9000`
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
| 会话 | `max_tcp_conn × 1024` |
| 监听器 | `max_listeners × 128` |
| ARP / NDP | `max_arp_entries × 64`、`max_ndp_entries × 96` |
| 事件队列 | `min(max_events, 1M) × sizeOf(Event)` |
| RX queue | `handle_slots × max_rx_frames_per_conn × sizeOf(RxEntry)`（公式里的 handle_slots = tcp+udp+listeners+1）|
| RX ring 指针/存储 | `handle_slots × (sizeOf(?*u8) + sizeOf(SpscRing))` |
| RX ring 槽位 | `max_tcp_conn × default_ring_capacity × sizeOf(?*u8)`（保守上界：实际按 slot 懒分配）|
| TX ring | `max_pending_tx × sizeOf(?*u8)` |
| 固定余量 | +1 MiB |

> README 明确要求：调整上述容量项时应同步重估内存预算。默认配置下缓冲池独占约
> 32768×(2048+512+256) ≈ 92 MB——大规模会话数场景需按需裁小 `pool_size_*`。
>
> 两个已知的估算偏差：① 公式的 `handle_slots` 含 `max_listeners`，而实现中
> `totalHandleSlots() = tcp_slot_count + udp_slot_count + 1`（**不含 listener**）——此处高估；
> ② accept backlog（≈68 B × `min(max_pending_accepts, 65536)`/监听器，默认 ≈17 KiB）与 `hot/cold` 双数组的桶链开销未计入——此处低估。
> 另：会话/定时器/事件均按 2 的幂向上取整实际分配，预算表用的是**未取整的配置值**。

## 9. 未接线字段总表（全量 72 字段核验）

核验方法：提取 `config.zig` 全部 72 个字段名，逐个统计 `config.zig` 之外的 `cfg.*` 读取点
（排除注释与同名结构体干扰）。当前**共 10 个字段无任何运行时消费点**：

| 字段 | 默认 | 声明语义 | 实际情况 |
|---|---|---|---|
| `memory.buffer_size` | 2048 | 缓冲大小 | 仅校验；池用 `BUFFER_SIZE_*` 常量 |
| `memory.max_buffers` | 98304 | 池总容量上限 | 仅校验；估算与分配均按 `pool_size_*` |
| `memory.prealloc_buffers` | 98304 | 预分配数量 | 无读取；惰性/固定分配 |
| `timers.arp_cache_timeout_ms` | 60000 | ARP 老化 | ArpCache 硬编码 30s |
| `timers.ndp_cache_timeout_ms` | 60000 | NDP 老化 | NDP 用 `NdpConstants`（30s/5s/1s）|
| `tcp.init_cwnd_segments` | 10 | 初始 cwnd | 由 CC 实现硬编码（[06](06-tcp-stack.md) §9.2）|
| `tcp.enable_nagle` | false | Nagle 合流 | 无读取；实现里不存在 Nagle |
| `reassembly.ipv6_max_entries` | 1024 | IPv6 重组条目 | 引擎未实例化 IPv6 重组 |
| `reassembly.ipv6_timeout_ns` | 30s | IPv6 重组超时 | 同上 |
| `enable_stats` | true | 统计开关 | 无读取；统计始终收集 |

> 共同规律：这些字段都**参与 `validate()` 或内存估算**，所以"配置能过校验"不等于"配置生效"。
> 集成方若需这些行为，要么改源码接线，要么走已有的硬编码路径。
> 此外，DoS/超时阈值（`DosProtectionConfig`）根本不在此文件内，引擎固定取内置默认值（[06](06-tcp-stack.md) §9.3）。

---

**上一章**：[03 Engine API 参考](03-engine-api.md) ｜ **下一章**：[05 会话表与句柄](05-session-table.md) ｜ **返回**：[Wiki 首页](Home.md)
