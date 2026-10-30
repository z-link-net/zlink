# 09 内存与时序子系统

[← 返回 Wiki 首页](Home.md)

## 1. PacketBuf：引用计数零拷贝缓冲（[src/mem/buffer.zig](../../src/mem/buffer.zig)）

### 热/冷分离布局

```
PacketBuf (extern struct)
 ├── PacketBufHot  —— 严格 64 字节 cache line 对齐，防伪共享
 │    buf_addr[*u8], ol_flags(u64), data_off, data_len, buf_len, refcnt(u16),
 │    owner_core(u16), l2_len/l3_len/l4_len(u8...), next 指针, 时间戳等 = 64B
 └── PacketBufCold —— 冷字段（重组分片信息、租约/lease 元数据等）
```

`Buffer` 是 `PacketBuf` 的别名（`pub const Buffer = PacketBuf`）。

### 语义要点

- **编译期布局校验**：`@sizeOf(PacketBufHot) != CACHE_LINE_SIZE` 直接 `@compileError`
  （buffer.zig:39）——任何给 Hot 区加字段的改动若撑破 64B 会在编译期失败，不会静默退化；
- `refcnt: u16` 引用计数：`pool.alloc` 起始为 1，`pool.ref` / `pool.free`（降到 0 回 slab）；
  零拷贝交付链（后端 UMEM → 协议 → 应用）靠它管理生命周期；
- `ref()` 的两重防护（pool.zig:675）：`refcnt == 0` 时**直接返回**（不复活已回 slab 的缓冲）、
  饱和加 `+|=`（防溢出绕回）；
- `free_cb/free_ctx`：自定义释放回调（zlstack 租约缓冲归还 UMEM 队列用）；
- headroom 默认 128B（`Config.memory.packet_headroom`），TX 侧逐层 prepend 协议头；
- 操作原语：`slice/prepend/trim/pull/append/clear/copyFrom/headroom/tailroom`；
- 卸载标志位（`ol_flags`）：`OL_RX_CSUM_OK`、`OL_TX_CSUM/TSO/IP_CSUM/TCP_CSUM/UDP_CSUM`、
  `OL_RX_ARP`、`OL_RX_GRO`，以及 TCP payload 长度元数据位段
  `OL_META_TCP_PAYLOAD_LEN_*`（软聚合/TSO 用）。

## 2. 三级 Slab 内存池（[src/mem/pool.zig](../../src/mem/pool.zig)）

```
Pool
 ├── slab_2048 : SlabAllocator(2048, 1)   ← 数据段/jumbo
 ├── slab_512  : SlabAllocator(512, 1)    ← 小包
 ├── slab_256  : SlabAllocator(256, 1)    ← 控制报文（ACK/RST 等）
 ├── owner_core : CoreId                  ← 每核独立池，避免跨核分配争用
 └── packet_headroom
```

- 每级 slab 默认容量 32768（`DEFAULT_POOL_SIZE_2048/512/256`），块体 2048/512/256 字节
  （`BUFFER_SIZE_*`），槽位内嵌 `meta`（含 `owner_core`）；支持 mmap 连续大块初始化
  （`dynamicInitSlab`）；
- **选级与降级**：`alloc(owner, requested_size)` 按 `needed = requested_size + headroom`
  先试 256 → 不足则 512 → 再不足则 2048；**小级耗尽自动 fallback 到大级**（不报错），
  三级均空才返回 `Error.NoMem`；因此“256 池空”并不等于分配失败，排障时需看
  `available2048/512/256` 三个指标而非单一 `pool_available`；
- 分配时重置 meta：`buf_addr` 指向数据区、`buf_len = size`、`data_off = size`、
  `data_len = 0`、`refcnt = 1`、`ol_flags = 0`、`next = null`；
- O(1) 分配/释放：空闲链表 `free_head` + 地址反查槽位（`containsDataPtr/freeDataPtr`
  以区间判定归属，越界释放打 `std.log.err` 诊断现场）；slab 内部带锁
  （`acquireLock/releaseLock`）；
- API：`alloc(owner, size)`（按 size 选级）、`allocFast`、`allocBatch/freeBatch`
  （批处理摊销）、`ref`、`available/available2048/512/256`、
  `validatePacketData/ownsPacketData`（跨池安全校验）；
- 分配失败计入 `stats.pool_alloc_failures`；Engine 的 `allocPacket` 在池之上叠加
  `tx_buf_cache`（128 项）回收快路径。

## 3. SPSC 无锁环形队列（[src/mem/spsc_ring.zig](../../src/mem/spsc_ring.zig)）

- 单生产者/单消费者，head/tail 原子指针，容量必须 2 的幂（mask 取模）；
- `initWithOpt(allocator, capacity, thread_safe)`：`thread_safe=false`
  （对应 `Config.single_threaded=true`，默认）时**移除全部原子操作**退化为普通读写；
- `push/pushBatch/pop/popBatch/depth/available`；
- 用途：`tx_ring`（容量 `max_pending_tx`）、每连接 `rx_rings`
  （容量 `default_ring_capacity`，`Engine.ensureRxRing` 懒分配）。

## 4. 定时器：时间轮 + 到期堆混合（[src/timer/](../../src/timer/)）

### 4.1 层级时间轮（wheel.zig）

经典 Hashed & Hierarchical Timing Wheels：

- **1 tick = 1ms**：`nsToTickFloor(ns) = ns / 1_000_000`，入轮用向上取整
  `nsToTickCeil`（确保不少于预期延时）；
- 4 层 × 256 槽（`WHEEL_BITS=8`、`WHEEL_SIZE=1<<8`），共覆盖 2^32 ticks（约 49.7 天）；
  按剩余时间 `diff = expires - current_tick` 分层落位：diff<2^8 → L0，<2^16 → L1，
  <2^24 → L2，否则 L3（槽位 = `expires >> (8×level)` 取低 8 位）；
- `add/remove` O(1)（双向链表头插 + `prev` 指向“上一节点的 next 字段地址”，免特判）；
  `advance(now_tick)` 逐 tick 推进，触发 L0 当前槽，L0 转圈时向高层**级联降级**；
  `fastForward` 支持大步长时间跳变；
- **已过期节点的处理**：`add()` 发现 `expires <= current_tick` 时挂入
  **下一个槽**（`(current_tick+1) & MASK`）而非当前槽——否则需等 256 tick 才再次触发
  （源码注释记录：busy loop + 延迟 255ms）；
- 承载高频协议事件：RTO 重传、persist、keepalive、TLP、ARP/NDP 老化、UDP GC。

### 4.2 Timer 门面：wheel 与 heap 双写（timer.zig）

- 事件类型 `Event = union(enum)`：`tcp_retransmit / tcp_close_timeout / tcp_persist /
  tcp_keepalive / tcp_tlp`（载荷 `session.PcbId`）、`arp_timeout`（载荷 `Ipv4Addr`）、
  `custom`（载荷 `u64`）；
- **schedule 同时写入两处**：`pushDeadline()` 入 `deadline_heap`（ArrayList 最小堆）
  **且** `wheel.add(node)`（node.expires = tick 向上取整）；wheel 是**触发主通路**，
  heap 用于 `nextDeadline()` 在脏标记时**重算最近到期**与存活校验；
- **TimerId→entry 直接数组映射**（P0-OPT 2026-08-02）：`id_to_slot[id & mask]` +
  `id_gen[id >> gen_shift]` 代数防重用，实测插入 11ns——替代 AutoHashMap
  （Debug 50us/put 的教训记录在源码注释）；`TimerId=0` 作为**取消哨兵**被引擎侧保留
  （`rtx_timer_id == 0` 表示未挂定时器），因此 `next_id` 为 0 时跳过；
- `pollBatch(now_ns, out)` 关键流程：
  1. `active_count == 0` → 直接对齐 `current_tick`、清空 next_deadline、必要时 `compactHeap()` 后返回 0；
  2. 滞后超过 **100000 ticks** → 记 `diag_fast_forward` 并 `wheel.fastForward(now_tick)`
     （**不能只跳 `current_tick`**：会使 L1/L2/L3 未触发节点永远得不到 cascade，
     `nextDeadline()` 长期返回过期值、引擎空转——源码 P0-FIX 2026-08-02）；
  3. `wheel.advance(now_tick)` → 触发节点经 `onWheelFire` 进 `wheel_fired` 环形缓冲；
  4. 出队时若 `entry.deadline_ns > now_ns`（tick 粒度导致的**早触发**）→
     `diag_early_requeue += 1` 并重新入轮，不算到期；
  5. 真到期：输出事件、`clearId`、`releaseEntry`、`active_count -= 1`；
  6. `deadline_heap.items.len > active_count * 2 + 64` → `compactHeap()` 清理堆残留；
- 容量：条目数组由 `Config.tables.timer_capacity`（默认 4096，避免冷启动页故障）决定，
  实际分配 6 个长度为 **capacity** 的数组（entries / wheel_nodes / wheel_ctx / wheel_fired /
  id_to_slot / id_gen）；`schedule/cancel/poll/pollBatch/nextDeadline/activeCount/heapLen`；
  到期事件经 `wheel_fired` 环形缓冲中转（**实际掩码是 `fired_mask = capacity - 1`**；
  导出的 `TIMER_FIRED_MASK = MAX_TIMERS - 1` 在全仓无使用点）；
- ⚠️→✅ 容量约束的两级（曾不一致，已收口）：`initWithCapacity` 里 "2 的幂且 ≤ `MAX_TIMERS=65536`"
  只是 `std.debug.assert`，**ReleaseFast 下不生效**；`config.validate()` 此前只校验 2 的幂、
  **不校验 ≤65536**，大于 65536 的配置能静默通过（按配置值分配、`gen_shift=ctz(capacity)`
  仍成立，但内存远超预期，也让 09 其余基于 65536 的估算失真）。
  自 2026-10-30 起 `validate()` 增加 `timer_capacity > MAX_TIMERS → Error.Invalid`，
  assert 退为第二道防线；`zlstack` 侧原本已有 `@min(cfg.timer_capacity, 65536)` 兜底。
- 诊断计数器（供 zlstack observability 导出，均在 [13 可观测性](13-observability.md) 可取）：

| 计数器 | 含义 | 健康判据 |
|--------|------|----------|
| `diagCounters()` | sched_total / 各类型 sched 次 / fired_dropped / fast_forward | `fast_forward` 持续增长 → 主循环长时间未 `advance` |
| `diagCalibration()` | sched_retransmit / cancel_total / early_requeue / active_count | `early_requeue` 远大于 sched 量级 → `advance` 在抖动 |
| `diagCancelUnderflowGuarded()` | cancel 下溢被守卫拦截次数 | **必须为 0**（定时器生命周期串行化的安全信号） |
| `diagState()` / `diagStuckNode()` | 轮内部状态快照 / 卡住节点（level/slot/lag） | 定位“定时器不触发”类缺陷 |

> 源码注释还记录了一个已修的反面案例：L1/L2/L3 的 `-1` 槽位修正会在 cascade 时产生
> **回弹**（节点永远卡在高层，即 `ADVANCE_STUCK level=1 slot=255 lag=60s` 的根因），
> 现已恢复标准分层语义——改轮子分桶逻辑前必读 wheel.zig 的 `add()` 注释。

### 4.3 引擎接入

`Engine.advance → pollBounded（engine_time.zig）→ pushEvent / handleRawTimerEvent`，
预算分层见 [02 架构](02-architecture.md) §6。

## 5. 零拷贝模式对照（`Config.zero_copy`）

| 模式 | RX 交付 | 生命周期 | 适用 |
|------|---------|----------|------|
| `false`（默认） | `clonePayloadToStableBuffer` 拷贝到池缓冲后交付 | 与后端 UMEM 完全切断，应用可长持有 | 通用集成、zlwebserver |
| `true` | 直接 `pool.ref` 入队引用 | 引用计数延长到 `releaseRxPacket`；池耗尽风险由租约管理 | zlstack + AF_XDP UMEM 高性能路径 |

zlstack 侧租约（lease_queue/lease_generation 字段在 `PacketBufCold`）即建立在
`zero_copy=true` + `free_cb` 机制上，详见 [11 外部集成指南](11-integration.md)。

---

**上一章**：[08 UDP 与 L2/L3 协议层](08-udp-l2l3.md) ｜ **下一章**：[10 构建、测试与基准](10-build-testing.md) ｜ **返回**：[Wiki 首页](Home.md)
