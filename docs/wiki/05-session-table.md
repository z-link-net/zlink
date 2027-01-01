# 05 会话表与句柄

[← 返回 Wiki 首页](Home.md)

> 源码：[src/session/](../../src/session/)（`[INTERNAL]`，对外仅暴露 `TcpState` 等类型）。
> 目标：在 13 万级并发会话下保持每次收包查找 O(1) 且缓存友好。

## 1. 句柄机制：slot + generation

[src/session/types.zig](../../src/session/types.zig)（经
[src/core/handles.zig](../../src/core/handles.zig) re-export 为 `[FROZEN]` 边界）：

```zig
pub const ConnHandle = struct { slot: u32, generation: u32 };
pub const ListenerHandle = struct { slot: u32, generation: u32 };
```

- `slot` 是会话表物理槽位下标；`generation` 在槽位复用时递增。
- 每次解引用前由 `getByConnHandle` 等校验代数，**杜绝悬垂句柄**（use-after-close）。
- `slot == 0` 保留为无效句柄（`ConnHandle.invalid()`）。
- TCP 与 UDP 句柄共享同一 handle 空间：UDP 槽位从 `udpSlotBase()`
  （= `tcp_slot_count`，**不含 listener**）分段，`totalHandleSlots()` = `tcp_slot_count + udp_slot_count + 1`
  给出总槽数——`RxRuntime.conn_rx_queues`、`rx_rings`、`partial_rx` 均按此维度定长分配。
- ⚠️ **监听器不占独立槽位**：`createTcpListenerHandle()` 走 `self.tcp.alloc()`，
  从 TCP 池拿槽（`state = .listening`），因此实际可建连接数 = `nextPow2(max_tcp_conn)` − 监听器数；
  `max_listeners` 是**真实配额**：`listen()/listen6()` 前置 `countActiveListeners() >= max_listeners`
  直接拒绝（[04](04-config.md) §3.1）。2026-10-31（fix-plan ZL-07）删除了仅 alloc/memset/free 的
  `listener_buckets`/`listener_groups` 两个死数组，`listenerBucketStats()` 改为复用 `bucketStats(self.tcp)`
  ——监听器本来就在 TCP 表里，旧实现因数组从未写入而恒返回 0。

## 2. SessionTable：TCP/UDP 双表聚合

[src/session/table.zig](../../src/session/table.zig) 的 `SessionTable` 组合两个
泛型协议表实例：

| 表 | 泛型参数 | 定义 |
|----|----------|------|
| `TcpTable` | `ProtocolTable(.tcp, TcpHot, TcpCold)` | [src/session/tcp_table.zig](../../src/session/tcp_table.zig) |
| `UdpTable` | `ProtocolTable(.udp, UdpHot, UdpCold)` | [src/session/udp_table.zig](../../src/session/udp_table.zig) |

热/冷分离（[src/session/common.zig](../../src/session/common.zig) `ProtocolTable`）：

- **hot**：每包必访问字段（序列号、窗口、状态、`next` 链表指针、`generation`），
  数组 `align(64)`；近期优化把 TCP 热字段进一步前置消除 cache miss。
- **cold**：仅连接建立/关闭时访问（初始参数、选项、重传队列指针等），独立数组，
  热路径永不触碰其缓存行。

### 惰性高水位分配（P0-TASK10）

原实现 init 时把全部槽位串进空闲链表并 memset cold 数组，导致
131072 槽 ≈ 500MB 物理页在启动瞬间全部提交。现改为：

- `init` 仅 `allocator.alloc` 预留虚拟地址（不写内存，依赖 Linux demand paging）；
- `alloc()` 优先复用 `free_head` 空闲链，空则用 `next_free` 高水位光标推进；
- 槽位**首次分配时**才 `initHotOnAlloc`（整体 `.= .{}` 重置防垃圾数据）+
  `initColdOnAlloc`（清零并调用可选 `reset()`）；
- 物理内存与真实并发会话数成正比。

## 3. 三层索引结构

每个协议表内部按哈希**高 2 位**分为 4 个 `Shard`（`TABLE_SHARD_COUNT=4`、
`TABLE_SHARD_SHIFT: u5 = 30`，即 `hash >> 30`），减少缓存争用；每分片含：

```
Shard（shard_size = size / TABLE_SHARD_COUNT；group_count = shard_size / 8）
 ├── buckets: []u32(shard_size)          ← 主开放寻址哈希桶（INVALID/TOMBSTONE 标记）
 ├── level1_groups: []SessionGroup(group_count) ← 一级 8 路组相联缓存（SIMD 并行比较）
 └── level2_groups: []SessionGroup(group_count) ← 二级组相联（一级满时溢出）
```

尺寸与标记（默认 `size = DEFAULT_TABLE_SIZE = 262144`）：`shard_size = 65536`、
`group_count = 8192`、`mask = shard_size - 1`；`INVALID_IDX = 0xFFFFFFFF`、
`TOMBSTONE_IDX = 0xFFFFFFFE`（主桶开放寻址仍使用墓碑；**PCB 索引**自 `0c7e4a6` 起删除采用
backward-shift，不再产生墓碑，避免长时间连接 churn 下线性探测退化）。

`SessionGroup` 布局（common.zig:179）：`control: [8]u8 align(64)` + `slots: [8]u32`：

- 一个 `control` 数组恰好一个 cache line，`@Vector(8, u8)` 一次比较 8 路；
- `control` 存的是哈希**低 7 位**（`h2_ctrl = full_hash & 0x7F`）；
- 空槽初始化为 `0x80`（`@memset(&g.control, 0x80)`）——因为有效值只用低 7 位，
  `0x80` 天然不可能与任何命中的 control 相等，**无需额外的 valid 位**；
- 匹配流程（`findInGroup`，common.zig:413）：`mask = bitCast(control_vec == target)`
  → 对 mask 逐个 `@ctz` 取位 → 用 `slots[bit]` 索引 `hot[]` → **再校验完整 `PcbKey`**
  （`in_use && std.meta.eql(s.key, key)`）——control 只是预筛，真正确认靠全 key，
  因此 7 位哈希碰撞不会误命中；`m &= m - 1` 清除已试位，最多 8 次；
- 查找顺序：`level1_groups → level2_groups → buckets 链`（`findByHash`，common.zig 395~407）；
  其中 L2 组索引先用 **avalanche 混淆**一级哈希（`hashKeyL2`：两次 `>>16/^` 与
  `*% 0x85ebca6b`/`0xc2b2ae35`）再 `(h2/8) % len`，以降低与 L1 的同址冲突；
- 插入优先级同样为 **L1 Group → L2 Group → 主桶链表**（`bind`），
  组索引由 `g1_idx = (h1 / 8) % level1_groups.len` 得出；
- 哈希本身由 `hashKeyFull(key, seed)` → `types.hashKeyWithSeed`（session/types.zig）计算：
  **不是 SipHash**；2027-01-01（commit `0c7e4a6`）起在 x86_64 且 CPU 支持 SSE4.2 时，
  将四元组打包为 lo/hi 两个 u64 后连同 seed 前 8 字节 `s` 依次 `crc32q`（初值 `0xFFFFFFFF`，
  结果取反后低 32 位），否则回退乘法-异或混列（`(lo^s) *% 0x517cc1b727220a95`、
  `(hi^s) *% 0x6c62272e07bb0142`，混列 + 二次乘散后取低 32 位）；
  另有按 2 的幂次分组索引优化减少取模；
  `seed` 取 `Config.hash_seed`（`?[16]u8`）的**前 8 字节**；
  **未配置时默认从 `platform.random()`（getrandom）取随机 16 字节种子**（table.zig:361），
  源码注释明确：“固定 seed 会让攻击者预先算出碰撞”——因此生产环境不应显式指定 seed，
  只在需要可复现基准时才固定（注意同机多 Engine 共用固定 seed 会互相可比）；
- 整条路径无指针追逐（除最后回落到 `buckets` 链表），均为数组下标跳转。

> ✅ **F-17 已于 2026-10-31 修复**：`ProtocolTable.bucketStatsAll()` 以前只遍历
> `shard.buckets`，而插入优先走 `level1_groups`/`level2_groups`，导致
> `getMaxCollisionChainLength()` / `getAverageBucketDepthX100()` **恒返回 0**。
> 现在把两类承载结构都当作“承载槽”统一计数：主桶链的**链长**、组相联组的**占用路数**。
> 判读规则：`max_chain == 0` 表示表空；`1 ≤ max_chain ≤ 8` 表示条目全部由组相联承载
> （8 是路数上限，**不等于**哈希冲突）；只有 `max_chain > 8` 才说明有主桶链溢出且该链
> 长度超过 8——那才是真正的碰撞退化。`avg_depth_x100` 是“非空承载槽的平均条目数 ×100”。
> 代价：统计需扫全部 `buckets` 与两级 `groups`，仅走显式统计 API（`getStats()`），
> 周期诊断 `getStatsFast()` 不取这两项。

默认参数（可被 `Config.tables` 覆盖）：哈希表大小 `DEFAULT_TABLE_SIZE=262144`（别名
`TABLE_SIZE`），最大会话 `DEFAULT_MAX_SESSIONS=131072`（别名 `MAX_SESSIONS`）。

## 4. 端口直映射与回退路径

- `PortMap`（common.zig:34）：覆盖完整 16 位端口空间的 65536 项直接映射数组，O(1) 查监听器/wildcard；
  不同端口不会因配置容量过小而别名覆盖。每个映射占用 256 KiB，三个 IPv6 映射共 768 KiB；
  监听器数量仍受相应配置和会话槽位限制；
- `WayCache`：8 路组相联端口缓存（`WAY_COUNT=8`），服务"同端口多会话"
  （典型是 wildcard 连接）的高频回退场景；条目为 `{ port, slot }`，
  替换策略为**组内轮转**（`next_way[base]` 记录下一次写入的 way，`(nw+1) % 8`）；
  同端口已存在时原地更新而不新增；IPv4 wildcard 索引即用它
  （`ipv4_wildcard_port_index`，容量 `nextPow2AtLeast(tcp_slots * 2, 64)`）；
- 三级回退链（IPv4）：
  1. `findTcpConnForPacketFamily`（精确四元组，带 `opt_hash` 时跳过重算）
  2. `findTcpConnByLocalPortFamily`（本地端口 + socket 索引）
  3. `findTcpWildcardConnByLocalPortFamily`（wildcard 监听器匹配）

IPv6 现状（README「当前限制」第 4 条）：`findTcpConnByTuple6` /
`findTcpListenerByLocalPort6` 等以**本地端口回退路径为主**，双栈精确索引语义
尚未完全收敛；统一入口 `findTcpConnForPacketUnified` 接受可选 `remote_ip6` 做后置校验。

## 5. 会话生命周期 API 摘要

| 阶段 | 关键函数（table.zig） |
|------|----------------------|
| 创建 | `createTcpListenerHandle(V6)`、`createAcceptedTcpHandle(V6)`（分配 `rx_queue_id`）、`createUdpHandle(V6)` |
| 半开挂起 | `bindPendingTcpConnTuple` / `unbindPendingTcpConnTuple` / `promotePendingTcpConnTuple` / `findPendingTcpConnByTupleFamily`（SYN Cookie 验证通过后转正） |
| 查找 | `getByConnHandle` / `getByUdpConnHandle` / `getByListenerHandle` / `getBySocket` / `getByPcb` + 上节三级回退 |
| 关闭 | `close(socket_id)`、`removeIfWildcard`（wildcard 会话摘除索引） |

## 6. 每连接接收队列（deliver.zig）

[src/session/deliver.zig](../../src/session/deliver.zig)：

- `RxQueue`（别名 `ConnRxQueue`）：定长环形条目数组
  （`RxEntry = { pkt, src_ip, src_port }`），容量由
  `tables.max_rx_frames_per_conn` 决定（默认 1024），默认容量常量 256 仅作回退；
- `enqueuePacketToConn` 满队列时递增 `dropped_no_mem` 并触发
  `stats.stage_deliver_drop_queue` 归因；
- `total_bytes` 跟踪队列字节量，供接收窗口通告与流控
  （`FlowCtrlState.scaleWindowBytes`）使用；
- 与 `rx_rings`（SpscRing，`default_ring_capacity`）的区别：deliver queue 是
  Engine 内部软件交付队列；SpscRing 是跨线程（驱动线程→协议线程）无锁交接环。
  两者容量独立配置，不应混用（README「容量语义说明」）。

## 7. 跨 shard 一致性（zlstack 共享引擎）

单 Engine 实例仍是单线程语义。zlstack 多 Worker 部署下每个 shard 各持一个 Engine，
会话归属由驱动层 RSS/流哈希决定；跨 shard 命中依赖注入的两个回调：

- `SharedFlowLookupFn`：四元组 → `SharedFlowResult{ conn, shard_idx }`，
  本表未命中时回查全局流视图；
- `SharedSessionLookupFn`：带 `flow_hash` 的会话级回查。

Engine 侧仅存 `*anyopaque` 视图与函数指针（`shared_*_view/ctx`），
不感知全局表实现——维持三层架构单向依赖（见 [02 架构](02-architecture.md) §2）。

---

**上一章**：[04 配置参考](04-config.md) ｜ **下一章**：[06 TCP 协议栈](06-tcp-stack.md) ｜ **返回**：[Wiki 首页](Home.md)
