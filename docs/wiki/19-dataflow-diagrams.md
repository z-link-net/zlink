# 19 端到端数据流图解

[← 返回 Wiki 首页](Home.md)

> 本章把前面各章的机制串成**可对照源码的一张图**。所有函数名、计数器名、默认值均为
> 2026-10-30 在 `src/` 实测，未做任何示意性简化。若与代码不符，以代码为准并回报漂移。

## 1. 一轮主循环（推荐顺序）

zlink 是**外部驱动**库：引擎内部不持线程、不自取时间，全部由宿主按固定顺序推动。

```
                      ┌──────────────────────────────────────────────┐
       后端 RX        │                 zlink Engine                 │      后端 TX
  ┌───────────────┐   │  ① 进料            ② 推进        ③ 出帧     │   ┌──────────────┐
  │ AF_XDP / DPDK │   │  ingestBatch()   advance()     flushTx()    │   │ write() /    │
  │ tap / 测试注入 ├─→ │  processFrame…   pollBounded   popBatch     ├─→ │ tx_ring 消费 │
  └───────────────┘   │  ④ 事件                                     │   └──────────────┘
                      │  pollEvents() ──→ 应用读/写数据             │
                      └──────────────────────────────────────────────┘

  ① engine.ingestBatch(frames: []const *PacketBuf, now_ns)   ← 主进料口（批量）
     ↳ 未消费帧用 engine.cleanupUnprocessedBatch(frames, processed_count) 归还
  ② engine.advance(now_ns)
     ↳ 有预算控制需求时用 advanceBounded(now_ns, timer_budget)
        或 advanceWithTimeBudget(now_ns, timer_budget, time_budget_ns)
  ③ engine.pollEvents(out: []Event) usize                     ← 取协议事件
  ④ engine.flushTx(out_array: []*PacketBuf) usize             ← 取待写帧，写完 free
```

**为什么是这个顺序**

| 顺序错放的后果 | 说明 |
|----------------|------|
| `advance` 放在 `ingestBatch` 之前 | 本轮新到的段要等下一轮才推进定时器，重传/延迟 ACK 平白多一跳延迟 |
| `pollEvents` 放在 `advance` 之前 | 定时器产生的 `closed`（2MSL 到期）、重传等事件滞后一轮 |
| `flushTx` 不在末尾 | `ingestBatch` 期间生成的 SYN-ACK/ACK 与 `advance` 生成的重传帧同轮发不出去 |
| 长期不调 `advance` | `last_now_ns` 不更新 → DoS 判定被跳过（见 §4）、定时器积压触发 `fastForward` |

相关实现：[src/core/rx/engine_rx.zig](../../src/core/rx/engine_rx.zig)（`ingestBatch`）、
[src/core/engine_time.zig](../../src/core/engine_time.zig)（`pollBounded`）、
[src/core/engine.zig](../../src/core/engine.zig)（`flushTx` = `tx_ring.popBatch`）。
更完整的接入清单见 [11 外部集成](11-integration.md)。

## 2. 一个 RX 帧的旅程（含计数器对账点）

```
ingestBatch(frames, now_ns)
  │
  ├─ processFrameBatch(frames, *processed_count)      engine_rx_batch.zig:87
  │    每轮向量化组大小 count = min(frames.len, **64**)（字面量，不可配）；
  │    超出部分的尾段由**自身递归**继续按 64 分组，因此 64 不是处理上界而是分组粒度；
  │    批内单帧失败时回退逐帧路径（并计 `dropped_frames`）
  │    ├─ rx_dropped_batch_fail   ← 批内 handleTcpRx 返回错误
  │    └─ rx_dropped_frame_fail   ← 逐帧回退路径返回错误
  │
  ├─ 边界校验（先于一切解析，非法帧当场丢弃）
  │    data_off > buf_len 或 data_len > buf_len - data_off → rx_dropped_invalid_frame
  │    data_len < 14 + 20（无完整以太网+IPv4 头）→ rx_dropped_invalid_frame
  │    两者均 pool.free(pkt) 后继续下一帧（前 8 次额外打 DIAG 日志）
  │
  ├─ L2/L3 解析（FastParser + offload 标志 + last-flow / flow cache）
  │    命中缓存则跳过重复解析；ARP / IPv4 / IPv6 分流
  │
  ├─ TCP 段 → handleTcpRx()                            core/tcp/engine_tcp.zig
  │    ├─ stats.stage_rx_tcp_syn        ← 见到 SYN
  │    ├─ stats.stage_rx_tcp_input      ← 有 payload 的段进入处理
  │    ├─ stats.stage_rx_tcp_payload    ← 载荷段
  │    ├─ 【DoS 闸门】纯 SYN 且 last_now_ns > 1s → dos_protector.allowSyn()
  │    │     失败 → stats.tcp_dropped_dos_syn_rate_limit += 1，pool.free(buf)，返回
  │    │     通过 → incrementHalfOpen()
  │    ├─ 会话查找三级回退：精确四元组 → 本地端口 → wildcard（见 05 §4）
  │    ├─ TCP 状态机 transition + 乱序重组（ooo_mode）+ SACK/CC 反馈
  │    └─ 需要出帧（SYN-ACK / ACK / 重传）→ 构造 PacketBuf → tx_ring.push
  │          ├─ stats.stage_tx_ring_push_ok
  │          └─ stats.stage_tx_ring_push_fail  ← ring 满，帧被 free
  │
  ├─ 交付 → deliver 路径
  │    ├─ zero_copy=false：clonePayloadToStableBuffer() 拷到池缓冲
  │    │     失败 → stats.stage_deliver_drop_clone
  │    ├─ zero_copy=true ：pool.ref(pkt) 直接引用入队
  │    └─ enqueuePacketToConn()
  │          ├─ 成功 → stats.stage_deliver_ok
  │          └─ 队列满 → conn_rx_queues[i].dropped_no_mem += 1
  │                     + stats.stage_deliver_drop_queue
  │
  └─ pushEvent(.{ .typ = .recv_ready, .readable_bytes = … })
        同连接已在队 → 合并 readable_bytes（不新增条目，见 13 §5）
        队列满且无法腾位 → stats.event_queue_dropped += 1

应用侧：pollEvents() 收到 recv_ready → recvPacket(conn) / recvBatch(conn, out)
        → 用完 pool.free / releaseRxPacket（zero_copy 模式必须显式归还）
```

> **对账口诀**：`rx_frames` → `stage_rx_tcp_input` → `stage_deliver_ok` → `recv_ready` 被
> 消费，四级逐级递减处就是"第一丢弃级"。详细归因步骤见 [13 可观测性](13-observability.md) §6。

## 3. TCP 服务端三次握手（SYN Cookie 恒定生效）

zlink 的服务端 accept 路径**不区分压力大小，一律无状态**：SYN 阶段不分配会话。

```
Client                          zlink Engine（服务端）
  │
  │  SYN  (seq=x)               ── ① handleTcpParsed: 纯 SYN 命中监听器
  │                                event_type = .accept_ready
  │                                matched_conn = null      ← 不建会话！
  │                             ── ② DosProtector.allowSyn() 闸门（速率+半开上限）
  │                             ── ③ generateSynAckFast()
  │                                  ISN = SipHash(key; src/dst ip/port; slot)
  │                                  slot = now / syn_cookie_slot_seconds(64s)
  │                             ── ④ SYN-ACK 推入 tx_ring（pending_tx 只放元数据）
  │  ◄── SYN,ACK (seq=ISN, ack=x+1)
  │                             ── ⑤ SYN 路径**不** enqueuePendingAccept
  │                                （源码 P0 fix：提前建 entry 会带 snd_nxt=0，
  │                                  被 tcp_table 去重拒绝 → accept 取错 entry）
  │
  │  ACK  (ack=ISN+1)           ── ⑥ matched_conn == null 且非 SYN 且命中监听器
  │                             ── ⑦ verifySynCookieAck(ack-1 == ISN)
  │                                  容忍当前与前 syn_cookie_accepted_slots(2) 个 slot
  │                                  通过 → createAcceptedTcpHandle + rx_queue_id
  │                                          bindPendingTcpConnTuple → promote…
  │                             ── ⑧ acceptWithSynCookie() 状态迁移
  │                             ── ⑨ pushEvent(.accept_ready) 供应用 accept()
  │  ◄── （应用 engine.accept(listener) 拿到 ConnHandle）
  │
  │  DATA / FIN / RST ...       ── 此后走常规会话路径（§2）
```

关键源码：[src/l4/tcp/tcp_syn_cookie.zig](../../src/l4/tcp/tcp_syn_cookie.zig)、
[src/core/tcp/tcp_syn_cookie_handler.zig](../../src/core/tcp/tcp_syn_cookie_handler.zig)、
[src/core/tcp/engine_tcp.zig](../../src/core/tcp/engine_tcp.zig)（SYN 分支 ≈1935 行、
cookie 验证分支 ≈2098 行、`acceptWithSynCookie` 定义 753 行）。
配置与开关现状（`[zlink] dos_*` 映射与 `enable_syn_cookie` 门控）见 [14](14-dos-flowcontrol.md) §2.4~2.5。

## 4. 半开计数与时间依赖

```
        allowSyn(now_ns) 判定链（dos_protection.zig，由 engine_tcp SYN 分支调用）

   if (SYN and !ACK and last_now_ns > 1_000_000_000) {        ← 前提：宿主已调过 advance()
       allowSyn(last_now_ns):
         ① 衰减：now - last_half_open_decay_ns >= timeout.tcp_syn_timeout_ms (30s)
              → half_open_count = 0（防无状态 SYN 攻击导致永久锁死）
              否则首次（last==0 且 now>0）仅记录基线时间
         ② 上限：half_open_count >= max_half_open_connections (1024) → 返回 false
         ③ 速率：syn_rate.checkAndUpdate(now, rate_limit.max_syn_per_sec (200_000),
                                        rate_limit.window_ms (1000) × 1e6) → 超限 false
       拒 → stats.tcp_dropped_dos_syn_rate_limit += 1；pool.free(buf)；返回（不发 SYN-ACK）
       允 → dos_protector.incrementHalfOpen()                 ← engine_tcp.zig:1789
   }
   握手完成 / 失败路径 → dos_protector.decrementHalfOpen()   ← engine_tcp.zig:2213、2347

   ⚠️ `last_now_ns` 由 `ingestBatch(frames, now_ns)`（engine_rx.zig:301）**与**
      定时器通路（engine_timer.zig:39）共同维护；只要传给两者的 `now_ns` 始终 ≤ 1e9
      （例如像 zlstack 部分测试那样直接传 `0`），整段 DoS 判定就被跳过，
      表现为“SYN Flood 限速看似无效”——这是源码注释声明的测试友好前提。
   ℹ️ 阈值经 `Config.dos` 注入（`engine_init` 用 `DosProtector.init(cfg.dos)`）；
      zlstack 在 `[zlink] dos_*` 暴露并在 `dos_mapping.zig` 映射（[14](14-dos-flowcontrol.md) §2.5）。
      UDP/ICMP 入口（`handleUdpRx` / `handleIcmpv4Rx` / `handleIcmpv6Rx`）同样先过
      `allowUdp`/`allowIcmp`；`enable_syn_cookie=false` 时监听器 SYN 分支丢弃并发计数。
   ⚠️ 半开计数只在上述分支里 +1、在 cookie 转正/失败时 -1；`now_ns` 不真实时
      计数永远为 0，上限 1024 形同虚设。
```

## 5. TX 双通路（真实 vs 兼容）

```
通路 A（生产唯一有效）：构造缓冲 → tx_ring → flushTx
  send(conn, data) / 协议内部出帧
      │  pool.alloc / tx_buf_cache 取缓冲（128 项回收快路径）
      │  prepend L4/L3/L2 头（headroom 128B）
      │  拥塞控制门控：can_send / cwnd / pacing → 不足则 send_ready 背压
      │    WouldBlock → stats.stage_send_wouldblock
      ▼
  tx_ring.push(buf)   容量 = tables.max_pending_tx(默认 4096，必须 2 的幂)
      │  满 → stage_tx_ring_push_fail + pool.free
      ▼
  engine.flushTx(out) = tx_ring.popBatch(out)
      │  宿主写后端 → engine 侧不 free，由调用方 free 或用
      │  Engine.allocPacket/freePacket 路径回收
      ▼
  统计：tx_frames、tx_ring_depth

通路 B（兼容序列化，仅遗留调用方）：peekTx / writeNextTx
  engine.peekTx() → ?TxFrameMeta（读 pending_tx **单槽**元数据）
  engine.writeNextTx(out: []u8) → 把该逻辑帧序列化进调用方字节缓冲
  pending_tx_data: [1500]u8 内联负载上限（tcp.tx_inline_payload_cap，≤9000 支持 jumbo）
  ⚠️ pending_tx 不是队列，只有一个槽位；它不会自动进入 tx_ring，
     新集成一律走通路 A（README「当前限制」第 2 条）。
```

## 6. 定时器与重传闭环

```
 schedule(deadline_ns, .tcp_retransmit)                 ← TCP 输出段时挂载
      │  findFreeEntry → id_to_slot/id_gen 映射（TimerId≠0）
      │  pushDeadline → deadline_heap（最小堆，供 nextDeadline 重算）
      │  wheel.add → node.expires = nsToTickCeil(deadline_ns)   1 tick = 1ms
      ▼
 advance(now_ns) → pollBounded(timer, now_ns, budget)
      │  Timer.pollBatch: 滞后>100000ticks → fastForward；否则 wheel.advance
      │  早触发（deadline_ns > now_ns）→ diag_early_requeue 并重新入轮
      ▼
 到期事件 → handleRawTimerEvent / pushEvent         engine_time.zig
      ├─ .tcp_retransmit → 重传路径：LossReason(dup_ack/timeout) → CC on_loss
      │                    → 构造重传段 → tx_ring（§5 通路 A）→ 重新 schedule
      ├─ .tcp_persist    → 零窗口探测 → 重新 schedule
      ├─ .tcp_keepalive  → 空闲探测
      ├─ .tcp_tlp        → 尾丢失探测（enable_tlp 默认 false）
      ├─ .tcp_close_timeout → 关闭超时/2MSL → 回收会话 + pushEvent(.closed)
      └─ .arp_timeout    → ARP 老化/重解析
 预算分层：timer_budget 与 time_budget_ns 防止定时器风暴拖垮主循环（02 §6）
```

细节（分层落位、级联回弹教训、诊断计数器判据）见 [09](09-memory-timer.md) §4。

## 7. 一张图记住各级容量

```
 后端帧 ──→ ingestBatch                容量语义
              │  组批深度 = batch.BATCH_SIZE（`-Dbatch_size` 可覆盖，默认 64）
              │    → engine_rx.zig:302 的 `valid_frames: [BATCH_SIZE]` 收齐即刷
              │    → 而 processFrameBatch 另外按 batch.BATCH_SEGMENT_LIMIT（= 64）分段
              │      （向量化段宽固定，不受 -Dbatch_size 影响，递归处理尾段）
              ▼
            conn_rx_queues[slot]        max_rx_frames_per_conn（默认 1024，2 的幂）
              │  满 → stage_deliver_drop_queue   ↳ 通告窗口收缩：flow_ctrl.scaleWindowBytes
              ▼
            rx_rings[slot] (SpscRing)   default_ring_capacity（≤ max_rx_frames_per_conn）
              │  跨线程交接用；与上方软件队列是两个独立容量，勿混用
              ▼
            pending_events              max_events（≤ MAX_PENDING_EVENTS = 1048576）
              │  满 → event_queue_dropped（critical 可抢占 recv_ready，见 13 §5）
              ▼
            tx_ring                     max_pending_tx（默认 4096）
              │  满 → stage_tx_ring_push_fail
              ▼
            池（2048/512/256 slab）     各默认 32768；小级耗尽自动降级到大级
                 满 → pool_alloc_failures / Error.NoMem / send 返回 WouldBlock
```

容量字段全部来自 `Config.tables`，校验规则（2 的幂、区间、相互大小关系）见
[04 配置](04-config.md) §3；调参时的相互牵制见 [14](14-dos-flowcontrol.md) §7 与
[17 排障](17-troubleshooting.md)。

---

**上一章**：[18 术语表](18-glossary.md) ｜ **下一章**：[20 ARP 内存安全与待发队列管理](20-arp-memory-safety.md) ｜ **返回**：[Wiki 首页](Home.md)
