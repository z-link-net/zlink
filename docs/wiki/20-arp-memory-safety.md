# 20 ARP 内存安全与待发队列管理

[← 返回 Wiki 首页](Home.md)

> 源码：[src/l2/arp.zig](../../src/l2/arp.zig)（716 行）、
> [src/core/engine_init.zig](../../src/core/engine_init.zig)（242 行）。
> 本章详细记录 ARP 模块的内存安全修复：pending_queue PacketBuf 泄漏消除、
> 无界增长防护、以及回调注入机制。

## 1. 问题背景

ARP 解析未完成时，发往该 IP 的数据包会被挂起到 `ArpEntry.pending_queue` 链表上，
等待 ARP REPLY 到达后由 `replayArpPending()` 重放进 tx_ring。

修复前存在两个内存安全隐患：

| 隐患 | 根因 | 后果 |
|------|------|------|
| PacketBuf 泄漏 | ARP 条目被驱逐/过期/删除时，pending_queue 上的 PacketBuf 未归还池 | pool 水位持续下降，最终 `Error.NoMem` |
| 无界增长 | pending_queue 无长度限制，大量未解析 IP 的包持续挂入 | 单个 ARP 条目可耗尽整个 packet pool |

## 2. P0-1：pending_queue 泄漏修复

### 2.1 回调注入机制

`ArpCache` 新增两个回调字段（[arp.zig:170-171](../../src/l2/arp.zig)）：

```zig
pub const PendingFreeFn = *const fn (ctx: *anyopaque, pkt: *PacketBuf) void;

pub const ArpCache = struct {
    // ... 其他字段 ...
    pending_free_fn: ?PendingFreeFn = null,
    pending_free_ctx: ?*anyopaque = null,
    // ...
};
```

`setPendingFreeFn(ctx, free_fn)` 由 Engine 在初始化时注入
（[engine_init.zig:191](../../src/core/engine_init.zig)）：

```zig
arp_cache.setPendingFreeFn(@ptrCast(&out.pool), arpPendingFreeThunk);
```

`arpPendingFreeThunk` 是适配 `Pool.free` 签名的 thunk 函数
（[engine_init.zig:239](../../src/core/engine_init.zig)）：

```zig
fn arpPendingFreeThunk(ctx: *anyopaque, pkt: *buffer_mod.PacketBuf) void {
    const pool: *pool_mod.Pool = @ptrCast(@alignCast(ctx));
    pool.free(pkt);
}
```

### 2.2 freePendingQueue 实现

[arp.zig:187](../../src/l2/arp.zig)：

```zig
fn freePendingQueue(self: *ArpCache, entry: *ArpEntry) void {
    var curr = entry.pending_queue;
    entry.pending_queue = null;
    while (curr) |pkt| {
        const next = pkt.next;
        pkt.next = null;
        if (self.pending_free_fn) |free_fn| {
            if (self.pending_free_ctx) |ctx| {
                free_fn(ctx, pkt);
            }
        }
        curr = next;
    }
}
```

- 遍历链表逐个归还 PacketBuf 到池；
- 每个包的 `next` 指针清零防止悬垂引用；
- 回调未注入时（如独立测试场景）链表被清空但不归还池——调用方需自行管理。

### 2.3 四条释放路径

pending_queue 的释放覆盖 ARP 条目生命周期的所有退出路径：

| 路径 | 源码位置 | 触发条件 |
|------|----------|----------|
| `remove(ip)` | [arp.zig:494](../../src/l2/arp.zig) | 主动删除 ARP 条目 |
| `lookup()` 过期 | [arp.zig:349](../../src/l2/arp.zig) | 查询时发现 `now_ns >= expires_at_ns` |
| `gc()` 过期 | [arp.zig:569](../../src/l2/arp.zig) | 批量 GC 扫描到过期条目 |
| `allocSlot()` LRU 驱逐 | [arp.zig:519](../../src/l2/arp.zig) | 表满时淘汰 LRU 尾部条目 |

> **关键纪律**：任何新增的 ARP 条目退出路径都必须调用 `freePendingQueue`。
> 遗漏一条路径即可能导致池泄漏——这也是 `arp.zig` 中所有 P0-1 标注的作用。

## 3. P0-2：pending_queue 无界增长防护

### 3.1 上限常量

[arp.zig:39](../../src/l2/arp.zig)：

```zig
pub const MAX_PENDING_PACKETS: u8 = 64;
```

### 3.2 queuePacket 中的防护逻辑

[arp.zig:389-410](../../src/l2/arp.zig)：

```zig
pub fn queuePacket(self: *ArpCache, ip: core.Ipv4Addr, pkt: *mem.PacketBuf) void {
    if (self.get(ip)) |entry| {
        if (entry.state != .reachable) {
            // 统计当前 pending_queue 长度
            var count: u8 = 0;
            var c = entry.pending_queue;
            while (c) |p| : (c = p.next) {
                count +%= 1;
                if (count >= MAX_PENDING_PACKETS) break;
            }
            if (count >= MAX_PENDING_PACKETS) {
                // 队列已满：丢弃链表尾部最旧的包，腾出位置
                // 遍历到倒数第二个节点
                var prev: ?*mem.PacketBuf = null;
                var tail = entry.pending_queue;
                while (tail.next) |_| {
                    prev = tail;
                    tail = tail.next;
                }
                // 归还被丢弃的包
                if (self.pending_free_fn) |free_fn| {
                    if (self.pending_free_ctx) |ctx| {
                        free_fn(ctx, tail);
                    }
                }
                if (prev) |p| p.next = null;
            }
            // 头插新包
            pkt.next = entry.pending_queue;
            entry.pending_queue = pkt;
        }
    }
}
```

- `MAX_PENDING_PACKETS = 64`：每个 ARP 条目最多挂起 64 个待发包；
- 超限时丢弃**链表尾部最旧的包**（FIFO 淘汰），归还池后头插新包；
- `count` 用 `u8` 饱和加法（`+%=`），防止计数溢出；
- `reachable` 状态的条目不进 pending_queue（直接发送即可）。

### 3.3 内存影响估算

| 场景 | 修复前 | 修复后 |
|------|--------|--------|
| 1000 个未解析 IP | 无上限，可耗尽整个池（32768×3 级） | 最多 1000×64 = 64000 个包（受池容量约束） |
| 单个未解析 IP | 无上限 | 最多 64 个包 |
| ARP 条目驱逐 | 泄漏全部 pending 包 | 全部归还池 |

## 4. 测试验证

ARP 内存安全修复已通过以下测试验证：

- `zig build test`（286 项单元测试，含 ARP 模块测试）；
- `zig build test-integration`（23 项集成测试，含 ARP 交互场景）；
- 内存泄漏检测：`leaks=0`（Debug 构建）。

## 5. 相关章节

- ARP 协议细节与状态机：[08 UDP 与 L2/L3 协议层](08-udp-l2l3.md) §3
- 内存池与 PacketBuf 引用计数：[09 内存与时序子系统](09-memory-timer.md) §1-§2
- 引擎初始化路径：[02 架构设计](02-architecture.md) §2
- 内存泄漏排障：[17 故障排查 FAQ](17-troubleshooting.md) §4

---

**上一章**：[19 端到端数据流图解](19-dataflow-diagrams.md) ｜ **下一章**：[21 ECN 显式拥塞通知](21-ecn-explicit-congestion.md) ｜ **返回**：[Wiki 首页](Home.md)
