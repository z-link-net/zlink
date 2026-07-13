# zlink 架构文档

> 文档状态：stable  
> 适用分支：main  
> 校对范围：`docs/02_architecture.md`、`src/core/engine.zig`、`src/core/config.zig`、`src/session/table.zig`  
> 最近校对时间：2026-05-03T12:00:00Z

## 1. 概述

`zlink` 是一个用 Zig 编写的轻量级协议栈核心库，采用事件驱动架构，支持 L2-L4 层协议处理。

它被设计为更大的用户空间网络架构中的基础组件，职责限于：

- 协议解析与构建
- 状态机推进
- 定时器管理
- 重传与协议级优化
- 事件分发
- 待发送帧管理

`zlink` **不是**：

- 完整的用户空间网络栈运行时
- 具体 I/O 后端集成层
- 语言绑定层
- 应用托管平台

---

## 2. 项目定位

### 2.1 在整体架构中的位置

完整系统可拆分为多个相互独立的层次：

1. **zlink**：协议处理核心
2. **高性能 I/O 后端**：AF_XDP / TUN/TAP / DPDK 等集成
3. **ABI / 语言绑定**：C ABI 与多语言适配
4. **运行时 / 平台层**：线程模型、调度、控制平面

### 2.2 目标

`zlink` 当前面向以下目标：

- Ethernet / ARP 处理
- IPv4 / IPv6 解析与构建
- TCP / UDP 会话与状态机
- 监听器 / 连接抽象
- 定时器与重传
- 可测试、可回放、确定性的协议执行

### 2.3 非目标

当前版本明确不承担：

- NIC 驱动与 DMA
- AF_XDP / TAP / Raw Socket 运行时封装
- 内置事件循环
- 多线程并发调用同一个 `Engine`
- POSIX socket 完整兼容

---

## 3. 核心设计原则

### 3.1 后端无关

`zlink` 不依赖具体收发后端，只处理输入帧、时间推进、协议命令、事件与待发送数据。

### 3.2 外部驱动

`Engine` 不启动自己的线程或事件循环，完全由调用方驱动：

- 调用 `advance(now_ns)` 推进时间
- 调用 `ingestBatch(...)` 批量注入收到的帧
- 调用 `pollEvent()` / `pollEvents(...)` 消费事件
- 调用 `peekTx()` / `writeNextTx()` 或直接消费待发送缓冲

### 3.3 稳定公共边界

公共 API 以稳定句柄与稳定配置结构为边界，避免把内部存储结构泄露给上层。

### 3.4 测试优先

协议逻辑必须可在无真实网卡条件下测试，因此项目优先保持：

- 可合成输入帧
- 可确定性推进时间
- 可通过测试覆盖主要协议路径

### 3.5 正确性优先于过早抽象

当前优先级是：

- 边界正确
- 状态转换正确
- 生命周期与资源释放明确
- 文档与实现一致

---

## 4. 主要模块

## 4.1 Core

### `src/core/engine.zig`

主协议引擎，负责：

- 协调 RX / TX / Time 路径
- 管理会话表与监听器
- 聚合 `RxRuntime` / `EventRuntime` / `TxRuntime` 等内部运行时子系统
- 维护统计信息、截止时间与主边界方法

关键公开入口包括：

- `initWithCc(...)`
- `advance(...)`
- `listen(...)` / `listen6(...)`
- `connect(...)` / `connect6(...)`
- `openUdp(...)` / `openUdp6(...)`
- `pollEvent()` / `pollEvents(...)`
- `peekTx()` / `writeNextTx()`

### `src/core/engine_rx.zig`

接收路径辅助逻辑，负责：

- L2/L3 分发
- 批量解析与 Session 匹配
- TCP / UDP / ICMPv6 RX 路径协同
- 统计计数与校验辅助

### `src/core/engine_tx.zig`

发送路径辅助逻辑，负责：

- TCP / UDP / IPv4 / IPv6 / Ethernet 头序列化
- 校验和处理
- 待发送帧布局

### `src/core/engine_time.zig`

时间推进与定时器相关逻辑，负责：

- 定时器轮询
- 截止时间推进
- 超时事件转换

### `src/core/config.zig`

配置边界定义，包含：

- `iface`
- `ipv6_addr`
- `memory`
- `tables`
- `timers`
- `tcp`

---

## 4.2 Session

### `src/session/table.zig`

会话表采用多索引结构，核心职责：

- TCP / UDP 会话管理
- Listener 管理
- O(1) 级别哈希查找
- 句柄代际校验

主要索引包括：

- `buckets`
- `listener_buckets`
- `socket_index`

### `src/session/types.zig`

定义：

- `ConnHandle`
- `ListenerHandle`
- `Event`
- `Stats`
- 会话相关公共类型

---

## 4.3 Protocol

### L2

- `src/l2/ethernet.zig`
- `src/l2/arp.zig`

### L3

- `src/l3/ipv4.zig`
- `src/l3/ipv6.zig`
- `src/l3/icmpv4.zig`
- `src/l3/icmpv6.zig`

### L4

- `src/l4/tcp/`
- `src/udp/`

其中：

- `ICMPv4` 当前主要覆盖 Echo Request / Echo Reply 基础处理
- `ICMPv6` 当前应视为**部分支持**
- `TCP` 已具备基础连接、发送、接收、重传与部分拥塞控制接入点
- `UDP` 提供基础会话与收发能力

---

## 4.4 Memory

### `src/mem/buffer.zig`
引用计数缓冲与包缓冲基础类型。

### `src/mem/pool.zig`
固定 slab 风格缓冲池，用于控制内存边界与分配成本。

---

## 5. 数据流

### 5.1 RX 路径

```text
Frame
  -> Ethernet parse
  -> IPv4 / IPv6 parse
  -> TCP / UDP / ICMP dispatch
  -> Session match
  -> State transition
  -> Event enqueue / RX delivery
```

### 5.2 TX 路径

```text
App send / protocol response
  -> build TxFrameMeta
  -> serialize headers
  -> enqueue pending TX
  -> caller polls TX
```

### 5.3 Time 路径

```text
advance(now_ns)
  -> timer poll
  -> retransmission / timeout handling
  -> event generation
```

---

## 6. 性能特征

### 6.1 O(1) 查找

Session 表通过多层哈希索引实现高效查找。

### 6.2 零拷贝方向

项目使用引用计数缓冲与链式包缓冲，为更完整的零拷贝 TX / RX 路径保留演进空间。

### 6.3 批量事件轮询

`pollEvents(...)` 提供批量取事件能力，减少高频调用成本。

---

## 7. 当前实现边界

### 7.1 并发边界

同一个 `Engine` 当前不保证多线程并发调用安全。推荐模式是每线程 / 每核一个实例。

### 7.2 协议边界

- IPv4 分片重组已接入主 RX 路径；当前仅覆盖基础 IPv4 reassembly，不应表述为完整碎片生态支持
- ICMPv6 当前为部分支持，不能表述为完整支持
- `writeNextTx()` 是兼容性序列化接口，更适合测试或简单集成
- TCP ACK / Delayed ACK 与拥塞控制联动仍在持续收敛
- IPv6 会话查找当前仍保留按本地端口回退的兼容路径，双栈索引语义尚未完全收敛

### 7.3 文档边界

架构文档描述的是当前实现与公开边界，不应把未来规划写成“已经支持”。

---

## 8. 扩展准入条件

后续新增复杂协议能力前，应同时满足：

1. `Engine` 顶层继续保持主边界聚合器角色，新运行时状态优先进入内部子系统而不是顶层平铺字段。
2. TCP 状态迁移继续统一走 `src/l4/tcp/tcp_state.zig` 的 `transition(...)` 权威入口，不在调用层新增第二套状态规则。
3. `Stats` / direct benchmark / tuning 文档三者口径一致，新增热路径资源消耗可通过真实计数器解释。
4. `README.md`、`docs/02_architecture.md`、`docs/05_limits.md` 对当前实现边界保持一致。

## 9. 扩展方向

后续扩展可优先考虑：

1. 文档示例与 API 自动校验持续完善
2. IPv6 会话索引与双栈语义收敛
3. 更稳定的复杂 TX 抽象
4. 更完整的 ICMPv6 / ACK 策略收敛
5. 性能基线自动化与 warm/direct benchmark 对照
