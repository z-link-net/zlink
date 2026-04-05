# zlink 架构文档

> **许可证**: Apache License 2.0

## 概述

zlink 是一个轻量级网络协议栈，采用事件驱动架构，支持 L2-L4 层协议处理。本文档描述系统架构、模块划分和数据流。

## 架构图

```
┌─────────────────────────────────────────────────────────────────┐
│                         Application Layer                        │
│  ┌─────────────────────────────────────────────────────────────┐│
│  │                         Engine API                           ││
│  │  openUdp | listen | connect | sendTo | pollEvent | advance  ││
│  └─────────────────────────────────────────────────────────────┘│
└─────────────────────────────────────────────────────────────────┘
                                  │
                                  ▼
┌─────────────────────────────────────────────────────────────────┐
│                          Core Layer                              │
│  ┌────────────┐  ┌────────────┐  ┌────────────┐  ┌────────────┐│
│  │   Engine   │  │   Config   │  │   Timer    │  │   Event    ││
│  │            │  │            │  │            │  │            ││
│  │ - RX Path  │  │ - Iface    │  │ - Schedule │  │ - Types    ││
│  │ - TX Path  │  │ - Memory   │  │ - Poll     │  │ - Queue    ││
│  │ - Time     │  │ - Tables   │  │ - Deadline │  │            ││
│  └────────────┘  └────────────┘  └────────────┘  └────────────┘│
└─────────────────────────────────────────────────────────────────┘
                                  │
                                  ▼
┌─────────────────────────────────────────────────────────────────┐
│                        Session Layer                             │
│  ┌─────────────────────────────────────────────────────────────┐│
│  │                      Session Table                           ││
│  │  ┌─────────────┐  ┌─────────────┐  ┌─────────────┐         ││
│  │  │   Session   │  │   Session   │  │   Session   │  ...    ││
│  │  │  (UDP/TCP)  │  │  (UDP/TCP)  │  │  (UDP/TCP)  │         ││
│  │  └─────────────┘  └─────────────┘  └─────────────┘         ││
│  │                                                              ││
│  │  - O(1) Hash Lookup (buckets, listener_buckets, socket_index)│
│  │  - Connection State Management                               ││
│  │  - TCP State Machine                                         ││
│  └─────────────────────────────────────────────────────────────┘│
└─────────────────────────────────────────────────────────────────┘
                                  │
                                  ▼
┌─────────────────────────────────────────────────────────────────┐
│                        Protocol Layer                            │
│  ┌────────────┐  ┌────────────┐  ┌────────────┐  ┌────────────┐│
│  │    L4      │  │    L3      │  │    L2      │  │   Timer    ││
│  │            │  │            │  │            │  │            ││
│  │ - TCP      │  │ - IPv4     │  │ - Ethernet │  │ - Timer    ││
│  │ - UDP      │  │ - IPv6     │  │ - ARP      │  │ - Event    ││
│  │ - QUIC     │  │ - ICMPv6   │  │            │  │            ││
│  └────────────┘  └────────────┘  └────────────┘  └────────────┘│
└─────────────────────────────────────────────────────────────────┘
                                  │
                                  ▼
┌─────────────────────────────────────────────────────────────────┐
│                        Memory Layer                              │
│  ┌─────────────────────────────────────────────────────────────┐│
│  │                      Buffer & Pool                           ││
│  │  - Reference Counted Buffer                                  ││
│  │  - Memory Pool                                               ││
│  │  - Zero-Copy Support                                         ││
│  └─────────────────────────────────────────────────────────────┘│
└─────────────────────────────────────────────────────────────────┘
                                  │
                                  ▼
┌─────────────────────────────────────────────────────────────────┐
│                      Network Interface                           │
│  ┌─────────────────────────────────────────────────────────────┐│
│  │                       Netif                                  ││
│  │  - AF_XDP Driver (Future)                                    ││
│  │  - Raw Socket (Development)                                  ││
│  │  - TAP/TUN (Testing)                                         ││
│  └─────────────────────────────────────────────────────────────┘│
└─────────────────────────────────────────────────────────────────┘
```

## 模块划分

### 1. Core Layer (核心层)

#### Engine (`src/core/engine.zig`)

主协议引擎，协调所有子系统。

**职责**:
- 管理 Session 表
- 协调 RX/TX/Time 路径
- 事件队列管理
- 统计信息收集

**关键方法**:
- `init()`: 初始化引擎
- `deinit()`: 释放资源
- `advance()`: 推进协议时间
- `pollEvent()`: 轮询事件
- `ingestFrame()`: 接收网络帧

#### Engine RX (`src/core/engine_rx.zig`)

接收路径处理。

**职责**:
- 以太网帧解析
- IPv4/IPv6 头解析
- TCP/UDP 端口匹配
- 事件生成

**处理流程**:
```
Frame → Ethernet → IPv4/IPv6 → TCP/UDP → Session Match → Event
```

#### Engine TX (`src/core/engine_tx.zig`)

发送路径处理。

**职责**:
- TCP/UDP 头构建
- IPv4/IPv6 头构建
- 以太网帧封装
- 校验和计算

**处理流程**:
```
TxMeta → TCP/UDP Header → IPv4/IPv6 Header → Ethernet Frame
```

#### Engine Time (`src/core/engine_time.zig`)

时间管理。

**职责**:
- 定时器轮询
- 事件转换
- Deadline 计算

### 2. Session Layer (会话层)

#### Session Table (`src/session/table.zig`)

会话表管理。

**职责**:
- 会话创建/销毁
- O(1) 哈希查找
- 连接状态管理
- 临时端口分配

**数据结构**:
```zig
SessionTable {
    sessions: [MAX_SESSIONS]Session,
    buckets: [TABLE_SIZE]?u32,        // 5-tuple 哈希
    listener_buckets: [TABLE_SIZE]?u32, // 3-tuple 哈希
    socket_index: [TABLE_SIZE]?u32,   // Socket ID 哈希
}
```

**查找复杂度**:
- `getBySocket()`: O(1)
- `findUdpByLocalPort()`: O(1)
- `findTcpConnByLocalPort()`: O(1)

#### Session Types (`src/session/types.zig`)

会话类型定义。

**Session 结构**:
```zig
Session {
    key: PcbKey,              // 5-tuple
    socket_id: SocketId,
    pcb_id: PcbId,
    conn_generation: HandleGeneration,
    state: SessionState,
    tcp_state: TcpState,
    addr_family: AddressFamily,
    in_use: bool,
}
```

### 3. Protocol Layer (协议层)

#### L2: Ethernet (`src/l2/ethernet.zig`)

以太网帧处理。

**职责**:
- 帧解析
- 帧构建
- MAC 地址处理

#### L2: ARP (`src/l2/arp.zig`)

ARP 协议处理。

**职责**:
- ARP 请求/响应处理
- MAC 地址缓存

#### L3: IPv4 (`src/l3/ipv4.zig`)

IPv4 协议处理。

**职责**:
- 头解析
- 头构建
- 校验和验证

#### L3: IPv6 (`src/l3/ipv6.zig`)

IPv6 协议处理。

**职责**:
- 头解析
- 头构建
- 扩展头处理

#### L3: ICMPv6 (`src/l3/icmpv6.zig`)

ICMPv6 协议处理。

**职责**:
- 邻居发现
- Echo 请求/响应
- 错误消息处理

#### L4: TCP (`src/tcp/`)

TCP 协议实现。

**模块**:
- `tcp.zig`: 头解析/构建
- `tcp_state.zig`: 状态机

**头结构** (20 字节基本头):
```
+------+------+------+------+
| Source Port   | Dest Port  |  0-3
+------+------+------+------+
| Sequence Number           |  4-7
+------+------+------+------+
| Acknowledgment Number     |  8-11
+------+------+------+------+
| Data |Reserved|U|A|P|R|S|F|  12-15
|Offset|      |R|C|S|S|Y|I|
|      |      |G|K|H|T|N|N|
+------+------+------+------+
| Window        | Checksum   |  16-19
+------+------+------+------+
| Urgent Pointer            |  20-23
+------+------+------+------+
```

**标志位**:
| 标志 | 值 | 说明 |
|------|------|------|
| FIN | 0x01 | 结束连接 |
| SYN | 0x02 | 同步序列号 |
| RST | 0x04 | 重置连接 |
| PSH | 0x08 | 推送数据 |
| ACK | 0x10 | 确认号有效 |
| URG | 0x20 | 紧急指针有效 |

**状态机**:
```
CLOSED → LISTEN → SYN_RECEIVED → ESTABLISHED → FIN_WAIT_1
    │                                            ↓
    └─────────────────────────────────→ TIME_WAIT ← FIN_WAIT_2
```

**状态转换**:
| 当前状态 | 事件 | 动作 | 下一状态 |
|----------|------|------|----------|
| CLOSED | listen | 等待连接 | LISTEN |
| CLOSED | connect | 发送 SYN | SYN_SENT |
| LISTEN | 收到 SYN | 发送 SYN+ACK | SYN_RECEIVED |
| SYN_SENT | 收到 SYN+ACK | 发送 ACK | ESTABLISHED |
| SYN_RECEIVED | 收到 ACK | 无 | ESTABLISHED |
| ESTABLISHED | close | 发送 FIN | FIN_WAIT_1 |
| ESTABLISHED | 收到 FIN | 发送 ACK | CLOSE_WAIT |
| FIN_WAIT_1 | 收到 ACK | 无 | FIN_WAIT_2 |
| FIN_WAIT_2 | 收到 FIN | 发送 ACK | TIME_WAIT |
| CLOSE_WAIT | close | 发送 FIN | LAST_ACK |
| LAST_ACK | 收到 ACK | 无 | CLOSED |
| TIME_WAIT | 2MSL 超时 | 无 | CLOSED |

**关键函数**:
- `parse()`: 解析 TCP 头
- `writeHeader()`: 构建 TCP 头
- `calcChecksum()`: 计算校验和
- `handleListen()`: 处理监听状态
- `handleSynSent()`: 处理 SYN_SENT 状态
- `handleEstablished()`: 处理已建立状态

#### L4: UDP (`src/udp/udp.zig`)

UDP 协议实现。

**头结构** (8 字节):
```
+------+------+------+------+
| Source Port   | Dest Port  |  0-3
+------+------+------+------+
| Length        | Checksum   |  4-7
+------+------+------+------+
```

**特性**:
- 无连接数据报服务
- 支持 IPv4 和 IPv6
- 可选校验和

**关键函数**:
- `parse()`: 解析 UDP 头
- `writeHeader()`: 构建 UDP 头
- `calcChecksum()`: 计算校验和

**数据流**:
```
接收: Frame → IPv4/IPv6 → UDP Parse → Session Match → Event
发送: TxMeta → UDP Build → IPv4/IPv6 → Ethernet Frame
```

### 4. Memory Layer (内存层)

#### Buffer (`src/mem/buffer.zig`)

引用计数缓冲区。

**特性**:
- 引用计数
- 零拷贝支持
- 自动释放

#### Pool (`src/mem/pool.zig`)

内存池管理。

**特性**:
- 预分配内存
- 快速分配/释放
- 减少内存碎片

### 5. Timer Layer (定时器层)

#### Timer (`src/timer/timer.zig`)

定时器实现。

**特性**:
- 最小堆调度
- O(log n) 插入
- O(1) 获取最小

**事件类型**:
```zig
Event {
    tcp_retransmit: PcbId,
    tcp_close_timeout: PcbId,
    custom: u64,
}
```

## 数据流

### 接收路径 (RX)

```
┌─────────┐    ┌─────────┐    ┌─────────┐    ┌─────────┐
│  Frame  │───▶│ Ethernet│───▶│   L3    │───▶│   L4    │
└─────────┘    │  Parse  │    │  Parse  │    │  Parse  │
               └─────────┘    └─────────┘    └─────────┘
                                                  │
                                                  ▼
               ┌─────────┐    ┌─────────┐    ┌─────────┐
               │  Event  │◀───│ Session │◀───│  Match  │
               │  Queue  │    │  Table  │    │         │
               └─────────┘    └─────────┘    └─────────┘
```

### 发送路径 (TX)

```
┌─────────┐    ┌─────────┐    ┌─────────┐    ┌─────────┐
│ TxMeta  │───▶│   L4    │───▶│   L3    │───▶│ Ethernet│
│         │    │  Build  │    │  Build  │    │  Build  │
└─────────┘    └─────────┘    └─────────┘    └─────────┘
                                                  │
                                                  ▼
               ┌─────────┐    ┌─────────┐    ┌─────────┐
               │  Frame  │◀───│  Buffer │◀───│  Copy   │
               │  Output │    │  Pool   │    │  Data   │
               └─────────┘    └─────────┘    └─────────┘
```

### 时间路径 (Time)

```
┌─────────┐    ┌─────────┐    ┌─────────┐    ┌─────────┐
│ advance │───▶│  Timer  │───▶│  Poll   │───▶│  Event  │
│ (now_ns)│    │  Poll   │    │ Events  │    │  Queue  │
└─────────┘    └─────────┘    └─────────┘    └─────────┘
```

## 性能特性

### O(1) 查找

Session 表使用三层哈希索引：
1. `buckets`: 5-tuple 哈希 (proto, local_ip, local_port, remote_ip, remote_port)
2. `listener_buckets`: 3-tuple 哈希 (proto, local_ip, local_port)
3. `socket_index`: Socket ID 哈希

### 零拷贝

Buffer 支持引用计数，避免数据拷贝：
- 引用传递而非值传递
- 自动释放无引用缓冲区

### 批处理

支持批量事件处理：
- `pollEvents()`: 批量获取事件
- 减少函数调用开销

## 扩展点

### 网络接口

当前支持：
- 原始帧输入 (`ingestFrame`)
- 帧输出 (`writeNextTx`)

计划支持：
- AF_XDP 驱动
- TAP/TUN 接口
- Raw Socket

### 协议扩展

协议层采用模块化设计，易于扩展：
- 新 L3 协议：实现 `parse()` 和 `write()`
- 新 L4 协议：实现 `parse()` 和 `write()`
- 注册到 Engine

## 限制

### 当前限制

1. **单线程**: 当前实现为单线程
2. **无拥塞控制**: TCP 无拥塞控制算法
3. **无重传**: TCP 无数据重传机制
4. **无流控**: TCP 无流量控制

### 计划改进

1. **多核扩展**: RSS/RPS 支持
2. **拥塞控制**: BBR/CUBIC 算法
3. **重传机制**: 快速重传/超时重传
4. **流控**: 滑动窗口实现
