# zlink 接口对齐文档

## 1. zlink 对外暴露的核心 API

### 1.1 Engine 核心接口

| 接口 | 签名 | 说明 | 调用方 |
|------|------|------|--------|
| `Engine.init` | `init(allocator, cfg) !Engine` | 初始化引擎实例 | zlstack runtime |
| `Engine.deinit` | `deinit()` | 释放引擎资源 | zlstack runtime |
| `Engine.ingestBatch` | `ingestBatch(frames, now) void` | 批量接收网络帧 | zlstack worker |
| `Engine.advance` | `advance(now) !void` | 推进协议状态机 | zlstack worker |
| `Engine.flushTx` | `flushTx(out) usize` | 获取待发送帧 | zlstack worker |
| `Engine.peekTx` | `peekTx() ?TxFrameMeta` | 查看下一个 TX 帧 | zlstack worker |
| `Engine.pollEvents` | `pollEvents(out) usize` | 批量轮询引擎事件 | zlstack worker |
| `Engine.listen` | `listen(port) !ListenerHandle` | 监听 TCP 端口 | zlstack ABI |
| `Engine.accept` | `accept(listener) !ConnHandle` | 接受 TCP 连接 | zlstack ABI |
| `Engine.connect` | `connect(addr) !ConnHandle` | 发起 TCP 连接 | zlstack ABI |
| `Engine.send` | `send(conn, data) !usize` | 发送数据 | zlstack ABI |
| `Engine.recvPacket` | `recvPacket(conn) !*PacketBuf` | 接收数据包（零拷贝） | zlstack ABI |
| `Engine.recvBatch` | `recvBatch(conn, out) !usize` | 批量接收数据包 | zlstack ABI |
| `Engine.close` | `close(conn) !void` | 关闭连接 | zlstack ABI |

### 1.2 与 Backend 的对接接口

| 接口 | 方向 | 数据类型 | 说明 |
|------|------|----------|------|
| `ingestBatch` | Backend → Engine | `[]*PacketBuf` | 后端将接收到的帧批量送入引擎 |
| `flushTx` | Engine → Backend | `[]*PacketBuf` | 引擎将待发送帧批量输出给后端 |
| `peekTx` | Engine → Backend | `?TxFrameMeta` | 后端查询是否有待发送帧 |

**TxFrameMeta 结构：**
```zig
pub const TxFrameMeta = struct {
    data: []const u8,
    // ...additional metadata fields
};
```

注意：`PacketBuf` 是核心缓冲类型，参见 `mem/buffer.zig`。

### 1.3 与 Session 表的交互接口

| 接口 | 说明 |
|------|------|
| `SessionTable.lookup()` | 根据五元组查找会话 |
| `SessionTable.insert()` | 插入新会话 |
| `SessionTable.remove()` | 移除会话 |
| `deliver.zig` | 将数据包投递到连接的 RX 队列 |

## 2. zlink 内部模块间接口

### 2.1 Engine 内部子模块

| 子模块 | 职责 | 被 Engine 调用的方法 |
|--------|------|---------------------|
| `engine_rx.zig` | 接收路径处理 | `handleFrameRx()` |
| `engine_tx.zig` | 发送路径处理 | `buildTxFrame()` |
| `engine_tcp.zig` | TCP 协议处理 | `handleTcpRx()`, `handleTcpTx()` |
| `engine_time.zig` | 时间管理 | `processTimers()` |
| `engine_icmp.zig` | ICMP 处理 | `handleIcmpRx()` |
| `engine_event.zig` | 事件管理 | `enqueueEvent()` |
| `engine_session_api.zig` | 会话 API | `accept()`, `connect()` |

### 2.2 协议层接口

| 模块 | 对外接口 | 说明 |
|------|----------|------|
| `l2/ethernet.zig` | `parse()`, `write()` | 以太网帧解析/构建 |
| `l2/arp.zig` | `parse()`, `buildRequest()`, `buildReply()` | ARP 协议处理 |
| `l3/ipv4.zig` | `parse()`, `write()` | IPv4 头解析/构建 |
| `l3/ipv6.zig` | `parse()`, `write()` | IPv6 头解析/构建 |
| `l3/iface.zig` | `Iface` 结构 | 网络接口配置 |
| `l3/route.zig` | `RouteTable` | 路由表管理 |
| `l4/tcp/tcp.zig` | `parse()`, `write()` | TCP 段解析/构建 |
| `l4/tcp/tcp_state.zig` | `TcpState` 枚举 | TCP 状态机定义 |
| `l4/udp/udp.zig` | `parse()`, `write()` | UDP 数据报解析/构建 |

### 2.3 内存与会话管理接口

| 模块 | 对外接口 | 说明 |
|------|----------|------|
| `mem/buffer.zig` | `PacketBuf`, `prepend()`, `append()` | 缓冲区管理 |
| `mem/pool.zig` | `Pool` | 缓冲区池 |
| `mem/spsc_ring.zig` | `SpscRing` | 单生产者单消费者环形队列 |
| `session/table.zig` | `SessionTable` | 会话表 |
| `session/tcp_table.zig` | `TcpTable` | TCP 会话表 |
| `session/udp_table.zig` | `UdpTable` | UDP 会话表 |
| `session/deliver.zig` | `deliver()` | 数据包投递到连接 |
| `timer/timer.zig` | `Timer` | 定时器管理 |

## 3. 数据类型对齐

### 3.1 句柄类型

| 类型 | 定义 | 用途 |
|------|------|------|
| `ConnHandle` | `{ slot: u32, generation: u32 }` | 连接句柄，对外暴露 |
| `ListenerHandle` | `{ slot: u32, generation: u32 }` | 监听器句柄，对外暴露 |

### 3.2 事件类型

| 事件 | 触发条件 | 后续操作 |
|------|----------|----------|
| `accept_ready` | 收到 SYN 匹配监听器 | 调用 `accept()` |
| `connected` | TCP 三次握手完成 | 调用 `recv()`/`send()` |
| `recv_ready` | 收到数据包 | 调用 `recv()` |
| `send_ready` | TX 发送完成 | 调用 `writeNextTx()` |
| `closed` | 收到 FIN 或发送 FIN | 连接句柄失效 |
| `reset` | 收到 RST | 连接句柄失效 |
| `err` | 协议错误 | 检查 `err` 字段 |

### 3.3 错误码

| 错误码 | 含义 | 常见场景 |
|--------|------|----------|
| `Invalid` | 无效输入 | 帧长度不对、校验和错误 |
| `NoMem` | 内存不足 | 缓冲区池耗尽 |
| `NotFound` | 未找到 | 会话查找失败 |
| `AlreadyExists` | 已存在 | 重复创建监听器 |
| `Timeout` | 超时 | 连接超时 |
| `Closed` | 已关闭 | 对已关闭连接操作 |
| `Reset` | 连接被重置 | 收到 RST |
| `NotSupported` | 不支持 | 不支持的协议 |
| `ArpIncomplete` | ARP 未完成 | 等待 ARP 响应 |
| `QueueFull` | 队列满 | TX/RX 队列满 |
| `WouldBlock` | 会阻塞 | 非阻塞操作无法完成 |
