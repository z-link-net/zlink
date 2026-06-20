---
alwaysApply: false
---
# 项目背景

这是一个 Zig 编写的用户态网络运行时平台，不是普通 Web Server。

目标：
- 用户态 TCP/IP 协议栈
- AF_XDP 高性能数据面
- 应用与协议栈彻底解耦
- 支持 POSIX Backend 与 User-Space Backend 切换
- 长期目标支持 DPDK / 多语言 SDK / QUIC

----------------------------------------
# 总体架构
----------------------------------------

Contract Layer
    ↓
Implementation Layer
    ↓
Runtime Layer
    ↓
Framework Layer
    ↓
Application Layer

----------------------------------------
# 模块职责
----------------------------------------

1. zlstack-abi
----------------------------------------

唯一 ABI 契约层（Single Source Of Truth）

负责：

- Handle
- Error
- Event
- EventType
- Config
- Version
- Capability

所有项目共享：

- zlstack
- zlcore
- zlstack-sdk

禁止重复定义。

----------------------------------------

2. zlink
----------------------------------------

纯协议引擎

负责：

- Ethernet
- ARP
- IPv4
- IPv6
- TCP
- UDP

特点：

- 不持有线程
- 不持有 socket
- 不持有网卡
- 不持有 AF_XDP
- 不持有 worker

仅负责：

- 协议状态机
- 报文解析
- 连接状态管理

类似：

TCP/IP Engine

而不是 Runtime。

----------------------------------------

3. zlstack
----------------------------------------

用户态网络运行时

负责：

- AF_XDP Backend
- TAP Backend
- Future DPDK Backend

负责：

- Worker
- Scheduler
- RX/TX Ring
- UMEM
- PacketBuf
- Connection Dispatch

依赖：

- zlink
- zlstack-abi

特点：

zlink 是协议层
zlstack 是执行层

二者已解耦。

----------------------------------------

4. zlcore
----------------------------------------

应用抽象层

负责：

- Socket Trait
- Event Loop
- Buffer Pool
- Task Pool

Backend：

- POSIX
- zlstack

应用不直接访问 zlstack。

应用只访问 zlcore。

----------------------------------------

5. zlstack-sdk
----------------------------------------

C ABI SDK

面向：

- C
- Rust
- Python
- Go

通过 zig_api 访问 zlstack。

不直接访问 runtime/core。

----------------------------------------

6. zlwebserver
----------------------------------------

HTTP Server

依赖：

zlcore

不直接依赖：

- zlstack
- zlink

----------------------------------------

7. zlquic
----------------------------------------

QUIC Protocol Layer

目标：

依赖 zlcore

避免直接依赖：

- zlstack
- zlink

----------------------------------------
# AF_XDP 数据流
----------------------------------------

Client
 ↓
NIC
 ↓
XDP Hook
 ↓
AF_XDP RX Ring
 ↓
zlstack.worker
 ↓
zlink.ingestFrame()
 ↓
TCP State Machine
 ↓
Event Emit
 ↓
zlcore.event_loop
 ↓
zlwebserver
 ↓
HTTP Handler
 ↓
zlcore Buffer
 ↓
zlstack TX Ring
 ↓
NIC
 ↓
Client

----------------------------------------
# 已知事实
----------------------------------------

1.

zlink 不包含：

- socket()
- recv()
- send()
- epoll()
- AF_XDP

是真正纯协议引擎。

2.

zlcore 仅通过 backend 适配层连接 zlstack。

3.

系统已稳定运行。

不存在：

- double free
- crash
- invalid free

4.

无锁内存管理已完成。

5.

当前主要目标：

性能分析，而非架构重构。

----------------------------------------
# 当前压测结果
----------------------------------------

目标：
1000 RPS

调优后：

QPS:
451.13

Average Latency:
183.54 ms

p50:
3.77 ms

Timeout:
590

系统稳定：
100%

----------------------------------------
# 已完成优化
----------------------------------------

1.

修复 CPU 绑核冲突

2.

降低系统调度噪声

结果：

QPS:
+35%

Timeout:
-63%

----------------------------------------
# 你的任务
----------------------------------------

不要讨论架构是否合理。

默认架构已经确定。

请重点分析：

1.

为什么目标 1000 RPS
实际只有约 451 QPS

2.

性能瓶颈位于哪里

重点关注：

- backend_poll()
- worker 调度
- RX/TX Ring
- UMEM
- AF_XDP Copy Mode
- PacketBuf 生命周期
- Event Loop
- 锁竞争
- Cache Miss
- NUMA
- 单队列限制
- virtio_net 限制

3.

给出：

- Top 10 性能热点
- 火焰图关注点
- perf 采样方案
- eBPF 观测方案
- 优先级排序

4.

不要泛泛而谈。

请基于代码调用链分析：

AF_XDP
→ zlstack
→ zlink
→ zlcore
→ zlwebserver

的实际热点路径。

目标是找出限制 QPS 的真实瓶颈。