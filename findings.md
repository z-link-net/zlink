# ZLink 项目发现与发现

## 项目概述
- **名称**: ZLink
- **版本**: 0.1.0
- **语言**: Zig (>= 0.16.0)
- **定位**: 轻量化 L2-L4 协议栈核心库
- **依赖**: 无外部依赖

## 核心设计原则
1. **后端无关**: 不依赖 AF_XDP/TUN/TAP/DPDK 等具体 I/O 后端
2. **外部驱动**: 无内置事件循环，由调用方控制时间推进
3. **零拷贝**: 引用计数缓冲区，避免数据包拷贝
4. **O(1) 查找**: 三层哈希索引的会话表

## 架构分层

### L2 数据链路层
- [ethernet.zig](file:///root/work1/z-link-net/zlink/src/l2/ethernet.zig) - 以太网帧解析与构建
- [arp.zig](file:///root/work1/z-link-net/zlink/src/l2/arp.zig) - ARP 协议处理

### L3 网络层
- [ipv4.zig](file:///root/work1/z-link-net/zlink/src/l3/ipv4.zig) - IPv4 协议处理
- [ipv6.zig](file:///root/work1/z-link-net/zlink/src/l3/ipv6.zig) - IPv6 协议处理
- [icmpv4.zig](file:///root/work1/z-link-net/zlink/src/l3/icmpv4.zig) - ICMPv4 协议
- [icmpv6.zig](file:///root/work1/z-link-net/zlink/src/l3/icmpv6.zig) - ICMPv6/NDP 协议
- [iface.zig](file:///root/work1/z-link-net/zlink/src/l3/iface.zig) - 网络接口配置
- [route.zig](file:///root/work1/z-link-net/zlink/src/l3/route.zig) - 路由表
- [ipv4_reassembly.zig](file:///root/work1/z-link-net/zlink/src/l3/ipv4_reassembly.zig) - IPv4 分片重组
- [ipv6_reassembly.zig](file:///root/work1/z-link-net/zlink/src/l3/ipv6_reassembly.zig) - IPv6 分片重组

### L4 传输层
- **TCP**:
  - [tcp.zig](file:///root/work1/z-link-net/zlink/src/l4/tcp/tcp.zig) - TCP 协议解析与构建
  - [tcp_state.zig](file:///root/work1/z-link-net/zlink/src/l4/tcp/tcp_state.zig) - TCP 状态机
  - [tcp_rtx.zig](file:///root/work1/z-link-net/zlink/src/l4/tcp/tcp_rtx.zig) - TCP 重传机制
  - [tcp_ooo.zig](file:///root/work1/z-link-net/zlink/src/l4/tcp/tcp_ooo.zig) - TCP 乱序处理
  - [tcp_syn_cookie.zig](file:///root/work1/z-link-net/zlink/src/l4/tcp/tcp_syn_cookie.zig) - SYN Cookie 防护
  - [cc_newreno.zig](file:///root/work1/z-link-net/zlink/src/l4/tcp/cc_newreno.zig) - NewReno 拥塞控制
  - [state.zig](file:///root/work1/z-link-net/zlink/src/l4/tcp/state.zig) - TCP 状态定义
- **UDP**:
  - [udp.zig](file:///root/work1/z-link-net/zlink/src/l4/udp/udp.zig) - UDP 协议处理

### 核心引擎层 (core)
- [engine.zig](file:///root/work1/z-link-net/zlink/src/core/engine.zig) - 核心引擎 (2152 行)
- [engine_rx.zig](file:///root/work1/z-link-net/zlink/src/core/engine_rx.zig) - 接收路径
- [engine_tx.zig](file:///root/work1/z-link-net/zlink/src/core/engine_tx.zig) - 发送路径 (未找到，可能在 engine_tx_compat.zig)
- [engine_tx_compat.zig](file:///root/work1/z-link-net/zlink/src/core/engine_tx_compat.zig) - 发送兼容层
- [engine_time.zig](file:///root/work1/z-link-net/zlink/src/core/engine_time.zig) - 时间管理
- [engine_tcp.zig](file:///root/work1/z-link-net/zlink/src/core/engine_tcp.zig) - TCP 引擎处理
- [engine_icmp.zig](file:///root/work1/z-link-net/zlink/src/core/engine_icmp.zig) - ICMP 引擎处理
- [engine_send.zig](file:///root/work1/z-link-net/zlink/src/core/engine_send.zig) - 发送逻辑
- [engine_session_api.zig](file:///root/work1/z-link-net/zlink/src/core/engine_session_api.zig) - 会话 API
- [engine_event.zig](file:///root/work1/z-link-net/zlink/src/core/engine_event.zig) - 事件处理
- [engine_event_q.zig](file:///root/work1/z-link-net/zlink/src/core/engine_event_q.zig) - 事件队列
- [engine_stats.zig](file:///root/work1/z-link-net/zlink/src/core/engine_stats.zig) - 统计信息
- [engine_helpers.zig](file:///root/work1/z-link-net/zlink/src/core/engine_helpers.zig) - 辅助函数
- [engine_test.zig](file:///root/work1/z-link-net/zlink/src/core/engine_test.zig) - 引擎测试
- [config.zig](file:///root/work1/z-link-net/zlink/src/core/config.zig) - 配置系统
- [types.zig](file:///root/work1/z-link-net/zlink/src/core/types.zig) - 基础类型
- [event.zig](file:///root/work1/z-link-net/zlink/src/core/event.zig) - 事件定义
- [handles.zig](file:///root/work1/z-link-net/zlink/src/core/handles.zig) - 句柄定义
- [deadline.zig](file:///root/work1/z-link-net/zlink/src/core/deadline.zig) - 截止时间
- [timer.zig](file:///root/work1/z-link-net/zlink/src/core/timer.zig) - 定时器
- [traits.zig](file:///root/work1/z-link-net/zlink/src/core/traits.zig) - 平台抽象
- [validation.zig](file:///root/work1/z-link-net/zlink/src/core/validation.zig) - 输入验证
- [batch.zig](file:///root/work1/z-link-net/zlink/src/core/batch.zig) - 批处理
- [flow_ctrl.zig](file:///root/work1/z-link-net/zlink/src/core/flow_ctrl.zig) - 流控
- [multicore.zig](file:///root/work1/z-link-net/zlink/src/core/multicore.zig) - 多核支持
- [perf.zig](file:///root/work1/z-link-net/zlink/src/core/perf.zig) - 性能探测
- [resource.zig](file:///root/work1/z-link-net/zlink/src/core/resource.zig) - 资源管理
- [dos_protection.zig](file:///root/work1/z-link-net/zlink/src/core/dos_protection.zig) - DoS 防护

### 内存管理层 (mem)
- [buffer.zig](file:///root/work1/z-link-net/zlink/src/mem/buffer.zig) - 数据包缓冲区 (Hot/Cold 分离设计)
- [pool.zig](file:///root/work1/z-link-net/zlink/src/mem/pool.zig) - Slab 内存池 (2048/512/256 三级)
- [spsc_ring.zig](file:///root/work1/z-link-net/zlink/src/mem/spsc_ring.zig) - SPSC 无锁环形队列

### 会话管理层 (session)
- [table.zig](file:///root/work1/z-link-net/zlink/src/session/table.zig) - 统一会话表
- [tcp_table.zig](file:///root/work1/z-link-net/zlink/src/session/tcp_table.zig) - TCP 会话表
- [udp_table.zig](file:///root/work1/z-link-net/zlink/src/session/udp_table.zig) - UDP 会话表
- [types.zig](file:///root/work1/z-link-net/zlink/src/session/types.zig) - 会话类型
- [common.zig](file:///root/work1/z-link-net/zlink/src/session/common.zig) - 公共定义
- [deliver.zig](file:///root/work1/z-link-net/zlink/src/session/deliver.zig) - 数据投递

### 定时器层 (timer)
- [timer.zig](file:///root/work1/z-link-net/zlink/src/timer/timer.zig) - 定时器实现
- [wheel.zig](file:///root/work1/z-link-net/zlink/src/timer/wheel.zig) - 时间轮

## 关键数据结构

### Engine 核心结构
- 位置: [engine.zig](file:///root/work1/z-link-net/zlink/src/core/engine.zig)
- 主要字段:
  - `allocator`: 内存分配器
  - `cfg`: 配置
  - `platform`: 平台抽象层
  - `sessions`: 会话表
  - `routes`: 路由表
  - `arp_cache`: ARP 缓存
  - `ndp_cache`: NDP 缓存
  - `timer`: 定时器
  - `cc`: 拥塞控制
  - `rx`: 接收运行时
  - `tx`: 发送运行时
  - `event`: 事件运行时
  - `memory`: 内存运行时

### PacketBuf (数据包缓冲区)
- 位置: [buffer.zig](file:///root/work1/z-link-net/zlink/src/mem/buffer.zig)
- 设计特点: Hot/Cold 数据分离
  - **Hot 数据** (64 字节 Cache Line 对齐):
    - `buf_addr`: 数据指针
    - `ol_flags`: 硬件卸载标志
    - `data_off`: 有效数据偏移
    - `data_len`: 有效数据长度
    - `buf_len`: 缓冲区总大小
    - `refcnt`: 引用计数
    - `owner_core`: 核心 ID
    - `l2_len`, `l3_len`, `l4_len`: 各层头部长度
  - **Cold 数据**:
    - `next`: 链表指针
    - `seq`: TCP 序列号
    - `tx_time_ns`: 发送时间戳
    - `free_cb`, `free_ctx`: 释放回调

### Memory Pool (内存池)
- 位置: [pool.zig](file:///root/work1/z-link-net/zlink/src/mem/pool.zig)
- 三级 Slab 设计:
  - `slab_2048`: 131072 个 2048 字节缓冲区 (数据包)
  - `slab_512`: 131072 个 512 字节缓冲区 (小包)
  - `slab_256`: 131072 个 256 字节缓冲区 (控制报文)
- 使用 mmap 分配，4K 对齐
- O(1) 分配和释放
- 支持批量分配/释放

### SPSC Ring (无锁队列)
- 位置: [spsc_ring.zig](file:///root/work1/z-link-net/zlink/src/mem/spsc_ring.zig)
- 单生产者单消费者设计
- 基于原子操作的 head/tail 指针
- 容量必须为 2 的幂
- 支持线程安全和非线程安全模式
- head/tail 64 字节对齐，避免伪共享

### Session Table (会话表)
- 位置: [table.zig](file:///root/work1/z-link-net/zlink/src/session/table.zig)
- 统一的 TCP/UDP 会话管理
- 支持 IPv4/IPv6 双栈
- 查找优先级: 精确四元组 → 等待连接 → 通配符/监听器
- 包含:
  - TCP 会话表 (热/冷数据分离)
  - UDP 会话表 (热/冷数据分离)
  - 监听器哈希表
  - Socket ID 索引
  - PCB 索引
  - IPv6 精确/监听器/通配符哈希表

### Flow Cache (流缓存)
- 位置: [engine.zig](file:///root/work1/z-link-net/zlink/src/core/engine.zig)
- 8-way 组相联缓存
- TCP 和 UDP 独立的流缓存
- O(1) 查找和失效
- 使用连接槽位到缓存索引的反向映射

## 配置系统
- 位置: [config.zig](file:///root/work1/z-link-net/zlink/src/core/config.zig)
- 主要配置项:
  - `MemoryConfig`: 缓冲区大小、数量、预分配
  - `TableConfig`: 最大连接数、事件队列、TX ring 容量
  - `TimerConfig`: TCP MSL、RTO、ARP/NDP 超时
  - `TcpConfig`: 拥塞窗口、SACK、Nagle、重传次数、OOO 模式
  - `ReassemblyConfig`: IPv4/IPv6 分片重组
  - `OffloadConfig`: 硬件卸载 (RX/TX 校验和、TSO)
  - `single_threaded`: 单线程模式 (默认 true)
  - `zero_copy`: 零拷贝模式

## 接口稳定性
- **FROZEN** (已冻结): `Engine`, `PacketView`, `ConnHandle`, `ListenerHandle`, `Event`, `Deadline`
- **STABLE** (稳定): `Config`, `Stats`, 接收/推进路径
- **UNSTABLE** (不稳定): `TxFrameMeta`, 内部字段
- **INTERNAL** (内部): `engine_rx.zig`, `engine_tx.zig`, `engine_time.zig`

## 性能特征
- 零拷贝设计，引用计数缓冲区
- Hot/Cold 数据分离，Cache Line 对齐
- SPSC 无锁队列
- 8-way 组相联流缓存
- 三级 Slab 内存池
- O(1) 会话查找
- 批量分配/释放

## 测试与基准
- 内置单元测试 (每个模块都有 test 块)
- 基准测试目录: [benchmark/](file:///root/work1/z-link-net/zlink/benchmark)
  - TCP 基准测试
  - UDP 基准测试 (v4/v6)
  - 性能构建脚本
- 性能报告目录: [artifacts/](file:///root/work1/z-link-net/zlink/artifacts)
  - 多个性能优化报告
  - 热点分析
  - 缓存行对齐优化
  - SPSC ring 优化
  - 多级哈希优化

## 文档
- [docs/](file:///root/work1/z-link-net/zlink/docs) 目录包含:
  - 架构文档 (中英文)
  - API 文档 (中英文)
  - 测试文档 (中英文)
  - 序列图 (中英文)
  - 状态机 (中英文)
  - 限制说明 (中英文)
  - 发布流程 (中英文)
  - TCP 状态机流程图
  - API 对齐文档

## 已知问题 (来自 project_memory)
1. 单 worker 设计在 ~2,500 QPS 时达到 CPU 饱和
2. 全局原子变量在数据路径导致缓存行竞争
3. XDP 程序在 XSK 就绪前丢弃所有数据包
4. 4 Worker 初始化时间接近 55 秒超时阈值
