# ZLink 项目梳理计划

## 目标
全面梳理 ZLink 项目的架构、模块、核心流程和关键设计。

## 当前阶段
- **阶段 1**: 项目概览与定位 ✅
- **阶段 2**: 核心模块分析 ✅
- **阶段 3**: 协议栈层次分析 ✅
- **阶段 4**: 数据流与控制流分析 ✅
- **阶段 5**: 关键数据结构分析 ✅
- **阶段 6**: 测试与基准分析 ✅
- **阶段 7**: 总结与文档输出 ✅

## 阶段详情

### 阶段 1: 项目概览与定位 ✅
- **状态**: complete
- **发现**:
  - ZLink 是一个用 Zig 编写的轻量化 L2-L4 协议栈核心库
  - 定位为事件驱动的协议处理引擎，后端无关（不依赖 AF_XDP/TUN/TAP/DPDK）
  - 采用外部驱动设计，无内置事件循环
  - 零拷贝设计，引用计数缓冲区
  - O(1) 查找的三层哈希索引会话表
  - 版本: 0.1.0, Zig >= 0.16.0
  - 无外部依赖

### 阶段 2: 核心模块分析 ✅
- **状态**: complete
- **发现**:
  - Engine 核心结构 (2152 行): [engine.zig](file:///root/work1/z-link-net/zlink/src/core/engine.zig)
  - Config 配置系统: [config.zig](file:///root/work1/z-link-net/zlink/src/core/config.zig)
  - Types 类型系统: [types.zig](file:///root/work1/z-link-net/zlink/src/core/types.zig)
  - 内存管理系统: [buffer.zig](file:///root/work1/z-link-net/zlink/src/mem/buffer.zig), [pool.zig](file:///root/work1/z-link-net/zlink/src/mem/pool.zig)
  - 会话管理系统: [table.zig](file:///root/work1/z-link-net/zlink/src/session/table.zig)
  - 事件系统: [event.zig](file:///root/work1/z-link-net/zlink/src/core/event.zig), [types.zig](file:///root/work1/z-link-net/zlink/src/session/types.zig)

### 阶段 3: 协议栈层次分析 ✅
- **状态**: complete
- **L2 层**:
  - 以太网帧解析与构建: [ethernet.zig](file:///root/work1/z-link-net/zlink/src/l2/ethernet.zig)
  - ARP 协议: [arp.zig](file:///root/work1/z-link-net/zlink/src/l2/arp.zig)
- **L3 层**:
  - IPv4: [ipv4.zig](file:///root/work1/z-link-net/zlink/src/l3/ipv4.zig)
  - IPv6: [ipv6.zig](file:///root/work1/z-link-net/zlink/src/l3/ipv6.zig)
  - ICMPv4/ICMPv6: [icmpv4.zig](file:///root/work1/z-link-net/zlink/src/l3/icmpv4.zig), [icmpv6.zig](file:///root/work1/z-link-net/zlink/src/l3/icmpv6.zig)
  - 路由: [route.zig](file:///root/work1/z-link-net/zlink/src/l3/route.zig)
  - 分片重组: [ipv4_reassembly.zig](file:///root/work1/z-link-net/zlink/src/l3/ipv4_reassembly.zig), [ipv6_reassembly.zig](file:///root/work1/z-link-net/zlink/src/l3/ipv6_reassembly.zig)
- **L4 层**:
  - TCP: [tcp.zig](file:///root/work1/z-link-net/zlink/src/l4/tcp/tcp.zig)
    - 状态机: [tcp_state.zig](file:///root/work1/z-link-net/zlink/src/l4/tcp/tcp_state.zig)
    - 重传: [tcp_rtx.zig](file:///root/work1/z-link-net/zlink/src/l4/tcp/tcp_rtx.zig)
    - 乱序处理: [tcp_ooo.zig](file:///root/work1/z-link-net/zlink/src/l4/tcp/tcp_ooo.zig)
    - SYN Cookie: [tcp_syn_cookie.zig](file:///root/work1/z-link-net/zlink/src/l4/tcp/tcp_syn_cookie.zig)
    - 拥塞控制: [cc_newreno.zig](file:///root/work1/z-link-net/zlink/src/l4/tcp/cc_newreno.zig)
  - UDP: [udp.zig](file:///root/work1/z-link-net/zlink/src/l4/udp/udp.zig)

### 阶段 4: 数据流与控制流分析 ✅
- **状态**: complete
- **RX 接收路径**:
  - 入口: `Engine.ingestBatch(frames, now)`
  - 解析: L2 → L3 → L4 逐层解析
  - 会话查找: Flow Cache → Session Table
  - 事件分发: 推送到连接 RX 队列
  - 实现: [engine_rx.zig](file:///root/work1/z-link-net/zlink/src/core/engine_rx.zig)
- **TX 发送路径**:
  - 入口: 逻辑帧元数据 `TxFrameMeta`
  - 序列化: L4 → L3 → L2 逐层构建
  - 输出: 推送到 TX ring
  - 实现: [engine_tx_compat.zig](file:///root/work1/z-link-net/zlink/src/core/engine_tx_compat.zig)
- **时间推进机制**:
  - 入口: `Engine.advance(now)`
  - 定时器轮询、deadline 推进
  - 实现: [engine_time.zig](file:///root/work1/z-link-net/zlink/src/core/engine_time.zig)
- **事件分发机制**:
  - `Engine.pollEvent()` 获取事件
  - 事件类型: accept_ready, connected, recv_ready, send_ready, closed, reset, err
  - 实现: [engine_event.zig](file:///root/work1/z-link-net/zlink/src/core/engine_event.zig)

### 阶段 5: 关键数据结构分析 ✅
- **状态**: complete
- **Flow Cache**: 8-way 组相联缓存，TCP/UDP 独立，O(1) 查找和失效
- **Session Table**: 统一 TCP/UDP 会话管理，IPv4/IPv6 双栈，三层哈希索引
- **Buffer Pool**: 三级 Slab (2048/512/256)，mmap 分配，4K 对齐，O(1) 分配/释放
- **SPSC Ring**: 单生产者单消费者无锁队列，原子操作，64 字节对齐避免伪共享
- **PacketBuf**: Hot/Cold 数据分离，Hot 数据严格 64 字节 Cache Line 对齐

### 阶段 6: 测试与基准分析 ✅
- **状态**: complete
- 内置单元测试 (每个模块都有 test 块)
- 基准测试: [benchmark/](file:///root/work1/z-link-net/zlink/benchmark)
  - TCP 基准: [benchmark_tcp.zig](file:///root/work1/z-link-net/zlink/benchmark/benchmark_tcp.zig)
  - UDP 基准: [benchmark_udp.zig](file:///root/work1/z-link-net/zlink/benchmark/benchmark_udp.zig)
  - 性能构建: [build_perf.zig](file:///root/work1/z-link-net/zlink/benchmark/build_perf.zig)
- 性能报告: [artifacts/](file:///root/work1/z-link-net/zlink/artifacts)
  - 多级哈希优化、缓存行对齐、SPSC ring 优化等

### 阶段 7: 总结与文档输出 ✅
- **状态**: complete
- 输出文件:
  - [findings.md](file:///root/work1/z-link-net/zlink/findings.md) - 详细发现文档
  - [task_plan.md](file:///root/work1/z-link-net/zlink/task_plan.md) - 梳理计划跟踪

## 遇到的错误
| 错误 | 尝试次数 | 解决方案 |
|------|---------|---------|
| 无 | 0 | - |
