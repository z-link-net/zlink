# zlink 运行边界与资源限制说明

> **License**: Apache License 2.0

## 目标

明确 zlink 当前版本的资源上限、并发模型和高负载退化行为，帮助上层在生产环境做容量评估和参数规划。

## 并发模型边界

- Engine 当前按单实例事件循环模型设计，不保证多线程并发调用同一个 `Engine` 的线程安全。
- 推荐模式是每线程/每核一个 Engine 实例，上层做流量分片与调度。
- 内部组件（会话表、内存池、事件队列）默认不提供全局互斥保护。

## 内存池边界

来源: [pool.zig](file:///root/zlink/src/mem/pool.zig)

- 内存池采用固定 slab 配置，不会自动扩容。
- 分配接口 `alloc(owner, requested_size)` 会按请求大小映射到 256/512/2048 字节 slab。
- 当池耗尽时会返回 `NoMem`，调用方需主动降级（丢包、限流、背压）。
- 建议预估峰值并通过 `Config.memory` 提前放大容量。

## 队列与表容量边界

来源: [config.zig](file:///root/zlink/src/core/config.zig)

- 连接/会话上限
  - `tables.max_tcp_conn`
  - `tables.max_udp_sessions`
  - `tables.max_listeners`
- 队列上限
  - `tables.max_pending_tx`
  - `tables.max_events`
  - `tables.max_rx_frames_per_conn`
- 缓冲上限
  - `tables.max_ooo_bytes`（单连接乱序缓存）

## 高负载下建议的退化策略

- 优先保证控制面包（如握手、重传相关 ACK）可继续处理。
- 当 `NoMem` 或队列满时，优先丢弃低优先级数据包，避免雪崩。
- 配合 `SockOpt.keepalive_*` 缩短僵尸连接存活时间，尽快回收资源。
- 高并发短连接场景保持 `timers.tcp_tw_reuse = true`。

## 上层集成建议

- 启动前完成容量建模，设置 `Config` 的全局上限。
- 运行期通过 `setSockOpt` 进行连接级动态调参。
- 上层监控至少采集以下指标：
  - `NoMem` 错误计数
  - `tx_dropped_queue_full`
  - `rx_dropped_*` 系列
  - 活跃连接数与队列深度

## 容量估算模板

### 输入参数（按业务预估）

- `QPS`：每秒请求数
- `ConnHoldSec`：平均连接存活时长（秒）
- `PktPerReq`：每请求平均数据包数（收发合计）
- `AvgPktBytes`：平均包长（字节）
- `BurstFactor`：突发系数（建议 1.5~3.0）

### 估算公式

- 活跃连接数估算
  - `ActiveConn = QPS * ConnHoldSec * BurstFactor`
- 每秒包速估算
  - `Pps = QPS * PktPerReq * BurstFactor`
- 每秒吞吐估算
  - `Bps = Pps * AvgPktBytes`
- 事件队列建议
  - `tables.max_events >= ActiveConn * 2`
- TCP 会话上限建议
  - `tables.max_tcp_conn >= ActiveConn * 1.2`
- 每连接 RX 队列建议
  - `tables.max_rx_frames_per_conn >= ceil(Pps / ActiveConn * 2)`

### 参数映射建议

- `tables.max_tcp_conn`
  - 取 `ActiveConn` 上浮 20%~50%
- `tables.max_pending_tx`
  - 取 `Pps * 0.01 ~ Pps * 0.05`（按可接受排队时延调节）
- `tables.max_events`
  - 取 `ActiveConn * 2 ~ 4`
- `memory.max_buffers`
  - 至少满足 `max_tcp_conn + max_udp_sessions + max_pending_tx + 安全冗余`

### 示例（HTTP 短连接）

- 输入
  - `QPS = 50,000`
  - `ConnHoldSec = 0.2`
  - `PktPerReq = 12`
  - `AvgPktBytes = 900`
  - `BurstFactor = 2.0`
- 估算
  - `ActiveConn = 20,000`
  - `Pps = 1,200,000`
  - `Bps = 1,080,000,000` bytes/s（约 8.64 Gbps）
- 建议配置起点
  - `tables.max_tcp_conn = 30,000`
  - `tables.max_events = 80,000`
  - `tables.max_pending_tx = 20,000`
  - `tables.max_rx_frames_per_conn = 128`

## 按目标带宽反推参数

### 输入参数

- `TargetGbps`：目标链路带宽（Gbps）
- `AvgPktBytes`：平均包长（字节）
- `PktPerReq`：每请求平均包数
- `ConnHoldSec`：平均连接存活时长
- `BurstFactor`：突发系数

### 反推步骤

- 将带宽换算成字节吞吐
  - `Bps = TargetGbps * 1_000_000_000 / 8`
- 反推每秒包速
  - `Pps = Bps / AvgPktBytes`
- 反推每秒请求数
  - `QPS = Pps / PktPerReq`
- 反推活跃连接规模
  - `ActiveConn = QPS * ConnHoldSec * BurstFactor`
- 映射配置
  - `tables.max_tcp_conn >= ActiveConn * 1.2`
  - `tables.max_events >= ActiveConn * 2`
  - `tables.max_pending_tx >= Pps * 0.01`

### 快速参考

- 目标 10 Gbps（`AvgPktBytes=900`, `PktPerReq=12`, `ConnHoldSec=0.2`, `BurstFactor=2.0`）
  - `Bps ≈ 1.25e9`
  - `Pps ≈ 1.39e6`
  - `QPS ≈ 115,740`
  - `ActiveConn ≈ 46,296`
  - 建议起点：`max_tcp_conn >= 56,000`, `max_events >= 92,000`
- 目标 25 Gbps（同上参数）
  - `Bps ≈ 3.125e9`
  - `Pps ≈ 3.47e6`
  - `QPS ≈ 289,351`
  - `ActiveConn ≈ 115,740`
  - 建议起点：`max_tcp_conn >= 140,000`, `max_events >= 232,000`

## 上线前压测清单（SOP）

### 一、压测目标

- 吞吐目标：达到目标带宽的 90% 以上（或业务约定值）。
- 延迟目标：P99 延迟不超过业务 SLA。
- 错误目标：`NoMem`、`tx_dropped_queue_full`、`rx_dropped_*` 保持在阈值内。

### 二、压测前准备

- 固化压测配置并记录版本（代码 commit、配置文件、压测脚本）。
- 使用本文“容量估算模板”与“带宽反推模板”先给出初始参数。
- 打开指标采集与日志（连接数、队列深度、丢包、错误码、事件队列长度）。

### 三、分阶段压测流程

- 阶段 A（基线）：30% 目标负载，运行 10~15 分钟。
- 阶段 B（线性爬升）：50% → 70% → 90% 目标负载，每档 10 分钟。
- 阶段 C（峰值稳态）：100% 目标负载运行 30 分钟。
- 阶段 D（突发）：在 100% 基础上叠加 1.5~2.0 倍突发 1~3 分钟。
- 阶段 E（恢复）：突发后回落到 60% 负载，观察 10 分钟恢复曲线。

### 四、阈值与报警线

- 红线（立即终止）
  - 持续 `NoMem` 增长且无法回落
  - `tx_dropped_queue_full` 快速累积并持续增长
  - P99 延迟超过 SLA 两倍
- 黄线（继续观察并调参）
  - 队列深度持续高于 80%
  - 活跃连接数接近 `max_tcp_conn` 的 85%
  - `rx_dropped_*` 出现周期性抖动

### 五、回退条件

- 任一红线触发超过 60 秒。
- 业务功能正确性失败（握手异常、事件错序、连接无法正常关闭）。
- 压测机侧资源瓶颈导致结果失真（需先修复压测环境再重测）。

### 六、调参闭环建议

- 先调容量：`max_tcp_conn` / `max_events` / `max_pending_tx` / `max_buffers`。
- 再调连接策略：`SockOpt.keepalive_*`、`tcp_nodelay`、超时参数。
- 每次只改一组参数并保留 A/B 结果，避免多变量干扰。
