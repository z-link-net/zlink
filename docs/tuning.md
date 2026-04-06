# zlink 参数分层与调优规范

> **License**: Apache License 2.0

## 目标

本文档定义 zlink 参数的分层边界，避免上层把“全局资源参数”和“连接行为参数”混用。

## 分层原则

- 全局参数（Engine 级）通过 `Config` 在 `Engine.init(...)` 前设置。
- 连接参数（Conn 级）通过 `setSockOpt/getSockOpt` 在运行期按连接调整。
- 协议内部状态只读，不对上层开放写入。

## 一、建议导出为全局调参（Engine 级）

来源: [config.zig](src/core/config.zig)

- `MemoryConfig.*`
  - `buffer_size`
  - `max_buffers`
  - `prealloc_buffers`
- `TableConfig.*`
  - `max_tcp_conn`
  - `max_udp_sessions`
  - `max_listeners`
  - `max_pending_tx`
  - `max_ooo_bytes`
  - `max_rx_frames_per_conn`
  - `max_arp_entries`
  - `max_ndp_entries`
  - `max_events`
- `TimerConfig.*`
  - `tcp_msl_ms`
  - `tcp_tw_reuse`
  - `tcp_init_rto_ms`
  - `arp_cache_timeout_ms`
  - `ndp_cache_timeout_ms`
- `TcpConfig.*`
  - `init_cwnd_segments`
  - `rcv_wscale`
  - `enable_sack`
  - `enable_nagle`
  - `max_retrans`

## 二、建议导出为连接级调参（Conn 级）

来源: [types.zig](file:///root/zlink/src/session/types.zig#L269-L294) `SockOpt`

- 缓冲与超时
  - `recv_buf_size`
  - `send_buf_size`
  - `recv_timeout`
  - `send_timeout`
- TCP 行为
  - `tcp_nodelay`
  - `keepalive`
  - `keepalive_idle_ms`
  - `keepalive_intvl_ms`
  - `keepalive_probes`
- 地址复用
  - `reuse_addr`
  - `reuse_port`

## 三、不建议导出为可写调参（只读观测）

来源: [types.zig](file:///root/zlink/src/session/types.zig)

- 状态机类
  - `TcpState`
  - `SessionState`
- 会话内部过程状态
  - `SessionEntry.next_seq`
  - `SessionEntry.next_ack`
  - `SessionEntry.recv_window`
  - `SessionEntry.send_window`
- 哈希与安全实现细节
  - `hashKey(...)` 种子与算法内部细节

## 推荐接口形态

- 启动期
  - `var cfg = zlink.defaultConfig();`
  - `cfg.tables.max_tcp_conn = ...;`
  - `var engine = try zlink.Engine.init(allocator, cfg);`
- 运行期
  - `try engine.setSockOpt(conn, opt);`
  - `const opt_now = try engine.getSockOpt(conn);`

## 默认策略建议

- 云服务场景
  - 全局偏保守，连接级按业务调优。
- 网关/边缘场景
  - 提高 `max_ooo_bytes` 与 `max_rx_frames_per_conn`，同时收紧 Keepalive 超时。
- 高并发短连接场景
  - 保持 `tcp_tw_reuse = true`，并结合业务层重试策略。
