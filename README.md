# zlink

> 完整文档导航见 [docs/index.md](docs/index.md)（含 [Repo Wiki](docs/wiki/Home.md)） · 架构图：[docs/archify/zlink-architecture.html](docs/archify/zlink-architecture.html)


> 校对范围：`README`、`src/lib.zig`、`src/core/engine.zig`、`src/core/config.zig`、`docs/wiki/`  
> 最近校对时间：2026-12-31（CURRENT）

轻量级协议栈核心库，用 Zig 编写。
## 概述

`zlink` 是一个事件驱动的协议处理引擎，支持 L2-L4 层协议。设计为用户空间网络架构的基础组件，职责限于协议处理、状态机、定时器和重传。

**不是**：完整的用户空间网络栈运行时、后端框架、语言绑定层。

规模（2026-12-31 源码核查）：`src/` 94 个 `.zig` 文件、35,239 行；顶层 330 个测试声明（323 命名 + 7 匿名）；`docs/wiki/` 23 页。

## 特性

- **后端无关** - 不依赖 AF_XDP/TUN/TAP/DPDK
- **外部驱动** - 无内置事件循环，由调用方控制
- **O(1) 查找** - Session 表三层哈希索引（x86_64 SSE4.2 下 CRC32C 哈希；PCB 索引向后移位删除）
- **零拷贝** - 引用计数缓冲区
- **可测试** - 无需真实网卡即可测试

## 协议支持

| 层级 | 协议 |
|------|------|
| L2 | Ethernet, ARP |
| L3 | IPv4, IPv6, ICMPv4, ICMPv6（Echo/NDP/端口不可达） |
| L4 | TCP, UDP |

## 2026-12 变更

- TCP 控制逻辑拆分到 [src/core/tcp/](src/core/tcp/) 独立模块（`tcp_events`、`tcp_init`、`engine_send`、`tcp_control` 会话管理）
- IPv6 支持增强；SYN Cookie 处理改进
- `connect` 时利用 ARP 缓存预热目的 MAC；修复 SYN_SENT 超时处理；强化 ARP 帧校验
- UDP 路由选择重构；注释统一为中文
- **TCP 延时 ACK 上限定时器 + `tcp.defer_pure_ack`**（2026-12-29，`5206c92`）：遵循 RFC 1122 §4.2.3.2，`delayed_ack_timeout_ms` 默认 40ms（校验 1..500）；`defer_pure_ack=true`（默认 false）抑制跨进程部署下每请求独立纯 ACK；搭载 ACK 清定时器、关闭会话取消定时器
- **TCP 会话诊断**（`1830730`）：环境变量 `ZLSTACK_TCP_SESSION_TRACE=1` 打开，在异常关闭时输出 RX/TX/ACK 轨迹；新增 `tcp_flow_cache_cross_shard_drops`、`tcp_rx_unknown_data_drops` 统计
- **会话表/Scoreboard 性能**（2027-01-01，`0c7e4a6`）：x86_64 且支持 SSE4.2 时哈希改用 `crc32q` CRC32C（否则回退乘法混合）；PCB 索引删除改为 backward-shift（不产生墓碑）；TCP Scoreboard 丢失段检测由 O(N²) 降为 O(N)
- **控制包构造统一**（`bf5169c`）：`buildTcpControlPacket` 复用 `buildTcpControlPacketWithOptions`

## 快速开始与验证

```bash
# 本地 fail-closed 门禁（单元/集成/Fuzz/性能全链路）
./script/ci_gate.sh

# 自动化测试
zig build test               # 单元测试（330 个顶层测试声明：323 命名 + 7 匿名）
zig build test-integration   # 协议端到端集成测试 (23 项用例)
zig build test-fuzz-smoke    # Fuzz 模糊测试冒烟
zig build test-perf          # 14 项性能与压力测试
zig build test-all           # 组合全量测试套件

# 测试过滤（支持通配或前缀）
zig build test -Dtest-filter="tcp"
```

## 使用示例

```zig
const std = @import("std");
const zlink = @import("zlink");

var engine = try zlink.Engine.initWithCc(
    allocator,
    zlink.defaultConfig(),
    zlink.noopCongestionControl(),
);
defer engine.deinit();

// 监听 TCP 端口
const listener = try engine.listen(8080);

// 推进时间
try engine.advance(@intCast(std.time.nanoTimestamp()));

// 轮询事件
while (engine.pollEvent()) |event| {
    switch (event.typ) {
        .accept_ready => {
            const conn = try engine.accept(listener);
            _ = conn;
            // 处理连接...
        },
        .recv_ready => {
            // 读取数据...
        },
        else => {},
    }
}

// 获取待发送帧
if (engine.peekTx()) |_| {
    var buf: [1518]u8 = undefined;
    const len = try engine.writeNextTx(&buf);
    // 兼容性序列化接口：更适合测试或简单集成场景
    // 发送 buf[0..len]...
}
```

## 性能基准

| 操作 | 延迟 | 吞吐量 |
|------|------|--------|
| Ethernet 解析 | 77 ns | 13M ops/s |
| IPv4 解析 | 246 ns | 4M ops/s |
| TCP 往返 | 451 ns | 2.2M ops/s |
| Session 查找 (端口) | 1030 ns | - |
| Session 查找 (Socket) | 16 ns | 62M ops/s |

*Debug build，仅供参考*

## 文档

| 文档 | 说明 |
|------|------|
| [docs/index.md](docs/index.md) | **文档统一导航**（Repo Wiki 23 页 + 修复台账） |
| [docs/wiki/Home.md](docs/wiki/Home.md) | Repo Wiki 首页（基于源码核查的实现事实、代码地图与故障排查） |
| [01-overview.md](docs/wiki/01-overview.md) | 项目总览与使用入口 |
| [02-architecture.md](docs/wiki/02-architecture.md) | 架构设计 |
| [03-engine-api.md](docs/wiki/03-engine-api.md) | Engine API 参考 |
| [11-integration.md](docs/wiki/11-integration.md) | 外部接入指南 |
| [06-tcp-stack.md](docs/wiki/06-tcp-stack.md) | TCP 状态机与握手/重传细节 |

## 项目结构

```
src/
├── lib.zig           # 公共 API 导出
├── core/
│   ├── engine.zig    # 协议引擎门面（Engine）
│   ├── rx/           # 接收路径（engine_rx / engine_rx_batch / engine_rx_frame / engine_rx_parser）
│   ├── tx/           # 发送路径（engine_tx / engine_tx_compat）
│   ├── config.zig    # 配置
│   └── types.zig     # 核心类型
├── l2/
│   ├── ethernet.zig  # 以太网
│   └── arp.zig       # ARP
├── l3/
│   ├── ipv4.zig      # IPv4
│   ├── ipv6.zig      # IPv6
│   ├── icmpv4.zig    # ICMPv4
│   └── icmpv6.zig    # ICMPv6
├── l4/
│   ├── checksum.zig   # L4 校验和
│   ├── tcp/           # TCP 实现（状态机/乱序重组/SACK/BBR 等）
│   └── udp/           # UDP 实现
├── cc/                # 拥塞控制算法（BBR/BBRv2/pacer/estimator）
├── session/          # 会话管理
├── mem/              # 内存池
└── timer/            # 定时器
```

## 当前限制

- IPv4 / IPv6 分片重组均已接入主路径（IPv6 含扩展头链遍历）；ICMP 差错生成已接入（UDP 端口不可达回 Port Unreachable，v4/v6 双栈）；Time Exceeded 因不实现转发而无触发点。
- `writeNextTx()` 是兼容性序列化接口，适合测试和简单集成；复杂发送路径应优先直接消费引擎待发送缓冲。
- TCP ACK 发送策略仍在持续收敛，Delayed ACK 与拥塞控制联动尚未完全定型。
- IPv6 会话查找当前仍以本地端口回退路径为主，双栈索引语义尚未完全收敛。
- 性能基线应优先使用 direct benchmark（`bench-tcp-direct` / `bench-udp-direct`）；`zig test` benchmark 更适合作为兼容回归参考。

## 容量语义说明

当前 `Config.tables` 中与容量最相关的几项，语义如下：

- `max_rx_frames_per_conn`
  - 真实驱动每连接 software RX queue 容量。
- `default_ring_capacity`
  - 真实驱动每连接 RX ring 容量。
  - 与 `max_rx_frames_per_conn` 是两个独立概念，不应混用。
- `max_pending_tx`
  - 真实驱动 TX ring 容量，并决定发送路径背压上限。
- `max_events`
  - 真实驱动事件队列可入队上限，但当前实际容量为 `min(max_events, MAX_PENDING_EVENTS)`。

`calculateMemorySize()` 现已按上述语义估算 RX queue / RX ring / TX ring / event queue 的内存开销；调整这些配置项时，应同步重新评估内存预算。

## 扩展准入条件

在继续扩 IPv6 双栈、ICMPv6、ACK 策略或更复杂 TX 抽象前，当前仓库约束为：

1. `Engine` 继续保持主边界聚合器角色，新增运行时状态优先收进内部子系统，不再回到顶层平铺字段。
2. TCP 状态迁移继续统一走 `src/l4/tcp/tcp_state.zig` 的 `transition(...)`。
3. direct benchmark 输出必须能解释热路径结果，至少覆盖 queue/ring/event/pool/reassembly 等真实统计。
4. `README.md`、`docs/wiki/12-limitations-roadmap.md` 对当前实现边界保持一致。

## API 稳定性

| 分类 | 说明 |
|------|------|
| `[FROZEN]` | 冻结，禁止修改：Engine, Event, ConnHandle, ListenerHandle |
| `[STABLE]` | 稳定：Config, 协议模块 |
| `[INTERNAL]` | 内部使用，随时变更 |

## 限制

- 单线程
- 拥塞控制为可插拔接入点，当前实现仍以基础能力为主
- TCP 已具备基础重传能力，但复杂 ACK/拥塞策略仍在继续收敛

## 许可证

Apache License 2.0
