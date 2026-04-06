# zlink

轻量级协议栈核心库，用 Zig 编写。

## 概述

`zlink` 是一个事件驱动的协议处理引擎，支持 L2-L4 层协议。设计为用户空间网络架构的基础组件，职责限于协议处理、状态机、定时器和重传。

**不是**：完整的用户空间网络栈运行时、后端框架、语言绑定层。

## 特性

- **后端无关** - 不依赖 AF_XDP/TUN/TAP/DPDK
- **外部驱动** - 无内置事件循环，由调用方控制
- **O(1) 查找** - Session 表三层哈希索引
- **零拷贝** - 引用计数缓冲区
- **可测试** - 无需真实网卡即可测试

## 协议支持

| 层级 | 协议 |
|------|------|
| L2 | Ethernet, ARP |
| L3 | IPv4, IPv6, ICMPv6 |
| L4 | TCP, UDP |

## 快速开始

```bash
# 构建
zig build

# 测试
zig build test-all

# 运行示例
zig build run-example
```

## 使用示例

```zig
const zlink = @import("zlink");

var engine = try zlink.Engine.init(allocator, zlink.defaultConfig());
defer engine.deinit();

// 监听 TCP 端口
const listener = try engine.listen(8080);

// 推进时间
engine.advance(std.time.nanoTimestamp());

// 轮询事件
while (engine.pollEvent()) |event| {
    switch (event.typ) {
        .accept_ready => {
            const conn = try engine.accept(listener);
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
| [01_guide.md](docs/01_guide.md) | 使用指南 |
| [02_architecture.md](docs/02_architecture.md) | 架构设计 |
| [03_api.md](docs/03_api.md) | API 参考 |
| [08_state-machines.md](docs/08_state-machines.md) | 状态机 |

## 项目结构

```
src/
├── lib.zig           # 公共 API 导出
├── core/
│   ├── engine.zig    # 协议引擎
│   ├── config.zig    # 配置
│   └── types.zig     # 核心类型
├── l2/
│   ├── ethernet.zig  # 以太网
│   └── arp.zig       # ARP
├── l3/
│   ├── ipv4.zig      # IPv4
│   ├── ipv6.zig      # IPv6
│   └── icmpv6.zig    # ICMPv6
├── l4/
│   ├── tcp/          # TCP 实现
│   └── udp/          # UDP 实现
├── session/          # 会话管理
├── mem/              # 内存池
└── timer/            # 定时器
```

## API 稳定性

| 分类 | 说明 |
|------|------|
| `[FROZEN]` | 冻结，禁止修改：Engine, Event, ConnHandle, ListenerHandle |
| `[STABLE]` | 稳定：Config, 协议模块 |
| `[INTERNAL]` | 内部使用，随时变更 |

## 限制

- 单线程
- TCP 无拥塞控制
- TCP 无数据重传

## 许可证

Apache License 2.0
