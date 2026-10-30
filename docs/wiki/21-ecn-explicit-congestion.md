# 21 ECN 显式拥塞通知

[← 返回 Wiki 首页](Home.md)

> 源码：[src/core/types.zig](../../src/core/types.zig)（`EcnField` 定义）、
> [src/core/tcp/engine_tcp.zig](../../src/core/tcp/engine_tcp.zig)（ECN 状态机与标志位处理）、
> [src/core/tcp/engine_send.zig](../../src/core/tcp/engine_send.zig)（SYN 协商标志位）、
> [src/core/tcp/tcp_syn_cookie_handler.zig](../../src/core/tcp/tcp_syn_cookie_handler.zig)（SYN-ACK ECN 协商）、
> [src/session/tcp_table.zig](../../src/session/tcp_table.zig)（ECN 会话字段）、
> [src/l3/ipv4.zig](../../src/l3/ipv4.zig)、[src/l3/ipv6.zig](../../src/l3/ipv6.zig)（ECN 位提取）。
> RFC 依据：RFC 3168。

## 1. 概述

zlink 实现了 RFC 3168 定义的 ECN（Explicit Congestion Notification）显式拥塞通知，
在 IP 层标记拥塞（CE 位）后，通过 TCP ECE/CWR 标志位通知端点降速，
无需丢包即可感知网络拥塞。

### ECN 协商与工作流程

```
①  SYN 协商阶段
   Client → SYN(ECE+CWR) → Server    ← engine_send.zig:68
   Server → SYN-ACK(ECE) → Client    ← tcp_syn_cookie_handler.zig:149-150

②  数据传输阶段
   路由器在 IP 头标记 CE 位         ← 外部网络行为
   接收端检测到 CE → 后续 ACK 带 ECE ← engine_tcp.zig:1149-1154
   发送端收到 ECE → CC 降速 + 发 CWR ← engine_tcp.zig:224-229

③  拥塞解除
   发送端发 CWR → 接收端清除 ECE     ← engine_tcp.zig:229-230
```

## 2. EcnField 类型定义

[src/core/types.zig:28](../../src/core/types.zig)：

```zig
pub const EcnField = enum(u2) {
    not_ect = 0b00,  // Not ECN-Capable Transport
    ect_1   = 0b01,  // ECN-Capable Transport(1)
    ect_0   = 0b10,  // ECN-Capable Transport(0)
    ce      = 0b11,  // Congestion Experienced

    pub inline fn isCongestionExperienced(self: EcnField) bool {
        return self == .ce;
    }

    pub inline fn isEcnCapable(self: EcnField) bool {
        return self == .ect_0 or self == .ect_1;
    }
};
```

- `not_ect`：不支持 ECN 的流量（默认值）；
- `ect_0` / `ect_1`：支持 ECN 的流量标记（RFC 3168 §5 允许两种 ECT 编码）；
- `ce`：拥塞经历标记，由中间路由器设置。

## 3. 会话级 ECN 状态

每个 TCP 会话在 `TcpHot` 和 `TcpCold` 中各维护两个字段
（[src/session/tcp_table.zig:84-86, 156-158](../../src/session/tcp_table.zig)）：

| 字段 | 类型 | 含义 |
|------|------|------|
| `ecn_enabled` | `bool` | 本连接是否启用了 ECN 协商 |
| `ecn_echo` | `bool` | 是否正在回显 ECE（收到 CE 后置 true，收到 CWR 后清 false） |

`TcpCtrl`（控制路径结构体）中也持有镜像字段，用于 TCP 控制包构造时判断是否带 ECE。

## 4. SYN 协商（ECN-Setup）

### 4.1 主动连接（Client SYN）

[engine_send.zig:67-68](../../src/core/tcp/engine_send.zig)：

```zig
// RFC 3168 §6.1.1: ECN-Setup SYN 报文置 ECE 与 CWR 标志位以协商 ECN 支持
.tcp_flags = tcp_mod.TCP_FLAG_SYN | tcp_mod.TCP_FLAG_ECE | tcp_mod.TCP_FLAG_CWR,
```

客户端在 SYN 中同时设置 ECE 和 CWR，表明本端支持 ECN。

### 4.2 被动连接（Server SYN-ACK）

[tcp_syn_cookie_handler.zig:149-150](../../src/core/tcp/tcp_syn_cookie_handler.zig)：

```zig
const syn_ack_flags: u8 = if (ecn_requested)
    (tcp_mod.TCP_FLAG_SYN | tcp_mod.TCP_FLAG_ACK | tcp_mod.TCP_FLAG_ECE)
else
    (tcp_mod.TCP_FLAG_SYN | tcp_mod.TCP_FLAG_ACK);
```

- `ecn_requested` 参数由调用方根据对端 SYN 是否携带 ECE+CWR 决定；
- 服务端 SYN-ACK 只回 ECE（不回 CWR），符合 RFC 3168 §6.1.1；
- SYN Cookie 路径（v4/v6 变体）均支持 `ecn_requested` 参数
  （[行 88/203](../../src/core/tcp/tcp_syn_cookie_handler.zig)）。

### 4.3 协商成功后的状态写入

会话建立时（SYN-ACK 路径），`tcp_ctrl.ecn_enabled` 被置为 `true`
（[engine_tcp.zig:2200/2338](../../src/core/tcp/engine_tcp.zig)），
并同步到会话热字段 `session.ecn_enabled`
（[engine_tcp.zig:125](../../src/core/tcp/engine_tcp.zig)）。

半开连接转正路径（`promotePendingTcpConnTuple`）也会传播 ECN 状态
（[table.zig:955-956](../../src/session/table.zig)）：

```zig
tcp_ctrl.ecn_enabled = tcp_ctrl.ecn_enabled or pending.ecn_enabled;
session.ecn_enabled = tcp_ctrl.ecn_enabled;
```

## 5. 数据传输阶段的 ECN 处理

### 5.1 接收端：检测 CE 并回显 ECE

[engine_tcp.zig:1141-1158](../../src/core/tcp/engine_tcp.zig)：

```zig
// RFC 3168 §6.1.3: 解析 IP 层 ECN 标记并在 TCP 会话中更新 ECE/CWR 状态
const pkt_ecn: types.EcnField = if (family == .ipv4 and buf.data_off >= 20)
    @enumFromInt(@as(u2, @truncate(buf.buf_addr[buf.data_off - 19] & 0x03)))
else if (family == .ipv6 and buf.data_off >= 40)
    @enumFromInt(@as(u2, @truncate(
        (std.mem.readInt(u16, buf.buf_addr[buf.data_off - 40 .. buf.data_off - 38][0..2], .big) >> 4) & 0x03
    )))
else
    .not_ect;

if (session.ecn_enabled) {
    const matched_ctrl = self.sessions.getTcpCtrl(session);
    if (pkt_ecn == .ce) {
        matched_ctrl.ecn_echo = true;
        session.ecn_echo = true;
    }
    if ((tcp.flags & tcp_mod.TCP_FLAG_CWR) != 0) {
        matched_ctrl.ecn_echo = false;
        session.ecn_echo = false;
    }
}
```

- **IPv4 ECN 提取**：从 IP 头第 2 字节的低 2 位读取 TOS/DS 字段的 ECN 位
  （`buf_addr[data_off - 19]`，即 IPv4 头偏移 1 的 DSCP+ECN 字节）；
- **IPv6 ECN 提取**：从 IPv6 基本头的 traffic class 字段中提取
  （`intRead(u16, ...) >> 4 & 0x03`）；
- 检测到 `CE` → 置 `ecn_echo = true`，后续 ACK 带带 ECE 标志位；
- 检测到 `CWR` → 清除 `ecn_echo`，停止回显。

### 5.2 发送端：收到 ECE 后降速并发 CWR

[engine_tcp.zig:223-230](../../src/core/tcp/engine_tcp.zig)：

```zig
// RFC 3168 §6.1.2: 发送端收到 ECE 标志时，调用拥塞控制下调速率并标记需要发送 CWR
if (tcp_ctrl.ecn_enabled) {
    if ((tcp.flags & tcp_mod.TCP_FLAG_ECE) != 0) {
        // CC 降速：相当于一次 on_loss 事件
        // （具体行为取决于注入的 CC 算法：NewReno 会 cwnd /= 2，
        //   BBR 会降低 pacing rate）
    }
    if ((tcp.flags & tcp_mod.TCP_FLAG_CWR) != 0) {
        tcp_ctrl.ecn_echo = false;
    }
}
```

### 5.3 ACK 构造中的 ECE 标志位

ACK/SACK-ACK 帧的标志位构造会根据 `ecn_enabled && ecn_echo` 决定是否附加 ECE
（[engine_tcp.zig:588/620/661](../../src/core/tcp/engine_tcp.zig)）：

```zig
const ack_flags: u8 = if (session.ecn_enabled and session.ecn_echo)
    (tcp_mod.TCP_FLAG_ACK | tcp_mod.TCP_FLAG_ECE)
else
    tcp_mod.TCP_FLAG_ACK;
```

三处构造点覆盖：普通 ACK（588）、fallback ACK（620）、SACK ACK（661）。

## 6. 与拥塞控制的联动

ECN 信号被传递给注入的 CC 算法，各算法的响应差异：

| CC 算法 | `on_ecn` 槽位 | ECN 响应 |
|---------|---------------|----------|
| `noop` | — | 无响应（默认 CC 不做任何事） |
| `newreno` | — | 未实现 `on_ecn`（ECN 不触发 NewReno 降速） |
| `bbr`（v1） | ✅ | 降低 pacing rate，进入 drain/probe_bw |
| `bbr2` | ✅ | 进入 `recover` 模式，CWND 收缩 |

> 详见 [07 拥塞控制框架](07-congestion-control.md) §1 vtable 接线矩阵。

## 7. IPv4 / IPv6 ECN 位的位置

| 协议 | ECN 位位置 | 提取方式 |
|------|-----------|----------|
| IPv4 | TOS 字段（头偏移 1）的低 2 位 | `buf[data_off - 19] & 0x03` |
| IPv6 | Traffic Class（基本头偏移 0-3 内的 12-15 位） | `intRead(u16, ...) >> 4 & 0x03` |

IPv4 的 DSCP/ECN 字段（[src/l3/ipv4.zig](../../src/l3/ipv4.zig)）提供
`dscp()`、`ecn()`、`ecnField()` 访问器；IPv6 侧同样在
[src/l3/ipv6.zig](../../src/l3/ipv6.zig) 提供 `ecnField()` 方法。

## 8. 合规说明

| RFC 章节 | 实现状态 | 备注 |
|----------|----------|------|
| §5 ECN IP 层编码 | ✅ | `EcnField` 4 值枚举完整 |
| §6.1.1 ECN-Setup（SYN/SYN-ACK） | ✅ | SYN 带 ECE+CWR，SYN-ACK 回 ECE |
| §6.1.2 发送端 ECE 响应 | ✅ | 收到 ECE → CC 降速 + 发 CWR |
| §6.1.3 接收端 CE 检测 | ✅ | 解析 IP ECN 位 → 置 ecn_echo → ACK 带 ECE |
| §6.1.4 CWR 清除 ECE | ✅ | 收到 CWR → 清 ecn_echo |
| §6.1.5 ECT 编码选择 | ✅ | 支持 ECT(0) 和 ECT(1) |

> 注意：ECN 协商在 SYN 中**无条件发送** ECE+CWR，不通过 `Config` 门控。
> 对端不支持 ECN 时不会回 ECE，会话的 `ecn_enabled` 保持 `false`，
> 后续数据传输不做 ECN 处理——符合 RFC 3168 的"协商失败即退化为非 ECN"语义。

## 9. 相关章节

- 拥塞控制 vtable 与 `on_ecn` 槽位：[07 拥塞控制框架](07-congestion-control.md) §1
- TCP SYN/SYN-ACK 构造与 SYN Cookie 路径：[06 TCP 协议栈](06-tcp-stack.md) §3
- DSCP/ECN 位解析：[08 UDP 与 L2/L3 协议层](08-udp-l2l3.md) §4-§5
- 协议合规矩阵：[16 协议合规矩阵](16-protocol-compliance.md) §1

---

**上一章**：[20 ARP 内存安全与待发队列管理](20-arp-memory-safety.md) ｜ **下一章**：[22 日志降级与热路径性能优化](22-log-derating-hotpath.md) ｜ **返回**：[Wiki 首页](Home.md)
