# zlink 数据包处理流程图

## 整体架构

```mermaid
graph TB
    subgraph "外部调用方 zlstack / 应用层"
        Caller[调用方]
    end

    subgraph "zlink Engine"
        Ingest[ingestBatch<br/>批量接收帧]
        ProcessFrame[processFrame<br/>单帧处理]
        L2Parse[L2 解析<br/>ethernet.zig]
        L3Dispatch[L3 分发]
        L4Dispatch[L4 分发]
        SessionLookup[会话查找<br/>session/table.zig]
        TcpHandler[TCP 处理<br/>tcp.zig]
        UdpHandler[UDP 处理<br/>udp.zig]
        ArpHandler[ARP 处理<br/>arp.zig]
        IcmpHandler[ICMP 处理<br/>icmpv4/icmpv6.zig]
        Advance[advance<br/>推进协议状态]
        FlushTx[flushTx<br/>获取待发送帧]
        PollEvents[pollEvents<br/>批量轮询事件]
    end

    subgraph "内存管理"
        BufferPool[缓冲区池<br/>mem/buffer.zig]
        SpscRing[SPSC 环形队列<br/>mem/spsc_ring.zig]
    end

    subgraph "定时器"
        TimerWheel[定时器轮<br/>timer/wheel.zig]
    end

    Caller -->|帧批次| Ingest
    Ingest --> ProcessFrame
    ProcessFrame --> L2Parse
    L2Parse -->|ether_type| L3Dispatch

    L3Dispatch -->|0x0806| ArpHandler
    L3Dispatch -->|0x0800| Ipv4Route
    L3Dispatch -->|0x86DD| Ipv6Route

    Ipv4Route -->|TCP 6| L4Dispatch
    Ipv4Route -->|UDP 17| L4Dispatch
    Ipv4Route -->|ICMP 1| IcmpHandler

    L4Dispatch --> SessionLookup
    SessionLookup -->|TCP| TcpHandler
    SessionLookup -->|UDP| UdpHandler

    TcpHandler -->|事件| EventQueue
    UdpHandler -->|事件| EventQueue

    Advance --> TimerWheel
    Advance --> TcpRetransmit
    Advance --> TcpStateTimeout

    Caller -->|获取 TX 帧| FlushTx
    Caller -->|轮询事件| PollEvent

    BufferPool -.->|分配/释放| ProcessFrame
    SpscRing -.->|连接 RX 队列| SessionLookup
```

## RX 接收路径详细流程

```mermaid
sequenceDiagram
    participant Backend as 后端驱动<br/>(AF_XDP/TAP)
    participant Engine as Engine.ingestBatch
    participant L2 as ethernet.parse
    participant L3 as IPv4/IPv6 parse
    participant Session as 会话表查找
    participant TCP as TCP 状态机
    participant UDP as UDP 处理
    participant Deliver as deliver.zig<br/>连接 RX 队列
    participant Events as 事件队列

    Backend->>Engine: 帧批次 []PacketView
    loop 每帧
        Engine->>L2: 解析以太网头
        L2-->>Engine: EthView (ether_type)

        alt ether_type == ARP
            Engine->>Engine: 处理 ARP 请求/响应
        else ether_type == IPv4
            Engine->>L3: 解析 IPv4 头
            L3-->>Engine: Ipv4View (proto, src, dst)

            alt proto == TCP
                Engine->>Session: 查找 TCP 会话
                alt 找到连接
                    Session-->>Engine: ConnHandle
                    Engine->>TCP: 处理 TCP 段
                    TCP->>TCP: 状态机流转
                    TCP->>Deliver: 入队到连接 RX 队列
                    Deliver->>Events: 触发 recv_ready 事件
                else 未找到连接
                    alt 匹配监听器
                        Engine->>Events: 触发 accept_ready 事件
                    else SYN Cookie
                        Engine->>Engine: 生成 SYN Cookie 响应
                    end
                end
            else proto == UDP
                Engine->>Session: 查找/创建 UDP 会话
                Engine->>UDP: 处理 UDP 数据报
                UDP->>Deliver: 入队到连接 RX 队列
                Deliver->>Events: 触发 recv_ready 事件
            else proto == ICMP
                Engine->>Engine: 处理 ICMP
            end
        else ether_type == IPv6
            Engine->>L3: 解析 IPv6 头
            Note over Engine,L3: 类似 IPv4 处理流程
        end
    end
```

## TX 发送路径详细流程

```mermaid
sequenceDiagram
    participant App as 应用层
    participant Engine as Engine
    participant TCP as TCP 模块
    participant UDP as UDP 模块
    participant Buffer as 缓冲区
    participant Caller as 调用方 flushTx

    App->>Engine: send(conn, data)
    alt TCP 连接
        Engine->>TCP: 构建 TCP 段
        TCP->>Buffer: 追加 TCP 头 + 数据
        TCP->>TCP: 计算校验和
        TCP->>Engine: 帧入队 pending_tx
    else UDP 连接
        Engine->>UDP: 构建 UDP 数据报
        UDP->>Buffer: 追加 UDP 头 + 数据
        UDP->>UDP: 计算校验和
        UDP->>Engine: 帧入队 pending_tx
    end

    Caller->>Engine: flushTx(out_frames)
    Engine-->>Caller: 返回待发送帧
    Note over Caller: 写回后端驱动
```

## Engine.advance() 时间推进流程

```mermaid
flowchart TD
    Start[advance now_ns] --> UpdateClock[更新引擎时钟]
    UpdateClock --> ProcessTimers[处理到期定时器]

    ProcessTimers --> TcpTimers{TCP 定时器}
    TcpTimers -->|RTO 超时| Retransmit[TCP 重传]
    TcpTimers -->|TIME_WAIT| CloseConn[关闭连接]
    TcpTimers -->|Persist| ZeroWindow[零窗口探测]
    TcpTimers -->|Keepalive| Keepalive[保活探测]

    Retransmit --> QueueTx[入队 pending_tx]
    CloseConn --> FreeSession[释放会话资源]
    ZeroWindow --> QueueTx
    Keepalive --> QueueTx

    ProcessTimers --> UdpTimers{UDP 定时器}
    UdpTimers -->|空闲超时| UdpTimeout[UDP 会话超时]
    UdpTimeout --> FreeUdpSession[释放 UDP 会话]

    ProcessTimers --> ArpTimers{ARP 定时器}
    ArpTimers -->|缓存过期| ArpExpire[ARP 条目过期]

    ProcessTimers --> CheckEvents[检查事件队列]
    CheckEvents --> Return[返回下次 deadline]
```
