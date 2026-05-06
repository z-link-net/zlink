# zlink TCP 状态机与数据流图

## TCP 状态机流转

```mermaid
stateDiagram-v2
    [*] --> CLOSED

    CLOSED --> LISTENING: listen(port)
    CLOSED --> SYN_SENT: connect(remote)

    LISTENING --> SYN_RECEIVED: 收到 SYN，发送 SYN-ACK
    SYN_RECEIVED --> ESTABLISHED: 收到 ACK（三次握手完成）
    SYN_RECEIVED --> CLOSED: 收到 RST 或超时

    SYN_SENT --> ESTABLISHED: 收到 SYN-ACK，发送 ACK
    SYN_SENT --> CLOSED: 收到 RST 或超时

    ESTABLISHED --> FIN_WAIT_1: 主动关闭，发送 FIN
    ESTABLISHED --> CLOSE_WAIT: 收到 FIN，发送 ACK
    ESTABLISHED --> CLOSED: 收到 RST

    FIN_WAIT_1 --> FIN_WAIT_2: 收到 ACK
    FIN_WAIT_1 --> CLOSING: 同时收到 FIN
    FIN_WAIT_1 --> TIME_WAIT: 同时收到 FIN+ACK

    CLOSE_WAIT --> LAST_ACK: 应用调用 close()，发送 FIN
    LAST_ACK --> CLOSED: 收到 ACK

    FIN_WAIT_2 --> TIME_WAIT: 收到 FIN，发送 ACK

    CLOSING --> TIME_WAIT: 收到 ACK

    TIME_WAIT --> CLOSED: 2MSL 超时

    FIN_WAIT_1 --> CLOSED: 收到 RST
    FIN_WAIT_2 --> CLOSED: 收到 RST
    CLOSE_WAIT --> CLOSED: 收到 RST
    LAST_ACK --> CLOSED: 收到 RST
    TIME_WAIT --> CLOSED: 收到 RST
```

## TCP 连接建立（三次握手）

```mermaid
sequenceDiagram
    participant Client as 客户端 (zlink)
    participant Server as 服务端 (zlink)
    participant Engine as Engine
    participant Events as 事件队列

    Client->>Engine: connect(remote_ip, port)
    Engine->>Engine: 创建 TCP 会话
    Engine->>Client: 状态 = SYN_SENT
    Client->>Server: SYN (seq=x)

    Server->>Engine: ingestBatch(SYN)
    Engine->>Engine: 查找/创建会话
    Engine->>Engine: 状态 = SYN_RECEIVED
    Server->>Client: SYN-ACK (seq=y, ack=x+1)

    Client->>Engine: ingestBatch(SYN-ACK)
    Engine->>Engine: 状态 = ESTABLISHED
    Client->>Server: ACK (ack=y+1)

    Server->>Engine: ingestBatch(ACK)
    Engine->>Engine: 状态 = ESTABLISHED
    Engine->>Events: 触发 connected 事件
    Note over Events: 应用可调用 recv()/send()
```

## TCP 连接关闭（四次挥手）

```mermaid
sequenceDiagram
    participant Active as 主动关闭方
    participant Engine as Engine
    participant Passive as 被动关闭方
    participant Events as 事件队列

    Active->>Engine: close(conn)
    Engine->>Engine: 状态 = FIN_WAIT_1
    Active->>Passive: FIN (seq=u)

    Passive->>Engine: ingestBatch(FIN)
    Engine->>Engine: 状态 = CLOSE_WAIT
    Passive->>Active: ACK (ack=u+1)
    Engine->>Events: 触发 closed 事件

    Passive->>Engine: close(conn)
    Engine->>Engine: 状态 = LAST_ACK
    Passive->>Active: FIN (seq=v)

    Active->>Engine: ingestBatch(FIN)
    Engine->>Engine: 状态 = TIME_WAIT
    Active->>Passive: ACK (ack=v+1)

    Engine->>Engine: 启动 2MSL 定时器
    Note over Engine: 等待 2MSL 后自动关闭
    Engine->>Engine: 状态 = CLOSED
```

## TCP 数据传输流程

```mermaid
flowchart TD
    Start[应用调用 send] --> CheckState{连接状态}

    CheckState -->|ESTABLISHED| BuildSegment[构建 TCP 段]
    CheckState -->|其他| ReturnError[返回错误]

    BuildSegment --> CheckCwnd{拥塞窗口检查}
    CheckCwnd -->|有空间| AddPayload[添加数据 payload]
    CheckCwnd -->|窗口满| QueueWait[等待窗口打开]

    AddPayload --> SetFlags[设置 TCP 标志位]
    SetFlags --> CalcChecksum[计算校验和]
    CalcChecksum --> EnqueueTx[入队 pending_tx]
    EnqueueTx --> UpdateSeq[更新 seq 号]
    UpdateSeq --> StartRTO[启动 RTO 定时器]
    StartRTO --> Return[返回发送字节数]

    QueueWait --> NagleCheck{Nagle 算法}
    NagleCheck -->|启用| WaitMoreData[等待更多数据]
    NagleCheck -->|禁用| ForceSend[强制发送]

    WaitMoreData --> CheckTimeout{超时?}
    CheckTimeout -->|是| ForceSend
    CheckTimeout -->|否| WaitMoreData
```

## TCP 拥塞控制（NewReno）

```mermaid
flowchart TD
    Start[连接建立] --> SlowStart[慢启动阶段]

    SlowStart -->|cwnd < ssthresh| DoubleCwnd[cwnd *= 2 每 RTT]
    SlowStart -->|cwnd >= ssthresh| CongestionAvoidance[拥塞避免阶段]

    DoubleCwnd --> SlowStart

    CongestionAvoidance -->|每 RTT| LinearIncrease[cwnd += MSS]
    LinearIncrease --> CongestionAvoidance

    CongestionAvoidance -->|3 个重复 ACK| FastRetransmit[快速重传]
    FastRetransmit --> FastRecovery[快速恢复]
    FastRecovery -->|收到新 ACK| LinearIncrease
    FastRecovery -->|RTO 超时| Timeout

    DoubleCwnd -->|RTO 超时| Timeout[cwnd = 1, ssthresh = cwnd/2]
    Timeout --> SlowStart

    FastRetransmit -->|ssthresh| SetSsthresh[ssthresh = cwnd/2]
    SetSsthresh --> FastRecovery
```
