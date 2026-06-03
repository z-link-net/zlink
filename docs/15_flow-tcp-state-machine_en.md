# zlink TCP State Machine and Data Flow Diagrams

## TCP State Machine Transition

```mermaid
stateDiagram-v2
    [*] --> CLOSED

    CLOSED --> LISTENING: listen(port)
    CLOSED --> SYN_SENT: connect(remote)

    LISTENING --> SYN_RECEIVED: Received SYN, send SYN-ACK
    SYN_RECEIVED --> ESTABLISHED: Received ACK (3-way handshake complete)
    SYN_RECEIVED --> CLOSED: Received RST or Timeout

    SYN_SENT --> ESTABLISHED: Received SYN-ACK, send ACK
    SYN_SENT --> CLOSED: Received RST or Timeout

    ESTABLISHED --> FIN_WAIT_1: Active close, send FIN
    ESTABLISHED --> CLOSE_WAIT: Received FIN, send ACK
    ESTABLISHED --> CLOSED: Received RST

    FIN_WAIT_1 --> FIN_WAIT_2: Received ACK
    FIN_WAIT_1 --> CLOSING: Received FIN simultaneously
    FIN_WAIT_1 --> TIME_WAIT: Received FIN+ACK simultaneously

    CLOSE_WAIT --> LAST_ACK: App calls close(), send FIN
    LAST_ACK --> CLOSED: Received ACK

    FIN_WAIT_2 --> TIME_WAIT: Received FIN, send ACK

    CLOSING --> TIME_WAIT: Received ACK

    TIME_WAIT --> CLOSED: 2MSL Timeout

    FIN_WAIT_1 --> CLOSED: Received RST
    FIN_WAIT_2 --> CLOSED: Received RST
    CLOSE_WAIT --> CLOSED: Received RST
    LAST_ACK --> CLOSED: Received RST
    TIME_WAIT --> CLOSED: Received RST
```

## TCP Connection Establishment (3-Way Handshake)

```mermaid
sequenceDiagram
    participant Client as Client (zlink)
    participant Server as Server (zlink)
    participant Engine as Engine
    participant Events as Event Queue

    Client->>Engine: connect(remote_ip, port)
    Engine->>Engine: Create TCP session
    Engine->>Client: State = SYN_SENT
    Client->>Server: SYN (seq=x)

    Server->>Engine: ingestBatch(SYN)
    Engine->>Engine: Lookup/Create session
    Engine->>Engine: State = SYN_RECEIVED
    Server->>Client: SYN-ACK (seq=y, ack=x+1)

    Client->>Engine: ingestBatch(SYN-ACK)
    Engine->>Engine: State = ESTABLISHED
    Client->>Server: ACK (ack=y+1)

    Server->>Engine: ingestBatch(ACK)
    Engine->>Engine: State = ESTABLISHED
    Engine->>Events: Trigger connected event
    Note over Events: App can call recv()/send()
```

## TCP Connection Termination (4-Way Handshake)

```mermaid
sequenceDiagram
    participant Active as Active Closer
    participant Engine as Engine
    participant Passive as Passive Closer
    participant Events as Event Queue

    Active->>Engine: close(conn)
    Engine->>Engine: State = FIN_WAIT_1
    Active->>Passive: FIN (seq=u)

    Passive->>Engine: ingestBatch(FIN)
    Engine->>Engine: State = CLOSE_WAIT
    Passive->>Active: ACK (ack=u+1)
    Engine->>Events: Trigger closed event

    Passive->>Engine: close(conn)
    Engine->>Engine: State = LAST_ACK
    Passive->>Active: FIN (seq=v)

    Active->>Engine: ingestBatch(FIN)
    Engine->>Engine: State = TIME_WAIT
    Active->>Passive: ACK (ack=v+1)

    Engine->>Engine: Start 2MSL timer
    Note over Engine: Auto-close after 2MSL
    Engine->>Engine: State = CLOSED
```

## TCP Data Transmission Flow

```mermaid
flowchart TD
    Start[App calls send] --> CheckState{Connection State}

    CheckState -->|ESTABLISHED| BuildSegment[Build TCP segment]
    CheckState -->|Other| ReturnError[Return error]

    BuildSegment --> CheckCwnd{Congestion Window Check}
    CheckCwnd -->|Has space| AddPayload[Add data payload]
    CheckCwnd -->|Window full| QueueWait[Wait for window to open]

    AddPayload --> SetFlags[Set TCP flags]
    SetFlags --> CalcChecksum[Calculate checksum]
    CalcChecksum --> EnqueueTx[Enqueue to pending_tx]
    EnqueueTx --> UpdateSeq[Update seq number]
    UpdateSeq --> StartRTO[Start RTO timer]
    StartRTO --> Return[Return bytes sent]

    QueueWait --> NagleCheck{Nagle Algorithm}
    NagleCheck -->|Enabled| WaitMoreData[Wait for more data]
    NagleCheck -->|Disabled| ForceSend[Force send]

    WaitMoreData --> CheckTimeout{Timeout?}
    CheckTimeout -->|Yes| ForceSend
    CheckTimeout -->|No| WaitMoreData
```

## TCP Congestion Control (NewReno)

```mermaid
flowchart TD
    Start[Connection Established] --> SlowStart[Slow Start Phase]

    SlowStart -->|cwnd < ssthresh| DoubleCwnd[cwnd *= 2 per RTT]
    SlowStart -->|cwnd >= ssthresh| CongestionAvoidance[Congestion Avoidance Phase]

    DoubleCwnd --> SlowStart

    CongestionAvoidance -->|per RTT| LinearIncrease[cwnd += MSS]
    LinearIncrease --> CongestionAvoidance

    CongestionAvoidance -->|3 Duplicate ACKs| FastRetransmit[Fast Retransmit]
    FastRetransmit --> FastRecovery[Fast Recovery]
    FastRecovery -->|Received new ACK| LinearIncrease
    FastRecovery -->|RTO Timeout| Timeout

    DoubleCwnd -->|RTO Timeout| Timeout[cwnd = 1, ssthresh = cwnd/2]
    Timeout --> SlowStart

    FastRetransmit -->|ssthresh| SetSsthresh[ssthresh = cwnd/2]
    SetSsthresh --> FastRecovery
```
