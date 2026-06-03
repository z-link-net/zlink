# zlink Packet Processing Flow Diagrams

## Overall Architecture

```mermaid
graph TB
    subgraph "External Caller zlstack / Application Layer"
        Caller[Caller]
    end

    subgraph "zlink Engine"
        Ingest[ingestBatch<br/>Batch receive frames]
        ProcessFrame[processFrame<br/>Single frame processing]
        L2Parse[L2 Parse<br/>ethernet.zig]
        L3Dispatch[L3 Dispatch]
        L4Dispatch[L4 Dispatch]
        SessionLookup[Session Lookup<br/>session/table.zig]
        TcpHandler[TCP Processing<br/>tcp.zig]
        UdpHandler[UDP Processing<br/>udp.zig]
        ArpHandler[ARP Processing<br/>arp.zig]
        IcmpHandler[ICMP Processing<br/>icmpv4/icmpv6.zig]
        Advance[advance<br/>Advance protocol state]
        FlushTx[flushTx<br/>Get pending TX frames]
        PollEvents[pollEvents<br/>Batch poll events]
    end

    subgraph "Memory Management"
        BufferPool[Buffer Pool<br/>mem/buffer.zig]
        SpscRing[SPSC Ring Queue<br/>mem/spsc_ring.zig]
    end

    subgraph "Timers"
        TimerWheel[Timer Wheel<br/>timer/wheel.zig]
    end

    Caller -->|Frame batches| Ingest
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

    TcpHandler -->|Events| EventQueue
    UdpHandler -->|Events| EventQueue

    Advance --> TimerWheel
    Advance --> TcpRetransmit
    Advance --> TcpStateTimeout

    Caller -->|Get TX frames| FlushTx
    Caller -->|Poll events| PollEvent

    BufferPool -.->|Allocate/Free| ProcessFrame
    SpscRing -.->|Conn RX queue| SessionLookup
```

## RX Receive Path Detailed Flow

```mermaid
sequenceDiagram
    participant Backend as Backend Driver<br/>(AF_XDP/TAP)
    participant Engine as Engine.ingestBatch
    participant L2 as ethernet.parse
    participant L3 as IPv4/IPv6 parse
    participant Session as Session Table Lookup
    participant TCP as TCP State Machine
    participant UDP as UDP Processing
    participant Deliver as deliver.zig<br/>Conn RX Queue
    participant Events as Event Queue

    Backend->>Engine: Frame batch []PacketView
    loop Per frame
        Engine->>L2: Parse Ethernet header
        L2-->>Engine: EthView (ether_type)

        alt ether_type == ARP
            Engine->>Engine: Process ARP request/response
        else ether_type == IPv4
            Engine->>L3: Parse IPv4 header
            L3-->>Engine: Ipv4View (proto, src, dst)

            alt proto == TCP
                Engine->>Session: Lookup TCP session
                alt Connection found
                    Session-->>Engine: ConnHandle
                    Engine->>TCP: Process TCP segment
                    TCP->>TCP: State machine transition
                    TCP->>Deliver: Enqueue to conn RX queue
                    Deliver->>Events: Trigger recv_ready event
                else Connection not found
                    alt Matches listener
                        Engine->>Events: Trigger accept_ready event
                    else SYN Cookie
                        Engine->>Engine: Generate SYN Cookie response
                    end
                end
            else proto == UDP
                Engine->>Session: Lookup/Create UDP session
                Engine->>UDP: Process UDP datagram
                UDP->>Deliver: Enqueue to conn RX queue
                Deliver->>Events: Trigger recv_ready event
            else proto == ICMP
                Engine->>Engine: Process ICMP
            end
        else ether_type == IPv6
            Engine->>L3: Parse IPv6 header
            Note over Engine,L3: Similar to IPv4 processing flow
        end
    end
```

## TX Send Path Detailed Flow

```mermaid
sequenceDiagram
    participant App as Application Layer
    participant Engine as Engine
    participant TCP as TCP Module
    participant UDP as UDP Module
    participant Buffer as Buffer
    participant Caller as Caller flushTx

    App->>Engine: send(conn, data)
    alt TCP Connection
        Engine->>TCP: Build TCP segment
        TCP->>Buffer: Append TCP header + data
        TCP->>TCP: Calculate checksum
        TCP->>Engine: Enqueue frame to pending_tx
    else UDP Connection
        Engine->>UDP: Build UDP datagram
        UDP->>Buffer: Append UDP header + data
        UDP->>UDP: Calculate checksum
        UDP->>Engine: Enqueue frame to pending_tx
    end

    Caller->>Engine: flushTx(out_frames)
    Engine-->>Caller: Return pending TX frames
    Note over Caller: Write back to backend driver
```

## Engine.advance() Time Advancement Flow

```mermaid
flowchart TD
    Start[advance now_ns] --> UpdateClock[Update engine clock]
    UpdateClock --> ProcessTimers[Process expired timers]

    ProcessTimers --> TcpTimers{TCP Timers}
    TcpTimers -->|RTO Timeout| Retransmit[TCP Retransmission]
    TcpTimers -->|TIME_WAIT| CloseConn[Close Connection]
    TcpTimers -->|Persist| ZeroWindow[Zero Window Probe]
    TcpTimers -->|Keepalive| Keepalive[Keepalive Probe]

    Retransmit --> QueueTx[Enqueue to pending_tx]
    CloseConn --> FreeSession[Free session resources]
    ZeroWindow --> QueueTx
    Keepalive --> QueueTx

    ProcessTimers --> UdpTimers{UDP Timers}
    UdpTimers -->|Idle Timeout| UdpTimeout[UDP Session Timeout]
    UdpTimeout --> FreeUdpSession[Free UDP session]

    ProcessTimers --> ArpTimers{ARP Timers}
    ArpTimers -->|Cache Expired| ArpExpire[ARP Entry Expiration]

    ProcessTimers --> CheckEvents[Check event queue]
    CheckEvents --> Return[Return next deadline]
```
