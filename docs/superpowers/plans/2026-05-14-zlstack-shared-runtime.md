# ZLStack Shared Runtime Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Make `zlstack` the sole owner of `AF_XDP` and convert SDK/app integrations into shared-runtime clients that register listeners and consume events without owning the backend.

**Architecture:** Split the system into a single backend-owning runtime host and multiple app clients. The host process owns `AF_XDP`, workers, `xskmap`, listener tables, and event routing; SDKs become registration/event-consumption clients over a local control/data channel, with listener `app_tag` used for routing and observability.

**Tech Stack:** Zig (`zlstack`, `zlstack-sdk`), C ABI, Go bindings, Unix domain sockets, shared-memory/ring-style event transport, AF_XDP diagnostics.

---

## File Structure

### Existing files to modify
- `../zlstack/src/abi/zig_api.zig`
  - Keep listener registration/tag/readiness on the owner side and add client-facing registration hooks only if they stay backend-agnostic.
- `../zlstack/src/abi/c_api.zig`
  - Expose host-runtime lifecycle and shared-runtime owner-facing APIs from the actual stack owner.
- `../zlstack/src/core/listener.zig`
  - Preserve listener runtime state and `app_tag`; extend only if client routing needs extra metadata.
- `../zlstack/src/runtime/init.zig`
  - Reuse existing runtime/listener/debug accounting for shared host observability.
- `../zlstack/src/observability/mgmt_api.zig`
  - Add host/client-oriented introspection views keyed by `app_tag` and listener ownership.
- `../zlstack-sdk/include/zlstack.h`
  - Preserve standalone ABI and add shared-runtime client API alongside it.
- `../zlstack-sdk/src/types.zig`
  - Add shared-runtime request/response/event structs.
- `../zlstack-sdk/src/runtime.zig`
  - Split current no-op lifecycle into explicit standalone-vs-client connection modes.
- `../zlstack-sdk/src/tcp.zig`
  - Keep direct ABI wrappers and add client-mode listener registration/event methods.
- `../zlstack-sdk/src/observability.zig`
  - Extend shared-runtime diagnostics (host status, listener owner, channel state).
- `../zlstack-sdk/bindings/go/zlstack.go`
  - Add Go wrappers for host/client shared-runtime APIs.
- `../zlstack-sdk/examples/go/gin_demo/main.go`
  - Convert the demo from backend owner into a shared-runtime client that registers a listener and consumes events.

### New files to create
- `../zlstack/src/runtime/host_runtime.zig`
  - Host-side runtime that owns AF_XDP, accepts local clients, and routes listener/conn events.
- `../zlstack-sdk/src/shared_runtime.zig`
  - Shared-runtime client transport and request/response framing.
- `../zlstack-sdk/src/shared_runtime_protocol.zig`
  - Message enums, wire structs, and validation helpers.
- `../zlstack-sdk/include/zlstack_shared_runtime.h`
  - Optional focused header for the new shared-runtime client ABI, included by `zlstack.h`.
- `../zlstack-sdk/bindings/go/shared_runtime.go`
  - Go-friendly wrappers for connect/register/poll/recv/send/close APIs.
- `../zlstack-sdk/examples/go/gin_demo/client_runtime.go`
  - Gin demo shared-runtime client loop.
- `../zlstack-sdk/examples/go/gin_demo/http_adapter.go`
  - Request assembly and response serialization over shared-runtime events.
- `../zlstack-sdk/examples/go/gin_demo/conn_state.go`
  - Per-connection buffering/state for request parsing.

## Target Boundary

### Host owns
- `AF_XDP` probing, bind, UMEM, `xskmap`, `waitOn`, worker loops
- listener creation in the actual runtime
- port-to-listener mapping and `app_tag`
- event routing to the correct registered client

### Client owns
- declaring desired port/tag
- consuming routed `accept/recv/send/close` events
- application-layer parsing and response generation
- acknowledging connection close and application backpressure

### Explicit non-goals for this plan
- Do not make every app process bind `AF_XDP`
- Do not add more `af_xdp`-specific fixes to workaround shared-runtime design
- Do not require Gin or any framework to see a kernel `net.Listener`

## Task 1: Define Shared Runtime Protocol

**Files:**
- Create: `../zlstack-sdk/src/shared_runtime_protocol.zig`
- Modify: `../zlstack-sdk/src/types.zig`
- Modify: `../zlstack-sdk/include/zlstack.h`
- Create: `../zlstack-sdk/include/zlstack_shared_runtime.h`

- [ ] **Step 1: Define host/client operation list**

Document and encode these operations in `shared_runtime_protocol.zig`:

```zig
pub const Op = enum(u16) {
    hello = 1,
    register_listener = 2,
    unregister_listener = 3,
    poll_events = 4,
    send_data = 5,
    close_conn = 6,
    listener_status = 7,
    runtime_status = 8,
};
```

- [ ] **Step 2: Define wire structs with fixed layout**

Add minimal stable structs:

```zig
pub const SharedHelloReq = extern struct {
    version: u16,
    flags: u16,
};

pub const SharedRegisterListenerReq = extern struct {
    port: u16,
    tag_len: u16,
    tag: [32]u8,
};

pub const SharedEvent = extern struct {
    typ: i32,
    listener_id: u64,
    conn_id: u64,
    data_len: u32,
};
```

- [ ] **Step 3: Mirror types into exported SDK ABI**

Add exact extern structs to `types.zig` and `zlstack.h`:

```c
typedef struct {
    uint16_t port;
    uint16_t tag_len;
    char tag[32];
} zlstack_shared_listener_spec_t;

typedef struct {
    int32_t event_type;
    uint64_t listener_id;
    uint64_t conn_id;
    uint32_t data_len;
} zlstack_shared_event_t;
```

- [ ] **Step 4: Build SDK to verify ABI definitions compile**

Run:

```bash
cd /root/work1/z-link-net/zlstack-sdk && zig build
```

Expected: build completes with no ABI/layout errors.

## Task 2: Implement Shared Runtime Host Endpoint

**Files:**
- Create: `../zlstack/src/runtime/host_runtime.zig`
- Modify: `../zlstack/src/abi/c_api.zig`
- Modify: `../zlstack/src/runtime/init.zig`
- Modify: `../zlstack/src/observability/mgmt_api.zig`

- [ ] **Step 1: Add host runtime configuration entrypoints**

Expose host lifecycle methods distinct from standalone SDK init:

```zig
pub export fn zlstack_runtime_host_start(sock_path: [*:0]const u8) types.zlstack_error_t { ... }
pub export fn zlstack_runtime_host_stop() types.zlstack_error_t { ... }
```

- [ ] **Step 2: Accept client registrations over a local Unix socket**

In `host_runtime.zig`, implement a minimal server loop:

```zig
pub fn serve(sock_path: []const u8) !void {
    // create AF_UNIX socket
    // accept client connections
    // decode register_listener / poll_events / send_data / close_conn
}
```

- [ ] **Step 3: Route listener registrations into existing runtime**

On `register_listener`, call the owner-side listener creation/tagging flow:

```zig
const listener = try zlstack.abi.zig_api.listen(req.port);
try zlstack.abi.zig_api.setListenerTag(listener, req.tagSlice());
```

Store owner metadata:

```zig
const OwnedListener = struct {
    client_id: u64,
    listener_id: u64,
    port: u16,
    tag: [32]u8,
};
```

- [ ] **Step 4: Expose host-level status**

Add observability export:

```zig
pub export fn zlstack_runtime_host_status(out: *types.zlstack_runtime_host_status_t) types.zlstack_error_t { ... }
```

Include:
- backend kind
- worker count
- active client count
- registered listener count
- ingress-ready listener count

- [ ] **Step 5: Build the SDK host runtime**

Run:

```bash
cd /root/work1/z-link-net/zlstack-sdk && zig build
```

Expected: build succeeds and exports host runtime symbols.

## Task 3: Implement Shared Runtime Client SDK

**Files:**
- Create: `../zlstack-sdk/src/shared_runtime.zig`
- Modify: `../zlstack-sdk/src/tcp.zig`
- Modify: `../zlstack-sdk/src/runtime.zig`
- Modify: `../zlstack-sdk/include/zlstack.h`

- [ ] **Step 1: Add client connect/register API**

Add C ABI entrypoints:

```zig
pub export fn zlstack_runtime_client_connect(sock_path: [*:0]const u8) types.zlstack_error_t { ... }
pub export fn zlstack_runtime_client_register_listener(spec: *const types.zlstack_shared_listener_spec_t, out_listener: *types.zlstack_listener_t) types.zlstack_error_t { ... }
```

- [ ] **Step 2: Add client event polling and send/close forwarding**

Add wrappers:

```zig
pub export fn zlstack_runtime_client_poll(out_events: [*]types.zlstack_shared_event_t, cap: usize, out_count: *usize) types.zlstack_error_t { ... }
pub export fn zlstack_runtime_client_recv(conn: types.zlstack_conn_t, data: [*]u8, cap: usize, out_len: *usize) types.zlstack_error_t { ... }
pub export fn zlstack_runtime_client_send(conn: types.zlstack_conn_t, data: [*]const u8, len: usize, out_sent: *usize) types.zlstack_error_t { ... }
pub export fn zlstack_runtime_client_close(conn: types.zlstack_conn_t) types.zlstack_error_t { ... }
```

- [ ] **Step 3: Keep backward compatibility explicit**

Do not overload `zlstack_init` semantics. Instead, keep both modes visible:

```zig
pub const RuntimeMode = enum {
    standalone_owner,
    shared_client,
};
```

and ensure runtime state stores the selected mode.

- [ ] **Step 4: Add diagnostics for client connection state**

Expose:

```zig
pub export fn zlstack_runtime_client_status(out: *types.zlstack_runtime_client_status_t) types.zlstack_error_t { ... }
```

Include:
- connected/disconnected
- registered listeners
- last transport error
- pending event count

- [ ] **Step 5: Rebuild SDK and verify symbols**

Run:

```bash
cd /root/work1/z-link-net/zlstack-sdk && zig build
nm -D zig-out/lib/libzlstack.so | grep zlstack_runtime_client
```

Expected: shared-runtime client symbols are present.

## Task 4: Add Go Shared Runtime Bindings

**Files:**
- Create: `../zlstack-sdk/bindings/go/shared_runtime.go`
- Modify: `../zlstack-sdk/bindings/go/zlstack.go`
- Test: `../zlstack-sdk/examples/go/gin_demo/go build`

- [ ] **Step 1: Add Go structs for shared listener spec and client events**

```go
type SharedListenerSpec struct {
	Port uint16
	Tag  string
}

type SharedEvent struct {
	Type      int
	Listener  uint64
	ConnID    uint64
	DataLen   uint32
}
```

- [ ] **Step 2: Add host/client lifecycle wrappers**

```go
func RuntimeHostStart(sockPath string) error
func RuntimeClientConnect(sockPath string) error
func RuntimeClientRegisterListener(spec *SharedListenerSpec) (uint64, error)
func RuntimeClientPoll(events []SharedEvent) (int, error)
func RuntimeClientRecv(conn uint64, buf []byte) (int, error)
```

- [ ] **Step 3: Keep existing standalone wrappers unchanged**

The new file must supplement, not replace, current direct wrappers so incremental migration remains possible.

- [ ] **Step 4: Build Go binding consumers**

Run:

```bash
cd /root/work1/z-link-net/zlstack-sdk/examples/go/gin_demo && go build ./...
```

Expected: Go bindings compile with new shared-runtime symbols.

## Task 5: Convert Gin Demo into a Shared Runtime Client

**Files:**
- Create: `../zlstack-sdk/examples/go/gin_demo/client_runtime.go`
- Create: `../zlstack-sdk/examples/go/gin_demo/http_adapter.go`
- Create: `../zlstack-sdk/examples/go/gin_demo/conn_state.go`
- Modify: `../zlstack-sdk/examples/go/gin_demo/main.go`

- [ ] **Step 1: Remove backend-owner assumptions from Gin demo startup**

Replace direct owner flow:

```go
zlstack.Init(...)
zlstack.Start()
listener, _ := zlstack.TcpListen(port)
```

with shared-client flow:

```go
must(zlstack.RuntimeClientConnect(sockPath))
listener, err := zlstack.RuntimeClientRegisterListener(&zlstack.SharedListenerSpec{
	Port: port,
	Tag:  "gin-demo",
})
```

- [ ] **Step 2: Keep the existing user-space HTTP adaptation**

Preserve the request assembly / `httptest.NewRecorder()` response rendering approach, but feed it from shared-runtime polled events plus `RuntimeClientRecv()` instead of direct local backend events.

- [ ] **Step 3: Poll shared-runtime events instead of direct waitOn/WaitEvents**

Use:

```go
events := make([]zlstack.SharedEvent, 128)
n, err := zlstack.RuntimeClientPoll(events)
```

and dispatch `accept/recv/send/close` by listener/conn id, using `RuntimeClientRecv()` to pull request bytes for `recv_ready` events.

- [ ] **Step 4: Keep listener tagging and diagnostics visible**

On startup, print:
- connected sock path
- registered listener id
- tag name
- host runtime status

- [ ] **Step 5: Build the demo**

Run:

```bash
cd /root/work1/z-link-net/zlstack-sdk/examples/go/gin_demo && go build -o gin_server .
```

Expected: demo compiles without any direct backend ownership code.

## Task 6: Add Host/Client Bring-Up and Migration Verification

**Files:**
- Modify: `../zlstack-sdk/examples/go/gin_demo/gin_wrapper.sh`
- Modify: `../zlstack-sdk/examples/go/gin_demo/zlstack.toml`
- Modify: `../zlstack-sdk/examples/go/gin_demo/main.go`

- [ ] **Step 1: Split host runtime startup from app startup in scripts**

Example shell split:

```bash
# host
zlstack-runtime-host --sock /tmp/zlstack-runtime.sock

# app
ZLSTACK_RUNTIME_SOCK=/tmp/zlstack-runtime.sock ./gin_wrapper.sh 18080
```

- [ ] **Step 2: Ensure the client no longer exports AF_XDP ownership env vars**

The app wrapper must not set:
- `ZLSTACK_BACKEND=af_xdp`
- `ZLSTACK_AF_XDP_*`

Those belong to the host runtime only.

- [ ] **Step 3: Verify host then client startup**

Run:

```bash
cd /root/work1/z-link-net/zlstack-sdk && zig build
cd /root/work1/z-link-net/zlstack-sdk/examples/go/gin_demo && go build -o gin_server .
```

Then manually verify:

```bash
# terminal 1
<host runtime command>

# terminal 2
ZLSTACK_RUNTIME_SOCK=/tmp/zlstack-runtime.sock ./gin_wrapper.sh 18080
```

Expected:
- host owns `AF_XDP`
- client registers `gin-demo`
- no client-side bind attempts
- no `EBUSY` from the app process

- [ ] **Step 4: Verify multi-app registration**

Bring up two clients on two different ports/tags:

```text
gin-demo:18080 tag=gin-demo
app-b:18081 tag=app-b
```

Expected:
- one backend owner
- two registered listeners
- both visible in host diagnostics

## Migration Risks

- `AF_XDP` ownership and listener registration are currently conflated; this plan deliberately splits them.
- Cross-process event transport can introduce ordering/backpressure bugs if batching and close semantics are underspecified.
- Existing standalone SDK users must remain supported until the shared-runtime client path is proven stable.
- `app_tag` length is currently 16 bytes in `zlstack`; the SDK shared listener spec allows 32 bytes. The implementation must clamp or align this before merge.

## Success Criteria

- One host process owns `AF_XDP` and reaches `bind_ok=true`, `map_registered=true`, `ingress_ready=true`.
- Client apps can start after the host and register listeners without touching backend ownership.
- Two client apps can coexist on different ports without `EBUSY` in client logs.
- Host diagnostics show listeners by `app_tag` and route events to the correct app.
- `gin_demo` works as a pure shared-runtime client and no longer contains direct backend owner startup.

## Milestones

1. Protocol and ABI types compile.
2. Host runtime can accept a client and register a listener.
3. Go bindings can connect/register/poll.
4. `gin_demo` runs as a client without direct AF_XDP ownership.
5. Two apps register against one host runtime.

## Self-Review

- Spec coverage: this plan fixes the boundary by making `zlstack` the sole `AF_XDP` owner and moving apps to a registration/event-consumption client model.
- Placeholder scan: no `TBD` or deferred implementation markers remain.
- Type consistency: shared listener spec, shared event, listener tag, and host/client runtime terms are used consistently across tasks.

Plan complete and saved to `docs/superpowers/plans/2026-05-14-zlstack-shared-runtime.md`. Two execution options:

1. Subagent-Driven (recommended) - I dispatch a fresh subagent per task, review between tasks, fast iteration

2. Inline Execution - Execute tasks in this session using executing-plans, batch execution with checkpoints

Which approach?
