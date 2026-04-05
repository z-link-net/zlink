# Testing Guide

> **License**: Apache License 2.0

This document describes the testing strategy and practices for the zlink project.

## Test Types

### 1. Unit Tests

Unit tests test individual functions or modules.

**Location**: Same directory as source file, named `sourcefile_test.zig` or using `test` blocks in source files.

**Example**:

```zig
// src/core/types.zig
test "types: ipv4 address conversion" {
    const testing = std.testing;

    const addr = Ipv4Addr{ .value = 0xC0A80001 };
    try testing.expectEqual(@as(u32, 0xC0A80001), addr.value);
}
```

**Run unit tests**:

```bash
zig build test
```

### 2. Integration Tests

Integration tests test the collaboration of multiple modules.

**Location**: `tests/` directory.

**Example**:

```zig
// tests/integration_test.zig
test "integration: udp echo" {
    const testing = std.testing;

    var engine = try zlink.Engine.init(testing.allocator, zlink.defaultConfig());
    defer engine.deinit();

    const socket = try engine.openUdp(12345);

    // Send data
    try engine.sendUdp(socket, dest_addr, 54321, "hello");

    // Receive data
    const ev = engine.pollEvent();
    try testing.expectEqual(zlink.EventType.recv_ready, ev.?.typ);
}
```

**Run integration tests**:

```bash
zig build test-all
```

### 3. Performance Tests

Performance tests measure performance metrics of key operations.

**Location**: `tests/perf_test.zig`.

**Example**:

```zig
test "perf: ethernet frame parsing" {
    const iterations = 1000000;

    var timer = try std.time.Timer.start();
    var i: usize = 0;
    while (i < iterations) : (i += 1) {
        _ = ethernet.parseFrame(test_frame);
    }
    const elapsed_ns = timer.read();

    const avg_ns = elapsed_ns / iterations;
    std.debug.print("avg: {d} ns/op\n", .{avg_ns});
}
```

**Run performance tests**:

```bash
zig build test-perf
```

## Testing Principles

### 1. AAA Pattern

Tests should follow the Arrange-Act-Assert pattern:

```zig
test "example: aaa pattern" {
    // Arrange
    var obj = try MyType.init(testing.allocator);
    defer obj.deinit();

    // Act
    const result = try obj.doSomething();

    // Assert
    try testing.expectEqual(expected, result);
}
```

### 2. Test Isolation

Each test should be independent and not depend on other tests' state:

```zig
test "isolated: test 1" {
    var engine = try zlink.Engine.init(testing.allocator, zlink.defaultConfig());
    defer engine.deinit();  // Ensure cleanup
    // ...
}

test "isolated: test 2" {
    var engine = try zlink.Engine.init(testing.allocator, zlink.defaultConfig());
    defer engine.deinit();  // Independent instance
    // ...
}
```

### 3. Boundary Conditions

Test boundary values and extreme cases:

```zig
test "boundary: port values" {
    // Minimum value
    try testPort(0);

    // Normal values
    try testPort(80);
    try testPort(443);

    // Maximum value
    try testPort(65535);
}
```

### 4. Error Paths

Test error handling:

```zig
test "error: invalid input" {
    const result = processFrame(&invalid_frame);
    try testing.expectError(Error.Invalid, result);
}
```

## Test Coverage

### Coverage Targets

| Type | Target Coverage |
|------|-----------------|
| Core modules | ≥ 90% |
| Protocol parsing | ≥ 85% |
| Utility functions | ≥ 80% |
| Overall | ≥ 80% |

### Coverage Check

```bash
# Run tests and generate coverage report
zig build test-coverage
```

## Test Classification

### By Function

```
tests/
├── integration_test.zig    # Integration tests
├── perf_test.zig           # Performance tests
├── boundary_test.zig       # Boundary condition tests
├── error_test.zig          # Error path tests
└── memory_test.zig         # Memory leak tests
```

### By Module

```zig
// Organize tests in source files
test "l2: ethernet parsing" { ... }
test "l3: ipv4 parsing" { ... }
test "l3: ipv6 parsing" { ... }
test "l4: tcp parsing" { ... }
test "l4: udp parsing" { ... }
```

## Memory Leak Detection

### Using std.testing.allocator

```zig
test "memory: no leak" {
    const testing = std.testing;

    // Using testing.allocator automatically detects leaks
    var engine = try zlink.Engine.init(testing.allocator, zlink.defaultConfig());
    defer engine.deinit();

    // Perform operations...
}
```

### Long-running Tests

```zig
test "memory: long running" {
    const testing = std.testing;

    var engine = try zlink.Engine.init(testing.allocator, zlink.defaultConfig());
    defer engine.deinit();

    // Simulate long-running
    var i: usize = 0;
    while (i < 1000) : (i += 1) {
        // Perform operations
        try engine.processFrame(&frame);

        // Clear events
        while (engine.pollEvent()) |_| {}
    }
    // testing.allocator checks for leaks at test end
}
```

## Test Utilities

### Test Data Generation

```zig
/// Create test IPv4 UDP frame
fn makeIpv4UdpFrame(
    dst_mac: [6]u8,
    src_mac: [6]u8,
    src_ip: u32,
    dst_ip: u32,
    src_port: u16,
    dst_port: u16,
    payload: []const u8,
) ![1514]u8 {
    var frame: [1514]u8 = undefined;

    // Ethernet header
    @memcpy(frame[0..6], &dst_mac);
    @memcpy(frame[6..12], &src_mac);
    std.mem.writeInt(u16, frame[12..14], 0x0800, .big);

    // IPv4 header
    // ...

    // UDP header
    // ...

    // Payload
    @memcpy(frame[payload_offset..][0..payload.len], payload);

    return frame;
}
```

### Assertion Helpers

```zig
/// Assert event type
fn expectEvent(engine: *zlink.Engine, expected_type: zlink.EventType) !void {
    const ev = engine.pollEvent() orelse return error.TestUnexpectedResult;
    try testing.expectEqual(expected_type, ev.typ);
}

/// Assert no event
fn expectNoEvent(engine: *zlink.Engine) !void {
    const ev = engine.pollEvent();
    try testing.expectEqual(@as(?zlink.Event, null), ev);
}
```

## Continuous Integration

### GitHub Actions

```yaml
name: Test

on: [push, pull_request]

jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v3
      - uses: goto-bus-stop/setup-zig@v2
        with:
          version: 0.13.0
      - run: zig build test-all
```

### Local CI

```bash
# Run all tests
zig build test-all

# Check format
zig fmt --check src/

# Static analysis
zig build
```

## Testing Best Practices

### 1. Test Naming

```zig
// Good: Clear description of test content
test "tcp: three-way handshake completes successfully" { ... }

// Bad: Vague naming
test "tcp test" { ... }
```

### 2. Test Size

- Unit tests: < 20 lines
- Integration tests: < 50 lines
- If test is too long, consider splitting

### 3. Test Data

```zig
// Good: Use named constants
const TEST_FRAME_LEN = 64;
const TEST_PORT = 12345;

// Bad: Magic numbers
try engine.openUdp(12345);
```

### 4. Resource Cleanup

```zig
test "cleanup: example" {
    var resource = try Resource.init();
    errdefer resource.deinit();  // Cleanup on error

    var other = try Other.init();
    defer other.deinit();  // Cleanup on normal exit

    // Test code...
}
```

## Debugging Tests

### Print Debugging

```zig
test "debug: example" {
    const value = compute();
    std.debug.print("value = {d}\n", .{value});
}
```

### Running Individual Tests

```bash
# Run specific test
zig test src/core/types.zig --test-filter "ipv4"

# Show verbose output
zig test src/core/types.zig --test-filter "ipv4" --verbose
```

### Using a Debugger

```bash
# Build debug version
zig build test -Doptimize=Debug

# Use gdb
gdb ./zig-out/bin/test
```
