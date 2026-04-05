# 测试指南

> **许可证**: Apache License 2.0

本文档描述 zlink 项目的测试策略和实践。

## 测试类型

### 1. 单元测试

单元测试测试单个函数或模块的功能。

**位置**: 与源文件同目录，命名 `源文件名_test.zig` 或在源文件中使用 `test` 块。

**示例**:

```zig
// src/core/types.zig
test "types: ipv4 address conversion" {
    const testing = std.testing;

    const addr = Ipv4Addr{ .value = 0xC0A80001 };
    try testing.expectEqual(@as(u32, 0xC0A80001), addr.value);
}
```

**运行单元测试**:

```bash
zig build test
```

### 2. 集成测试

集成测试测试多个模块的协作。

**位置**: `tests/` 目录。

**示例**:

```zig
// tests/integration_test.zig
test "integration: udp echo" {
    const testing = std.testing;

    var engine = try zlink.Engine.init(testing.allocator, zlink.defaultConfig());
    defer engine.deinit();

    const socket = try engine.openUdp(12345);

    // 发送数据
    try engine.sendUdp(socket, dest_addr, 54321, "hello");

    // 接收数据
    const ev = engine.pollEvent();
    try testing.expectEqual(zlink.EventType.recv_ready, ev.?.typ);
}
```

**运行集成测试**:

```bash
zig build test-all
```

### 3. 性能测试

性能测试测量关键操作的性能指标。

**位置**: `tests/perf_test.zig`。

**示例**:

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

**运行性能测试**:

```bash
zig build test-perf
```

## 测试原则

### 1. AAA 模式

测试应遵循 Arrange-Act-Assert 模式：

```zig
test "example: aaa pattern" {
    // Arrange (准备)
    var obj = try MyType.init(testing.allocator);
    defer obj.deinit();

    // Act (执行)
    const result = try obj.doSomething();

    // Assert (验证)
    try testing.expectEqual(expected, result);
}
```

### 2. 测试隔离

每个测试应该独立，不依赖其他测试的状态：

```zig
test "isolated: test 1" {
    var engine = try zlink.Engine.init(testing.allocator, zlink.defaultConfig());
    defer engine.deinit();  // 确保清理
    // ...
}

test "isolated: test 2" {
    var engine = try zlink.Engine.init(testing.allocator, zlink.defaultConfig());
    defer engine.deinit();  // 独立的实例
    // ...
}
```

### 3. 边界条件

测试边界值和极端情况：

```zig
test "boundary: port values" {
    // 最小值
    try testPort(0);

    // 正常值
    try testPort(80);
    try testPort(443);

    // 最大值
    try testPort(65535);
}
```

### 4. 错误路径

测试错误处理：

```zig
test "error: invalid input" {
    const result = processFrame(&invalid_frame);
    try testing.expectError(Error.Invalid, result);
}
```

## 测试覆盖

### 覆盖目标

| 类型 | 目标覆盖 |
|------|----------|
| 核心模块 | ≥ 90% |
| 协议解析 | ≥ 85% |
| 工具函数 | ≥ 80% |
| 整体 | ≥ 80% |

### 覆盖检查

```bash
# 运行测试并生成覆盖率报告
zig build test-coverage
```

## 测试分类

### 按功能分类

```
tests/
├── integration_test.zig    # 集成测试
├── perf_test.zig           # 性能测试
├── boundary_test.zig       # 边界条件测试
├── error_test.zig          # 错误路径测试
└── memory_test.zig         # 内存泄漏测试
```

### 按模块分类

```zig
// 在源文件中组织测试
test "l2: ethernet parsing" { ... }
test "l3: ipv4 parsing" { ... }
test "l3: ipv6 parsing" { ... }
test "l4: tcp parsing" { ... }
test "l4: udp parsing" { ... }
```

## 内存泄漏检测

### 使用 std.testing.allocator

```zig
test "memory: no leak" {
    const testing = std.testing;

    // 使用 testing.allocator 会自动检测泄漏
    var engine = try zlink.Engine.init(testing.allocator, zlink.defaultConfig());
    defer engine.deinit();

    // 执行操作...
}
```

### 长期运行测试

```zig
test "memory: long running" {
    const testing = std.testing;

    var engine = try zlink.Engine.init(testing.allocator, zlink.defaultConfig());
    defer engine.deinit();

    // 模拟长期运行
    var i: usize = 0;
    while (i < 1000) : (i += 1) {
        // 执行操作
        try engine.processFrame(&frame);

        // 清理事件
        while (engine.pollEvent()) |_| {}
    }
    // 测试结束时 testing.allocator 会检查泄漏
}
```

## 测试辅助工具

### 测试数据生成

```zig
/// 创建测试用的 IPv4 UDP 帧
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

    // 以太网头
    @memcpy(frame[0..6], &dst_mac);
    @memcpy(frame[6..12], &src_mac);
    std.mem.writeInt(u16, frame[12..14], 0x0800, .big);

    // IPv4 头
    // ...

    // UDP 头
    // ...

    // Payload
    @memcpy(frame[payload_offset..][0..payload.len], payload);

    return frame;
}
```

### 断言辅助

```zig
/// 断言事件类型
fn expectEvent(engine: *zlink.Engine, expected_type: zlink.EventType) !void {
    const ev = engine.pollEvent() orelse return error.TestUnexpectedResult;
    try testing.expectEqual(expected_type, ev.typ);
}

/// 断言无事件
fn expectNoEvent(engine: *zlink.Engine) !void {
    const ev = engine.pollEvent();
    try testing.expectEqual(@as(?zlink.Event, null), ev);
}
```

## 持续集成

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

### 本地 CI

```bash
# 运行所有测试
zig build test-all

# 检查格式
zig fmt --check src/

# 静态分析
zig build
```

## 测试最佳实践

### 1. 测试命名

```zig
// 好: 清晰描述测试内容
test "tcp: three-way handshake completes successfully" { ... }

// 不好: 模糊的命名
test "tcp test" { ... }
```

### 2. 测试大小

- 单元测试: < 20 行
- 集成测试: < 50 行
- 如果测试太长，考虑拆分

### 3. 测试数据

```zig
// 好: 使用命名常量
const TEST_FRAME_LEN = 64;
const TEST_PORT = 12345;

// 不好: 魔法数字
try engine.openUdp(12345);
```

### 4. 清理资源

```zig
test "cleanup: example" {
    var resource = try Resource.init();
    errdefer resource.deinit();  // 错误时清理

    var other = try Other.init();
    defer other.deinit();  // 正常结束时清理

    // 测试代码...
}
```

## 调试测试

### 打印调试

```zig
test "debug: example" {
    const value = compute();
    std.debug.print("value = {d}\n", .{value});
}
```

### 单独运行测试

```bash
# 运行特定测试
zig test src/core/types.zig --test-filter "ipv4"

# 显示详细输出
zig test src/core/types.zig --test-filter "ipv4" --verbose
```

### 使用调试器

```bash
# 编译调试版本
zig build test -Doptimize=Debug

# 使用 gdb
gdb ./zig-out/bin/test
```
