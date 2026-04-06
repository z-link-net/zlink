# 代码规范

> **许可证**: Apache License 2.0

本文档定义 zlink 项目的代码风格和最佳实践。

## 目录结构

```
zlink/
├── src/
│   ├── core/           # 核心模块
│   ├── l2/             # 数据链路层
│   ├── l3/             # 网络层
│   ├── l4/             # 传输层
│   ├── session/        # 会话管理
│   └── lib.zig         # 公共 API
├── tests/              # 集成测试
├── docs/               # 文档
└── plans/              # 规划文档
```

## 命名规范

### 类型命名

```zig
// 结构体: PascalCase
pub const SessionTable = struct { ... };

// 枚举: PascalCase
pub const EventType = enum { ... };

// 错误集: PascalCase
pub const Error = error{ ... };

// 类型别名: PascalCase
pub const SessionId = u64;
```

### 函数命名

```zig
// 公共函数: camelCase
pub fn openUdp(self: *Engine, port: u16) !SocketId { ... }

// 私有函数: camelCase，下划线前缀
fn parseIpv4Header(data: []const u8) ?Ipv4Header { ... }

// 回调函数: on + 事件名
fn onTimerExpired(timer: *Timer) void { ... }
```

### 变量命名

```zig
// 局部变量: snake_case
var bytes_written: usize = 0;

// 成员变量: snake_case
pub const Engine = struct {
    allocator: std.mem.Allocator,
    session_table: SessionTable,
};

// 常量: snake_case 或 SCREAMING_SNAKE_CASE
const eth_min_frame_len: usize = 60;
const ETH_MAX_FRAME_LEN: usize = 1514;

// 布尔变量: is_/has_/should_ 前缀
var is_connected: bool = false;
var has_pending_data: bool = false;
```

## 代码格式

### 缩进

- 使用 4 空格缩进
- 不使用 Tab

### 行长度

- 最大行长度: 120 字符
- 长表达式换行时，运算符放在行首

```zig
const result = try engine.ingestFrame(
    .{ .data = frame[0..frame_len] },
);
```

### 空行

- 函数之间: 1 空行
- 逻辑块之间: 1 空行
- 导入块之后: 1 空行

### 大括号

- 开括号放在同一行
- 闭括号独占一行

```zig
if (condition) {
    // ...
} else {
    // ...
}

while (condition) {
    // ...
}
```

## 注释规范

### 文件头注释

```zig
/// 模块名称
/// Module name
///
/// 模块功能描述
/// Module description
///
/// 依赖模块:
/// - module1
/// - module2
```

### 函数注释

```zig
/// 函数功能描述
/// Function description
///
/// 参数:
/// - param1: 参数说明
/// - param2: 参数说明
///
/// 返回值:
/// - 返回值说明
///
/// 错误:
/// - Error1: 错误说明
/// - Error2: 错误说明
pub fn myFunction(param1: u32, param2: []const u8) !void {
    // ...
}
```

### 行内注释

```zig
// 单行注释
const value = compute();  // 行尾注释

// 复杂逻辑注释
// 这里使用位运算而非乘法，因为性能更好
const result = value << 3;  // value * 8
```

### 结构体注释

```zig
pub const Config = struct {
    /// 最大连接数
    /// Maximum number of connections
    max_connections: u32 = 65536,

    /// 缓冲区大小
    /// Buffer size in bytes
    buffer_size: usize = 65536,
};
```

## 错误处理

### 错误定义

```zig
/// 错误类型
pub const Error = error{
    /// 无效参数
    Invalid,
    /// 内存不足
    NoMem,
    /// 不支持的操作
    NotSupported,
    /// 超时
    Timeout,
};
```

### 错误传播

```zig
// 使用 try 传播错误
pub fn processData(self: *Engine, data: []const u8) !void {
    const parsed = try self.parseHeader(data);
    try self.handlePayload(parsed.payload);
}
```

### 错误处理

```zig
// 使用 catch 处理错误
const result = operation() catch |err| {
    switch (err) {
        Error.Invalid => log.warn("invalid input", .{}),
        Error.NoMem => log.err("out of memory", .{}),
        else => return err,
    }
    return;
};
```

## 内存管理

### 分配器使用

```zig
// 使用传入的分配器
pub fn init(allocator: std.mem.Allocator) !Self {
    return .{
        .allocator = allocator,
        .buffer = try allocator.alloc(u8, 1024),
    };
}

pub fn deinit(self: *Self) void {
    self.allocator.free(self.buffer);
}
```

### 避免内存泄漏

```zig
// 使用 defer 确保释放
pub fn processFile(path: []const u8) !void {
    const file = try std.fs.cwd().openFile(path, .{});
    defer file.close();

    const content = try file.readToEndAlloc(allocator, max_size);
    defer allocator.free(content);

    // 处理内容...
}
```

## 测试规范

### 单元测试

```zig
test "module: function description" {
    const testing = std.testing;

    // 准备
    var obj = try MyType.init(testing.allocator);
    defer obj.deinit();

    // 执行
    const result = try obj.doSomething();

    // 验证
    try testing.expectEqual(expected, result);
}
```

### 测试命名

- 格式: `"模块: 测试描述"`
- 使用中文或英文，保持一致
- 描述清晰，说明测试什么

### 测试覆盖

- 正常路径
- 边界条件
- 错误路径
- 并发场景（如适用）

## 性能规范

### 避免不必要的分配

```zig
// 好: 使用栈分配
var buffer: [1024]u8 = undefined;

// 避免: 不必要的堆分配
const buffer = try allocator.alloc(u8, 1024);
defer allocator.free(buffer);
```

### 使用适当的数据结构

```zig
// 频繁查找: 使用 HashMap
var map = std.HashMap(u32, Value).init(allocator);

// 顺序访问: 使用 ArrayList
var list = std.ArrayList(Item).init(allocator);
```

### 减少拷贝

```zig
// 好: 传递引用
fn process(data: []const u8) void { ... }

// 避免: 不必要的拷贝
fn process(data: []u8) void { ... }
```

## 安全规范

### 输入验证

```zig
pub fn processFrame(data: []const u8) !void {
    if (data.len < MIN_FRAME_LEN) {
        return Error.Invalid;
    }

    // 处理帧...
}
```

### 边界检查

```zig
// Zig 默认进行边界检查
const item = array[index];  // 安全

// 使用指针时手动检查
if (index >= array.len) {
    return Error.Invalid;
}
const item = &array[index];
```

### 资源限制

```zig
pub const Limits = struct {
    pub const MAX_CONNECTIONS: u32 = 65536;
    pub const MAX_BUFFER_SIZE: usize = 1024 * 1024;
};
```

## 文档规范

### API 文档

- 所有公共 API 必须有文档注释
- 包含功能描述、参数说明、返回值说明
- 提供使用示例

### README

- 项目简介
- 快速开始
- 构建说明
- 使用示例
- 许可证

### 架构文档

- 模块划分
- 数据流图
- 接口定义
- 设计决策
