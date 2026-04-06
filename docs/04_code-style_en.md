# Code Style Guide

> **License**: Apache License 2.0

This document defines the code style and best practices for the zlink project.

## Directory Structure

```
zlink/
├── src/
│   ├── core/           # Core modules
│   ├── l2/             # Data link layer
│   ├── l3/             # Network layer
│   ├── l4/             # Transport layer
│   ├── session/        # Session management
│   └── lib.zig         # Public API
├── tests/              # Integration tests
├── docs/               # Documentation
└── plans/              # Planning documents
```

## Naming Conventions

### Type Naming

```zig
// Structs: PascalCase
pub const SessionTable = struct { ... };

// Enums: PascalCase
pub const EventType = enum { ... };

// Error sets: PascalCase
pub const Error = error{ ... };

// Type aliases: PascalCase
pub const SessionId = u64;
```

### Function Naming

```zig
// Public functions: camelCase
pub fn openUdp(self: *Engine, port: u16) !SocketId { ... }

// Private functions: camelCase, underscore prefix
fn parseIpv4Header(data: []const u8) ?Ipv4Header { ... }

// Callback functions: on + event name
fn onTimerExpired(timer: *Timer) void { ... }
```

### Variable Naming

```zig
// Local variables: snake_case
var bytes_written: usize = 0;

// Member variables: snake_case
pub const Engine = struct {
    allocator: std.mem.Allocator,
    session_table: SessionTable,
};

// Constants: snake_case or SCREAMING_SNAKE_CASE
const eth_min_frame_len: usize = 60;
const ETH_MAX_FRAME_LEN: usize = 1514;

// Boolean variables: is_/has_/should_ prefix
var is_connected: bool = false;
var has_pending_data: bool = false;
```

## Code Format

### Indentation

- Use 4-space indentation
- Do not use tabs

### Line Length

- Maximum line length: 120 characters
- For long expressions, place operators at the beginning of the line

```zig
const result = try engine.ingestFrame(
    .{ .data = frame[0..frame_len] },
);
```

### Blank Lines

- Between functions: 1 blank line
- Between logical blocks: 1 blank line
- After import blocks: 1 blank line

### Braces

- Opening brace on the same line
- Closing brace on its own line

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

## Comment Conventions

### File Header Comments

```zig
/// Module name
/// Module name
///
/// Module description
/// Module description
///
/// Dependencies:
/// - module1
/// - module2
```

### Function Comments

```zig
/// Function description
/// Function description
///
/// Parameters:
/// - param1: Parameter description
/// - param2: Parameter description
///
/// Returns:
/// - Return value description
///
/// Errors:
/// - Error1: Error description
/// - Error2: Error description
pub fn myFunction(param1: u32, param2: []const u8) !void {
    // ...
}
```

### Inline Comments

```zig
// Single line comment
const value = compute();  // End-of-line comment

// Complex logic comment
// Using bit shift instead of multiplication for better performance
const result = value << 3;  // value * 8
```

### Struct Comments

```zig
pub const Config = struct {
    /// Maximum number of connections
    /// Maximum number of connections
    max_connections: u32 = 65536,

    /// Buffer size
    /// Buffer size in bytes
    buffer_size: usize = 65536,
};
```

## Error Handling

### Error Definition

```zig
/// Error types
pub const Error = error{
    /// Invalid parameter
    Invalid,
    /// Out of memory
    NoMem,
    /// Unsupported operation
    NotSupported,
    /// Timeout
    Timeout,
};
```

### Error Propagation

```zig
// Use try to propagate errors
pub fn processData(self: *Engine, data: []const u8) !void {
    const parsed = try self.parseHeader(data);
    try self.handlePayload(parsed.payload);
}
```

### Error Handling

```zig
// Use catch to handle errors
const result = operation() catch |err| {
    switch (err) {
        Error.Invalid => log.warn("invalid input", .{}),
        Error.NoMem => log.err("out of memory", .{}),
        else => return err,
    }
    return;
};
```

## Memory Management

### Allocator Usage

```zig
// Use passed-in allocator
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

### Avoiding Memory Leaks

```zig
// Use defer to ensure release
pub fn processFile(path: []const u8) !void {
    const file = try std.fs.cwd().openFile(path, .{});
    defer file.close();

    const content = try file.readToEndAlloc(allocator, max_size);
    defer allocator.free(content);

    // Process content...
}
```

## Testing Conventions

### Unit Tests

```zig
test "module: function description" {
    const testing = std.testing;

    // Arrange
    var obj = try MyType.init(testing.allocator);
    defer obj.deinit();

    // Act
    const result = try obj.doSomething();

    // Assert
    try testing.expectEqual(expected, result);
}
```

### Test Naming

- Format: `"module: test description"`
- Use Chinese or English, be consistent
- Clear description of what is being tested

### Test Coverage

- Happy path
- Boundary conditions
- Error paths
- Concurrent scenarios (if applicable)

## Performance Guidelines

### Avoid Unnecessary Allocations

```zig
// Good: Use stack allocation
var buffer: [1024]u8 = undefined;

// Avoid: Unnecessary heap allocation
const buffer = try allocator.alloc(u8, 1024);
defer allocator.free(buffer);
```

### Use Appropriate Data Structures

```zig
// Frequent lookups: Use HashMap
var map = std.HashMap(u32, Value).init(allocator);

// Sequential access: Use ArrayList
var list = std.ArrayList(Item).init(allocator);
```

### Reduce Copies

```zig
// Good: Pass by reference
fn process(data: []const u8) void { ... }

// Avoid: Unnecessary copy
fn process(data: []u8) void { ... }
```

## Security Guidelines

### Input Validation

```zig
pub fn processFrame(data: []const u8) !void {
    if (data.len < MIN_FRAME_LEN) {
        return Error.Invalid;
    }

    // Process frame...
}
```

### Boundary Checking

```zig
// Zig performs boundary checking by default
const item = array[index];  // Safe

// Manual checking when using pointers
if (index >= array.len) {
    return Error.Invalid;
}
const item = &array[index];
```

### Resource Limits

```zig
pub const Limits = struct {
    pub const MAX_CONNECTIONS: u32 = 65536;
    pub const MAX_BUFFER_SIZE: usize = 1024 * 1024;
};
```

## Documentation Conventions

### API Documentation

- All public APIs must have documentation comments
- Include description, parameters, return values
- Provide usage examples

### README

- Project introduction
- Quick start
- Build instructions
- Usage examples
- License

### Architecture Documentation

- Module breakdown
- Data flow diagrams
- Interface definitions
- Design decisions
