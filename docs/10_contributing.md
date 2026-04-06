# 贡献指南

> **许可证**: Apache License 2.0

感谢您对 zlink 项目的关注！本文档描述如何为项目做出贡献。

## 行为准则

- 尊重所有贡献者
- 保持专业和建设性的讨论
- 接受建设性批评

## 如何贡献

### 报告 Bug

如果您发现了 bug，请创建 issue 并包含以下信息：

1. **问题描述**: 清晰描述问题
2. **复现步骤**: 如何复现问题
3. **期望行为**: 您期望发生什么
4. **实际行为**: 实际发生了什么
5. **环境信息**: 操作系统、Zig 版本等
6. **日志/错误信息**: 相关的错误输出

### 提交功能请求

如果您有新功能建议，请创建 issue 并包含：

1. **功能描述**: 清晰描述功能
2. **使用场景**: 为什么需要这个功能
3. **实现建议**: 可选的实现思路

### 提交代码

#### 开发环境设置

```bash
# 克隆仓库
git clone https://github.com/your-org/zlink.git
cd zlink

# 构建项目
zig build

# 运行测试
zig build test-all
```

#### 代码风格

请遵循项目的代码规范：

- 使用 4 空格缩进
- 函数和类型使用 PascalCase
- 变量和常量使用 snake_case
- 添加必要的注释（中英文）
- 保持函数简短（不超过 50 行）

#### 提交规范

提交信息格式：

```
<type>: <subject>

<body>

<footer>
```

类型 (type):
- `feat`: 新功能
- `fix`: Bug 修复
- `docs`: 文档更新
- `style`: 代码格式
- `refactor`: 重构
- `test`: 测试
- `chore`: 构建/工具

示例：

```
feat: add IPv6 extension header support

- Implement Hop-by-Hop header parsing
- Add Destination header support
- Update integration tests

Closes #123
```

#### Pull Request 流程

1. Fork 仓库
2. 创建功能分支 (`git checkout -b feature/my-feature`)
3. 提交更改 (`git commit -am 'feat: add my feature'`)
4. 推送分支 (`git push origin feature/my-feature`)
5. 创建 Pull Request

#### PR 检查清单

- [ ] 代码通过所有测试 (`zig build test-all`)
- [ ] 代码符合风格规范
- [ ] 添加了必要的测试
- [ ] 更新了相关文档
- [ ] 提交信息格式正确

## 代码审查

所有 PR 都需要经过代码审查。审查重点：

1. **正确性**: 代码是否正确实现功能
2. **性能**: 是否有性能问题
3. **安全性**: 是否有安全风险
4. **可维护性**: 代码是否易于维护
5. **测试覆盖**: 测试是否充分

## 发布流程

1. 更新版本号
2. 更新 CHANGELOG
3. 创建 tag
4. 构建发布版本
5. 发布到 GitHub Releases

## 联系方式

- 问题讨论: GitHub Issues
- 代码讨论: GitHub Pull Requests

## 许可证

贡献的代码将按照 Apache License 2.0 许可证发布。
