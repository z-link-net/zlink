# 发布流程

> **许可证**: Apache License 2.0

本文档描述 zlink 项目的版本管理和发布流程。

## 版本管理

### 版本号规范

采用语义化版本 (Semantic Versioning) 规范：`MAJOR.MINOR.PATCH`

- **MAJOR**: 不兼容的 API 变更
- **MINOR**: 向后兼容的功能新增
- **PATCH**: 向后兼容的问题修复

示例：
- `0.1.0` - 初始开发版本
- `0.2.0` - 新增功能，API 兼容
- `1.0.0` - 首个稳定版本
- `1.1.0` - 新增功能
- `1.1.1` - Bug 修复
- `2.0.0` - 重大变更，不兼容 1.x

### 预发布版本

- `1.0.0-alpha.1` - Alpha 版本（内部测试）
- `1.0.0-beta.1` - Beta 版本（公开测试）
- `1.0.0-rc.1` - Release Candidate（发布候选）

### 版本分支策略

```
main (稳定分支)
  |
  +-- develop (开发分支)
  |     |
  |     +-- feature/xxx (功能分支)
  |     +-- bugfix/xxx (修复分支)
  |
  +-- release/x.y (发布分支)
  |
  +-- hotfix/x.y.z (热修复分支)
```

## 发布流程

### 1. 准备发布

```bash
# 1. 确保在 develop 分支
git checkout develop
git pull origin develop

# 2. 运行所有测试
zig build test-all

# 3. 检查代码质量
zig build
zig fmt --check src/

# 4. 更新版本号
# 编辑 build.zig 中的版本号
```

### 2. 创建发布分支

```bash
# 创建发布分支
git checkout -b release/1.0.0

# 运行完整测试
zig build test-all

# 更新 CHANGELOG
# 编辑 CHANGELOG.md
```

### 3. 合并到主分支

```bash
# 合并到 main
git checkout main
git merge --no-ff release/1.0.0

# 创建标签
git tag -a v1.0.0 -m "Release v1.0.0"

# 推送到远程
git push origin main
git push origin v1.0.0
```

### 4. 合并回开发分支

```bash
# 合并回 develop
git checkout develop
git merge --no-ff release/1.0.0

# 推送到远程
git push origin develop

# 删除发布分支
git branch -d release/1.0.0
```

### 5. 发布到 GitHub

```bash
# 创建 GitHub Release
gh release create v1.0.0 \
  --title "v1.0.0" \
  --notes-file RELEASE_NOTES.md \
  ./zig-out/bin/zlink
```

## 热修复流程

### 1. 创建热修复分支

```bash
# 从 main 创建热修复分支
git checkout main
git checkout -b hotfix/1.0.1

# 修复问题
# ...

# 运行测试
zig build test-all
```

### 2. 合并到主分支

```bash
# 合并到 main
git checkout main
git merge --no-ff hotfix/1.0.1

# 创建标签
git tag -a v1.0.1 -m "Hotfix v1.0.1"

# 推送
git push origin main
git push origin v1.0.1
```

### 3. 合并到开发分支

```bash
# 合并到 develop
git checkout develop
git merge --no-ff hotfix/1.0.1

# 推送
git push origin develop

# 删除热修复分支
git branch -d hotfix/1.0.1
```

## CHANGELOG 格式

### 文件结构

```markdown
# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- 新功能描述

### Changed
- 变更描述

### Deprecated
- 废弃功能描述

### Removed
- 移除功能描述

### Fixed
- 修复描述

### Security
- 安全修复描述

## [1.0.0] - 2026-04-05

### Added
- TCP 三次握手实现
- TCP 四次挥手实现
- IPv6 支持完善
- UDP 收发路径完整实现

### Changed
- Session 查找从 O(n) 优化为 O(1)
- Timer 性能优化

### Fixed
- 修复全局状态问题
- 修复内存泄漏问题

## [0.1.0] - 2026-03-01

### Added
- 初始版本
- L2-L4 协议解析骨架
- Engine 主边界定义
```

### 变更类型

| 类型 | 说明 |
|------|------|
| Added | 新增功能 |
| Changed | 功能变更 |
| Deprecated | 即将废弃的功能 |
| Removed | 已移除的功能 |
| Fixed | Bug 修复 |
| Security | 安全相关修复 |

## 发布检查清单

### 发布前检查

- [ ] 所有测试通过 (`zig build test-all`)
- [ ] 代码格式检查 (`zig fmt --check src/`)
- [ ] 无编译警告 (`zig build`)
- [ ] 无内存泄漏
- [ ] 文档已更新
- [ ] CHANGELOG 已更新
- [ ] 版本号已更新

### 发布后检查

- [ ] GitHub Release 已创建
- [ ] 标签已推送
- [ ] 文档网站已更新（如有）
- [ ] 公告已发布

## 版本支持策略

### 支持周期

| 版本类型 | 支持周期 |
|----------|----------|
| 最新稳定版 | 持续支持 |
| 前一稳定版 | 6 个月 |
| 更早版本 | 不支持 |

### 安全更新

- 安全问题优先修复
- 安全修复会发布到所有受支持版本
- 安全公告通过 GitHub Security Advisories 发布

## 自动化发布

### GitHub Actions 配置

```yaml
# .github/workflows/release.yml
name: Release

on:
  push:
    tags:
      - 'v*'

jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v3

      - uses: goto-bus-stop/setup-zig@v2
        with:
          version: 0.13.0

      - name: Build
        run: zig build -Doptimize=ReleaseFast

      - name: Test
        run: zig build test-all

      - name: Create Release
        uses: softprops/action-gh-release@v1
        with:
          files: zig-out/bin/zlink
        env:
          GITHUB_TOKEN: ${{ secrets.GITHUB_TOKEN }}
```

### 自动化检查

```yaml
# .github/workflows/ci.yml
name: CI

on: [push, pull_request]

jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v3

      - uses: goto-bus-stop/setup-zig@v2
        with:
          version: 0.13.0

      - name: Format Check
        run: zig fmt --check src/

      - name: Build
        run: zig build

      - name: Test
        run: zig build test-all
```

## 发布通知

### 通知渠道

1. GitHub Releases
2. GitHub Discussions
3. 项目 Wiki
4. 社交媒体（可选）

### 通知内容

```markdown
# zlink v1.0.0 发布

我们很高兴地宣布 zlink v1.0.0 正式发布！

## 主要更新

- TCP 三次握手完整实现
- TCP 四次挥手完整实现
- IPv6 支持完善
- 性能优化：Session 查找 O(1)

## 升级指南

从 0.x 升级到 1.0.0 需要注意：
- API 接口有部分变更
- 配置结构体字段调整

## 下载

- [Linux x86_64](链接)
- [源代码](链接)

## 贡献者

感谢所有贡献者！
```

## 回滚流程

### 紧急回滚

如果发布后发现严重问题：

```bash
# 1. 删除有问题的标签
git push --delete origin v1.0.1

# 2. 回退 main 分支
git checkout main
git reset --hard HEAD~1
git push --force origin main

# 3. 发布修复版本
# 按正常流程发布 v1.0.2
```

### 通知用户

- 在 GitHub Issues 中说明问题
- 更新 Release Notes
- 发布修复版本

## 版本兼容性

### API 稳定性承诺

| API 类型 | 稳定性 | 变更策略 |
|----------|--------|----------|
| FROZEN | 冻结 | 永不变更 |
| STABLE | 稳定 | 仅在主版本变更 |
| DEPRECATED | 废弃 | 提前通知后移除 |
| INTERNAL | 内部 | 随时可能变更 |

### 废弃流程

1. 标记为 DEPRECATED
2. 在文档中说明替代方案
3. 保留至少一个主版本
4. 在下一个主版本移除
