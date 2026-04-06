# Release Process

> **License**: Apache License 2.0

This document describes the version management and release process for the zlink project.

## Version Management

### Version Number Convention

We follow Semantic Versioning: `MAJOR.MINOR.PATCH`

- **MAJOR**: Incompatible API changes
- **MINOR**: Backward-compatible new features
- **PATCH**: Backward-compatible bug fixes

Examples:
- `0.1.0` - Initial development version
- `0.2.0` - New features, API compatible
- `1.0.0` - First stable version
- `1.1.0` - New features
- `1.1.1` - Bug fixes
- `2.0.0` - Major changes, incompatible with 1.x

### Pre-release Versions

- `1.0.0-alpha.1` - Alpha version (internal testing)
- `1.0.0-beta.1` - Beta version (public testing)
- `1.0.0-rc.1` - Release Candidate

### Version Branching Strategy

```
main (stable branch)
  |
  +-- develop (development branch)
  |     |
  |     +-- feature/xxx (feature branches)
  |     +-- bugfix/xxx (fix branches)
  |
  +-- release/x.y (release branches)
  |
  +-- hotfix/x.y.z (hotfix branches)
```

## Release Process

### 1. Prepare Release

```bash
# 1. Ensure on develop branch
git checkout develop
git pull origin develop

# 2. Run all tests
zig build test-all

# 3. Check code quality
zig build
zig fmt --check src/

# 4. Update version number
# Edit version in build.zig
```

### 2. Create Release Branch

```bash
# Create release branch
git checkout -b release/1.0.0

# Run full tests
zig build test-all

# Update CHANGELOG
# Edit CHANGELOG.md
```

### 3. Merge to Main Branch

```bash
# Merge to main
git checkout main
git merge --no-ff release/1.0.0

# Create tag
git tag -a v1.0.0 -m "Release v1.0.0"

# Push to remote
git push origin main
git push origin v1.0.0
```

### 4. Merge Back to Develop

```bash
# Merge back to develop
git checkout develop
git merge --no-ff release/1.0.0

# Push to remote
git push origin develop

# Delete release branch
git branch -d release/1.0.0
```

### 5. Publish to GitHub

```bash
# Create GitHub Release
gh release create v1.0.0 \
  --title "v1.0.0" \
  --notes-file RELEASE_NOTES.md \
  ./zig-out/bin/zlink
```

## Hotfix Process

### 1. Create Hotfix Branch

```bash
# Create hotfix branch from main
git checkout main
git checkout -b hotfix/1.0.1

# Fix issue
# ...

# Run tests
zig build test-all
```

### 2. Merge to Main Branch

```bash
# Merge to main
git checkout main
git merge --no-ff hotfix/1.0.1

# Create tag
git tag -a v1.0.1 -m "Hotfix v1.0.1"

# Push
git push origin main
git push origin v1.0.1
```

### 3. Merge to Develop Branch

```bash
# Merge to develop
git checkout develop
git merge --no-ff hotfix/1.0.1

# Push
git push origin develop

# Delete hotfix branch
git branch -d hotfix/1.0.1
```

## CHANGELOG Format

### File Structure

```markdown
# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- New feature description

### Changed
- Change description

### Deprecated
- Deprecated feature description

### Removed
- Removed feature description

### Fixed
- Fix description

### Security
- Security fix description

## [1.0.0] - 2026-04-05

### Added
- TCP three-way handshake implementation
- TCP four-way close implementation
- IPv6 support improvements
- UDP send/receive path implementation

### Changed
- Session lookup optimized from O(n) to O(1)
- Timer performance optimization

### Fixed
- Fixed global state issues
- Fixed memory leak issues

## [0.1.0] - 2026-03-01

### Added
- Initial version
- L2-L4 protocol parsing skeleton
- Engine main boundary definition
```

### Change Types

| Type | Description |
|------|-------------|
| Added | New features |
| Changed | Feature changes |
| Deprecated | Features to be deprecated |
| Removed | Removed features |
| Fixed | Bug fixes |
| Security | Security-related fixes |

## Release Checklist

### Pre-release Checks

- [ ] All tests pass (`zig build test-all`)
- [ ] Code format check (`zig fmt --check src/`)
- [ ] No compile warnings (`zig build`)
- [ ] No memory leaks
- [ ] Documentation updated
- [ ] CHANGELOG updated
- [ ] Version number updated

### Post-release Checks

- [ ] GitHub Release created
- [ ] Tags pushed
- [ ] Documentation site updated (if any)
- [ ] Announcement published

## Version Support Policy

### Support Period

| Version Type | Support Period |
|--------------|----------------|
| Latest stable | Ongoing support |
| Previous stable | 6 months |
| Earlier versions | Not supported |

### Security Updates

- Security issues are prioritized
- Security fixes are released to all supported versions
- Security advisories published via GitHub Security Advisories

## Automated Release

### GitHub Actions Configuration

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

### Automated Checks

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

## Release Notification

### Notification Channels

1. GitHub Releases
2. GitHub Discussions
3. Project Wiki
4. Social media (optional)

### Notification Content

```markdown
# zlink v1.0.0 Released

We are pleased to announce the release of zlink v1.0.0!

## Highlights

- Complete TCP three-way handshake implementation
- Complete TCP four-way close implementation
- IPv6 support improvements
- Performance optimization: O(1) Session lookup

## Upgrade Guide

When upgrading from 0.x to 1.0.0:
- Some API changes
- Configuration struct field adjustments

## Downloads

- [Linux x86_64](link)
- [Source code](link)

## Contributors

Thanks to all contributors!
```

## Rollback Process

### Emergency Rollback

If serious issues are found after release:

```bash
# 1. Delete problematic tag
git push --delete origin v1.0.1

# 2. Revert main branch
git checkout main
git reset --hard HEAD~1
git push --force origin main

# 3. Release fix version
# Follow normal process to release v1.0.2
```

### Notify Users

- Explain issue in GitHub Issues
- Update Release Notes
- Release fix version

## Version Compatibility

### API Stability Promise

| API Type | Stability | Change Policy |
|----------|-----------|---------------|
| FROZEN | Frozen | Never changes |
| STABLE | Stable | Only on major version change |
| DEPRECATED | Deprecated | Removed after notice |
| INTERNAL | Internal | May change anytime |

### Deprecation Process

1. Mark as DEPRECATED
2. Document alternatives
3. Keep for at least one major version
4. Remove in next major version
