# Contributing Guide

> **License**: Apache License 2.0

Thank you for your interest in the zlink project! This document describes how to contribute to the project.

## Code of Conduct

- Respect all contributors
- Maintain professional and constructive discussions
- Accept constructive criticism

## How to Contribute

### Reporting Bugs

If you find a bug, please create an issue with the following information:

1. **Description**: Clear description of the problem
2. **Steps to Reproduce**: How to reproduce the issue
3. **Expected Behavior**: What you expected to happen
4. **Actual Behavior**: What actually happened
5. **Environment**: OS, Zig version, etc.
6. **Logs/Error Messages**: Relevant error output

### Submitting Feature Requests

If you have a new feature suggestion, please create an issue including:

1. **Feature Description**: Clear description of the feature
2. **Use Case**: Why this feature is needed
3. **Implementation Suggestions**: Optional implementation ideas

### Submitting Code

#### Development Environment Setup

```bash
# Clone the repository
git clone https://github.com/your-org/zlink.git
cd zlink

# Build the project
zig build

# Run tests
zig build test-all
```

#### Code Style

Please follow the project's code conventions:

- Use 4-space indentation
- Use PascalCase for functions and types
- Use snake_case for variables and constants
- Add necessary comments (Chinese and English)
- Keep functions short (no more than 50 lines)

#### Commit Conventions

Commit message format:

```
<type>: <subject>

<body>

<footer>
```

Types:
- `feat`: New feature
- `fix`: Bug fix
- `docs`: Documentation update
- `style`: Code formatting
- `refactor`: Refactoring
- `test`: Tests
- `chore`: Build/tools

Example:

```
feat: add IPv6 extension header support

- Implement Hop-by-Hop header parsing
- Add Destination header support
- Update integration tests

Closes #123
```

#### Pull Request Process

1. Fork the repository
2. Create a feature branch (`git checkout -b feature/my-feature`)
3. Commit your changes (`git commit -am 'feat: add my feature'`)
4. Push the branch (`git push origin feature/my-feature`)
5. Create a Pull Request

#### PR Checklist

- [ ] Code passes all tests (`zig build test-all`)
- [ ] Code follows style conventions
- [ ] Added necessary tests
- [ ] Updated relevant documentation
- [ ] Commit message format is correct

## Code Review

All PRs require code review. Review focus:

1. **Correctness**: Does the code correctly implement the feature
2. **Performance**: Are there performance issues
3. **Security**: Are there security risks
4. **Maintainability**: Is the code easy to maintain
5. **Test Coverage**: Are tests sufficient

## Release Process

1. Update version number
2. Update CHANGELOG
3. Create tag
4. Build release version
5. Publish to GitHub Releases

## Contact

- Issue Discussion: GitHub Issues
- Code Discussion: GitHub Pull Requests

## License

Contributed code will be released under the Apache License 2.0.
