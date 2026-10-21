#!/bin/bash

# ZLink 全量测试脚本
# 功能：顺序运行单元测试、协议集成测试与冒烟模糊测试

set -euo pipefail

# 颜色定义
GREEN='\033[0;32m'
BLUE='\033[0;34m'
YELLOW='\033[1;33m'
NC='\033[0m'

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

echo -e "${BLUE}===============================================${NC}"
echo -e "${BLUE}        ZLink Full Test Suite Loader           ${NC}"
echo -e "${BLUE}===============================================${NC}"

# 1. 单元测试
echo -e "\n${YELLOW}[Step 1] 运行核心模块单元测试...${NC}"
zig build test --summary all

# 2. 协议集成测试
echo -e "\n${YELLOW}[Step 2] 运行协议集成测试 (Integration Tests)...${NC}"
zig build test-integration --summary all

# 3. 模糊冒烟测试
echo -e "\n${YELLOW}[Step 3] 运行 Fuzz Smoke 测试...${NC}"
zig build test-fuzz-smoke --summary all

# 4. 全量验证
echo -e "\n${YELLOW}[Step 4] 运行全量组合测试 (test-all)...${NC}"
zig build test-all --summary all

echo -e "\n${GREEN}所有测试已通过！${NC}"
echo -e "${BLUE}===============================================${NC}"
