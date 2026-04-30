#!/bin/bash

# ZLink 全量测试脚本
# 功能：顺序运行单元测试与协议集成测试

set -e

# 颜色定义
GREEN='\033[0;32m'
BLUE='\033[0;34m'
YELLOW='\033[1;33m'
NC='\033[0m'

echo -e "${BLUE}===============================================${NC}"
echo -e "${BLUE}        ZLink Full Test Suite Loader           ${NC}"
echo -e "${BLUE}===============================================${NC}"

# 1. 单元测试
echo -e "\n${YELLOW}[Step 1] 运行核心模块单元测试...${NC}"
zig build test

# 2. 检查特定关键路径测试 (如果 build.zig 有定义)
# 这里手动触发一些核心测试文件
echo -e "\n${YELLOW}[Step 2] 运行集成逻辑测试 (Integration Tests)...${NC}"
zig test tests/integration_test.zig --pkg-begin zlink src/lib.zig --pkg-end

echo -e "\n${GREEN}所有测试已通过！${NC}"
echo -e "${BLUE}===============================================${NC}"
