#!/bin/bash

# ZLink 增强型压测脚本 (带性能分析)
# 功能：自动运行性能测试并利用 perf 收集 CPU 指标

set -e

# 颜色定义
GREEN='\033[0;32m'
BLUE='\033[0;34m'
YELLOW='\033[1;33m'
NC='\033[0m'

echo -e "${BLUE}===============================================${NC}"
echo -e "${BLUE}     ZLink Advanced Performance Benchmark      ${NC}"
echo -e "${BLUE}===============================================${NC}"

run_bench() {
    local name=$1
    local command=$2
    echo -e "\n${YELLOW}>>> [压测] ${name}${NC}"

    perf stat -e instructions,cycles,cache-misses,page-faults \
        bash -lc "$command"
}

# 1. TCP direct
run_bench "TCP Direct Benchmark" "zig build bench-tcp-direct"

# 2. UDP direct
run_bench "UDP Direct Benchmark" "zig build bench-udp-direct"

# 3. Warm benchmark (compatibility trend only)
run_bench "Warm Benchmark" "zig build bench-warm"

# 4. Perf release suite (regression-oriented)
run_bench "Perf Release Suite" "zig build test-perf-release"

echo -e "\n${BLUE}===============================================${NC}"
echo -e "${BLUE}                压测与分析完成                 ${NC}"
echo -e "${BLUE}===============================================${NC}"
