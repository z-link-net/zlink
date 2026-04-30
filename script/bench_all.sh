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
    local filter=$2
    echo -e "\n${YELLOW}>>> [压测] ${name}${NC}"
    
    # 运行 perf stat 获取硬件计数器信息
    # 包含：指令数、周期数、缓存缺失、缺页中断
    perf stat -e instructions,cycles,cache-misses,page-faults \
        zig build bench-warm -- --test-filter "$filter"
}

# 1. TCP TX
run_bench "TCP TX 吞吐量" "warm_tcp_tx"

# 2. TCP RX
run_bench "TCP RX 吞吐量" "warm_tcp_rx"

# 3. UDP RX
run_bench "UDP RX 吞吐量" "warm_udp_rx"

# 4. UDP TX
run_bench "UDP TX 吞吐量" "warm_udp_tx"

echo -e "\n${BLUE}===============================================${NC}"
echo -e "${BLUE}                压测与分析完成                 ${NC}"
echo -e "${BLUE}===============================================${NC}"
