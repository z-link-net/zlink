# 10 构建、测试与基准

[← 返回 Wiki 首页](Home.md)

> 构建定义：[build.zig](../../build.zig)（346 行，逐一核对）；
> 包声明：[build.zig.zon](../../build.zig.zon)（`minimum_zig_version = 0.16.0`，
> 零外部依赖，`link_libc = true`）。

## 1. 构建产物与编译选项

| 产物 | 说明 |
|------|------|
| `zig-out/lib/libzlink.a` | 静态库（root 为 [src/lib.zig](../../src/lib.zig)） |
| `zig-out/bin/zlink-demo` | [src/main.zig](../../src/main.zig) 占位入口（打印提示：这是库不是运行时） |

| 选项 | 默认 | 说明 |
|------|------|------|
| `-Dbatch_size=N` | 64 | `ingestBatch` 的**组批深度**（`core/batch.zig` 的 `BATCH_SIZE`）；`processFrameBatch` 的向量化段宽是另一个独立的固定量 `BATCH_SEGMENT_LIMIT = 64`，调大该项不会拉大单轮向量化组大小（见 [02](02-architecture.md) §8） |
| `-Doptimize=...` | Debug | 测试/基准可按 step 覆盖（perf 类步骤内置 ReleaseFast 变体） |
| `-Dtest-filter=...` | - | 单元测试/集成/性能测试的名称过滤 |
| `zig build run` | - | 运行 demo |

## 2. 全 step 清单

**测试类**

| step | 内容 |
|------|------|
| `test` | 单元测试（当前 **286** 项；含 engine_test 3,318 行、engine_helpers、bbr_test、scoreboard_test、ndp_test 等） |
| `test-integration` | [tests/integration_test.zig](../../tests/integration_test.zig)：23 项协议端到端（三次握手/关闭/乱序/边界/错误路径/内存泄漏/批量帧/SYN 洪水） |
| `test-fuzz-smoke` | [tests/fuzz.zig](../../tests/fuzz.zig) 模糊冒烟 |
| `test-fuzz-corpus` | 确定性结构化 fuzz 语料回归（固定 seed，仅 `"fuzz structured"` 过滤器，无需 libFuzzer 运行时即可 CI 复现） |
| `test-perf` | [tests/perf_test.zig](../../tests/perf_test.zig)：14 项性能与压力回归 |
| `test-perf-release` | 同上，ReleaseFast 且不带 listen runner |
| `test-all` | test + integration + fuzz-smoke + fuzz-corpus 组合 |
| `fuzz-asan` | 构建 `zig-out/bin/zlink-fuzz-asan`：ASAN/UBSAN（`sanitize_c=.full`）自 fuzz / corpus 回放二进制。Zig 0.16 的 `-ffuzz` 仅加 `-lc++` 不链 libFuzzer，故未采用；库与测试以相同 sanitizer 单独编译 |

**基准类（direct benchmark，官方口径首选）**

| step | 源文件 |
|------|--------|
| `bench-tcp` / `bench-tcp-direct` | [benchmark/benchmark_tcp.zig](../../benchmark/benchmark_tcp.zig)（test 形式 / 可执行直跑） |
| `bench-tcp-probe-direct` | benchmark_tcp_probe.zig（探针模式，输出逐级阶段计数） |
| `bench-udp` / `bench-udp-direct` | benchmark_udp.zig |
| `bench-udp-probe-direct` | benchmark_udp_probe.zig |
| `bench-udp-rx-v4-direct` | benchmark_udp_rx_v4.zig |
| `bench-udp-tx-v4-direct` / `bench-udp-tx-v6-direct` | benchmark_udp_tx_v4/v6.zig |
| `bench-warm` | benchmark_warm.zig（预热后隔离纯协议吞吐） |

公共支撑：[benchmark_common.zig](../../benchmark/benchmark_common.zig)、
`build_perf.zig`、`benchmark_udp_tx_v6.zig` 等 10 个文件。
README 强调：direct benchmark 输出**必须能解释热路径结果**，至少覆盖
queue/ring/event/pool/reassembly 真实统计（对应 `Stats` 的 stage_* 诊断计数器）。

## 3. 本地 CI 门禁：script/ci_gate.sh

> 注意：目录名是 `script/`（单数）。README 快速开始已同步为 `./script/ci_gate.sh`
> （2026-10-30 修正了此前的 `./scripts/` 误写；`scripts` 仅为指向 `script` 的软链）。

Fail-Closed 设计（`set -Eeuo pipefail`），阶段化执行并落盘日志
（`CI_GATE_LOG_ROOT`，默认 `/tmp/zlink_ci_gate_runs`）：

| 阶段 | 命令 | 门禁性质 |
|------|------|----------|
| 1 | `git diff --check` 静态差异 | 硬 |
| 2 | `zig build test --summary all` | 硬 |
| 2b | `zig build test -Doptimize=ReleaseSafe` | 硬 |
| 3 | `zig build test-integration` | 硬 |
| 4 | `zig build test-fuzz-smoke` | 硬 |
| 4b | fuzz-smoke @ ReleaseSafe | 软 |
| 4c | `zig build test-fuzz-corpus` | 硬 |
| 4d | `fuzz-asan` 二进制 ASAN 跑 120s | 软 |
| 5 | `zig build test-perf`（14 项） | 硬（`--skip-perf` 跳过） |
| 6 | `zig build test-perf-release` | 可选（`--perf-release` / `--all`） |

辅助脚本：`script/test_all.sh`、`script/bench_all.sh`、
`script/zlstack_zlink_only_server.zig`（zlink-only 回归服务器）、`script/patch.py`。
CI 工作流：[.github/workflows/](../../.github/workflows/)。

## 4. 测试目录其余成员

| 文件 | 用途 |
|------|------|
| [tests/ooo_perf_bench.zig](../../tests/ooo_perf_bench.zig) | 乱序重组性能对比（三模式） |
| [tests/udp_perf_bench.zig](../../tests/udp_perf_bench.zig) | `run-udp-perf` 步骤的 UDP 基准可执行程序 |

## 5. Zig 0.16 测试输出判读提示

体系内其他仓库已验证的经验：`zig build test` 有时输出 `failed command` 但实际
测试全部通过（输出截断假象），判读时以 `--summary all` 的用例计数与退出码为准。

## 6. 推荐验证流程

```bash
cd zlink
./script/ci_gate.sh                 # 提交前全链路门禁
zig build test -Dtest-filter="tcp"  # 迭代中快速过滤
zig build bench-tcp-direct          # 性能回归（ReleaseFast）
```

压测方法论与分层回归的体系级约定见
[docs/pressure_testing_methodology.md](../../../docs/pressure_testing_methodology.md)、
[docs/regression-test-guide.md](../../../docs/regression-test-guide.md)。

各类失败现象的处置路径见 [17 故障排查 FAQ](17-troubleshooting.md)。

---

**上一章**：[09 内存与时序子系统](09-memory-timer.md) ｜ **下一章**：[11 外部集成指南](11-integration.md) ｜ **返回**：[Wiki 首页](Home.md)
