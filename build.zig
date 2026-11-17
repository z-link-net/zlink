const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});

    const batch_size = b.option(u32, "batch_size", "Override default batch processing size") orelse 64;
    const options = b.addOptions();
    options.addOption(u32, "batch_size", batch_size);

    const test_filter = b.option([]const u8, "test-filter", "Skip tests that do not match filter");
    var filters_buf: [1][]const u8 = undefined;
    const filters: []const []const u8 = if (test_filter) |f| blk: {
        filters_buf[0] = f;
        break :blk filters_buf[0..1];
    } else &.{};

    const zlink_mod = b.addModule("zlink", .{
        .root_source_file = b.path("src/lib.zig"),
        .target = target,
        .optimize = optimize,
        .omit_frame_pointer = false,
        .link_libc = true,
    });
    zlink_mod.addOptions("build_options", options);

    const lib_root = b.createModule(.{
        .root_source_file = b.path("src/lib.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });
    lib_root.addOptions("build_options", options);

    const lib = b.addLibrary(.{
        .name = "zlink",
        .linkage = .static,
        .root_module = lib_root,
    });
    b.installArtifact(lib);

    const exe_root = b.createModule(.{
        .root_source_file = b.path("src/main.zig"),
        .target = target,
        .optimize = optimize,
    });
    exe_root.addImport("zlink", zlink_mod);

    const exe = b.addExecutable(.{
        .name = "zlink-demo",
        .root_module = exe_root,
    });
    b.installArtifact(exe);

    const run_step = b.step("run", "Run the demo executable");
    const run_cmd = b.addRunArtifact(exe);
    run_step.dependOn(&run_cmd.step);

    const lib_tests = b.addTest(.{
        .root_module = lib_root,
        .filters = filters,
    });

    const run_lib_tests = b.addRunArtifact(lib_tests);

    const test_step = b.step("test", "Run unit tests");

    const style_check = b.addSystemCommand(&.{ "python3", "zlstack-abi/tools/workspace/check_style.py", "--workspace-root", ".", "--project", "zlink" });
    style_check.setCwd(b.path(".."));
    test_step.dependOn(&style_check.step);
    test_step.dependOn(&run_lib_tests.step);

    const integration_test_root = b.createModule(.{
        .root_source_file = b.path("tests/integration_test.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });
    integration_test_root.addImport("zlink", zlink_mod);

    const integration_tests = b.addTest(.{
        .root_module = integration_test_root,
        .filters = filters,
    });

    const run_integration_tests = b.addRunArtifact(integration_tests);

    const integration_test_step = b.step("test-integration", "Run integration tests");
    integration_test_step.dependOn(&run_integration_tests.step);

    const perf_test_root = b.createModule(.{
        .root_source_file = b.path("tests/perf_test.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });
    perf_test_root.addImport("zlink", zlink_mod);

    const perf_tests = b.addTest(.{
        .root_module = perf_test_root,
        .filters = filters,
    });

    const run_perf_tests = b.addRunArtifact(perf_tests);

    const perf_test_step = b.step("test-perf", "Run performance tests");
    perf_test_step.dependOn(&run_perf_tests.step);

    const udp_perf_root = b.createModule(.{
        .root_source_file = b.path("tests/udp_perf_bench.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });
    udp_perf_root.addImport("zlink", zlink_mod);

    const udp_perf_exe = b.addExecutable(.{
        .name = "udp_perf_bench",
        .root_module = udp_perf_root,
    });
    const run_udp_perf = b.addRunArtifact(udp_perf_exe);
    const udp_perf_step = b.step("run-udp-perf", "Run the UDP performance benchmark");
    udp_perf_step.dependOn(&run_udp_perf.step);

    const zlink_release_mod = b.createModule(.{
        .root_source_file = b.path("src/lib.zig"),
        .target = target,
        .optimize = .ReleaseFast,
        .omit_frame_pointer = false,
        .link_libc = true,
    });
    zlink_release_mod.addOptions("build_options", options);

    const perf_release_root = b.createModule(.{
        .root_source_file = b.path("tests/perf_test.zig"),
        .target = target,
        .optimize = .ReleaseFast,
        .link_libc = true,
    });
    perf_release_root.addImport("zlink", zlink_release_mod);

    const perf_release_tests = b.addTest(.{
        .root_module = perf_release_root,
        .filters = filters,
    });
    const run_perf_release_tests = b.addRunArtifact(perf_release_tests);
    const perf_release_step = b.step("test-perf-release", "Run performance tests in ReleaseFast without listen runner");
    perf_release_step.dependOn(&run_perf_release_tests.step);

    const fuzz_smoke_root = b.createModule(.{
        .root_source_file = b.path("tests/fuzz.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });
    fuzz_smoke_root.addImport("zlink", zlink_mod);

    const fuzz_smoke_tests = b.addTest(.{
        .root_module = fuzz_smoke_root,
        .filters = filters,
    });

    const run_fuzz_smoke_tests = b.addRunArtifact(fuzz_smoke_tests);

    const fuzz_smoke_step = b.step("test-fuzz-smoke", "Run short fuzz smoke coverage tests");
    fuzz_smoke_step.dependOn(&run_fuzz_smoke_tests.step);

    // 确定性种子语料回归：仅跑结构化 grammar 用例（固定 seed），无需 libFuzzer
    // 运行时即可在 CI 复现；命中崩溃时把最小化样本落入 corpus/ 并在此回放。
    const fuzz_corpus_tests = b.addTest(.{
        .root_module = fuzz_smoke_root,
        .filters = &.{"fuzz structured"},
    });
    const run_fuzz_corpus = b.addRunArtifact(fuzz_corpus_tests);
    const fuzz_corpus_step = b.step("test-fuzz-corpus", "Replay deterministic structured-fuzz corpus regression");
    fuzz_corpus_step.dependOn(&run_fuzz_corpus.step);

    // ASAN 目标：Zig 0.16 的 `-ffuzz` 仅添加 `-lc++`、不链接 libFuzzer 运行时，
    // 故不依赖它。改用 `-fsanitize-c=full`（ASAN/UBSAN）+ tests/fuzz.zig 的 `main`
    // 实现一个确定可跑的 ASAN grammar 自 fuzz / corpus 回放二进制。为让协议栈本身
    // 受 sanitizer 保护，zlink 库需以相同 sanitizer 单独编译（仅本 step 使用）。
    // 作为独立 named step，默认 `zig build`/`zig build test` 不触发（避免无 sanitizer
    // 工具链环境破坏主构建）。
    {
        const zlink_asan_mod = b.createModule(.{
            .root_source_file = b.path("src/lib.zig"),
            .target = target,
            .optimize = .Debug,
            .omit_frame_pointer = false,
            .link_libc = true,
            .sanitize_c = .full,
        });
        zlink_asan_mod.addOptions("build_options", options);

        const fuzz_asan_root = b.createModule(.{
            .root_source_file = b.path("tests/fuzz.zig"),
            .target = target,
            .optimize = .Debug,
            .link_libc = true,
            .sanitize_c = .full,
        });
        fuzz_asan_root.addImport("zlink", zlink_asan_mod);
        fuzz_asan_root.addOptions("build_options", options);

        const fuzz_asan_exe = b.addExecutable(.{
            .name = "zlink-fuzz-asan",
            .root_module = fuzz_asan_root,
        });
        const install_fuzz_asan = b.addInstallArtifact(fuzz_asan_exe, .{});
        const fuzz_asan_step = b.step("fuzz-asan", "Build the ASAN self-fuzz / corpus-replay binary");
        fuzz_asan_step.dependOn(&install_fuzz_asan.step);
    }

    const all_tests_step = b.step("test-all", "Run correctness and integration tests");
    all_tests_step.dependOn(&run_lib_tests.step);
    all_tests_step.dependOn(&run_integration_tests.step);
    all_tests_step.dependOn(&run_fuzz_smoke_tests.step);
    all_tests_step.dependOn(&run_fuzz_corpus.step);

    const bench_tcp_root = b.createModule(.{
        .root_source_file = b.path("benchmark/benchmark_tcp.zig"),
        .target = target,
        .optimize = .ReleaseFast,
        .link_libc = true,
    });
    bench_tcp_root.addImport("zlink", zlink_release_mod);
    const bench_tcp_tests = b.addTest(.{
        .root_module = bench_tcp_root,
    });
    const run_bench_tcp_tests = b.addRunArtifact(bench_tcp_tests);
    const bench_tcp_step = b.step("bench-tcp", "Run TCP throughput benchmark (ReleaseFast)");
    bench_tcp_step.dependOn(&run_bench_tcp_tests.step);

    const bench_tcp_exe = b.addExecutable(.{
        .name = "benchmark_tcp",
        .root_module = bench_tcp_root,
    });
    const run_bench_tcp_direct = b.addRunArtifact(bench_tcp_exe);
    const bench_tcp_direct_step = b.step("bench-tcp-direct", "Run TCP benchmark executable directly");
    bench_tcp_direct_step.dependOn(&run_bench_tcp_direct.step);

    const bench_tcp_probe_root = b.createModule(.{
        .root_source_file = b.path("benchmark/benchmark_tcp_probe.zig"),
        .target = target,
        .optimize = .ReleaseFast,
        .link_libc = true,
    });
    bench_tcp_probe_root.addImport("zlink", zlink_release_mod);
    const bench_tcp_probe_exe = b.addExecutable(.{
        .name = "benchmark_tcp_probe",
        .root_module = bench_tcp_probe_root,
    });
    const run_bench_tcp_probe_direct = b.addRunArtifact(bench_tcp_probe_exe);
    const bench_tcp_probe_direct_step = b.step("bench-tcp-probe-direct", "Run TCP benchmark executable in probe mode");
    bench_tcp_probe_direct_step.dependOn(&run_bench_tcp_probe_direct.step);

    const bench_udp_root = b.createModule(.{
        .root_source_file = b.path("benchmark/benchmark_udp.zig"),
        .target = target,
        .optimize = .ReleaseFast,
        .link_libc = true,
    });
    bench_udp_root.addImport("zlink", zlink_release_mod);
    const bench_udp_tests = b.addTest(.{
        .root_module = bench_udp_root,
    });
    const run_bench_udp_tests = b.addRunArtifact(bench_udp_tests);
    const bench_udp_step = b.step("bench-udp", "Run UDP throughput benchmark (ReleaseFast)");
    bench_udp_step.dependOn(&run_bench_udp_tests.step);

    const bench_udp_exe = b.addExecutable(.{
        .name = "benchmark_udp",
        .root_module = bench_udp_root,
    });
    const run_bench_udp_direct = b.addRunArtifact(bench_udp_exe);
    const bench_udp_direct_step = b.step("bench-udp-direct", "Run UDP benchmark executable directly");
    bench_udp_direct_step.dependOn(&run_bench_udp_direct.step);

    const bench_udp_probe_root = b.createModule(.{
        .root_source_file = b.path("benchmark/benchmark_udp_probe.zig"),
        .target = target,
        .optimize = .ReleaseFast,
        .link_libc = true,
    });
    bench_udp_probe_root.addImport("zlink", zlink_release_mod);
    const bench_udp_probe_exe = b.addExecutable(.{
        .name = "benchmark_udp_probe",
        .root_module = bench_udp_probe_root,
    });
    const run_bench_udp_probe_direct = b.addRunArtifact(bench_udp_probe_exe);
    const bench_udp_probe_direct_step = b.step("bench-udp-probe-direct", "Run UDP benchmark executable in probe mode");
    bench_udp_probe_direct_step.dependOn(&run_bench_udp_probe_direct.step);

    const udp_rx_v4_root = b.createModule(.{
        .root_source_file = b.path("benchmark/benchmark_udp_rx_v4.zig"),
        .target = target,
        .optimize = .ReleaseFast,
    });
    udp_rx_v4_root.addImport("zlink", zlink_mod);
    const bench_udp_rx_v4_exe = b.addExecutable(.{
        .name = "benchmark_udp_rx_v4",
        .root_module = udp_rx_v4_root,
    });
    const run_bench_udp_rx_v4_direct = b.addRunArtifact(bench_udp_rx_v4_exe);
    const bench_udp_rx_v4_direct_step = b.step("bench-udp-rx-v4-direct", "Run UDPv4 RX benchmark executable directly");
    bench_udp_rx_v4_direct_step.dependOn(&run_bench_udp_rx_v4_direct.step);

    const udp_tx_v4_root = b.createModule(.{
        .root_source_file = b.path("benchmark/benchmark_udp_tx_v4.zig"),
        .target = target,
        .optimize = .ReleaseFast,
    });
    udp_tx_v4_root.addImport("zlink", zlink_mod);
    const bench_udp_tx_v4_exe = b.addExecutable(.{
        .name = "benchmark_udp_tx_v4",
        .root_module = udp_tx_v4_root,
    });
    const run_bench_udp_tx_v4_direct = b.addRunArtifact(bench_udp_tx_v4_exe);
    const bench_udp_tx_v4_direct_step = b.step("bench-udp-tx-v4-direct", "Run UDPv4 TX benchmark executable directly");
    bench_udp_tx_v4_direct_step.dependOn(&run_bench_udp_tx_v4_direct.step);

    const udp_tx_v6_root = b.createModule(.{
        .root_source_file = b.path("benchmark/benchmark_udp_tx_v6.zig"),
        .target = target,
        .optimize = .ReleaseFast,
    });
    udp_tx_v6_root.addImport("zlink", zlink_mod);
    const bench_udp_tx_v6_exe = b.addExecutable(.{
        .name = "benchmark_udp_tx_v6",
        .root_module = udp_tx_v6_root,
    });
    const run_bench_udp_tx_v6_direct = b.addRunArtifact(bench_udp_tx_v6_exe);
    const bench_udp_tx_v6_direct_step = b.step("bench-udp-tx-v6-direct", "Run UDPv6 TX benchmark executable directly");
    bench_udp_tx_v6_direct_step.dependOn(&run_bench_udp_tx_v6_direct.step);

    const bench_warm_root = b.createModule(.{
        .root_source_file = b.path("benchmark/benchmark_warm.zig"),
        .target = target,
        .optimize = .ReleaseFast,
        .link_libc = true,
    });
    bench_warm_root.addImport("zlink", zlink_release_mod);
    const bench_warm_tests = b.addTest(.{
        .root_module = bench_warm_root,
    });
    const run_bench_warm_tests = b.addRunArtifact(bench_warm_tests);
    const bench_warm_step = b.step("bench-warm", "Run warm benchmark (pre-heated, isolates pure protocol throughput)");
    bench_warm_step.dependOn(&run_bench_warm_tests.step);
}
