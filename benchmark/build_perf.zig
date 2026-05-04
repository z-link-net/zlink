const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});

    const zlink_module = b.createModule(.{
        .root_source_file = b.path("src/lib.zig"),
    });

    const perf_tests = b.addTest(.{
        .root_source_file = b.path("tests/perf_test.zig"),
        .target = target,
        .optimize = optimize,
    });
    perf_tests.root_module.addImport("zlink", zlink_module);

    const run_perf = b.addRunArtifact(perf_tests);
    const perf_step = b.step("perf", "Run performance tests");
    perf_step.dependOn(&run_perf.step);
}
