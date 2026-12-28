const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});

    const omnibuf_mod = b.addModule("omnibuf", .{
        .root_source_file = b.path("src/root.zig"),
        .target = target,
        .optimize = optimize,
    });

    const conformance_exe = b.addExecutable(.{
        .name = "conformance-zig",
        .root_module = b.createModule(.{
            .root_source_file = b.path("src/conformance_main.zig"),
            .target = target,
            .optimize = optimize,
            .imports = &.{
                .{ .name = "omnibuf", .module = omnibuf_mod },
            },
        }),
    });
    b.installArtifact(conformance_exe);

    const bench_exe = b.addExecutable(.{
        .name = "omnibuf-bench",
        .root_module = b.createModule(.{
            .root_source_file = b.path("src/bench_main.zig"),
            .target = target,
            .optimize = optimize,
            .imports = &.{
                .{ .name = "omnibuf", .module = omnibuf_mod },
            },
        }),
    });
    b.installArtifact(bench_exe);

    const run_bench = b.addRunArtifact(bench_exe);
    run_bench.step.dependOn(b.getInstallStep());
    run_bench.addPassthruArgs();
    const bench_step = b.step("bench", "Run PeerUpdate benchmarks and write testdata/benchmarks.json");
    bench_step.dependOn(&run_bench.step);

    const lib_tests = b.addTest(.{
        .root_module = omnibuf_mod,
    });
    const run_lib_tests = b.addRunArtifact(lib_tests);

    const test_step = b.step("test", "Run OmniBuf unit tests");
    test_step.dependOn(&run_lib_tests.step);
}
