const std = @import("std");
const protobuf = @import("protobuf");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});

    const omnibuf_dep = b.dependency("omnibuf", .{
        .target = target,
        .optimize = optimize,
    });
    const protobuf_dep = b.dependency("protobuf", .{
        .target = target,
        .optimize = optimize,
    });

    const gen_proto = b.step("gen-proto", "Generate Zig protobuf bindings from proto/peer.proto using zig-protobuf");
    const protoc_step = protobuf.RunProtocStep.create(protobuf_dep.builder, target, .{
        .destination_directory = b.path("src/gen"),
        .source_files = &.{
            b.path("proto/peer.proto"),
        },
        .include_directories = &.{
            b.path("proto"),
        },
    });
    gen_proto.dependOn(protoc_step.step);

    const bench_exe = b.addExecutable(.{
        .name = "omnibuf-bench",
        .root_module = b.createModule(.{
            .root_source_file = b.path("src/bench_main.zig"),
            .target = target,
            .optimize = optimize,
            .imports = &.{
                .{ .name = "omnibuf", .module = omnibuf_dep.module("omnibuf") },
                .{ .name = "protobuf", .module = protobuf_dep.module("protobuf") },
            },
        }),
    });
    b.installArtifact(bench_exe);

    const run_bench = b.addRunArtifact(bench_exe);
    run_bench.step.dependOn(b.getInstallStep());
    run_bench.addPassthruArgs();
    const bench_step = b.step("run", "Run the PeerUpdate benchmark suite");
    bench_step.dependOn(&run_bench.step);
}
