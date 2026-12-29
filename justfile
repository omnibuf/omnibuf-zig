# List available recipes
default:
    @just --list

# Build the library and conformance-zig executable
build:
    zig build

# Build release binaries
build-release:
    zig build -Doptimize=ReleaseFast

# Run all Zig unit tests in Debug and ReleaseFast modes
test:
    zig build test --summary all
    zig build test -Doptimize=ReleaseFast --summary all

# Run the cross-language OmniBuf conformance suite (blind and struct tiers)
conformance:
    #!/usr/bin/env bash
    set -euo pipefail
    zig build -Doptimize=ReleaseFast
    if [[ -n "${CONFORMANCE_RUNNER:-}" ]]; then
        RUNNER="$CONFORMANCE_RUNNER"
    elif [[ -x "../omnibuf-go/bin/conformance-runner" ]]; then
        RUNNER="../omnibuf-go/bin/conformance-runner"
    elif command -v conformance-runner >/dev/null 2>&1; then
        RUNNER="conformance-runner"
    elif command -v go >/dev/null 2>&1; then
        exec go run github.com/omnibuf/omnibuf-go/cmd/conformance-runner@v0.2.17 -tier blind,struct ./zig-out/bin/conformance-zig
    else
        echo "conformance-runner binary not found; set CONFORMANCE_RUNNER or install conformance-runner" >&2
        exit 1
    fi
    "$RUNNER" -tier blind,struct ./zig-out/bin/conformance-zig

# Regenerate Zig Protobuf bindings for benchmarks using Arwalk/zig-protobuf
gen-bench-proto:
    cd benchmarks && zig build gen-proto

# Run the PeerUpdate benchmark suite in ReleaseFast mode and write testdata/benchmarks.json
bench:
    cd benchmarks && zig build -Doptimize=ReleaseFast && ./zig-out/bin/omnibuf-bench ../testdata/benchmarks.json

# Package a clean Zig tarball into dist/ and verify zig fetch + downstream consumer import
pack-tarball:
    #!/usr/bin/env bash
    set -euo pipefail
    VERSION="${VERSION:-$(sed -n 's/^[[:space:]]*\.version = "\([^"]*\)".*/\1/p' build.zig.zon | head -n 1)}"
    if [[ -z "$VERSION" ]]; then
        echo "failed to read .version from build.zig.zon" >&2
        exit 1
    fi
    ARCHIVE_NAME="omnibuf-zig-${VERSION}"
    TARBALL="dist/${ARCHIVE_NAME}.tar.gz"
    STAGE="dist/${ARCHIVE_NAME}"
    rm -rf "$STAGE" "$TARBALL"
    mkdir -p "$STAGE"
    cp build.zig build.zig.zon LICENSE README.md "$STAGE/"
    cp -R src "$STAGE/src"
    COPYFILE_DISABLE=1 tar -C dist -czf "$TARBALL" "$ARCHIVE_NAME"
    rm -rf "$STAGE"

    ABS_TARBALL="$(cd dist && pwd)/${ARCHIVE_NAME}.tar.gz"
    PKG_HASH="$(zig fetch "$ABS_TARBALL")"
    echo "Packed ${TARBALL} (zig package hash: ${PKG_HASH})"

    TMP_DIR="$(mktemp -d)"
    trap 'rm -rf "$TMP_DIR"' EXIT
    mkdir -p "$TMP_DIR/src"
    tar -C "$TMP_DIR" -xzf "$ABS_TARBALL"

    cat > "$TMP_DIR/build.zig.zon" <<EOF
    .{
        .name = .omnibuf_consumer_smoke,
        .version = "0.0.0",
        .fingerprint = 0xeffdcd6f20b5da75,
        .minimum_zig_version = "0.17.1",
        .dependencies = .{
            .omnibuf = .{
                .path = "${ARCHIVE_NAME}",
            },
        },
        .paths = .{
            "build.zig",
            "build.zig.zon",
            "src",
        },
    }
    EOF

    cat > "$TMP_DIR/build.zig" <<'EOF'
    const std = @import("std");

    pub fn build(b: *std.Build) void {
        const target = b.standardTargetOptions(.{});
        const optimize = b.standardOptimizeOption(.{});
        const omnibuf_dep = b.dependency("omnibuf", .{
            .target = target,
            .optimize = optimize,
        });
        const exe = b.addExecutable(.{
            .name = "consumer-smoke",
            .root_module = b.createModule(.{
                .root_source_file = b.path("src/main.zig"),
                .target = target,
                .optimize = optimize,
                .imports = &.{
                    .{ .name = "omnibuf", .module = omnibuf_dep.module("omnibuf") },
                },
            }),
        });
        const run_cmd = b.addRunArtifact(exe);
        const run_step = b.step("run", "Run consumer smoke test");
        run_step.dependOn(&run_cmd.step);
    }
    EOF

    cat > "$TMP_DIR/src/main.zig" <<'EOF'
    const std = @import("std");
    const omnibuf = @import("omnibuf");

    const Ping = struct {
        pub const omnibuf_type_name = "Ping";
        pub const omnibuf_fields = .{
            .id = .{ .id = 1, .name = "id" },
            .msg = .{ .id = 2, .name = "msg" },
            .delta = .{ .id = 3, .name = "delta", .wire = omnibuf.WireOverride.sint },
        };
        id: u32 = 0,
        msg: []const u8 = "",
        delta: i32 = 0,
    };

    pub fn main(init: std.process.Init) !void {
        const alloc = init.gpa;
        const orig = Ping{ .id = 7, .msg = "hello-zig-pkg", .delta = -42 };
        const encoded = try omnibuf.marshalWithOptions(alloc, orig, .{ .self_describing = true });
        defer alloc.free(encoded);

        var decoded = try omnibuf.unmarshal(alloc, Ping, encoded);
        defer omnibuf.deinitDecoded(alloc, &decoded);
        if (decoded.id != 7 or decoded.delta != -42 or !std.mem.eql(u8, decoded.msg, "hello-zig-pkg")) {
            return error.RoundTripMismatch;
        }

        const view = omnibuf.Opaque.init(encoded);
        const raw_msg = view.getString(2) orelse return error.MissingField;
        if (!std.mem.eql(u8, raw_msg, "hello-zig-pkg")) return error.OpaqueMismatch;

        const js = try omnibuf.decodeBlindJson(alloc, encoded);
        defer alloc.free(js);
        if (std.mem.indexOf(u8, js, "\"hello-zig-pkg\"") == null) return error.BlindMismatch;
    }
    EOF

    (cd "$TMP_DIR" && zig build run)
    echo "Consumer smoke test passed for ${TARBALL}"

# Format all Zig source files in place
fmt:
    zig fmt build.zig build.zig.zon src benchmarks/build.zig benchmarks/build.zig.zon benchmarks/src

# Check Zig source formatting without modifying files
fmt-check:
    zig fmt --check build.zig build.zig.zon src benchmarks/build.zig benchmarks/build.zig.zon benchmarks/src

# Verify strict compilation across debug and release targets
lint:
    zig build -Doptimize=Debug
    zig build -Doptimize=ReleaseSafe
    zig build -Doptimize=ReleaseFast

# Run the complete CI verification pipeline
ci: fmt-check lint build test conformance
