# omnibuf-zig

[![CI](https://github.com/omnibuf/omnibuf-zig/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/omnibuf/omnibuf-zig/actions/workflows/ci.yml?query=branch%3Amain)
[![GitHub Release](https://img.shields.io/github/v/release/omnibuf/omnibuf-zig)](https://github.com/omnibuf/omnibuf-zig/releases/latest)
[![OmniBuf Spec: v1 DRAFT-1](https://img.shields.io/badge/OmniBuf%20Spec-v1%20DRAFT--1-FF4F18)](https://omnibuf.com/spec)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](./LICENSE)
[![Website](https://img.shields.io/badge/website-omnibuf.com-111111?style=flat&labelColor=111111&color=D4FF33)](https://omnibuf.com)

Pure Zig implementation of [OmniBuf Wire Specification v1 DRAFT-1](https://omnibuf.com/spec) with zero external dependencies, `comptime` struct reflection codecs, zero-copy `Opaque` views, and schema-less `decodeBlind` inspection.

## Install

Fetch `omnibuf` into `build.zig.zon` with the Zig package manager:

```bash
zig fetch --save https://github.com/omnibuf/omnibuf-zig/releases/latest/download/omnibuf-zig.tar.gz
```

Then wire the `"omnibuf"` module in `build.zig`:

```zig
const omnibuf_dep = b.dependency("omnibuf", .{
    .target = target,
    .optimize = optimize,
});
exe.root_module.addImport("omnibuf", omnibuf_dep.module("omnibuf"));
```

Targets Zig `0.17.1`.

## Quick usage

```zig
const std = @import("std");
const omnibuf = @import("omnibuf");

const PeerEvent = struct {
    pub const omnibuf_type_name = "PeerEvent";
    pub const omnibuf_fields = .{
        .asn = .{ .id = 1, .name = "asn" },
        .router_id = .{ .id = 2, .name = "router_id" },
        .rssi_dbm = .{ .id = 4, .name = "rssi_dbm", .wire = omnibuf.WireOverride.sint },
    };

    asn: u32 = 0,
    router_id: []const u8 = "",
    rssi_dbm: i32 = 0,
};

pub fn example(allocator: std.mem.Allocator) !void {
    const encoded = try omnibuf.marshalWithOptions(
        allocator,
        PeerEvent{ .asn = 64512, .router_id = "edge-rtr-fra01", .rssi_dbm = -62 },
        .{ .self_describing = true },
    );
    defer allocator.free(encoded);

    var decoded = try omnibuf.unmarshal(allocator, PeerEvent, encoded);
    defer omnibuf.deinitDecoded(allocator, &decoded);

    const view = omnibuf.Opaque.init(encoded);
    const router = view.getString(2).?;
    _ = router;
}
```

## Architecture

- **Wire primitives (`src/wire.zig`):** TZCNT prefix-varints using `@ctz`, reserved marker rejection (`(b & 0x07) == 0 and b != 0`), strict UTF-8 validation via `std.unicode.utf8ValidateSlice`, ZigZag 32/64 helpers, little-endian fixed/float codecs, and `Field #0` (`omnibuf.v1.SchemaMeta`) handling.
- **Portable hardware SIMD (`src/simd.zig`):** `@Vector(16, u8)` / `@Vector(16, u32)` / `@Vector(16, i32)` kernels (lowering directly to ARM64 NEON and x86_64 SSE2/AVX2) with overlapping SWAR tails for ASCII validation, canonical boolean checks, and bulk 1-byte varint validation, encoding, and decoding.
- **Single-pass encoding (`src/encoder.zig`):** `Encoder` backpatches container byte lengths in place up to 16,383 bytes and expands seamlessly to 4-byte or 9-byte headers. `FixedBufferEncoder` encodes directly into caller-owned stack slices with zero heap allocation.
- **Strict decoding (`src/decoder.zig`):** Enforces `MAX_NESTING_DEPTH = 32`, canonical `0x00`/`0x01` container booleans, mandatory 1-byte subtype headers on `WireExtended`, trailing-byte rejection even when `count == 0`, and configurable `DecodeOptions` resource limits.
- **Comptime struct codec (`src/comptime_codec.zig`):** Inspects `pub const omnibuf_fields` at compile time to emit exact-size raw-pointer encoders and two-phase canonical-order ascending unmarshalers with seamless fallback to the general tag-switch decoder. Supports `marshalBuf` (zero-alloc) and `unmarshalBorrowed` (zero-copy string/byte views).
- **Zero-copy `Opaque` views (`src/opaque.zig`):** Hops field headers in O(1) using branchless `@ctz` length skips. `Cursor`, `spliceField`, `spliceFieldBuf`, `spliceFieldWithWriter`, and `OpaqueEditor` rewrite modified fields in a single allocation while copying clean byte spans verbatim.
- **Schema-less inspection (`src/blind.zig`):** `decodeBlind` and `decodeBlindJson` run a preliminary `Field #0` scan pass so trailing schema metadata resolves earlier fields. JSON output uses exact 64-bit integers, Ryu shortest floats via `std.fmt.float.render`, Base64 byte payloads, and UTF-8 byte-ordered keys.

## Development

```bash
just fmt          # format Zig sources
just test         # run unit tests in Debug and ReleaseFast modes
just conformance  # run cross-language conformance-runner (blind,struct tiers)
just bench        # run ReleaseFast PeerUpdate benchmarks -> testdata/benchmarks.json
just pack-tarball # package dist/ tarball and run downstream zig fetch + consumer smoke test
just ci           # fmt-check, lint, build, test, conformance
```

## License

Apache-2.0
