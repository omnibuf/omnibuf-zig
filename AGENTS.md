# AGENTS.md

Repository instructions for AI coding agents working in `omnibuf-zig`.

## Toolchain Setup

Tool versions live in `mise.toml` (`zig = "0.17.1"`, `just = "1.60.0"`, `buf = "1.76.0"`, `protobuf = "37.1"`). Load the environment shims before invoking CLI commands:

```bash
export PATH="$HOME/.local/share/mise/shims:/opt/homebrew/bin:/usr/local/bin:$PATH"
eval "$(mise env)"
```

## Repository Layout

- `src/wire.zig`: Wire types (`0..15`), `@ctz` TZCNT prefix-varints, strict UTF-8 validation, ZigZag, and `Field #0` (`SchemaMeta`).
- `src/encoder.zig` & `src/decoder.zig`: Single-pass container backpatching encoder, zero-alloc `FixedBufferEncoder`, and bounds-checked zero-copy decoder.
- `src/comptime_codec.zig`: Comptime struct reflection codec (`marshal`, `marshalInto`, `marshalBuf`, `unmarshal`, `unmarshalBorrowed`, `unmarshalBorrowedLeaky`).
- `src/blind.zig`: Schema-less `decodeBlind` and deterministic `decodeBlindJson`.
- `src/opaque.zig`: Zero-copy `Opaque` header-hop views and in-place field splicing.
- `src/conformance_main.zig`: Stdin/stdout length-prefixed binary conformance adapter (`blind` and `struct` tiers).
- `benchmarks/`: Isolated benchmark package (`benchmarks/build.zig.zon` depends on `..` and `Arwalk/zig-protobuf` `v7.0.0`, keeping root `build.zig.zon` zero-dependency) writing `testdata/benchmarks.json`.

## Wire Format Invariants

1. TZCNT Prefix-Varints reject reserved markers where `(b & 0x07) == 0 and b != 0`. Non-minimal encodings remain valid.
2. Strings enforce strict UTF-8 validation via `std.unicode.utf8ValidateSlice`.
3. `WireArray` and `WireMap` headers enforce `MAX_NESTING_DEPTH = 32` and reject trailing bytes even when `count == 0`.
4. `WireBool` inside arrays and maps requires canonical `0x00` or `0x01` element bytes.
5. `WireExtended` (`15`) carries a mandatory 1-byte subtype header (`0x00..0xFF`); zero-byte payloads fail validation.
6. `Field #0` (`SchemaMeta`) requires `WireSubMsg` and is discovered in a preliminary scan pass during `decodeBlind`.

## Required Verification Gate

Run `just fmt` and `just ci` after every code change:

```bash
just fmt
just ci
```

`just ci` executes `zig fmt --check .`, builds `Debug`/`ReleaseSafe`/`ReleaseFast`, runs all 27 leak-checked unit tests in `Debug` and `ReleaseFast`, and runs all 482 cross-language conformance cases (`0 skipped, 0 failed`).

## Documentation & Copy Style

- Never use em-dashes anywhere in Zig comments, commit messages, or Markdown files.
- Keep inline code comments short and omit trailing periods on 2-3 word comments.
- Mix crisp 5-9 word sentences with detailed technical explanations.
