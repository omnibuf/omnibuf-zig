//! Portable hardware SIMD acceleration using Zig `@Vector` primitives.
//!
//! Lowers directly to ARM64 NEON (`umaxv`, `uminv`, `vorr`, `vand`, `vshrn`) and
//! x86_64 SSE2/AVX2 instructions, with overlapping 8-byte/4-byte SWAR fast paths
//! for short inputs (`< 16` bytes).

const std = @import("std");
const mem = std.mem;

const Vec16 = @Vector(16, u8);
const Vec16U32 = @Vector(16, u32);
const Vec16I32 = @Vector(16, i32);
const Vec16I8 = @Vector(16, i8);

inline fn load16(ptr: [*]const u8) Vec16 {
    return ptr[0..16].*;
}

/// Returns `true` iff every byte in `bytes` is 7-bit ASCII (`< 0x80`).
/// Uses 256B/64B/16B unrolled `@Vector(16, u8)` SIMD with overlapping SWAR for short strings.
pub inline fn isAsciiSimd(bytes: []const u8) bool {
    const n = bytes.len;
    const p = bytes.ptr;

    if (n < 16) {
        if (n >= 8) {
            const w0 = mem.readInt(u64, p[0..8], .little);
            const w1 = mem.readInt(u64, p[n - 8 ..][0..8], .little);
            return ((w0 | w1) & 0x8080_8080_8080_8080) == 0;
        }
        if (n >= 4) {
            const w0 = mem.readInt(u32, p[0..4], .little);
            const w1 = mem.readInt(u32, p[n - 4 ..][0..4], .little);
            return ((w0 | w1) & 0x8080_8080) == 0;
        }
        if (n == 0) return true;
        return (p[0] | p[n >> 1] | p[n - 1]) < 0x80;
    }

    if (n <= 32) {
        const v0 = load16(p);
        const v1 = load16(p + n - 16);
        return @reduce(.Max, v0 | v1) < 0x80;
    }

    return isAsciiSimdLong(bytes);
}

fn isAsciiSimdLong(bytes: []const u8) bool {
    const n = bytes.len;
    const p = bytes.ptr;
    var i: usize = 0;

    while (i + 256 <= n) : (i += 256) {
        const q = p + i;
        const a0 = (load16(q) | load16(q + 16)) | (load16(q + 32) | load16(q + 48));
        const a1 = (load16(q + 64) | load16(q + 80)) | (load16(q + 96) | load16(q + 112));
        const a2 = (load16(q + 128) | load16(q + 144)) | (load16(q + 160) | load16(q + 176));
        const a3 = (load16(q + 192) | load16(q + 208)) | (load16(q + 224) | load16(q + 240));
        if (@reduce(.Max, (a0 | a1) | (a2 | a3)) >= 0x80) return false;
    }

    var acc: Vec16 = @splat(0);
    while (i + 64 <= n) : (i += 64) {
        const q = p + i;
        acc |= (load16(q) | load16(q + 16)) | (load16(q + 32) | load16(q + 48));
    }
    while (i + 16 <= n) : (i += 16) {
        acc |= load16(p + i);
    }
    if (i < n) {
        acc |= load16(p + n - 16);
    }
    return @reduce(.Max, acc) < 0x80;
}

/// Returns `true` iff every byte in `bytes` is a canonical boolean (`0x00` or `0x01`).
pub inline fn allValidBoolBytesSimd(bytes: []const u8) bool {
    const n = bytes.len;
    const p = bytes.ptr;

    if (n < 16) {
        if (n >= 8) {
            const w0 = mem.readInt(u64, p[0..8], .little);
            const w1 = mem.readInt(u64, p[n - 8 ..][0..8], .little);
            return ((w0 | w1) & 0xFEFE_FEFE_FEFE_FEFE) == 0;
        }
        if (n >= 4) {
            const w0 = mem.readInt(u32, p[0..4], .little);
            const w1 = mem.readInt(u32, p[n - 4 ..][0..4], .little);
            return ((w0 | w1) & 0xFEFE_FEFE) == 0;
        }
        if (n == 0) return true;
        return (p[0] | p[n >> 1] | p[n - 1]) <= 1;
    }

    var i: usize = 0;
    while (i + 256 <= n) : (i += 256) {
        const q = p + i;
        const a0 = (load16(q) | load16(q + 16)) | (load16(q + 32) | load16(q + 48));
        const a1 = (load16(q + 64) | load16(q + 80)) | (load16(q + 96) | load16(q + 112));
        const a2 = (load16(q + 128) | load16(q + 144)) | (load16(q + 160) | load16(q + 176));
        const a3 = (load16(q + 192) | load16(q + 208)) | (load16(q + 224) | load16(q + 240));
        if (@reduce(.Max, (a0 | a1) | (a2 | a3)) > 1) return false;
    }

    var acc: Vec16 = @splat(0);
    while (i + 64 <= n) : (i += 64) {
        const q = p + i;
        acc |= (load16(q) | load16(q + 16)) | (load16(q + 32) | load16(q + 48));
    }
    while (i + 16 <= n) : (i += 16) {
        acc |= load16(p + i);
    }
    if (i < n) {
        acc |= load16(p + n - 16);
    }
    return @reduce(.Max, acc) <= 1;
}

/// Validates a prefix of 1-byte Prefix-Varints (LSB == 1) up to `@min(bytes.len, count)`.
/// Returns the number of consecutive 1-byte varints validated.
pub inline fn validate1ByteVarintsSimd(bytes: []const u8, count: usize) usize {
    const limit = @min(bytes.len, count);
    const p = bytes.ptr;
    const v01: Vec16 = @splat(1);
    var i: usize = 0;

    while (i + 64 <= limit) : (i += 64) {
        const q = p + i;
        const a = (load16(q) & load16(q + 16)) & (load16(q + 32) & load16(q + 48));
        if (@reduce(.Min, a & v01) == 0) break;
    }
    while (i + 16 <= limit) : (i += 16) {
        if (@reduce(.Min, load16(p + i) & v01) == 0) break;
    }
    while (i + 8 <= limit) : (i += 8) {
        const w = mem.readInt(u64, p[i..][0..8], .little);
        if ((w & 0x0101_0101_0101_0101) != 0x0101_0101_0101_0101) break;
    }
    return i;
}

/// Bulk-decodes a prefix of 1-byte unsigned Prefix-Varints (`0..=127`) from `src` into `dst`.
/// Returns the number of elements decoded.
pub inline fn decode1ByteVarintsU32Simd(src: []const u8, dst: []u32) usize {
    const limit = @min(src.len, dst.len);
    const sp = src.ptr;
    const dp = dst.ptr;
    const v01: Vec16 = @splat(1);
    const shift1: Vec16 = @splat(1);
    var i: usize = 0;

    while (i + 16 <= limit) : (i += 16) {
        const v = load16(sp + i);
        if (@reduce(.Min, v & v01) == 0) break;
        const u: Vec16 = v >> shift1;
        const wide: Vec16U32 = u;
        dp[i..][0..16].* = wide;
    }
    while (i + 8 <= limit) : (i += 8) {
        const w = mem.readInt(u64, sp[i..][0..8], .little);
        if ((w & 0x0101_0101_0101_0101) != 0x0101_0101_0101_0101) break;
        dp[i + 0] = @intCast((w >> 1) & 0x7F);
        dp[i + 1] = @intCast((w >> 9) & 0x7F);
        dp[i + 2] = @intCast((w >> 17) & 0x7F);
        dp[i + 3] = @intCast((w >> 25) & 0x7F);
        dp[i + 4] = @intCast((w >> 33) & 0x7F);
        dp[i + 5] = @intCast((w >> 41) & 0x7F);
        dp[i + 6] = @intCast((w >> 49) & 0x7F);
        dp[i + 7] = @intCast((w >> 57) & 0x7F);
    }
    return i;
}

/// Bulk-decodes a prefix of 1-byte ZigZag-encoded signed Prefix-Varints (`-64..=63`) from `src` into `dst`.
/// Returns the number of elements decoded.
pub inline fn decode1ByteVarintsI32Simd(src: []const u8, dst: []i32) usize {
    const limit = @min(src.len, dst.len);
    const sp = src.ptr;
    const dp = dst.ptr;
    const v01: Vec16 = @splat(1);
    const shift1: Vec16 = @splat(1);
    const zero_i8: Vec16I8 = @splat(0);
    var i: usize = 0;

    while (i + 16 <= limit) : (i += 16) {
        const v = load16(sp + i);
        if (@reduce(.Min, v & v01) == 0) break;
        const u: Vec16 = v >> shift1;
        const lsb_i8: Vec16I8 = @bitCast(u & v01);
        const mask: Vec16I8 = zero_i8 -% lsb_i8;
        const half_i8: Vec16I8 = @bitCast(u >> shift1);
        const s8: Vec16I8 = half_i8 ^ mask;
        const wide: Vec16I32 = s8;
        dp[i..][0..16].* = wide;
    }
    while (i + 8 <= limit) : (i += 8) {
        const w = mem.readInt(u64, sp[i..][0..8], .little);
        if ((w & 0x0101_0101_0101_0101) != 0x0101_0101_0101_0101) break;
        inline for (0..8) |k| {
            const u: u32 = @intCast((w >> (k * 8 + 1)) & 0x7F);
            const half: i32 = @bitCast(u >> 1);
            const sign: i32 = -@as(i32, @intCast(u & 1));
            dp[i + k] = half ^ sign;
        }
    }
    return i;
}

/// Bulk-encodes a prefix of `u32` values in `0..=127` into 1-byte Prefix-Varints in `dst`.
/// Returns the number of elements encoded (each taking 1 byte in `dst`).
pub inline fn encode1ByteVarintsU32Simd(src: []const u32, dst: []u8) usize {
    const limit = @min(src.len, dst.len);
    const sp = src.ptr;
    const dp = dst.ptr;
    const v01: Vec16 = @splat(1);
    const shift1: Vec16 = @splat(1);
    var i: usize = 0;

    while (i + 16 <= limit) : (i += 16) {
        const v: Vec16U32 = sp[i..][0..16].*;
        if (@reduce(.Max, v) > 127) break;
        const narrow: Vec16 = @truncate(v);
        dp[i..][0..16].* = (narrow << shift1) | v01;
    }
    return i;
}

// ============================================================================
// Unit Tests
// ============================================================================

test "isAsciiSimd across all lengths and lane boundaries" {
    const testing = std.testing;
    var buf: [300]u8 = undefined;
    @memset(&buf, 'a');

    for (0..buf.len) |len| {
        try testing.expect(isAsciiSimd(buf[0..len]));
        if (len > 0) {
            for ([_]usize{ 0, len / 2, len - 1 }) |bad_pos| {
                buf[bad_pos] = 0x80;
                try testing.expect(!isAsciiSimd(buf[0..len]));
                buf[bad_pos] = 'a';
            }
        }
    }
}

test "allValidBoolBytesSimd across all lengths and lane boundaries" {
    const testing = std.testing;
    var buf: [300]u8 = undefined;
    for (&buf, 0..) |*b, idx| b.* = @intCast(idx & 1);

    for (0..buf.len) |len| {
        try testing.expect(allValidBoolBytesSimd(buf[0..len]));
        if (len > 0) {
            for ([_]usize{ 0, len / 2, len - 1 }) |bad_pos| {
                const saved = buf[bad_pos];
                buf[bad_pos] = 2;
                try testing.expect(!allValidBoolBytesSimd(buf[0..len]));
                buf[bad_pos] = 0xFF;
                try testing.expect(!allValidBoolBytesSimd(buf[0..len]));
                buf[bad_pos] = saved;
            }
        }
    }
}

test "1-byte varint SIMD validate, decode u32, decode i32, and encode u32" {
    const testing = std.testing;

    var src_u32: [40]u32 = undefined;
    for (&src_u32, 0..) |*v, idx| v.* = @intCast(idx * 3); // 0..117 (all <= 127)

    var encoded: [40]u8 = undefined;
    const enc_n = encode1ByteVarintsU32Simd(&src_u32, &encoded);
    try testing.expectEqual(@as(usize, 32), enc_n);
    for (32..40) |i| encoded[i] = @intCast((src_u32[i] << 1) | 1);

    try testing.expectEqual(@as(usize, 40), validate1ByteVarintsSimd(&encoded, 40));

    var dec_u32: [40]u32 = undefined;
    const dec_n = decode1ByteVarintsU32Simd(&encoded, &dec_u32);
    try testing.expectEqual(@as(usize, 40), dec_n);
    try testing.expectEqualSlices(u32, &src_u32, &dec_u32);

    // Stop cleanly before a 2-byte varint at index 25
    encoded[25] = 0x02;
    try testing.expectEqual(@as(usize, 24), validate1ByteVarintsSimd(&encoded, 40));
    try testing.expectEqual(@as(usize, 24), decode1ByteVarintsU32Simd(&encoded, &dec_u32));

    // ZigZag signed i32 SIMD decode (-64..63)
    var signed_raw: [32]u8 = undefined;
    var expected_i32: [32]i32 = undefined;
    for (0..32) |i| {
        const val: i32 = @as(i32, @intCast(i * 4)) - 64;
        expected_i32[i] = val;
        const zz: u32 = @bitCast((val << 1) ^ (val >> 31));
        signed_raw[i] = @intCast((zz << 1) | 1);
    }
    var dec_i32: [32]i32 = undefined;
    try testing.expectEqual(@as(usize, 32), decode1ByteVarintsI32Simd(&signed_raw, &dec_i32));
    try testing.expectEqualSlices(i32, &expected_i32, &dec_i32);
}
