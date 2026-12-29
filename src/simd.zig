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

    if (n <= 48) {
        const v0 = load16(p);
        const v1 = load16(p + 16);
        const v2 = load16(p + n - 16);
        return @reduce(.Max, (v0 | v1) | v2) < 0x80;
    }

    if (n <= 64) {
        const v0 = load16(p);
        const v1 = load16(p + 16);
        const v2 = load16(p + 32);
        const v3 = load16(p + n - 16);
        return @reduce(.Max, (v0 | v1) | (v2 | v3)) < 0x80;
    }

    return isAsciiSimdLong(bytes);
}

fn isAsciiSimdLong(bytes: []const u8) bool {
    const n = bytes.len;
    const p = bytes.ptr;
    var i: usize = 0;

    var a0: Vec16 = @splat(0);
    var a1: Vec16 = @splat(0);
    var a2: Vec16 = @splat(0);
    var a3: Vec16 = @splat(0);

    while (i + 256 <= n) : (i += 256) {
        const q = p + i;
        a0 |= (load16(q) | load16(q + 16)) | (load16(q + 32) | load16(q + 48));
        a1 |= (load16(q + 64) | load16(q + 80)) | (load16(q + 96) | load16(q + 112));
        a2 |= (load16(q + 128) | load16(q + 144)) | (load16(q + 160) | load16(q + 176));
        a3 |= (load16(q + 192) | load16(q + 208)) | (load16(q + 224) | load16(q + 240));
    }

    var acc: Vec16 = (a0 | a1) | (a2 | a3);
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

/// Copies `src` into non-overlapping `dst` while simultaneously checking whether
/// every byte is 7-bit ASCII (`< 0x80`) in a single memory read pass.
/// Returns `true` if all bytes are ASCII; returns `false` if any byte has bit 7 set
/// (all bytes are still copied; caller should run `std.unicode.utf8ValidateSlice`).
pub inline fn copyAsciiSimd(dst: [*]u8, src: []const u8) bool {
    const n = src.len;
    const p = src.ptr;

    if (n < 16) {
        if (n >= 8) {
            const w0 = mem.readInt(u64, p[0..8], .little);
            const w1 = mem.readInt(u64, p[n - 8 ..][0..8], .little);
            mem.writeInt(u64, dst[0..8], w0, .little);
            mem.writeInt(u64, dst[n - 8 ..][0..8], w1, .little);
            return ((w0 | w1) & 0x8080_8080_8080_8080) == 0;
        }
        if (n >= 4) {
            const w0 = mem.readInt(u32, p[0..4], .little);
            const w1 = mem.readInt(u32, p[n - 4 ..][0..4], .little);
            mem.writeInt(u32, dst[0..4], w0, .little);
            mem.writeInt(u32, dst[n - 4 ..][0..4], w1, .little);
            return ((w0 | w1) & 0x8080_8080) == 0;
        }
        if (n == 0) return true;
        const b0 = p[0];
        const b1 = p[n >> 1];
        const b2 = p[n - 1];
        dst[0] = b0;
        dst[n >> 1] = b1;
        dst[n - 1] = b2;
        return (b0 | b1 | b2) < 0x80;
    }

    if (n <= 32) {
        const v0 = load16(p);
        const v1 = load16(p + n - 16);
        dst[0..16].* = v0;
        dst[n - 16 ..][0..16].* = v1;
        return @reduce(.Max, v0 | v1) < 0x80;
    }

    if (n <= 48) {
        const v0 = load16(p);
        const v1 = load16(p + 16);
        const v2 = load16(p + n - 16);
        dst[0..16].* = v0;
        dst[16..32].* = v1;
        dst[n - 16 ..][0..16].* = v2;
        return @reduce(.Max, (v0 | v1) | v2) < 0x80;
    }

    if (n <= 64) {
        const v0 = load16(p);
        const v1 = load16(p + 16);
        const v2 = load16(p + 32);
        const v3 = load16(p + n - 16);
        dst[0..16].* = v0;
        dst[16..32].* = v1;
        dst[32..48].* = v2;
        dst[n - 16 ..][0..16].* = v3;
        return @reduce(.Max, (v0 | v1) | (v2 | v3)) < 0x80;
    }

    return copyAsciiSimdLong(dst, src);
}

fn copyAsciiSimdLong(dst: [*]u8, src: []const u8) bool {
    const n = src.len;
    const p = src.ptr;
    var i: usize = 0;

    var a0: Vec16 = @splat(0);
    var a1: Vec16 = @splat(0);

    while (i + 64 <= n) : (i += 64) {
        const v0 = load16(p + i);
        const v1 = load16(p + i + 16);
        const v2 = load16(p + i + 32);
        const v3 = load16(p + i + 48);
        dst[i..][0..16].* = v0;
        dst[i + 16 ..][0..16].* = v1;
        dst[i + 32 ..][0..16].* = v2;
        dst[i + 48 ..][0..16].* = v3;
        a0 |= v0 | v1;
        a1 |= v2 | v3;
    }

    var acc: Vec16 = a0 | a1;
    while (i + 16 <= n) : (i += 16) {
        const v = load16(p + i);
        dst[i..][0..16].* = v;
        acc |= v;
    }
    if (i < n) {
        const v = load16(p + n - 16);
        dst[n - 16 ..][0..16].* = v;
        acc |= v;
    }
    return @reduce(.Max, acc) < 0x80;
}

/// Deferred SIMD/SWAR ASCII accumulator that folds multiple string checks into a
/// single vector reduction and GPR high-bit test at the end of packet decoding.
pub const AsciiAcc = struct {
    vec: Vec16 = @splat(0),
    gpr: u64 = 0,

    pub inline fn add(self: *AsciiAcc, bytes: []const u8) void {
        const n = bytes.len;
        const p = bytes.ptr;
        if (n < 16) {
            if (n >= 8) {
                const w0 = mem.readInt(u64, p[0..8], .little);
                const w1 = mem.readInt(u64, p[n - 8 ..][0..8], .little);
                self.gpr |= w0 | w1;
            } else if (n >= 4) {
                const w0 = mem.readInt(u32, p[0..4], .little);
                const w1 = mem.readInt(u32, p[n - 4 ..][0..4], .little);
                self.gpr |= @as(u64, w0 | w1);
            } else if (n > 0) {
                self.gpr |= @as(u64, p[0] | p[n >> 1] | p[n - 1]);
            }
            return;
        }
        if (n <= 32) {
            self.vec |= load16(p) | load16(p + n - 16);
            return;
        }
        if (n <= 48) {
            self.vec |= (load16(p) | load16(p + 16)) | load16(p + n - 16);
            return;
        }
        if (n <= 64) {
            self.vec |= (load16(p) | load16(p + 16)) | (load16(p + 32) | load16(p + n - 16));
            return;
        }
        if (!isAsciiSimdLong(bytes)) {
            self.gpr |= 0x80;
        }
    }

    pub inline fn ok(self: AsciiAcc) bool {
        return (self.gpr & 0x8080_8080_8080_8080) == 0 and @reduce(.Max, self.vec) < 0x80;
    }
};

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
    while (i + 4 <= limit) : (i += 4) {
        const w = mem.readInt(u32, p[i..][0..4], .little);
        if ((w & 0x0101_0101) != 0x0101_0101) break;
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
    while (i + 4 <= limit) : (i += 4) {
        const w = mem.readInt(u32, sp[i..][0..4], .little);
        if ((w & 0x0101_0101) != 0x0101_0101) break;
        dp[i + 0] = @intCast((w >> 1) & 0x7F);
        dp[i + 1] = @intCast((w >> 9) & 0x7F);
        dp[i + 2] = @intCast((w >> 17) & 0x7F);
        dp[i + 3] = @intCast((w >> 25) & 0x7F);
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
    while (i + 4 <= limit) : (i += 4) {
        const w = mem.readInt(u32, sp[i..][0..4], .little);
        if ((w & 0x0101_0101) != 0x0101_0101) break;
        inline for (0..4) |k| {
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
    while (i + 8 <= limit) : (i += 8) {
        const v: @Vector(8, u32) = sp[i..][0..8].*;
        if (@reduce(.Max, v) > 127) break;
        const narrow: @Vector(8, u8) = @truncate(v);
        dp[i..][0..8].* = (narrow << @as(@Vector(8, u8), @splat(1))) | @as(@Vector(8, u8), @splat(1));
    }
    while (i + 4 <= limit) : (i += 4) {
        const v: @Vector(4, u32) = sp[i..][0..4].*;
        if (@reduce(.Max, v) > 127) break;
        const narrow: @Vector(4, u8) = @truncate(v);
        dp[i..][0..4].* = (narrow << @as(@Vector(4, u8), @splat(1))) | @as(@Vector(4, u8), @splat(1));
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

test "copyAsciiSimd across all lengths and lane boundaries" {
    const testing = std.testing;
    var src: [300]u8 = undefined;
    var dst: [300]u8 = undefined;
    for (&src, 0..) |*b, idx| b.* = @intCast('!' + (idx % 90));

    for (0..src.len) |len| {
        @memset(dst[0..len], 0);
        try testing.expect(copyAsciiSimd(&dst, src[0..len]));
        try testing.expectEqualSlices(u8, src[0..len], dst[0..len]);
        if (len > 0) {
            const saved = src[len - 1];
            src[len - 1] = 0xC3;
            try testing.expect(!copyAsciiSimd(&dst, src[0..len]));
            try testing.expectEqualSlices(u8, src[0..len], dst[0..len]);
            src[len - 1] = saved;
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
    try testing.expectEqual(@as(usize, 40), enc_n);

    try testing.expectEqual(@as(usize, 40), validate1ByteVarintsSimd(&encoded, 40));

    var dec_u32: [40]u32 = undefined;
    const dec_n = decode1ByteVarintsU32Simd(&encoded, &dec_u32);
    try testing.expectEqual(@as(usize, 40), dec_n);
    try testing.expectEqualSlices(u32, &src_u32, &dec_u32);

    // Stop cleanly before a 2-byte varint at index 25 (16 + 8 = 24, next 4-lane block hits index 25)
    encoded[25] = 0x02;
    try testing.expectEqual(@as(usize, 24), validate1ByteVarintsSimd(&encoded, 40));
    try testing.expectEqual(@as(usize, 24), decode1ByteVarintsU32Simd(&encoded, &dec_u32));

    // Verify 4-lane tail handles 6-element small arrays (e.g. 4 decoded via SWAR)
    var small_u32 = [_]u32{ 1, 2, 3, 4, 5, 6 };
    var small_enc: [6]u8 = undefined;
    try testing.expectEqual(@as(usize, 4), encode1ByteVarintsU32Simd(&small_u32, &small_enc));
    small_enc[4] = (5 << 1) | 1;
    small_enc[5] = (6 << 1) | 1;
    var small_dec: [6]u32 = @splat(0);
    try testing.expectEqual(@as(usize, 4), decode1ByteVarintsU32Simd(&small_enc, &small_dec));
    try testing.expectEqualSlices(u32, small_u32[0..4], small_dec[0..4]);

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
