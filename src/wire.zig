//! OmniBuf Wire Specification v1 DRAFT-1 primitives, TZCNT prefix-varints,
//! strict UTF-8 validation, container header parsing, structural validation,
//! and Field #0 (`omnibuf.v1.SchemaMeta`) handling.

const std = @import("std");
const mem = std.mem;
const Allocator = mem.Allocator;
const simd = @import("simd.zig");

/// Unsigned integer (`[Prefix-Varint]`).
pub const WIRE_UINT: u8 = 0;
/// ZigZag-encoded signed integer (`[Prefix-Varint]`).
pub const WIRE_SINT: u8 = 1;
/// Boolean `false` in field tags (0 payload bytes), or 1-byte boolean descriptor in containers.
pub const WIRE_BOOL_FALSE: u8 = 2;
/// Boolean `true` in field tags (0 payload bytes). Invalid inside container headers.
pub const WIRE_BOOL_TRUE: u8 = 3;
/// 4-byte little-endian unsigned 32-bit integer.
pub const WIRE_FIXED32: u8 = 4;
/// 8-byte little-endian unsigned 64-bit integer.
pub const WIRE_FIXED64: u8 = 5;
/// 4-byte little-endian signed 32-bit integer.
pub const WIRE_SFIXED32: u8 = 6;
/// 8-byte little-endian signed 64-bit integer.
pub const WIRE_SFIXED64: u8 = 7;
/// 4-byte little-endian IEEE-754 `f32`.
pub const WIRE_FLOAT32: u8 = 8;
/// 8-byte little-endian IEEE-754 `f64`.
pub const WIRE_FLOAT64: u8 = 9;
/// Length-prefixed UTF-8 string (`[ByteLen][UTF-8 Bytes]`).
pub const WIRE_STRING: u8 = 10;
/// Length-prefixed raw byte slice (`[ByteLen][Raw Bytes]`).
pub const WIRE_BYTES: u8 = 11;
/// Length-prefixed nested sub-message (`[ByteLen][Sub-Packet Bytes]`).
pub const WIRE_SUB_MSG: u8 = 12;
/// Length-prefixed typed array (`[ByteLen][ElemType: 1B][Count: Prefix-Varint][Elements...]`).
pub const WIRE_ARRAY: u8 = 13;
/// Length-prefixed typed map (`[ByteLen][KeyType: 1B][ValType: 1B][Count: Prefix-Varint][Entries...]`).
pub const WIRE_MAP: u8 = 14;
/// Length-prefixed future extension (`[ByteLen][ExtType: 1B][Payload...]`).
pub const WIRE_EXTENDED: u8 = 15;

/// Maximum allowed container and sub-message recursion depth.
pub const MAX_NESTING_DEPTH: usize = 32;

/// Maximum allowed 29-bit field number (`(1 << 29) - 1`).
pub const MAX_FIELD_NUMBER: u64 = 536_870_911;

pub const Error = error{
    UnexpectedEof,
    InvalidVarint,
    InvalidTag,
    InvalidWireType,
    InvalidUtf8,
    InvalidBool,
    InvalidArrayHeader,
    InvalidMapHeader,
    InvalidField0,
    InvalidExtension,
    TrailingBytes,
    DepthLimitExceeded,
    MessageTooLarge,
    ElementLimitExceeded,
    AllocLimitExceeded,
    WireTypeMismatch,
    ShapeMismatch,
    DuplicateFieldName,
    UnknownExtension,
    NonFiniteFloat,
    BufferTooSmall,
    OutOfMemory,
};

/// Maps a signed `i32` to an unsigned `u32` using ZigZag encoding.
pub inline fn encodeZigzag32(n: i32) u32 {
    return @bitCast((n << 1) ^ (n >> 31));
}

/// Maps a ZigZag-encoded `u32` back to a signed `i32`.
pub inline fn decodeZigzag32(u: u32) i32 {
    const half: i32 = @bitCast(u >> 1);
    const sign: i32 = -@as(i32, @intCast(u & 1));
    return half ^ sign;
}

/// Maps a signed `i64` to an unsigned `u64` using ZigZag encoding.
pub inline fn encodeZigzag64(n: i64) u64 {
    return @bitCast((n << 1) ^ (n >> 63));
}

/// Maps a ZigZag-encoded `u64` back to a signed `i64`.
pub inline fn decodeZigzag64(u: u64) i64 {
    const half: i64 = @bitCast(u >> 1);
    const sign: i64 = -@as(i64, @intCast(u & 1));
    return half ^ sign;
}

/// Returns the canonical Prefix-Varint byte width (1, 2, 4, or 9) for `v`.
pub inline fn varintLen(v: u64) usize {
    if (v <= 127) return 1;
    if (v <= 16_383) return 2;
    if (v <= 536_870_911) return 4;
    return 9;
}

/// Returns the canonical container length header width (2, 4, or 9) for `sub_len`.
pub inline fn containerLenWidth(sub_len: usize) usize {
    if (sub_len <= 16_383) return 2;
    if (sub_len <= 536_870_911) return 4;
    return 9;
}

/// Encodes `v` as a Prefix-Varint into `buf`, returning the byte width (1, 2, 4, or 9).
pub inline fn encodeVarint(buf: *[9]u8, v: u64) usize {
    if (v <= 127) {
        buf[0] = @intCast((v << 1) | 1);
        return 1;
    } else if (v <= 16_383) {
        const u: u16 = @intCast((v << 2) | 2);
        mem.writeInt(u16, buf[0..2], u, .little);
        return 2;
    } else if (v <= 536_870_911) {
        const u: u32 = @intCast((v << 3) | 4);
        mem.writeInt(u32, buf[0..4], u, .little);
        return 4;
    } else {
        buf[0] = 0x00;
        mem.writeInt(u64, buf[1..9], v, .little);
        return 9;
    }
}

/// Appends `v` as a Prefix-Varint to `dst`.
pub inline fn appendVarint(allocator: Allocator, dst: *std.ArrayList(u8), v: u64) Allocator.Error!void {
    try dst.ensureUnusedCapacity(allocator, 9);
    const old_len = dst.items.len;
    const raw: *[9]u8 = @ptrCast(dst.allocatedSlice()[old_len..][0..9]);
    const n = encodeVarint(raw, v);
    dst.items.len = old_len + n;
}

/// Appends a field tag `(field_num << 4) | wire_type` as a Prefix-Varint to `dst`.
pub inline fn appendTag(allocator: Allocator, dst: *std.ArrayList(u8), field_num: u32, wire_type: u8) Allocator.Error!void {
    const tag: u64 = (@as(u64, field_num) << 4) | @as(u64, wire_type & 0x0F);
    try appendVarint(allocator, dst, tag);
}

/// Encodes `v` (`0..=16383`) as an explicit 2-byte Prefix-Varint into `dst[0..2]`.
pub inline fn putOverlong2bVarint(dst: *[2]u8, v: u16) void {
    std.debug.assert(v <= 16_383);
    const encoded: u16 = (v << 2) | 2;
    mem.writeInt(u16, dst, encoded, .little);
}

pub const VarintResult = struct {
    value: u64,
    len: usize,
};

/// Decodes a TZCNT Prefix-Varint from `data` with a 1-cycle 1-byte fast path and `@ctz` decode.
/// Rejects reserved markers where `(b0 & 0x07) == 0 and b0 != 0`.
pub inline fn decodeVarint(data: []const u8) ?VarintResult {
    if (data.len == 0) return null;
    const b0 = data[0];
    if ((b0 & 1) != 0) return .{ .value = @as(u64, b0 >> 1), .len = 1 };
    if ((b0 & 2) != 0) {
        if (data.len < 2) return null;
        return .{ .value = @as(u64, mem.readInt(u16, data[0..2], .little) >> 2), .len = 2 };
    }
    if ((b0 & 4) != 0) {
        if (data.len < 4) return null;
        return .{ .value = @as(u64, mem.readInt(u32, data[0..4], .little) >> 3), .len = 4 };
    }
    if (b0 == 0) {
        if (data.len < 9) return null;
        return .{ .value = mem.readInt(u64, data[1..9], .little), .len = 9 };
    }
    return null;
}

pub inline fn readFixed32(data: []const u8) ?u32 {
    if (data.len < 4) return null;
    return mem.readInt(u32, data[0..4], .little);
}

pub inline fn readFixed64(data: []const u8) ?u64 {
    if (data.len < 8) return null;
    return mem.readInt(u64, data[0..8], .little);
}

pub inline fn readSfixed32(data: []const u8) ?i32 {
    if (data.len < 4) return null;
    return mem.readInt(i32, data[0..4], .little);
}

pub inline fn readSfixed64(data: []const u8) ?i64 {
    if (data.len < 8) return null;
    return mem.readInt(i64, data[0..8], .little);
}

pub inline fn readFloat32(data: []const u8) ?f32 {
    const bits = readFixed32(data) orelse return null;
    return @bitCast(bits);
}

pub inline fn readFloat64(data: []const u8) ?f64 {
    const bits = readFixed64(data) orelse return null;
    return @bitCast(bits);
}

pub inline fn writeFixed32(dst: *[4]u8, v: u32) void {
    mem.writeInt(u32, dst, v, .little);
}

pub inline fn writeFixed64(dst: *[8]u8, v: u64) void {
    mem.writeInt(u64, dst, v, .little);
}

pub inline fn writeSfixed32(dst: *[4]u8, v: i32) void {
    mem.writeInt(i32, dst, v, .little);
}

pub inline fn writeSfixed64(dst: *[8]u8, v: i64) void {
    mem.writeInt(i64, dst, v, .little);
}

pub inline fn writeFloat32(dst: *[4]u8, v: f32) void {
    mem.writeInt(u32, dst, @bitCast(v), .little);
}

pub inline fn writeFloat64(dst: *[8]u8, v: f64) void {
    mem.writeInt(u64, dst, @bitCast(v), .little);
}

/// Encodes `v` as a Prefix-Varint directly at `ptr` (caller guarantees >= 9 writable bytes).
pub inline fn putVarintRaw(ptr: [*]u8, v: u64) usize {
    if (v <= 127) {
        ptr[0] = @intCast((v << 1) | 1);
        return 1;
    } else if (v <= 16_383) {
        const u: u16 = @intCast((v << 2) | 2);
        mem.writeInt(u16, ptr[0..2], u, .little);
        return 2;
    } else if (v <= 536_870_911) {
        const u: u32 = @intCast((v << 3) | 4);
        mem.writeInt(u32, ptr[0..4], u, .little);
        return 4;
    } else {
        ptr[0] = 0x00;
        mem.writeInt(u64, ptr[1..9], v, .little);
        return 9;
    }
}

/// Encodes a canonical container byte length (2, 4, or 9 bytes) directly at `ptr`.
pub inline fn putContainerLenRaw(ptr: [*]u8, sub_len: usize) usize {
    if (sub_len <= 16_383) {
        const u: u16 = (@as(u16, @intCast(sub_len)) << 2) | 2;
        mem.writeInt(u16, ptr[0..2], u, .little);
        return 2;
    } else if (sub_len <= 536_870_911) {
        const u: u32 = (@as(u32, @intCast(sub_len)) << 3) | 4;
        mem.writeInt(u32, ptr[0..4], u, .little);
        return 4;
    } else {
        ptr[0] = 0x00;
        mem.writeInt(u64, ptr[1..9], @intCast(sub_len), .little);
        return 9;
    }
}

/// Validates that `bytes` contains strictly valid UTF-8 with a hardware SIMD ASCII fast path.
pub inline fn isValidUtf8(bytes: []const u8) bool {
    if (simd.isAsciiSimd(bytes)) return true;
    return std.unicode.utf8ValidateSlice(bytes);
}

pub const TagResult = struct {
    field_num: u32,
    wire_type: u8,
    next_pos: usize,
};

/// Decodes a field tag at `data[pos..]`, validating the 29-bit field number limit before narrowing.
pub inline fn readTagAt(data: []const u8, pos: usize) ?TagResult {
    if (pos >= data.len) return null;
    const b0 = data[pos];
    if ((b0 & 1) != 0) {
        return .{
            .field_num = @as(u32, b0 >> 5),
            .wire_type = (b0 >> 1) & 0x0F,
            .next_pos = pos + 1,
        };
    }
    if ((b0 & 2) != 0) {
        if (data.len - pos < 2) return null;
        const u = mem.readInt(u16, data[pos..][0..2], .little) >> 2;
        return .{
            .field_num = @as(u32, u >> 4),
            .wire_type = @intCast(u & 0x0F),
            .next_pos = pos + 2,
        };
    }
    const vr = decodeVarint(data[pos..]) orelse return null;
    const fnum64 = vr.value >> 4;
    if (fnum64 > MAX_FIELD_NUMBER) return null;
    return .{
        .field_num = @intCast(fnum64),
        .wire_type = @intCast(vr.value & 0x0F),
        .next_pos = pos + vr.len,
    };
}

pub const SliceResult = struct {
    slice: []const u8,
    next_pos: usize,
};

/// Reads a length-prefixed slice at `data[pos..]` requiring `byte_len >= min_len`.
pub inline fn readLenSlice(data: []const u8, pos: usize, min_len: usize) ?SliceResult {
    if (pos >= data.len) return null;
    const vr = decodeVarint(data[pos..]) orelse return null;
    const start = pos + vr.len;
    const remaining = data.len - start;
    if (vr.value < min_len or vr.value > remaining) return null;
    const len: usize = @intCast(vr.value);
    return .{
        .slice = data[start .. start + len],
        .next_pos = start + len,
    };
}

/// Reads a length-prefixed UTF-8 string slice at `data[pos..]`.
pub inline fn readStrSlice(data: []const u8, pos: usize) Error!SliceResult {
    const res = readLenSlice(data, pos, 0) orelse return error.UnexpectedEof;
    if (!isValidUtf8(res.slice)) return error.InvalidUtf8;
    return res;
}

/// Returns whether `wt` is a valid 1-byte `KeyType` in a `WireMap` header.
pub inline fn isValidMapKeyWireType(wt: u8) bool {
    return switch (wt) {
        WIRE_UINT,
        WIRE_SINT,
        WIRE_BOOL_FALSE,
        WIRE_FIXED32,
        WIRE_FIXED64,
        WIRE_SFIXED32,
        WIRE_SFIXED64,
        WIRE_STRING,
        => true,
        else => false,
    };
}

/// Returns whether `wt` is a valid 1-byte `ValueType` in a `WireMap` header.
pub inline fn isValidMapValWireType(wt: u8) bool {
    return wt <= WIRE_EXTENDED and wt != WIRE_BOOL_TRUE;
}

pub const ArrayHeader = struct {
    elem_type: u8,
    count: usize,
    payload_offset: usize,
};

/// Parses and validates `[ElementType: 1B][Count: Prefix-Varint]` at the start of a `WireArray` body.
/// Rejects trailing bytes when `count == 0` and validates fixed-width element byte lengths.
pub inline fn parseArrayHeader(body: []const u8) ?ArrayHeader {
    if (body.len < 2) return null;
    const elem = body[0];
    if (elem > WIRE_EXTENDED or elem == WIRE_BOOL_TRUE) return null;
    const vr = decodeVarint(body[1..]) orelse return null;
    const pos = 1 + vr.len;
    const remaining = body.len - pos;

    const width: usize = switch (elem) {
        WIRE_BOOL_FALSE => 1,
        WIRE_FIXED32, WIRE_FLOAT32, WIRE_SFIXED32 => 4,
        WIRE_FIXED64, WIRE_FLOAT64, WIRE_SFIXED64 => 8,
        else => 0,
    };
    if (width > 0) {
        if (remaining % width != 0) return null;
        if (vr.value != remaining / width) return null;
    } else {
        if (vr.value == 0 and remaining != 0) return null;
        if (vr.value > remaining) return null;
    }
    return .{
        .elem_type = elem,
        .count = @intCast(vr.value),
        .payload_offset = pos,
    };
}

pub const MapHeader = struct {
    key_type: u8,
    val_type: u8,
    count: usize,
    payload_offset: usize,
};

/// Parses and validates `[KeyType: 1B][ValueType: 1B][Count: Prefix-Varint]` at the start of a `WireMap` body.
/// Rejects trailing bytes when `count == 0`.
pub inline fn parseMapHeader(body: []const u8) ?MapHeader {
    if (body.len < 3) return null;
    const key_wt = body[0];
    const val_wt = body[1];
    if (!isValidMapKeyWireType(key_wt) or !isValidMapValWireType(val_wt)) return null;
    const vr = decodeVarint(body[2..]) orelse return null;
    const pos = 2 + vr.len;
    const remaining = body.len - pos;
    if (vr.value == 0 and remaining != 0) return null;
    if (vr.value > remaining / 2) return null;
    return .{
        .key_type = key_wt,
        .val_type = val_wt,
        .count = @intCast(vr.value),
        .payload_offset = pos,
    };
}

/// Advances `pos` past a single field payload in O(1) time without inspecting container bodies.
pub inline fn fastSkipValue(data: []const u8, pos: usize, wt: u8) ?usize {
    switch (wt) {
        WIRE_UINT, WIRE_SINT => {
            if (pos >= data.len) return null;
            const step: usize = switch (@ctz(data[pos])) {
                0 => 1,
                1 => 2,
                2 => 4,
                8 => 9,
                else => return null,
            };
            if (data.len - pos < step) return null;
            return pos + step;
        },
        WIRE_BOOL_FALSE, WIRE_BOOL_TRUE => {
            if (pos > data.len) return null;
            return pos;
        },
        WIRE_FIXED32, WIRE_FLOAT32, WIRE_SFIXED32 => {
            if (data.len - pos < 4) return null;
            return pos + 4;
        },
        WIRE_FIXED64, WIRE_FLOAT64, WIRE_SFIXED64 => {
            if (data.len - pos < 8) return null;
            return pos + 8;
        },
        WIRE_STRING, WIRE_BYTES, WIRE_SUB_MSG, WIRE_ARRAY, WIRE_MAP, WIRE_EXTENDED => {
            const res = readLenSlice(data, pos, 0) orelse return null;
            return res.next_pos;
        },
        else => return null,
    }
}

/// Advances `pos` past a single field payload in O(1) time while checking container headers
/// (`WireArray`, `WireMap`, `WireExtended`).
pub inline fn skipValue(data: []const u8, pos: usize, wt: u8) ?usize {
    switch (wt) {
        WIRE_ARRAY => {
            const res = readLenSlice(data, pos, 2) orelse return null;
            _ = parseArrayHeader(res.slice) orelse return null;
            return res.next_pos;
        },
        WIRE_MAP => {
            const res = readLenSlice(data, pos, 3) orelse return null;
            _ = parseMapHeader(res.slice) orelse return null;
            return res.next_pos;
        },
        WIRE_EXTENDED => {
            const res = readLenSlice(data, pos, 1) orelse return null;
            return res.next_pos;
        },
        else => return fastSkipValue(data, pos, wt),
    }
}

/// Recursively validates a field payload at `data[pos..]` up to `max_depth`.
pub fn validateValue(data: []const u8, pos: usize, wt: u8, depth: usize, max_depth: usize) Error!usize {
    if (depth > max_depth) return error.DepthLimitExceeded;
    if (pos > data.len) return error.UnexpectedEof;

    switch (wt) {
        WIRE_UINT, WIRE_SINT => {
            const vr = decodeVarint(data[pos..]) orelse return error.InvalidVarint;
            return pos + vr.len;
        },
        WIRE_BOOL_FALSE, WIRE_BOOL_TRUE => return pos,
        WIRE_FIXED32, WIRE_FLOAT32, WIRE_SFIXED32 => {
            if (data.len - pos < 4) return error.UnexpectedEof;
            return pos + 4;
        },
        WIRE_FIXED64, WIRE_FLOAT64, WIRE_SFIXED64 => {
            if (data.len - pos < 8) return error.UnexpectedEof;
            return pos + 8;
        },
        WIRE_STRING => {
            const res = try readStrSlice(data, pos);
            return res.next_pos;
        },
        WIRE_BYTES => {
            const res = readLenSlice(data, pos, 0) orelse return error.UnexpectedEof;
            return res.next_pos;
        },
        WIRE_SUB_MSG => {
            const res = readLenSlice(data, pos, 0) orelse return error.UnexpectedEof;
            try validateMessageWithMaxDepth(res.slice, depth + 1, max_depth);
            return res.next_pos;
        },
        WIRE_ARRAY => {
            if (depth + 1 > max_depth) return error.DepthLimitExceeded;
            const res = readLenSlice(data, pos, 2) orelse return error.InvalidArrayHeader;
            const hdr = parseArrayHeader(res.slice) orelse return error.InvalidArrayHeader;
            var p = hdr.payload_offset;
            if (hdr.elem_type == WIRE_BOOL_FALSE) {
                if (!simd.allValidBoolBytesSimd(res.slice[p..])) return error.InvalidBool;
                return res.next_pos;
            }
            if (hdr.elem_type == WIRE_FIXED32 or hdr.elem_type == WIRE_SFIXED32 or hdr.elem_type == WIRE_FLOAT32 or
                hdr.elem_type == WIRE_FIXED64 or hdr.elem_type == WIRE_SFIXED64 or hdr.elem_type == WIRE_FLOAT64)
            {
                return res.next_pos;
            }
            if (hdr.elem_type == WIRE_STRING and hdr.count >= 4 and res.slice.len - p >= 32 and simd.isAsciiSimd(res.slice[p..])) {
                for (0..hdr.count) |_| {
                    const sres = readLenSlice(res.slice, p, 0) orelse return error.UnexpectedEof;
                    p = sres.next_pos;
                }
                if (p != res.slice.len) return error.TrailingBytes;
                return res.next_pos;
            }
            if ((hdr.elem_type == WIRE_UINT or hdr.elem_type == WIRE_SINT) and hdr.count >= 8) {
                var idx: usize = 0;
                while (idx < hdr.count) {
                    if (hdr.count - idx >= 8 and res.slice.len - p >= 8 and (res.slice[p] & 1) != 0) {
                        const k = simd.validate1ByteVarintsSimd(res.slice[p..], hdr.count - idx);
                        if (k > 0) {
                            p += k;
                            idx += k;
                            continue;
                        }
                    }
                    p = try validateContainerEntry(res.slice, p, hdr.elem_type, depth + 1, max_depth);
                    idx += 1;
                }
                if (p != res.slice.len) return error.TrailingBytes;
                return res.next_pos;
            }
            for (0..hdr.count) |_| {
                p = try validateContainerEntry(res.slice, p, hdr.elem_type, depth + 1, max_depth);
            }
            if (p != res.slice.len) return error.TrailingBytes;
            return res.next_pos;
        },
        WIRE_MAP => {
            if (depth + 1 > max_depth) return error.DepthLimitExceeded;
            const res = readLenSlice(data, pos, 3) orelse return error.InvalidMapHeader;
            const hdr = parseMapHeader(res.slice) orelse return error.InvalidMapHeader;
            var p = hdr.payload_offset;
            for (0..hdr.count) |_| {
                p = try validateContainerEntry(res.slice, p, hdr.key_type, depth + 1, max_depth);
                p = try validateContainerEntry(res.slice, p, hdr.val_type, depth + 1, max_depth);
            }
            if (p != res.slice.len) return error.TrailingBytes;
            return res.next_pos;
        },
        WIRE_EXTENDED => {
            const res = readLenSlice(data, pos, 1) orelse return error.InvalidExtension;
            return res.next_pos;
        },
        else => return error.InvalidWireType,
    }
}

fn validateContainerEntry(body: []const u8, p: usize, wt: u8, depth: usize, max_depth: usize) Error!usize {
    if (wt == WIRE_BOOL_FALSE) {
        if (p >= body.len) return error.UnexpectedEof;
        if (body[p] > 1) return error.InvalidBool;
        return p + 1;
    }
    return validateValue(body, p, wt, depth, max_depth);
}

/// Validates an entire OmniBuf message buffer recursively up to `MAX_NESTING_DEPTH`.
pub fn validateMessage(data: []const u8) Error!void {
    return validateMessageWithMaxDepth(data, 0, MAX_NESTING_DEPTH);
}

pub fn validateMessageWithMaxDepth(data: []const u8, depth: usize, max_depth: usize) Error!void {
    if (depth > max_depth) return error.DepthLimitExceeded;
    var pos: usize = 0;
    while (pos < data.len) {
        const tag = readTagAt(data, pos) orelse return error.InvalidTag;
        pos = tag.next_pos;
        if (tag.field_num == 0) {
            if (tag.wire_type != WIRE_SUB_MSG) return error.InvalidField0;
            pos = try validateField0WithMaxDepth(data, pos, depth, max_depth);
        } else {
            pos = try validateValue(data, pos, tag.wire_type, depth, max_depth);
        }
    }
}

/// Backpatches a 2-byte container length slot at `dst.items[len_pos..len_pos+2]`.
/// Payloads up to 16,383 bytes patch in place; larger payloads shift forward to 4 or 9 bytes.
pub fn backpatchContainerLen(allocator: Allocator, dst: *std.ArrayList(u8), len_pos: usize) Allocator.Error!void {
    const header_end = len_pos + 2;
    const sub_len = dst.items.len - header_end;
    if (sub_len <= 16_383) {
        putOverlong2bVarint(dst.items[len_pos..][0..2], @intCast(sub_len));
        return;
    }
    try backpatchLargeContainerLen(allocator, dst, len_pos, sub_len);
}

fn backpatchLargeContainerLen(allocator: Allocator, dst: *std.ArrayList(u8), len_pos: usize, sub_len: usize) Allocator.Error!void {
    @branchHint(.cold);
    const old_len = dst.items.len;
    if (sub_len <= 536_870_911) {
        try dst.resize(allocator, old_len + 2);
        mem.copyBackwards(u8, dst.items[len_pos + 4 .. old_len + 2], dst.items[len_pos + 2 .. old_len]);
        const u: u32 = (@as(u32, @intCast(sub_len)) << 3) | 4;
        mem.writeInt(u32, dst.items[len_pos..][0..4], u, .little);
    } else {
        try dst.resize(allocator, old_len + 7);
        mem.copyBackwards(u8, dst.items[len_pos + 9 .. old_len + 7], dst.items[len_pos + 2 .. old_len]);
        dst.items[len_pos] = 0x00;
        mem.writeInt(u64, dst.items[len_pos + 1 ..][0..8], @intCast(sub_len), .little);
    }
}

/// Backpatches a 4-byte container length slot reserved at `dst.items[len_pos..len_pos+4]`.
pub fn backpatchContainerLen4b(allocator: Allocator, dst: *std.ArrayList(u8), len_pos: usize) Allocator.Error!void {
    const header_end = len_pos + 4;
    const sub_len = dst.items.len - header_end;
    if (sub_len >= 16_384 and sub_len <= 536_870_911) {
        const u: u32 = (@as(u32, @intCast(sub_len)) << 3) | 4;
        mem.writeInt(u32, dst.items[len_pos..][0..4], u, .little);
        return;
    }
    const old_len = dst.items.len;
    if (sub_len <= 16_383) {
        mem.copyForwards(u8, dst.items[len_pos + 2 .. old_len - 2], dst.items[len_pos + 4 .. old_len]);
        dst.items.len = old_len - 2;
        putOverlong2bVarint(dst.items[len_pos..][0..2], @intCast(sub_len));
    } else {
        try dst.resize(allocator, old_len + 5);
        mem.copyBackwards(u8, dst.items[len_pos + 9 .. old_len + 5], dst.items[len_pos + 4 .. old_len]);
        dst.items[len_pos] = 0x00;
        mem.writeInt(u64, dst.items[len_pos + 1 ..][0..8], @intCast(sub_len), .little);
    }
}

// ============================================================================
// Field #0: Inline Self-Describing Schema Metadata (omnibuf.v1.SchemaMeta)
// ============================================================================

pub inline fn isValidSchemaFieldNumber(k: u64) bool {
    return k >= 1 and k <= MAX_FIELD_NUMBER;
}

/// Optional inline schema header encoded as `Field #0` (`Tag = 0x19`, `WireSubMsg = 12`).
pub const SchemaMeta = struct {
    type_name: []const u8 = "",
    fields: std.AutoHashMapUnmanaged(u32, []const u8) = .empty,
    children: std.AutoHashMapUnmanaged(u32, *SchemaMeta) = .empty,

    pub fn deinit(self: *SchemaMeta, allocator: Allocator) void {
        if (self.type_name.len > 0) allocator.free(self.type_name);
        var fit = self.fields.valueIterator();
        while (fit.next()) |v| {
            if (v.*.len > 0) allocator.free(v.*);
        }
        self.fields.deinit(allocator);
        var cit = self.children.valueIterator();
        while (cit.next()) |child_ptr| {
            child_ptr.*.deinit(allocator);
            allocator.destroy(child_ptr.*);
        }
        self.children.deinit(allocator);
        self.* = .{};
    }

    pub fn clone(self: *const SchemaMeta, allocator: Allocator) Allocator.Error!*SchemaMeta {
        const out = try allocator.create(SchemaMeta);
        out.* = .{};
        errdefer {
            out.deinit(allocator);
            allocator.destroy(out);
        }
        if (self.type_name.len > 0) {
            out.type_name = try allocator.dupe(u8, self.type_name);
        }
        var fit = self.fields.iterator();
        while (fit.next()) |entry| {
            const duped = if (entry.value_ptr.*.len > 0) try allocator.dupe(u8, entry.value_ptr.*) else "";
            errdefer if (duped.len > 0) allocator.free(duped);
            try out.fields.put(allocator, entry.key_ptr.*, duped);
        }
        var cit = self.children.iterator();
        while (cit.next()) |entry| {
            const cloned_child = try entry.value_ptr.*.clone(allocator);
            errdefer {
                cloned_child.deinit(allocator);
                allocator.destroy(cloned_child);
            }
            try out.children.put(allocator, entry.key_ptr.*, cloned_child);
        }
        return out;
    }

    /// Merges `next` into `self` (taking ownership of `next`'s contents and clearing `next`).
    pub fn mergeFrom(self: *SchemaMeta, allocator: Allocator, next: *SchemaMeta) Allocator.Error!void {
        if (next.type_name.len > 0) {
            if (self.type_name.len > 0) allocator.free(self.type_name);
            self.type_name = next.type_name;
            next.type_name = "";
        }
        var fit = next.fields.iterator();
        while (fit.next()) |entry| {
            const k = entry.key_ptr.*;
            const v = entry.value_ptr.*;
            const gop = try self.fields.getOrPut(allocator, k);
            entry.value_ptr.* = "";
            if (gop.found_existing and gop.value_ptr.*.len > 0) {
                allocator.free(gop.value_ptr.*);
            }
            gop.value_ptr.* = v;
        }
        next.fields.deinit(allocator);
        next.fields = .empty;

        var cit = next.children.iterator();
        while (cit.next()) |entry| {
            const k = entry.key_ptr.*;
            const child = entry.value_ptr.*;
            if (self.children.get(k)) |existing| {
                try existing.mergeFrom(allocator, child);
                next.children.removeByPtr(entry.key_ptr);
                child.deinit(allocator);
                allocator.destroy(child);
            } else {
                try self.children.put(allocator, k, child);
                next.children.removeByPtr(entry.key_ptr);
            }
        }
        next.children.deinit(allocator);
        next.children = .empty;
    }

    /// Appends `Field #0` (`Tag = 0x19`, `WireSubMsg = 12`) deterministically to `dst`.
    pub fn appendField0(self: *const SchemaMeta, allocator: Allocator, dst: *std.ArrayList(u8)) Error!void {
        const orig_len = dst.items.len;
        errdefer dst.items.len = orig_len;

        try dst.append(allocator, (WIRE_SUB_MSG << 1) | 1); // 0x19
        const len_pos = dst.items.len;
        try dst.appendSlice(allocator, &.{ 0, 0 });
        try self.appendBody(allocator, dst, 1);
        try backpatchContainerLen(allocator, dst, len_pos);
    }

    fn appendBody(self: *const SchemaMeta, allocator: Allocator, dst: *std.ArrayList(u8), depth: usize) Error!void {
        if (depth > MAX_NESTING_DEPTH) return error.DepthLimitExceeded;

        // Field #1: type_name (WireString = 10 -> Tag 0x35)
        if (self.type_name.len > 0) {
            if (!isValidUtf8(self.type_name)) return error.InvalidUtf8;
            try dst.append(allocator, (((1 << 4) | WIRE_STRING) << 1) | 1);
            try appendVarint(allocator, dst, self.type_name.len);
            try dst.appendSlice(allocator, self.type_name);
        }

        // Field #2: fields map<uint32, string> (WireMap = 14 -> Tag 0x5D)
        if (self.fields.count() > 0) {
            if (depth + 1 > MAX_NESTING_DEPTH) return error.DepthLimitExceeded;
            var keys: std.ArrayList(u32) = .empty;
            defer keys.deinit(allocator);
            try keys.ensureTotalCapacity(allocator, self.fields.count());
            var kit = self.fields.keyIterator();
            while (kit.next()) |kp| keys.appendAssumeCapacity(kp.*);
            mem.sort(u32, keys.items, {}, std.sort.asc(u32));

            try dst.append(allocator, (((2 << 4) | WIRE_MAP) << 1) | 1);
            const len_pos = dst.items.len;
            try dst.appendSlice(allocator, &.{ 0, 0, WIRE_UINT, WIRE_STRING });
            try appendVarint(allocator, dst, keys.items.len);
            for (keys.items) |k| {
                if (!isValidSchemaFieldNumber(k)) return error.InvalidField0;
                const name = self.fields.get(k).?;
                if (!isValidUtf8(name)) return error.InvalidUtf8;
                try appendVarint(allocator, dst, k);
                try appendVarint(allocator, dst, name.len);
                try dst.appendSlice(allocator, name);
            }
            try backpatchContainerLen(allocator, dst, len_pos);
        }

        // Field #3: children map<uint32, SchemaMeta> (WireMap = 14 -> Tag 0x7D)
        if (self.children.count() > 0) {
            if (depth + 1 > MAX_NESTING_DEPTH) return error.DepthLimitExceeded;
            var keys: std.ArrayList(u32) = .empty;
            defer keys.deinit(allocator);
            try keys.ensureTotalCapacity(allocator, self.children.count());
            var kit = self.children.keyIterator();
            while (kit.next()) |kp| keys.appendAssumeCapacity(kp.*);
            mem.sort(u32, keys.items, {}, std.sort.asc(u32));

            try dst.append(allocator, (((3 << 4) | WIRE_MAP) << 1) | 1);
            const len_pos = dst.items.len;
            try dst.appendSlice(allocator, &.{ 0, 0, WIRE_UINT, WIRE_SUB_MSG });
            try appendVarint(allocator, dst, keys.items.len);
            for (keys.items) |k| {
                if (!isValidSchemaFieldNumber(k)) return error.InvalidField0;
                const child = self.children.get(k).?;
                try appendVarint(allocator, dst, k);
                const c_len_pos = dst.items.len;
                try dst.appendSlice(allocator, &.{ 0, 0 });
                try child.appendBody(allocator, dst, depth + 2);
                try backpatchContainerLen(allocator, dst, c_len_pos);
            }
            try backpatchContainerLen(allocator, dst, len_pos);
        }
    }
};

/// Validates a `Field #0` (`WireSubMsg`) payload at `data[pos..]` with zero heap allocations.
pub fn validateField0(data: []const u8, pos: usize, depth: usize) Error!usize {
    return validateField0WithMaxDepth(data, pos, depth, MAX_NESTING_DEPTH);
}

pub fn validateField0WithMaxDepth(data: []const u8, pos: usize, depth: usize, max_depth: usize) Error!usize {
    const res = readLenSlice(data, pos, 0) orelse return error.InvalidField0;
    try validateSchemaMetaSlice(res.slice, depth + 1, max_depth);
    return res.next_pos;
}

pub fn validateSchemaMetaSlice(data: []const u8, depth: usize, max_depth: usize) Error!void {
    if (depth > max_depth) return error.DepthLimitExceeded;
    var pos: usize = 0;
    while (pos < data.len) {
        const tag = readTagAt(data, pos) orelse return error.InvalidField0;
        pos = tag.next_pos;
        switch (tag.field_num) {
            0 => return error.InvalidField0,
            1 => {
                if (tag.wire_type != WIRE_STRING) return error.InvalidField0;
                const s = try readStrSlice(data, pos);
                pos = s.next_pos;
            },
            2 => {
                if (tag.wire_type != WIRE_MAP) return error.InvalidField0;
                if (depth + 1 > max_depth) return error.DepthLimitExceeded;
                const mres = readLenSlice(data, pos, 3) orelse return error.InvalidField0;
                pos = mres.next_pos;
                const hdr = parseMapHeader(mres.slice) orelse return error.InvalidField0;
                if (hdr.key_type != WIRE_UINT or hdr.val_type != WIRE_STRING) return error.InvalidField0;
                var p = hdr.payload_offset;
                for (0..hdr.count) |_| {
                    const kr = decodeVarint(mres.slice[p..]) orelse return error.InvalidField0;
                    if (!isValidSchemaFieldNumber(kr.value)) return error.InvalidField0;
                    p += kr.len;
                    const s = try readStrSlice(mres.slice, p);
                    p = s.next_pos;
                }
                if (p != mres.slice.len) return error.TrailingBytes;
            },
            3 => {
                if (tag.wire_type != WIRE_MAP) return error.InvalidField0;
                if (depth + 1 > max_depth) return error.DepthLimitExceeded;
                const mres = readLenSlice(data, pos, 3) orelse return error.InvalidField0;
                pos = mres.next_pos;
                const hdr = parseMapHeader(mres.slice) orelse return error.InvalidField0;
                if (hdr.key_type != WIRE_UINT or hdr.val_type != WIRE_SUB_MSG) return error.InvalidField0;
                var p = hdr.payload_offset;
                for (0..hdr.count) |_| {
                    const kr = decodeVarint(mres.slice[p..]) orelse return error.InvalidField0;
                    if (!isValidSchemaFieldNumber(kr.value)) return error.InvalidField0;
                    p += kr.len;
                    const cres = readLenSlice(mres.slice, p, 0) orelse return error.InvalidField0;
                    try validateSchemaMetaSlice(cres.slice, depth + 2, max_depth);
                    p = cres.next_pos;
                }
                if (p != mres.slice.len) return error.TrailingBytes;
            },
            else => {
                pos = try validateValue(data, pos, tag.wire_type, depth, max_depth);
            },
        }
    }
}

/// Decodes a `SchemaMeta` body enforcing `max_depth` and allocation budget.
pub fn decodeSchemaMeta(
    allocator: Allocator,
    data: []const u8,
    depth: usize,
    max_depth: usize,
    rem_alloc: *usize,
) Error!SchemaMeta {
    if (depth > max_depth) return error.DepthLimitExceeded;
    var meta: SchemaMeta = .{};
    errdefer meta.deinit(allocator);

    var pos: usize = 0;
    while (pos < data.len) {
        const tag = readTagAt(data, pos) orelse return error.InvalidField0;
        pos = tag.next_pos;
        switch (tag.field_num) {
            0 => return error.InvalidField0,
            1 => {
                if (tag.wire_type != WIRE_STRING) return error.InvalidField0;
                const s = try readStrSlice(data, pos);
                try chargeAlloc(rem_alloc, s.slice.len);
                const duped = if (s.slice.len > 0) try allocator.dupe(u8, s.slice) else "";
                if (meta.type_name.len > 0) allocator.free(meta.type_name);
                meta.type_name = duped;
                pos = s.next_pos;
            },
            2 => {
                if (tag.wire_type != WIRE_MAP) return error.InvalidField0;
                if (depth + 1 > max_depth) return error.DepthLimitExceeded;
                const mres = readLenSlice(data, pos, 3) orelse return error.InvalidField0;
                pos = mres.next_pos;
                const hdr = parseMapHeader(mres.slice) orelse return error.InvalidField0;
                if (hdr.key_type != WIRE_UINT or hdr.val_type != WIRE_STRING) return error.InvalidField0;
                try chargeAlloc(rem_alloc, hdr.count *| 64);
                var p = hdr.payload_offset;
                for (0..hdr.count) |_| {
                    const kr = decodeVarint(mres.slice[p..]) orelse return error.InvalidField0;
                    if (!isValidSchemaFieldNumber(kr.value)) return error.InvalidField0;
                    p += kr.len;
                    const s = try readStrSlice(mres.slice, p);
                    try chargeAlloc(rem_alloc, s.slice.len);
                    const duped = if (s.slice.len > 0) try allocator.dupe(u8, s.slice) else "";
                    errdefer if (duped.len > 0) allocator.free(duped);
                    const gop = try meta.fields.getOrPut(allocator, @intCast(kr.value));
                    if (gop.found_existing and gop.value_ptr.*.len > 0) {
                        allocator.free(gop.value_ptr.*);
                    }
                    gop.value_ptr.* = duped;
                    p = s.next_pos;
                }
                if (p != mres.slice.len) return error.TrailingBytes;
            },
            3 => {
                if (tag.wire_type != WIRE_MAP) return error.InvalidField0;
                if (depth + 1 > max_depth) return error.DepthLimitExceeded;
                const mres = readLenSlice(data, pos, 3) orelse return error.InvalidField0;
                pos = mres.next_pos;
                const hdr = parseMapHeader(mres.slice) orelse return error.InvalidField0;
                if (hdr.key_type != WIRE_UINT or hdr.val_type != WIRE_SUB_MSG) return error.InvalidField0;
                try chargeAlloc(rem_alloc, hdr.count *| 96);

                // Duplicate keys within a single WireMap replace outright; separate Field #3 blocks merge.
                var map_children: std.AutoHashMapUnmanaged(u32, *SchemaMeta) = .empty;
                defer {
                    var vit = map_children.valueIterator();
                    while (vit.next()) |cp| {
                        cp.*.deinit(allocator);
                        allocator.destroy(cp.*);
                    }
                    map_children.deinit(allocator);
                }

                var p = hdr.payload_offset;
                for (0..hdr.count) |_| {
                    const kr = decodeVarint(mres.slice[p..]) orelse return error.InvalidField0;
                    if (!isValidSchemaFieldNumber(kr.value)) return error.InvalidField0;
                    p += kr.len;
                    const cres = readLenSlice(mres.slice, p, 0) orelse return error.InvalidField0;
                    const child_ptr = try allocator.create(SchemaMeta);
                    errdefer allocator.destroy(child_ptr);
                    child_ptr.* = try decodeSchemaMeta(allocator, cres.slice, depth + 2, max_depth, rem_alloc);
                    errdefer child_ptr.deinit(allocator);

                    const gop = try map_children.getOrPut(allocator, @intCast(kr.value));
                    if (gop.found_existing) {
                        gop.value_ptr.*.deinit(allocator);
                        allocator.destroy(gop.value_ptr.*);
                    }
                    gop.value_ptr.* = child_ptr;
                    p = cres.next_pos;
                }
                if (p != mres.slice.len) return error.TrailingBytes;

                var mit = map_children.iterator();
                while (mit.next()) |entry| {
                    const key = entry.key_ptr.*;
                    const child = entry.value_ptr.*;
                    if (meta.children.get(key)) |existing| {
                        try existing.mergeFrom(allocator, child);
                        map_children.removeByPtr(entry.key_ptr);
                        child.deinit(allocator);
                        allocator.destroy(child);
                    } else {
                        try meta.children.put(allocator, key, child);
                        map_children.removeByPtr(entry.key_ptr);
                    }
                }
                map_children.clearRetainingCapacity();
            },
            else => {
                pos = try validateValue(data, pos, tag.wire_type, depth, max_depth);
            },
        }
    }
    return meta;
}

/// Decodes and merges all `Field #0` blocks in `packet`, returning `null` if none are present.
pub fn readField0SchemaMeta(allocator: Allocator, packet: []const u8) Error!?SchemaMeta {
    var merged: ?SchemaMeta = null;
    errdefer if (merged) |*m| m.deinit(allocator);

    var pos: usize = 0;
    while (pos < packet.len) {
        const tag = readTagAt(packet, pos) orelse return error.InvalidTag;
        pos = tag.next_pos;
        if (tag.field_num == 0) {
            if (tag.wire_type != WIRE_SUB_MSG) return error.InvalidField0;
            const res = readLenSlice(packet, pos, 0) orelse return error.InvalidField0;
            var rem: usize = std.math.maxInt(usize);
            var block = try decodeSchemaMeta(allocator, res.slice, 1, MAX_NESTING_DEPTH, &rem);
            if (merged) |*existing| {
                defer block.deinit(allocator);
                try existing.mergeFrom(allocator, &block);
            } else {
                merged = block;
            }
            pos = res.next_pos;
        } else {
            pos = skipValue(packet, pos, tag.wire_type) orelse return error.UnexpectedEof;
        }
    }
    return merged;
}

inline fn chargeAlloc(rem_alloc: *usize, bytes: usize) Error!void {
    if (rem_alloc.* == std.math.maxInt(usize)) return;
    if (bytes > rem_alloc.*) return error.AllocLimitExceeded;
    rem_alloc.* -= bytes;
}

// ============================================================================
// Unit Tests
// ============================================================================

test "prefix-varint boundaries and reserved markers" {
    const testing = std.testing;
    const cases = [_]struct { val: u64, expected_len: usize }{
        .{ .val = 0, .expected_len = 1 },
        .{ .val = 1, .expected_len = 1 },
        .{ .val = 127, .expected_len = 1 },
        .{ .val = 128, .expected_len = 2 },
        .{ .val = 16_383, .expected_len = 2 },
        .{ .val = 16_384, .expected_len = 4 },
        .{ .val = 536_870_911, .expected_len = 4 },
        .{ .val = 536_870_912, .expected_len = 9 },
        .{ .val = std.math.maxInt(u64), .expected_len = 9 },
    };
    for (cases) |c| {
        var buf: [9]u8 = undefined;
        const n = encodeVarint(&buf, c.val);
        try testing.expectEqual(c.expected_len, n);
        try testing.expectEqual(c.expected_len, varintLen(c.val));
        const dec = decodeVarint(buf[0..n]).?;
        try testing.expectEqual(c.val, dec.value);
        try testing.expectEqual(n, dec.len);
    }

    // Reserved markers: (b & 0x07) == 0 and b != 0
    for ([_]u8{ 0x08, 0x10, 0x18, 0x20, 0x40, 0x80, 0xF8 }) |bad| {
        const raw = [_]u8{ bad, 0, 0, 0, 0, 0, 0, 0, 0 };
        try testing.expect(decodeVarint(&raw) == null);
    }
}

test "zigzag32 and zigzag64 roundtrip" {
    const testing = std.testing;
    const vals32 = [_]i32{ 0, -1, 1, -2, 2, -64, 64, -8192, 8192, std.math.minInt(i32), std.math.maxInt(i32) };
    for (vals32) |v| {
        try testing.expectEqual(v, decodeZigzag32(encodeZigzag32(v)));
    }
    try testing.expectEqual(@as(u32, 0), encodeZigzag32(0));
    try testing.expectEqual(@as(u32, 1), encodeZigzag32(-1));
    try testing.expectEqual(@as(u32, 2), encodeZigzag32(1));

    const vals64 = [_]i64{ 0, -1, 1, -64, 64, std.math.minInt(i64), std.math.maxInt(i64) };
    for (vals64) |v| {
        try testing.expectEqual(v, decodeZigzag64(encodeZigzag64(v)));
    }
}

test "strict UTF-8 validation" {
    const testing = std.testing;
    try testing.expect(isValidUtf8(""));
    try testing.expect(isValidUtf8("hello-world-0123456789"));
    try testing.expect(isValidUtf8("Frankfurt 🚀 日本語"));
    try testing.expect(!isValidUtf8(&.{0xFF}));
    try testing.expect(!isValidUtf8(&.{ 0xC0, 0x80 })); // overlong NUL
    try testing.expect(!isValidUtf8(&.{ 0xED, 0xA0, 0x80 })); // UTF-16 surrogate
    try testing.expect(!isValidUtf8(&.{ 0xF4, 0x90, 0x80, 0x80 })); // > U+10FFFF
    try testing.expect(!isValidUtf8(&.{ 'o', 'k', 0xE2, 0x82 })); // truncated 3-byte
}

test "container header invariants and trailing bytes" {
    const testing = std.testing;
    // Empty uint array: elem=0, count=0 -> valid
    const empty_ok = parseArrayHeader(&.{ WIRE_UINT, 0x01 }).?;
    try testing.expectEqual(@as(usize, 0), empty_ok.count);
    // Empty uint array with trailing byte -> rejected
    try testing.expect(parseArrayHeader(&.{ WIRE_UINT, 0x01, 0x00 }) == null);
    // WireBoolTrue is forbidden inside container headers
    try testing.expect(parseArrayHeader(&.{ WIRE_BOOL_TRUE, 0x01 }) == null);
    try testing.expect(parseMapHeader(&.{ WIRE_BOOL_TRUE, WIRE_UINT, 0x01 }) == null);
    try testing.expect(parseMapHeader(&.{ WIRE_STRING, WIRE_BOOL_TRUE, 0x01 }) == null);
    // Empty map with trailing byte -> rejected
    try testing.expect(parseMapHeader(&.{ WIRE_STRING, WIRE_UINT, 0x01, 0x00 }) == null);
}

test "SchemaMeta.mergeFrom and decodeSchemaMeta are OOM-safe without double-free" {
    const testing = std.testing;
    const gpa = testing.allocator;

    // Build a binary SchemaMeta packet containing two Field #3 child map blocks
    // with both overlapping and distinct child keys.
    var m1: SchemaMeta = .{};
    defer m1.deinit(gpa);
    m1.type_name = try gpa.dupe(u8, "RootA");
    try m1.fields.put(gpa, 1, try gpa.dupe(u8, "alpha"));
    try m1.fields.put(gpa, 2, try gpa.dupe(u8, "beta"));
    const c1 = try gpa.create(SchemaMeta);
    c1.* = .{};
    c1.type_name = try gpa.dupe(u8, "Child1");
    try c1.fields.put(gpa, 1, try gpa.dupe(u8, "x"));
    try m1.children.put(gpa, 10, c1);

    var m2: SchemaMeta = .{};
    defer m2.deinit(gpa);
    m2.type_name = try gpa.dupe(u8, "RootB");
    try m2.fields.put(gpa, 2, try gpa.dupe(u8, "beta2"));
    try m2.fields.put(gpa, 3, try gpa.dupe(u8, "gamma"));
    const c2a = try gpa.create(SchemaMeta);
    c2a.* = .{};
    c2a.type_name = try gpa.dupe(u8, "Child1Merged");
    try c2a.fields.put(gpa, 2, try gpa.dupe(u8, "y"));
    try m2.children.put(gpa, 10, c2a);
    const c2b = try gpa.create(SchemaMeta);
    c2b.* = .{};
    c2b.type_name = try gpa.dupe(u8, "Child2");
    try c2b.fields.put(gpa, 1, try gpa.dupe(u8, "z"));
    try m2.children.put(gpa, 20, c2b);

    var pkt1: std.ArrayList(u8) = .empty;
    defer pkt1.deinit(gpa);
    try m1.appendBody(gpa, &pkt1, 1);

    var pkt2: std.ArrayList(u8) = .empty;
    defer pkt2.deinit(gpa);
    try m2.appendBody(gpa, &pkt2, 1);

    var combined: std.ArrayList(u8) = .empty;
    defer combined.deinit(gpa);
    try combined.appendSlice(gpa, pkt1.items);
    try combined.appendSlice(gpa, pkt2.items);

    // 1. OOM sweep over decodeSchemaMeta (exercises Field #2, Field #3 map_children merge, and nested mergeFrom).
    var fail_index: usize = 0;
    while (fail_index < 256) : (fail_index += 1) {
        var fa = testing.FailingAllocator.init(gpa, .{ .fail_index = fail_index });
        var rem: usize = std.math.maxInt(usize);
        if (decodeSchemaMeta(fa.allocator(), combined.items, 1, MAX_NESTING_DEPTH, &rem)) |decoded_val| {
            var decoded = decoded_val;
            decoded.deinit(fa.allocator());
            break;
        } else |err| {
            try testing.expectEqual(error.OutOfMemory, err);
        }
    }

    // 2. OOM sweep directly over SchemaMeta.mergeFrom.
    var merge_fail: usize = 0;
    while (merge_fail < 256) : (merge_fail += 1) {
        var dst = try m1.clone(gpa);
        defer {
            dst.deinit(gpa);
            gpa.destroy(dst);
        }
        var src = try m2.clone(gpa);
        defer {
            src.deinit(gpa);
            gpa.destroy(src);
        }
        var fa = testing.FailingAllocator.init(gpa, .{ .fail_index = merge_fail });
        if (dst.mergeFrom(fa.allocator(), src)) |_| {
            break;
        } else |err| {
            try testing.expectEqual(error.OutOfMemory, err);
        }
    }
}
