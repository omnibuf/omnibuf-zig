//! Comptime struct reflection codec for OmniBuf Wire Specification v1 DRAFT-1.
//!
//! Inspects `pub const omnibuf_fields` (or falls back to 1-based field order) at
//! compile time to generate:
//! - Exact-size single-allocation raw-pointer encoders with comptime tag bytes
//!   and SIMD UTF-8 / bulk varint acceleration.
//! - Go-style two-phase canonical-order ascending unmarshalers with inline 1-byte
//!   varint decoding, bulk SIMD ASCII checks, and SIMD packed array decoding,
//!   falling back seamlessly to a full tag-switch decoder for out-of-order,
//!   unknown, Field #0, or non-ASCII inputs.

const std = @import("std");
const mem = std.mem;
const Allocator = mem.Allocator;
const wire = @import("wire.zig");
const simd = @import("simd.zig");
const encoder_mod = @import("encoder.zig");
const decoder_mod = @import("decoder.zig");

pub const Error = wire.Error;
pub const EncodeOptions = encoder_mod.EncodeOptions;
pub const DecodeOptions = decoder_mod.DecodeOptions;

/// Optional wire-encoding override for a struct field.
pub const WireOverride = enum {
    default,
    uint,
    sint,
    fixed32,
    fixed64,
    sfixed32,
    sfixed64,
    bytes,
};

/// Compile-time metadata descriptor for a single struct field inside `pub const omnibuf_fields`.
pub const FieldMeta = struct {
    id: u32,
    name: ?[]const u8 = null,
    wire: WireOverride = .default,
    key_wire: WireOverride = .default,
    omitempty: bool = false,
};

fn getFieldMeta(comptime T: type, comptime field_index: usize, comptime field_name: []const u8) struct {
    id: u32,
    schema_name: []const u8,
    wire_override: WireOverride,
    key_wire_override: WireOverride,
    omitempty: bool,
} {
    if (@hasDecl(T, "omnibuf_fields")) {
        const decl = T.omnibuf_fields;
        if (@hasField(@TypeOf(decl), field_name)) {
            const raw = @field(decl, field_name);
            const R = @TypeOf(raw);
            const id: u32 = raw.id;
            if (id < 1 or id > wire.MAX_FIELD_NUMBER) {
                @compileError("omnibuf field id out of valid range 1..536870911");
            }
            const schema_name: []const u8 = if (@hasField(R, "name"))
                (if (@typeInfo(@TypeOf(raw.name)) == .optional) (raw.name orelse field_name) else raw.name)
            else
                field_name;
            const w_ov: WireOverride = if (@hasField(R, "wire")) raw.wire else .default;
            const kw_ov: WireOverride = if (@hasField(R, "key_wire")) raw.key_wire else .default;
            const oe: bool = if (@hasField(R, "omitempty")) raw.omitempty else false;
            return .{
                .id = id,
                .schema_name = schema_name,
                .wire_override = w_ov,
                .key_wire_override = kw_ov,
                .omitempty = oe,
            };
        }
    }
    return .{
        .id = @intCast(field_index + 1),
        .schema_name = field_name,
        .wire_override = .default,
        .key_wire_override = .default,
        .omitempty = false,
    };
}

fn getTypeName(comptime T: type) []const u8 {
    if (@hasDecl(T, "omnibuf_type_name")) {
        const full: []const u8 = T.omnibuf_type_name;
        if (mem.lastIndexOfScalar(u8, full, '.')) |dot| {
            return full[dot + 1 ..];
        }
        return full;
    }
    const full = @typeName(T);
    if (mem.lastIndexOfScalar(u8, full, '.')) |dot| {
        return full[dot + 1 ..];
    }
    return full;
}

fn isByteSlice(comptime T: type) bool {
    return T == []const u8 or T == []u8;
}

fn isMapType(comptime T: type) bool {
    return switch (@typeInfo(T)) {
        .@"struct" => @hasDecl(T, "KV") and @hasDecl(T, "put") and @hasDecl(T, "iterator") and @hasDecl(T, "count"),
        else => false,
    };
}

fn isMessageStruct(comptime T: type) bool {
    return @typeInfo(T) == .@"struct" and !isMapType(T);
}

fn isSliceType(comptime T: type) bool {
    return switch (@typeInfo(T)) {
        .pointer => |p| p.size == .slice,
        else => false,
    };
}

fn isSingleStructPtr(comptime T: type) bool {
    return switch (@typeInfo(T)) {
        .pointer => |p| p.size == .one and isMessageStruct(p.child),
        else => false,
    };
}

fn scalarWireType(comptime T: type, comptime ov: WireOverride) u8 {
    return switch (ov) {
        .uint => wire.WIRE_UINT,
        .sint => wire.WIRE_SINT,
        .fixed32 => if (@typeInfo(T) == .int and @typeInfo(T).int.signedness == .signed) wire.WIRE_SFIXED32 else wire.WIRE_FIXED32,
        .fixed64 => if (@typeInfo(T) == .int and @typeInfo(T).int.signedness == .signed) wire.WIRE_SFIXED64 else wire.WIRE_FIXED64,
        .sfixed32 => wire.WIRE_SFIXED32,
        .sfixed64 => wire.WIRE_SFIXED64,
        .bytes => wire.WIRE_BYTES,
        .default => switch (@typeInfo(T)) {
            .bool => wire.WIRE_BOOL_FALSE,
            .int => |info| if (info.signedness == .unsigned) wire.WIRE_UINT else wire.WIRE_SINT,
            .float => |info| if (info.bits == 32) wire.WIRE_FLOAT32 else wire.WIRE_FLOAT64,
            .pointer => |p| if (p.size == .slice and p.child == u8) wire.WIRE_STRING else @compileError("unsupported scalar pointer type: " ++ @typeName(T)),
            else => @compileError("unsupported scalar type: " ++ @typeName(T)),
        },
    };
}

fn elemWireType(comptime T: type, comptime ov: WireOverride) u8 {
    if (isMessageStruct(T) or isSingleStructPtr(T)) return wire.WIRE_SUB_MSG;
    if (isMapType(T)) return wire.WIRE_MAP;
    if (isByteSlice(T)) return if (ov == .bytes) wire.WIRE_BYTES else wire.WIRE_STRING;
    if (isSliceType(T)) return wire.WIRE_ARRAY;
    return scalarWireType(T, ov);
}

fn comptimeTagLen(comptime field_num: u32, comptime wt: u8) usize {
    const tag: u64 = (@as(u64, field_num) << 4) | @as(u64, wt & 0x0F);
    return wire.varintLen(tag);
}

fn comptimeTagBytes(comptime field_num: u32, comptime wt: u8) [comptimeTagLen(field_num, wt)]u8 {
    const tag: u64 = (@as(u64, field_num) << 4) | @as(u64, wt & 0x0F);
    var tmp: [9]u8 = undefined;
    const n = wire.encodeVarint(&tmp, tag);
    var out: [comptimeTagLen(field_num, wt)]u8 = undefined;
    @memcpy(&out, tmp[0..n]);
    return out;
}

/// Comptime predicate: true when `T` is an acyclic, map-free struct up to depth 3
/// eligible for single-allocation exact-size raw-pointer encoding.
fn isFastExactEncodable(comptime T: type, comptime depth: usize) bool {
    if (depth > 3 or !isMessageStruct(T)) return false;
    const info = @typeInfo(T).@"struct";
    inline for (info.field_types) |FT| {
        if (!isFastExactField(FT, depth)) return false;
    }
    return true;
}

fn isFastExactField(comptime FT: type, comptime depth: usize) bool {
    if (@typeInfo(FT) == .optional) {
        return isFastExactField(@typeInfo(FT).optional.child, depth);
    }
    if (isSingleStructPtr(FT) or isMapType(FT)) return false;
    if (isMessageStruct(FT)) return isFastExactEncodable(FT, depth + 1);
    if (isByteSlice(FT)) return true;
    if (isSliceType(FT)) {
        const Elem = @typeInfo(FT).pointer.child;
        if (isSingleStructPtr(Elem) or isMapType(Elem)) return false;
        if (isMessageStruct(Elem)) return isFastExactEncodable(Elem, depth + 1);
        if (isByteSlice(Elem)) return true;
        if (isSliceType(Elem)) return false;
        return true;
    }
    return true;
}

/// Comptime predicate: true when `T` is eligible for Go-style two-phase canonical
/// ascending-field unmarshaling.
fn isCanonicalFastStruct(comptime T: type, comptime depth: usize) bool {
    if (depth > 4 or !isMessageStruct(T)) return false;
    const info = @typeInfo(T).@"struct";
    if (info.field_names.len == 0 or info.field_names.len > 32) return false;
    var prev_id: u32 = 0;
    inline for (info.field_names, info.field_types, 0..) |fname, FT, idx| {
        const meta = comptime getFieldMeta(T, idx, fname);
        if (meta.id <= prev_id or meta.id > 1023) return false;
        prev_id = meta.id;
        if (!isCanonicalFastField(FT, depth)) return false;
    }
    return true;
}

fn isCanonicalFastField(comptime FT: type, comptime depth: usize) bool {
    if (@typeInfo(FT) == .optional) {
        const Inner = @typeInfo(FT).optional.child;
        if (isSingleStructPtr(Inner)) return false;
        return isCanonicalFastField(Inner, depth);
    }
    if (isSingleStructPtr(FT) or isMapType(FT)) return false;
    if (isMessageStruct(FT)) return depth + 1 <= 4;
    if (isByteSlice(FT)) return true;
    if (isSliceType(FT)) {
        const Elem = @typeInfo(FT).pointer.child;
        if (isSingleStructPtr(Elem) or isMapType(Elem) or (isSliceType(Elem) and !isByteSlice(Elem))) return false;
        return true;
    }
    return true;
}

/// Comptime predicate: true when `T` is a flat canonical struct containing only scalars
/// and byte/string slices (no sub-messages, arrays, maps, or pointers).
fn isFlatCanonicalStruct(comptime T: type) bool {
    if (!isCanonicalFastStruct(T, 0)) return false;
    const info = @typeInfo(T).@"struct";
    inline for (info.field_types) |FT| {
        const BaseT = if (@typeInfo(FT) == .optional) @typeInfo(FT).optional.child else FT;
        if (isMessageStruct(BaseT) or isMapType(BaseT) or isSingleStructPtr(BaseT)) return false;
        if (isSliceType(BaseT) and !isByteSlice(BaseT)) return false;
    }
    return true;
}

fn fieldDefaultVal(comptime FT: type, comptime fattr: anytype) FT {
    if (comptime fattr.defaultValue(FT)) |dv| return dv;
    return defaultInit(FT);
}

inline fn castFixedInt(comptime Dst: type, v: anytype) Dst {
    const Src = @TypeOf(v);
    const dst_info = @typeInfo(Dst).int;
    const src_bits = @typeInfo(Src).int.bits;
    const SameSignSrc = comptime switch (src_bits) {
        32 => if (dst_info.signedness == .signed) i32 else u32,
        64 => if (dst_info.signedness == .signed) i64 else u64,
        else => @compileError("unexpected fixed wire width"),
    };
    const sv: SameSignSrc = @bitCast(v);
    if (dst_info.bits <= src_bits) {
        return @truncate(sv);
    } else {
        return @intCast(sv);
    }
}

// ============================================================================
// Public API
// ============================================================================

/// Computes the exact canonical OmniBuf wire byte length of `value` (and validates UTF-8 strings).
pub fn exactWireSize(value: anytype) Error!usize {
    const T = @TypeOf(value);
    return measureStructExact(T, value);
}

/// Writes `value` directly into `dst` (which must have length >= `exactWireSize(value)`),
/// returning the exact number of bytes written. Assumes UTF-8 was validated via `exactWireSize`
/// unless `validate_utf8` is true.
pub fn marshalIntoExact(dst: []u8, value: anytype) Error!usize {
    const T = @TypeOf(value);
    const sz = try measureStructExact(T, value);
    if (dst.len < sz) return error.BufferTooSmall;
    const written = writeStructRaw(dst.ptr, T, value);
    std.debug.assert(written == sz);
    return written;
}

/// Writes `value` directly into `dst` assuming caller already validated UTF-8 via `exactWireSize`.
pub inline fn writeStructRawUnchecked(dst: [*]u8, value: anytype) usize {
    return writeStructRaw(dst, @TypeOf(value), value);
}

/// Encodes `value` into a newly allocated OmniBuf byte slice using default options.
pub fn marshal(allocator: Allocator, value: anytype) Error![]u8 {
    return marshalWithOptions(allocator, value, .{});
}

/// Encodes `value` into a newly allocated OmniBuf byte slice with explicit `EncodeOptions`.
pub fn marshalWithOptions(allocator: Allocator, value: anytype, opts: EncodeOptions) Error![]u8 {
    const T = @TypeOf(value);
    if (!opts.self_describing and comptime isFastExactEncodable(T, 0)) {
        var stack_buf: [2048]u8 = undefined;
        if (try writeStructCheckedSmall(&stack_buf, T, value)) |n| {
            const out = try allocator.alloc(u8, n);
            @memcpy(out, stack_buf[0..n]);
            return out;
        }
        const total = measureStructExactUnchecked(T, value);
        const out = try allocator.alloc(u8, total);
        errdefer allocator.free(out);
        const written = try writeStructRawChecked(out.ptr, T, value);
        std.debug.assert(written == total);
        return out;
    }

    const hint = estimateStructSize(T, value, 2);
    var buf: std.ArrayList(u8) = .empty;
    errdefer buf.deinit(allocator);
    try buf.ensureTotalCapacity(allocator, hint + (if (opts.self_describing) @as(usize, 128) else 32));
    if (opts.self_describing) {
        var meta = try buildValueSchemaMeta(allocator, T, value, 1);
        defer meta.deinit(allocator);
        try meta.appendField0(allocator, &buf);
    }
    try encodeStructInto(allocator, &buf, T, value, opts, 0);
    return buf.toOwnedSlice(allocator);
}

/// Clears `dst` (retaining allocated capacity) and encodes `value` directly into it.
pub fn marshalInto(allocator: Allocator, dst: *std.ArrayList(u8), value: anytype) Error![]const u8 {
    dst.clearRetainingCapacity();
    try marshalAppend(allocator, dst, value, .{});
    return dst.items;
}

/// Appends the encoded OmniBuf representation of `value` to `dst`.
pub fn marshalAppend(allocator: Allocator, dst: *std.ArrayList(u8), value: anytype, opts: EncodeOptions) Error!void {
    const T = @TypeOf(value);
    if (opts.self_describing) {
        var meta = try buildValueSchemaMeta(allocator, T, value, 1);
        defer meta.deinit(allocator);
        try meta.appendField0(allocator, dst);
    }
    if (comptime isFastExactEncodable(T, 0)) {
        const old_len = dst.items.len;
        const cap = dst.capacity;
        if (cap > old_len and cap - old_len >= 64) {
            const avail = dst.allocatedSlice()[old_len..cap];
            if (try writeStructCheckedSmall(avail, T, value)) |n| {
                dst.items.len = old_len + n;
                return;
            }
        }
        const total = measureStructExactUnchecked(T, value);
        try dst.ensureUnusedCapacity(allocator, total);
        const written = try writeStructRawChecked(dst.allocatedSlice().ptr + old_len, T, value);
        std.debug.assert(written == total);
        dst.items.len = old_len + written;
        return;
    }
    try encodeStructInto(allocator, dst, T, value, opts, 0);
}

/// Zero-allocation marshal into a caller-provided fixed byte buffer `out_buf`.
pub fn marshalBuf(out_buf: []u8, value: anytype) Error![]const u8 {
    const T = @TypeOf(value);
    if (comptime isFastExactEncodable(T, 0)) {
        if (try writeStructCheckedSmall(out_buf, T, value)) |n| {
            return out_buf[0..n];
        }
        const sz = try measureStructExact(T, value);
        if (out_buf.len < sz) return error.BufferTooSmall;
        const written = if (sz <= 16_383)
            writeStructRawSmall(out_buf.ptr, T, value)
        else
            writeStructRaw(out_buf.ptr, T, value);
        std.debug.assert(written == sz);
        return out_buf[0..written];
    }
    var fenc = encoder_mod.FixedBufferEncoder.init(out_buf);
    try encodeStructFixed(&fenc, T, value, 0);
    return fenc.written();
}

/// Decodes an OmniBuf packet into a newly initialized value of type `T`.
/// Strings and byte slices are duplicated with `allocator` so the returned struct owns all memory.
/// Free owned memory with `deinitDecoded(allocator, &value)` (or use an `ArenaAllocator`).
pub fn unmarshal(allocator: Allocator, comptime T: type, data: []const u8) Error!T {
    return unmarshalWithOptions(allocator, T, data, .{});
}

/// Decodes an OmniBuf packet into `T` enforcing `DecodeOptions`.
pub fn unmarshalWithOptions(allocator: Allocator, comptime T: type, data: []const u8, opts: DecodeOptions) Error!T {
    var result: T = undefined;
    try unmarshalIntoWithOptions(allocator, &result, data, opts, true);
    return result;
}

/// Zero-copy decode where strings and byte slices borrow directly from `data`.
/// Allocates only variable-length slices, maps, and boxed recursive pointers.
/// Free container allocations with `deinitBorrowed(allocator, &value)`.
pub fn unmarshalBorrowed(allocator: Allocator, comptime T: type, data: []const u8) Error!T {
    return unmarshalBorrowedWithOptions(allocator, T, data, .{});
}

pub fn unmarshalBorrowedWithOptions(allocator: Allocator, comptime T: type, data: []const u8, opts: DecodeOptions) Error!T {
    var result: T = undefined;
    try unmarshalIntoWithOptions(allocator, &result, data, opts, false);
    return result;
}

/// Zero-copy decode where strings and byte slices borrow directly from `data`,
/// coalescing top-level slice storage into a single aligned slab allocation for
/// request-scoped arenas (`std.heap.ArenaAllocator` / `FixedBufferAllocator`).
/// Matches `std.json.parseFromSliceLeaky` lifetime semantics: free the arena as a whole
/// rather than calling `deinitBorrowed` on individual fields.
pub fn unmarshalBorrowedLeaky(allocator: Allocator, comptime T: type, data: []const u8) Error!T {
    return unmarshalBorrowedLeakyWithOptions(allocator, T, data, .{});
}

pub fn unmarshalBorrowedLeakyWithOptions(allocator: Allocator, comptime T: type, data: []const u8, opts: DecodeOptions) Error!T {
    if (data.len > opts.max_message_bytes) return error.MessageTooLarge;
    var result: T = undefined;
    var budget = decoder_mod.DecodeBudget.fromOptions(opts);
    if (comptime isCanonicalFastStruct(T, 0)) {
        if (comptime isFlatCanonicalStruct(T)) {
            if (0 > budget.max_depth) return error.DepthLimitExceeded;
            if (tryDecodeFlatBorrowed(T, &result, data)) return result;
        } else {
            const saved_budget = budget;
            if (try tryDecodeCanonicalBorrowedSlab(allocator, T, &result, data, 0, &budget)) return result;
            budget = saved_budget;
        }
    }
    try decodeStructBodySlow(allocator, T, &result, data, 0, false, &budget, false);
    return result;
}

/// Decodes an OmniBuf packet into an existing struct pointer `dst`, resetting absent fields first.
pub fn unmarshalInto(allocator: Allocator, dst: anytype, data: []const u8) Error!void {
    return unmarshalIntoWithOptions(allocator, dst, data, .{}, true);
}

pub fn unmarshalIntoWithOptions(
    allocator: Allocator,
    dst: anytype,
    data: []const u8,
    opts: DecodeOptions,
    comptime copy_slices: bool,
) Error!void {
    const PtrInfo = @typeInfo(@TypeOf(dst));
    comptime std.debug.assert(PtrInfo == .pointer and PtrInfo.pointer.size == .one);
    const T = PtrInfo.pointer.child;
    if (data.len > opts.max_message_bytes) return error.MessageTooLarge;
    var budget = decoder_mod.DecodeBudget.fromOptions(opts);
    try decodeStructBody(allocator, T, dst, data, 0, false, &budget, copy_slices);
}

/// Recursively frees all heap memory (including duplicated strings/bytes) allocated by `unmarshal`.
pub fn deinitDecoded(allocator: Allocator, ptr: anytype) void {
    const PtrInfo = @typeInfo(@TypeOf(ptr));
    comptime std.debug.assert(PtrInfo == .pointer and PtrInfo.pointer.size == .one);
    const T = PtrInfo.pointer.child;
    deinitValue(allocator, T, ptr, true);
}

/// Recursively frees container slices, maps, and boxed pointers allocated by `unmarshalBorrowed`
/// without freeing borrowed `[]const u8` string/byte slices.
pub fn deinitBorrowed(allocator: Allocator, ptr: anytype) void {
    const PtrInfo = @typeInfo(@TypeOf(ptr));
    comptime std.debug.assert(PtrInfo == .pointer and PtrInfo.pointer.size == .one);
    const T = PtrInfo.pointer.child;
    deinitValue(allocator, T, ptr, false);
}

fn deinitValue(allocator: Allocator, comptime T: type, ptr: *T, comptime free_byte_slices: bool) void {
    switch (@typeInfo(T)) {
        .optional => |opt| {
            if (ptr.*) |*inner| {
                deinitValue(allocator, opt.child, inner, free_byte_slices);
            }
            ptr.* = null;
        },
        .pointer => |p| {
            if (p.size == .one and isMessageStruct(p.child)) {
                deinitValue(allocator, p.child, ptr.*, free_byte_slices);
                allocator.destroy(ptr.*);
            } else if (p.size == .slice) {
                if (p.child == u8) {
                    if (free_byte_slices and ptr.*.len > 0) allocator.free(ptr.*);
                } else {
                    if (comptime needsElemDeinit(p.child, free_byte_slices)) {
                        for (ptr.*) |*elem| {
                            var mutable_elem = elem.*;
                            deinitValue(allocator, p.child, &mutable_elem, free_byte_slices);
                        }
                    }
                    if (ptr.*.len > 0) allocator.free(ptr.*);
                }
                ptr.* = &.{};
            }
        },
        .@"struct" => |info| {
            if (comptime isMapType(T)) {
                const K = @FieldType(T.KV, "key");
                const V = @FieldType(T.KV, "value");
                var it = ptr.iterator();
                while (it.next()) |entry| {
                    if (comptime (free_byte_slices and isByteSlice(K))) {
                        if (entry.key_ptr.*.len > 0) allocator.free(entry.key_ptr.*);
                    }
                    deinitValue(allocator, V, entry.value_ptr, free_byte_slices);
                }
                ptr.deinit(allocator);
                ptr.* = .empty;
            } else {
                inline for (info.field_names, info.field_types) |fname, FT| {
                    deinitValue(allocator, FT, &@field(ptr.*, fname), free_byte_slices);
                }
            }
        },
        else => {},
    }
}

fn needsElemDeinit(comptime T: type, comptime free_byte_slices: bool) bool {
    return switch (@typeInfo(T)) {
        .bool, .int, .float => false,
        .pointer => |p| if (p.size == .slice and p.child == u8) free_byte_slices else true,
        .optional => |opt| needsElemDeinit(opt.child, free_byte_slices),
        .@"struct" => |info| blk: {
            if (isMapType(T)) break :blk true;
            inline for (info.field_types) |FT| {
                if (needsElemDeinit(FT, free_byte_slices)) break :blk true;
            }
            break :blk false;
        },
        else => true,
    };
}

fn defaultInit(comptime T: type) T {
    return switch (@typeInfo(T)) {
        .bool => false,
        .int => 0,
        .float => 0.0,
        .optional => null,
        .pointer => |p| if (p.size == .slice) &.{} else @compileError("non-optional pointer field must be optional: " ++ @typeName(T)),
        .@"struct" => |info| blk: {
            if (comptime isMapType(T)) break :blk .empty;
            var s: T = undefined;
            inline for (info.field_names, info.field_types, info.field_attrs) |fname, FT, fattr| {
                if (comptime fattr.defaultValue(FT)) |dv| {
                    @field(s, fname) = dv;
                } else {
                    @field(s, fname) = defaultInit(FT);
                }
            }
            break :blk s;
        },
        else => @compileError("unsupported type for defaultInit: " ++ @typeName(T)),
    };
}

// ============================================================================
// Single-Pass Bounds-Checked Small Encoder (Stack/Reusable Buffer Fast Path)
// ============================================================================

/// Encodes `val` in a single pass into `buf`, validating UTF-8 inline and backpatching
/// 2-byte container lengths in place. Returns `null` if `buf` lacks capacity or any
/// container exceeds 16,383 bytes (caller falls back to exact two-pass encoding).
fn writeStructCheckedSmall(buf: []u8, comptime T: type, val: T) Error!?usize {
    const end_ptr = buf.ptr + buf.len;
    const end_written = (try writeStructCheckedSmallPtr(buf.ptr, end_ptr, T, val)) orelse return null;
    return @intFromPtr(end_written) - @intFromPtr(buf.ptr);
}

fn writeStructCheckedSmallPtr(start_ptr: [*]u8, end_ptr: [*]const u8, comptime T: type, val: T) Error!?[*]u8 {
    const info = @typeInfo(T).@"struct";
    var p = start_ptr;
    inline for (info.field_names, info.field_types, 0..) |fname, FT, idx| {
        const meta = comptime getFieldMeta(T, idx, fname);
        const fval = @field(val, fname);
        const should_emit = if (meta.omitempty) !isFieldEmpty(FT, meta.wire_override, fval) else true;
        if (should_emit) {
            p = (try writeFieldCheckedSmallPtr(p, end_ptr, meta.id, FT, meta.wire_override, fval)) orelse return null;
        }
    }
    return p;
}

fn writeFieldCheckedSmallPtr(
    start_ptr: [*]u8,
    end_ptr: [*]const u8,
    comptime field_num: u32,
    comptime FT: type,
    comptime ov: WireOverride,
    val: FT,
) Error!?[*]u8 {
    if (@typeInfo(FT) == .optional) {
        const inner = val orelse return start_ptr;
        return writeFieldCheckedSmallPtr(start_ptr, end_ptr, field_num, @typeInfo(FT).optional.child, ov, inner);
    }
    var p = start_ptr;
    const rem = @intFromPtr(end_ptr) - @intFromPtr(p);

    if (comptime isMessageStruct(FT)) {
        const tl = comptime comptimeTagLen(field_num, wire.WIRE_SUB_MSG);
        if (rem < tl + 2) return null;
        p += writeTagRaw(p, field_num, wire.WIRE_SUB_MSG);
        const len_ptr = p;
        p += 2;
        const body_start = p;
        p = (try writeStructCheckedSmallPtr(p, end_ptr, FT, val)) orelse return null;
        const body_len = @intFromPtr(p) - @intFromPtr(body_start);
        if (body_len > 16_383) return null;
        wire.putOverlong2bVarint(len_ptr[0..2], @intCast(body_len));
        return p;
    }
    if (comptime isByteSlice(FT)) {
        if (val.len > 16_383) return null;
        const wt = if (ov == .bytes) wire.WIRE_BYTES else wire.WIRE_STRING;
        const tl = comptime comptimeTagLen(field_num, wt);
        if (rem < tl + 9 + val.len) return null;
        p += writeTagRaw(p, field_num, wt);
        p += wire.putVarintRaw(p, val.len);
        if (ov == .bytes) {
            if (val.len > 0) @memcpy(p[0..val.len], val);
        } else if (!simd.copyAsciiSimd(p, val)) {
            @branchHint(.cold);
            if (!std.unicode.utf8ValidateSlice(val)) return error.InvalidUtf8;
        }
        return p + val.len;
    }
    if (comptime isSliceType(FT)) {
        const Elem = @typeInfo(FT).pointer.child;
        const elem_wt = comptime elemWireType(Elem, ov);
        const tl = comptime comptimeTagLen(field_num, wire.WIRE_ARRAY);
        if (rem < tl + 2 + 1 + 9) return null;
        p += writeTagRaw(p, field_num, wire.WIRE_ARRAY);
        const len_ptr = p;
        p += 2;
        const body_start = p;
        p[0] = elem_wt;
        p += 1;
        p += wire.putVarintRaw(p, val.len);
        p = (try writeSliceElemsCheckedSmallPtr(p, end_ptr, Elem, ov, val)) orelse return null;
        const body_len = @intFromPtr(p) - @intFromPtr(body_start);
        if (body_len > 16_383) return null;
        wire.putOverlong2bVarint(len_ptr[0..2], @intCast(body_len));
        return p;
    }
    if (FT == bool) {
        const tag_t = comptime comptimeTagBytes(field_num, wire.WIRE_BOOL_TRUE);
        const tag_f = comptime comptimeTagBytes(field_num, wire.WIRE_BOOL_FALSE);
        if (rem < tag_t.len) return null;
        const tag = if (val) tag_t else tag_f;
        p[0..tag.len].* = tag;
        return p + tag.len;
    }
    const wt = comptime scalarWireType(FT, ov);
    const tl = comptime comptimeTagLen(field_num, wt);
    if (rem < tl + 9) return null;
    p += writeTagRaw(p, field_num, wt);
    p += writeScalarRaw(p, FT, ov, val);
    return p;
}

fn writeSliceElemsCheckedSmallPtr(
    start_ptr: [*]u8,
    end_ptr: [*]const u8,
    comptime Elem: type,
    comptime ov: WireOverride,
    items: []const Elem,
) Error!?[*]u8 {
    var p = start_ptr;
    if (comptime isByteSlice(Elem)) {
        for (items) |s| {
            if (s.len > 16_383 or @intFromPtr(end_ptr) - @intFromPtr(p) < 9 + s.len) return null;
            p += wire.putVarintRaw(p, s.len);
            if (ov == .bytes) {
                if (s.len > 0) @memcpy(p[0..s.len], s);
            } else if (!simd.copyAsciiSimd(p, s)) {
                @branchHint(.cold);
                if (!std.unicode.utf8ValidateSlice(s)) return error.InvalidUtf8;
            }
            p += s.len;
        }
        return p;
    }
    if (comptime isMessageStruct(Elem)) {
        for (items) |item| {
            if (@intFromPtr(end_ptr) - @intFromPtr(p) < 2) return null;
            const len_ptr = p;
            p += 2;
            const sub_start = p;
            p = (try writeStructCheckedSmallPtr(p, end_ptr, Elem, item)) orelse return null;
            const sub_len = @intFromPtr(p) - @intFromPtr(sub_start);
            if (sub_len > 16_383) return null;
            wire.putOverlong2bVarint(len_ptr[0..2], @intCast(sub_len));
        }
        return p;
    }
    const wt = comptime scalarWireType(Elem, ov);
    if (comptime (Elem == u32 and wt == wire.WIRE_UINT)) {
        var i: usize = 0;
        while (i < items.len) {
            const avail = @intFromPtr(end_ptr) - @intFromPtr(p);
            if (items.len - i >= 4 and avail >= items.len - i and items[i] <= 127) {
                const n = simd.encode1ByteVarintsU32Simd(items[i..], p[0 .. items.len - i]);
                if (n > 0) {
                    p += n;
                    i += n;
                    continue;
                }
            }
            if (avail < 9) return null;
            p += wire.putVarintRaw(p, items[i]);
            i += 1;
        }
        return p;
    }
    const max_elem: usize = switch (wt) {
        wire.WIRE_BOOL_FALSE => 1,
        wire.WIRE_FIXED32, wire.WIRE_SFIXED32, wire.WIRE_FLOAT32 => 4,
        wire.WIRE_FIXED64, wire.WIRE_SFIXED64, wire.WIRE_FLOAT64 => 8,
        else => 9,
    };
    if (@intFromPtr(end_ptr) - @intFromPtr(p) < items.len *| max_elem) return null;
    for (items) |item| {
        p += writeScalarRaw(p, Elem, ov, item);
    }
    return p;
}

// ============================================================================
// Exact-Size Measurement + Zero-Check Raw-Pointer Fast Encoder
// ============================================================================

fn measureStructExact(comptime T: type, val: T) Error!usize {
    const info = @typeInfo(T).@"struct";
    var total: usize = 0;
    inline for (info.field_names, info.field_types, 0..) |fname, FT, idx| {
        const meta = comptime getFieldMeta(T, idx, fname);
        const fval = @field(val, fname);
        const should_emit = if (meta.omitempty) !isFieldEmpty(FT, meta.wire_override, fval) else true;
        if (should_emit) {
            total += try measureFieldExact(meta.id, FT, meta.wire_override, fval);
        }
    }
    return total;
}

fn measureFieldExact(comptime field_num: u32, comptime FT: type, comptime ov: WireOverride, val: FT) Error!usize {
    if (@typeInfo(FT) == .optional) {
        const inner = val orelse return 0;
        return measureFieldExact(field_num, @typeInfo(FT).optional.child, ov, inner);
    }
    if (comptime isMessageStruct(FT)) {
        const tag_len = comptime comptimeTagLen(field_num, wire.WIRE_SUB_MSG);
        const body = try measureStructExact(FT, val);
        return tag_len + wire.containerLenWidth(body) + body;
    }
    if (comptime isByteSlice(FT)) {
        if (ov != .bytes and !wire.isValidUtf8(val)) return error.InvalidUtf8;
        const wt = if (ov == .bytes) wire.WIRE_BYTES else wire.WIRE_STRING;
        const tag_len = comptime comptimeTagLen(field_num, wt);
        return tag_len + wire.varintLen(val.len) + val.len;
    }
    if (comptime isSliceType(FT)) {
        const tag_len = comptime comptimeTagLen(field_num, wire.WIRE_ARRAY);
        const Elem = @typeInfo(FT).pointer.child;
        const body = try measureSliceBodyExact(Elem, ov, val);
        return tag_len + wire.containerLenWidth(body) + body;
    }
    if (FT == bool) {
        return comptime comptimeTagLen(field_num, wire.WIRE_BOOL_FALSE);
    }
    const wt = comptime scalarWireType(FT, ov);
    const tag_len = comptime comptimeTagLen(field_num, wt);
    return tag_len + measureScalarExact(FT, ov, val);
}

inline fn measureScalarExact(comptime FT: type, comptime ov: WireOverride, val: FT) usize {
    const wt = comptime scalarWireType(FT, ov);
    return switch (wt) {
        wire.WIRE_UINT => wire.varintLen(@intCast(val)),
        wire.WIRE_SINT => wire.varintLen(wire.encodeZigzag64(@intCast(val))),
        wire.WIRE_BOOL_FALSE => 1,
        wire.WIRE_FIXED32, wire.WIRE_SFIXED32, wire.WIRE_FLOAT32 => 4,
        wire.WIRE_FIXED64, wire.WIRE_SFIXED64, wire.WIRE_FLOAT64 => 8,
        else => unreachable,
    };
}

fn measureSliceBodyExact(comptime Elem: type, comptime ov: WireOverride, items: []const Elem) Error!usize {
    var body: usize = 1 + wire.varintLen(items.len);
    if (comptime isByteSlice(Elem)) {
        for (items) |s| {
            if (ov != .bytes and !wire.isValidUtf8(s)) return error.InvalidUtf8;
            body += wire.varintLen(s.len) + s.len;
        }
        return body;
    }
    if (comptime isMessageStruct(Elem)) {
        for (items) |item| {
            const sub = try measureStructExact(Elem, item);
            body += wire.containerLenWidth(sub) + sub;
        }
        return body;
    }
    const wt = comptime scalarWireType(Elem, ov);
    switch (wt) {
        wire.WIRE_BOOL_FALSE => return body + items.len,
        wire.WIRE_FIXED32, wire.WIRE_SFIXED32, wire.WIRE_FLOAT32 => return body + items.len * 4,
        wire.WIRE_FIXED64, wire.WIRE_SFIXED64, wire.WIRE_FLOAT64 => return body + items.len * 8,
        wire.WIRE_UINT => {
            for (items) |v| body += wire.varintLen(@intCast(v));
            return body;
        },
        wire.WIRE_SINT => {
            for (items) |v| body += wire.varintLen(wire.encodeZigzag64(@intCast(v)));
            return body;
        },
        else => unreachable,
    }
}

fn writeStructRawSmall(start_ptr: [*]u8, comptime T: type, val: T) usize {
    const info = @typeInfo(T).@"struct";
    var p = start_ptr;
    inline for (info.field_names, info.field_types, 0..) |fname, FT, idx| {
        const meta = comptime getFieldMeta(T, idx, fname);
        const fval = @field(val, fname);
        const should_emit = if (meta.omitempty) !isFieldEmpty(FT, meta.wire_override, fval) else true;
        if (should_emit) {
            p += writeFieldRawSmall(p, meta.id, FT, meta.wire_override, fval);
        }
    }
    return @intFromPtr(p) - @intFromPtr(start_ptr);
}

fn writeFieldRawSmall(start_ptr: [*]u8, comptime field_num: u32, comptime FT: type, comptime ov: WireOverride, val: FT) usize {
    if (@typeInfo(FT) == .optional) {
        const inner = val orelse return 0;
        return writeFieldRawSmall(start_ptr, field_num, @typeInfo(FT).optional.child, ov, inner);
    }
    var p = start_ptr;
    if (comptime isMessageStruct(FT)) {
        p += writeTagRaw(p, field_num, wire.WIRE_SUB_MSG);
        const len_ptr = p;
        p += 2;
        const body_len = writeStructRawSmall(p, FT, val);
        wire.putOverlong2bVarint(len_ptr[0..2], @intCast(body_len));
        p += body_len;
        return @intFromPtr(p) - @intFromPtr(start_ptr);
    }
    if (comptime isByteSlice(FT)) {
        const wt = if (ov == .bytes) wire.WIRE_BYTES else wire.WIRE_STRING;
        p += writeTagRaw(p, field_num, wt);
        p += wire.putVarintRaw(p, val.len);
        if (val.len > 0) @memcpy(p[0..val.len], val);
        p += val.len;
        return @intFromPtr(p) - @intFromPtr(start_ptr);
    }
    if (comptime isSliceType(FT)) {
        const Elem = @typeInfo(FT).pointer.child;
        const elem_wt = comptime elemWireType(Elem, ov);
        p += writeTagRaw(p, field_num, wire.WIRE_ARRAY);
        const len_ptr = p;
        p += 2;
        const body_start = p;
        p[0] = elem_wt;
        p += 1;
        p += wire.putVarintRaw(p, val.len);
        p += writeSliceElemsRawSmall(p, Elem, ov, val);
        const body_len = @intFromPtr(p) - @intFromPtr(body_start);
        wire.putOverlong2bVarint(len_ptr[0..2], @intCast(body_len));
        return @intFromPtr(p) - @intFromPtr(start_ptr);
    }
    if (FT == bool) {
        const tag_t = comptime comptimeTagBytes(field_num, wire.WIRE_BOOL_TRUE);
        const tag_f = comptime comptimeTagBytes(field_num, wire.WIRE_BOOL_FALSE);
        const tag = if (val) tag_t else tag_f;
        p[0..tag.len].* = tag;
        return tag.len;
    }
    const wt = comptime scalarWireType(FT, ov);
    p += writeTagRaw(p, field_num, wt);
    p += writeScalarRaw(p, FT, ov, val);
    return @intFromPtr(p) - @intFromPtr(start_ptr);
}

fn writeSliceElemsRawSmall(start_ptr: [*]u8, comptime Elem: type, comptime ov: WireOverride, items: []const Elem) usize {
    var p = start_ptr;
    if (comptime isMessageStruct(Elem)) {
        for (items) |item| {
            const len_ptr = p;
            p += 2;
            const sub_len = writeStructRawSmall(p, Elem, item);
            wire.putOverlong2bVarint(len_ptr[0..2], @intCast(sub_len));
            p += sub_len;
        }
        return @intFromPtr(p) - @intFromPtr(start_ptr);
    }
    return writeSliceElemsRaw(start_ptr, Elem, ov, items);
}

fn writeStructRawChecked(start_ptr: [*]u8, comptime T: type, val: T) Error!usize {
    const info = @typeInfo(T).@"struct";
    var p = start_ptr;
    inline for (info.field_names, info.field_types, 0..) |fname, FT, idx| {
        const meta = comptime getFieldMeta(T, idx, fname);
        const fval = @field(val, fname);
        const should_emit = if (meta.omitempty) !isFieldEmpty(FT, meta.wire_override, fval) else true;
        if (should_emit) {
            p += try writeFieldRawChecked(p, meta.id, FT, meta.wire_override, fval);
        }
    }
    return @intFromPtr(p) - @intFromPtr(start_ptr);
}

fn writeFieldRawChecked(start_ptr: [*]u8, comptime field_num: u32, comptime FT: type, comptime ov: WireOverride, val: FT) Error!usize {
    if (@typeInfo(FT) == .optional) {
        const inner = val orelse return 0;
        return writeFieldRawChecked(start_ptr, field_num, @typeInfo(FT).optional.child, ov, inner);
    }
    var p = start_ptr;
    if (comptime isMessageStruct(FT)) {
        p += writeTagRaw(p, field_num, wire.WIRE_SUB_MSG);
        const sub_len = measureStructExactUnchecked(FT, val);
        p += wire.putContainerLenRaw(p, sub_len);
        p += try writeStructRawChecked(p, FT, val);
        return @intFromPtr(p) - @intFromPtr(start_ptr);
    }
    if (comptime isByteSlice(FT)) {
        const wt = if (ov == .bytes) wire.WIRE_BYTES else wire.WIRE_STRING;
        p += writeTagRaw(p, field_num, wt);
        p += wire.putVarintRaw(p, val.len);
        if (ov == .bytes) {
            if (val.len > 0) @memcpy(p[0..val.len], val);
        } else if (!simd.copyAsciiSimd(p, val)) {
            @branchHint(.cold);
            if (!std.unicode.utf8ValidateSlice(val)) return error.InvalidUtf8;
        }
        p += val.len;
        return @intFromPtr(p) - @intFromPtr(start_ptr);
    }
    if (comptime isSliceType(FT)) {
        const Elem = @typeInfo(FT).pointer.child;
        const elem_wt = comptime elemWireType(Elem, ov);
        p += writeTagRaw(p, field_num, wire.WIRE_ARRAY);
        const body_len = measureSliceBodyUnchecked(Elem, ov, val);
        p += wire.putContainerLenRaw(p, body_len);
        p[0] = elem_wt;
        p += 1;
        p += wire.putVarintRaw(p, val.len);
        p += try writeSliceElemsRawChecked(p, Elem, ov, val);
        return @intFromPtr(p) - @intFromPtr(start_ptr);
    }
    if (FT == bool) {
        const tag_t = comptime comptimeTagBytes(field_num, wire.WIRE_BOOL_TRUE);
        const tag_f = comptime comptimeTagBytes(field_num, wire.WIRE_BOOL_FALSE);
        const tag = if (val) tag_t else tag_f;
        p[0..tag.len].* = tag;
        return tag.len;
    }
    const wt = comptime scalarWireType(FT, ov);
    p += writeTagRaw(p, field_num, wt);
    p += writeScalarRaw(p, FT, ov, val);
    return @intFromPtr(p) - @intFromPtr(start_ptr);
}

fn writeSliceElemsRawChecked(start_ptr: [*]u8, comptime Elem: type, comptime ov: WireOverride, items: []const Elem) Error!usize {
    var p = start_ptr;
    if (comptime isByteSlice(Elem)) {
        for (items) |s| {
            p += wire.putVarintRaw(p, s.len);
            if (ov == .bytes) {
                if (s.len > 0) @memcpy(p[0..s.len], s);
            } else if (!simd.copyAsciiSimd(p, s)) {
                @branchHint(.cold);
                if (!std.unicode.utf8ValidateSlice(s)) return error.InvalidUtf8;
            }
            p += s.len;
        }
        return @intFromPtr(p) - @intFromPtr(start_ptr);
    }
    if (comptime isMessageStruct(Elem)) {
        for (items) |item| {
            const sub_len = measureStructExactUnchecked(Elem, item);
            p += wire.putContainerLenRaw(p, sub_len);
            p += try writeStructRawChecked(p, Elem, item);
        }
        return @intFromPtr(p) - @intFromPtr(start_ptr);
    }
    return writeSliceElemsRaw(start_ptr, Elem, ov, items);
}

fn writeStructRaw(start_ptr: [*]u8, comptime T: type, val: T) usize {
    const info = @typeInfo(T).@"struct";
    var p = start_ptr;
    inline for (info.field_names, info.field_types, 0..) |fname, FT, idx| {
        const meta = comptime getFieldMeta(T, idx, fname);
        const fval = @field(val, fname);
        const should_emit = if (meta.omitempty) !isFieldEmpty(FT, meta.wire_override, fval) else true;
        if (should_emit) {
            p += writeFieldRaw(p, meta.id, FT, meta.wire_override, fval);
        }
    }
    return @intFromPtr(p) - @intFromPtr(start_ptr);
}

inline fn writeTagRaw(p: [*]u8, comptime field_num: u32, comptime wt: u8) usize {
    const tag = comptime comptimeTagBytes(field_num, wt);
    p[0..tag.len].* = tag;
    return tag.len;
}

fn writeFieldRaw(start_ptr: [*]u8, comptime field_num: u32, comptime FT: type, comptime ov: WireOverride, val: FT) usize {
    if (@typeInfo(FT) == .optional) {
        const inner = val orelse return 0;
        return writeFieldRaw(start_ptr, field_num, @typeInfo(FT).optional.child, ov, inner);
    }
    var p = start_ptr;
    if (comptime isMessageStruct(FT)) {
        p += writeTagRaw(p, field_num, wire.WIRE_SUB_MSG);
        const sub_len = measureStructExactUnchecked(FT, val);
        p += wire.putContainerLenRaw(p, sub_len);
        p += writeStructRaw(p, FT, val);
        return @intFromPtr(p) - @intFromPtr(start_ptr);
    }
    if (comptime isByteSlice(FT)) {
        const wt = if (ov == .bytes) wire.WIRE_BYTES else wire.WIRE_STRING;
        p += writeTagRaw(p, field_num, wt);
        p += wire.putVarintRaw(p, val.len);
        if (val.len > 0) @memcpy(p[0..val.len], val);
        p += val.len;
        return @intFromPtr(p) - @intFromPtr(start_ptr);
    }
    if (comptime isSliceType(FT)) {
        const Elem = @typeInfo(FT).pointer.child;
        const elem_wt = comptime elemWireType(Elem, ov);
        p += writeTagRaw(p, field_num, wire.WIRE_ARRAY);
        const body_len = measureSliceBodyUnchecked(Elem, ov, val);
        p += wire.putContainerLenRaw(p, body_len);
        p[0] = elem_wt;
        p += 1;
        p += wire.putVarintRaw(p, val.len);
        p += writeSliceElemsRaw(p, Elem, ov, val);
        return @intFromPtr(p) - @intFromPtr(start_ptr);
    }
    if (FT == bool) {
        const tag_t = comptime comptimeTagBytes(field_num, wire.WIRE_BOOL_TRUE);
        const tag_f = comptime comptimeTagBytes(field_num, wire.WIRE_BOOL_FALSE);
        const tag = if (val) tag_t else tag_f;
        p[0..tag.len].* = tag;
        return tag.len;
    }
    const wt = comptime scalarWireType(FT, ov);
    p += writeTagRaw(p, field_num, wt);
    p += writeScalarRaw(p, FT, ov, val);
    return @intFromPtr(p) - @intFromPtr(start_ptr);
}

inline fn writeScalarRaw(p: [*]u8, comptime FT: type, comptime ov: WireOverride, val: FT) usize {
    const wt = comptime scalarWireType(FT, ov);
    switch (wt) {
        wire.WIRE_UINT => return wire.putVarintRaw(p, @intCast(val)),
        wire.WIRE_SINT => return wire.putVarintRaw(p, wire.encodeZigzag64(@intCast(val))),
        wire.WIRE_BOOL_FALSE => {
            p[0] = if (val) 1 else 0;
            return 1;
        },
        wire.WIRE_FIXED32 => {
            mem.writeInt(u32, p[0..4], @intCast(val), .little);
            return 4;
        },
        wire.WIRE_SFIXED32 => {
            mem.writeInt(i32, p[0..4], @intCast(val), .little);
            return 4;
        },
        wire.WIRE_FLOAT32 => {
            mem.writeInt(u32, p[0..4], @bitCast(val), .little);
            return 4;
        },
        wire.WIRE_FIXED64 => {
            mem.writeInt(u64, p[0..8], @intCast(val), .little);
            return 8;
        },
        wire.WIRE_SFIXED64 => {
            mem.writeInt(i64, p[0..8], @intCast(val), .little);
            return 8;
        },
        wire.WIRE_FLOAT64 => {
            mem.writeInt(u64, p[0..8], @bitCast(val), .little);
            return 8;
        },
        else => unreachable,
    }
}

fn writeSliceElemsRaw(start_ptr: [*]u8, comptime Elem: type, comptime ov: WireOverride, items: []const Elem) usize {
    var p = start_ptr;
    if (comptime isByteSlice(Elem)) {
        for (items) |s| {
            p += wire.putVarintRaw(p, s.len);
            if (s.len > 0) @memcpy(p[0..s.len], s);
            p += s.len;
        }
        return @intFromPtr(p) - @intFromPtr(start_ptr);
    }
    if (comptime isMessageStruct(Elem)) {
        for (items) |item| {
            const sub_len = measureStructExactUnchecked(Elem, item);
            p += wire.putContainerLenRaw(p, sub_len);
            p += writeStructRaw(p, Elem, item);
        }
        return @intFromPtr(p) - @intFromPtr(start_ptr);
    }
    const wt = comptime scalarWireType(Elem, ov);
    if (comptime (Elem == u32 and wt == wire.WIRE_UINT)) {
        var i: usize = 0;
        while (i < items.len) {
            if (items.len - i >= 4 and items[i] <= 127) {
                const n = simd.encode1ByteVarintsU32Simd(items[i..], p[0 .. items.len - i]);
                if (n > 0) {
                    p += n;
                    i += n;
                    continue;
                }
            }
            p += wire.putVarintRaw(p, items[i]);
            i += 1;
        }
        return @intFromPtr(p) - @intFromPtr(start_ptr);
    }
    for (items) |item| {
        p += writeScalarRaw(p, Elem, ov, item);
    }
    return @intFromPtr(p) - @intFromPtr(start_ptr);
}

fn measureStructExactUnchecked(comptime T: type, val: T) usize {
    const info = @typeInfo(T).@"struct";
    var total: usize = 0;
    inline for (info.field_names, info.field_types, 0..) |fname, FT, idx| {
        const meta = comptime getFieldMeta(T, idx, fname);
        const fval = @field(val, fname);
        const should_emit = if (meta.omitempty) !isFieldEmpty(FT, meta.wire_override, fval) else true;
        if (should_emit) {
            total += measureFieldExactUnchecked(meta.id, FT, meta.wire_override, fval);
        }
    }
    return total;
}

fn measureFieldExactUnchecked(comptime field_num: u32, comptime FT: type, comptime ov: WireOverride, val: FT) usize {
    if (@typeInfo(FT) == .optional) {
        const inner = val orelse return 0;
        return measureFieldExactUnchecked(field_num, @typeInfo(FT).optional.child, ov, inner);
    }
    if (comptime isMessageStruct(FT)) {
        const tag_len = comptime comptimeTagLen(field_num, wire.WIRE_SUB_MSG);
        const body = measureStructExactUnchecked(FT, val);
        return tag_len + wire.containerLenWidth(body) + body;
    }
    if (comptime isByteSlice(FT)) {
        const wt = if (ov == .bytes) wire.WIRE_BYTES else wire.WIRE_STRING;
        const tag_len = comptime comptimeTagLen(field_num, wt);
        return tag_len + wire.varintLen(val.len) + val.len;
    }
    if (comptime isSliceType(FT)) {
        const tag_len = comptime comptimeTagLen(field_num, wire.WIRE_ARRAY);
        const Elem = @typeInfo(FT).pointer.child;
        const body = measureSliceBodyUnchecked(Elem, ov, val);
        return tag_len + wire.containerLenWidth(body) + body;
    }
    if (FT == bool) {
        return comptime comptimeTagLen(field_num, wire.WIRE_BOOL_FALSE);
    }
    const wt = comptime scalarWireType(FT, ov);
    const tag_len = comptime comptimeTagLen(field_num, wt);
    return tag_len + measureScalarExact(FT, ov, val);
}

fn measureSliceBodyUnchecked(comptime Elem: type, comptime ov: WireOverride, items: []const Elem) usize {
    var body: usize = 1 + wire.varintLen(items.len);
    if (comptime isByteSlice(Elem)) {
        for (items) |s| body += wire.varintLen(s.len) + s.len;
        return body;
    }
    if (comptime isMessageStruct(Elem)) {
        for (items) |item| {
            const sub = measureStructExactUnchecked(Elem, item);
            body += wire.containerLenWidth(sub) + sub;
        }
        return body;
    }
    const wt = comptime scalarWireType(Elem, ov);
    switch (wt) {
        wire.WIRE_BOOL_FALSE => return body + items.len,
        wire.WIRE_FIXED32, wire.WIRE_SFIXED32, wire.WIRE_FLOAT32 => return body + items.len * 4,
        wire.WIRE_FIXED64, wire.WIRE_SFIXED64, wire.WIRE_FLOAT64 => return body + items.len * 8,
        wire.WIRE_UINT => {
            for (items) |v| body += wire.varintLen(@intCast(v));
            return body;
        },
        wire.WIRE_SINT => {
            for (items) |v| body += wire.varintLen(wire.encodeZigzag64(@intCast(v)));
            return body;
        },
        else => unreachable,
    }
}

// ============================================================================
// General Size Estimation + Allocator Encoder (Maps / Recursive / SelfDescribing)
// ============================================================================

fn estimateStructSize(comptime T: type, val: T, depth_rem: usize) usize {
    const info = @typeInfo(T).@"struct";
    var total: usize = 0;
    inline for (info.field_names, info.field_types, 0..) |fname, FT, idx| {
        const meta = comptime getFieldMeta(T, idx, fname);
        total += estimateFieldSize(FT, meta.wire_override, @field(val, fname), depth_rem);
    }
    return total;
}

fn estimateFieldSize(comptime FT: type, comptime ov: WireOverride, val: FT, depth_rem: usize) usize {
    if (@typeInfo(FT) == .optional) {
        const inner = val orelse return 0;
        return estimateFieldSize(@typeInfo(FT).optional.child, ov, inner, depth_rem);
    }
    if (comptime isSingleStructPtr(FT)) {
        const Child = @typeInfo(FT).pointer.child;
        if (depth_rem == 0) return 32;
        return 4 + estimateStructSize(Child, val.*, depth_rem - 1);
    }
    if (comptime isMessageStruct(FT)) {
        if (depth_rem == 0) return 32;
        return 4 + estimateStructSize(FT, val, depth_rem - 1);
    }
    if (comptime isByteSlice(FT)) {
        return 4 + val.len;
    }
    if (comptime isSliceType(FT)) {
        const Elem = @typeInfo(FT).pointer.child;
        var sum: usize = 6;
        if (comptime isByteSlice(Elem)) {
            for (val) |s| sum += 2 + s.len;
        } else if (comptime isMessageStruct(Elem)) {
            if (depth_rem > 0) {
                for (val) |e| {
                    sum += 3 + estimateStructSize(Elem, e, depth_rem - 1);
                    if (sum > 20_000) break;
                }
            } else {
                sum += val.len * 16;
            }
        } else {
            sum += val.len * 4;
        }
        return sum;
    }
    if (comptime isMapType(FT)) {
        return 8 + val.count() * 16;
    }
    return 10;
}

fn isFieldEmpty(comptime FT: type, comptime ov: WireOverride, val: FT) bool {
    _ = ov;
    return switch (@typeInfo(FT)) {
        .bool => !val,
        .int => val == 0,
        .float => @as(std.meta.Int(.unsigned, @bitSizeOf(FT)), @bitCast(val)) == 0,
        .optional => val == null,
        .pointer => |p| if (p.size == .slice) val.len == 0 else false,
        .@"struct" => if (comptime isMapType(FT)) val.count() == 0 else false,
        else => false,
    };
}

fn encodeStructInto(
    allocator: Allocator,
    dst: *std.ArrayList(u8),
    comptime T: type,
    val: T,
    opts: EncodeOptions,
    depth: usize,
) Error!void {
    if (depth > wire.MAX_NESTING_DEPTH) return error.DepthLimitExceeded;
    const info = @typeInfo(T).@"struct";
    inline for (info.field_names, info.field_types, 0..) |fname, FT, idx| {
        const meta = comptime getFieldMeta(T, idx, fname);
        const fval = @field(val, fname);
        const should_emit = if (meta.omitempty) !isFieldEmpty(FT, meta.wire_override, fval) else true;
        if (should_emit) {
            try encodeStructField(
                allocator,
                dst,
                meta.id,
                FT,
                meta.wire_override,
                meta.key_wire_override,
                fval,
                opts,
                depth,
            );
        }
    }
}

fn encodeStructField(
    allocator: Allocator,
    dst: *std.ArrayList(u8),
    comptime field_num: u32,
    comptime FT: type,
    comptime ov: WireOverride,
    comptime key_ov: WireOverride,
    val: FT,
    opts: EncodeOptions,
    depth: usize,
) Error!void {
    if (@typeInfo(FT) == .optional) {
        const inner = val orelse return;
        const Inner = @typeInfo(FT).optional.child;
        try encodeStructField(allocator, dst, field_num, Inner, ov, key_ov, inner, opts, depth);
        return;
    }

    if (comptime isSingleStructPtr(FT)) {
        const Child = @typeInfo(FT).pointer.child;
        try encodeSubMsgField(allocator, dst, field_num, Child, val.*, opts, depth);
        return;
    }

    if (comptime isMessageStruct(FT)) {
        try encodeSubMsgField(allocator, dst, field_num, FT, val, opts, depth);
        return;
    }

    if (comptime isMapType(FT)) {
        const tag = comptime comptimeTagBytes(field_num, wire.WIRE_MAP);
        try dst.appendSlice(allocator, &tag);
        try encodeMapPayload(allocator, dst, FT, ov, key_ov, val, opts, depth + 1);
        return;
    }

    if (comptime isByteSlice(FT)) {
        if (ov == .bytes) {
            const tag = comptime comptimeTagBytes(field_num, wire.WIRE_BYTES);
            try dst.ensureUnusedCapacity(allocator, tag.len + 9 + val.len);
            dst.appendSliceAssumeCapacity(&tag);
            try wire.appendVarint(allocator, dst, val.len);
            dst.appendSliceAssumeCapacity(val);
        } else {
            if (!wire.isValidUtf8(val)) return error.InvalidUtf8;
            const tag = comptime comptimeTagBytes(field_num, wire.WIRE_STRING);
            try dst.ensureUnusedCapacity(allocator, tag.len + 9 + val.len);
            dst.appendSliceAssumeCapacity(&tag);
            try wire.appendVarint(allocator, dst, val.len);
            dst.appendSliceAssumeCapacity(val);
        }
        return;
    }

    if (comptime isSliceType(FT)) {
        const tag = comptime comptimeTagBytes(field_num, wire.WIRE_ARRAY);
        try dst.appendSlice(allocator, &tag);
        const Elem = @typeInfo(FT).pointer.child;
        try encodeSlicePayload(allocator, dst, Elem, ov, key_ov, val, opts, depth + 1);
        return;
    }

    if (FT == bool) {
        const tag_t = comptime comptimeTagBytes(field_num, wire.WIRE_BOOL_TRUE);
        const tag_f = comptime comptimeTagBytes(field_num, wire.WIRE_BOOL_FALSE);
        try dst.appendSlice(allocator, if (val) &tag_t else &tag_f);
        return;
    }

    const wt = comptime scalarWireType(FT, ov);
    const tag = comptime comptimeTagBytes(field_num, wt);
    try dst.appendSlice(allocator, &tag);
    try encodeScalarPayload(allocator, dst, FT, ov, val);
}

fn encodeSubMsgField(
    allocator: Allocator,
    dst: *std.ArrayList(u8),
    comptime field_num: u32,
    comptime Child: type,
    val: Child,
    opts: EncodeOptions,
    depth: usize,
) Error!void {
    if (depth + 1 > wire.MAX_NESTING_DEPTH) return error.DepthLimitExceeded;
    const tag = comptime comptimeTagBytes(field_num, wire.WIRE_SUB_MSG);
    const hint = estimateStructSize(Child, val, 1);
    const use_4b = hint > 16_383;
    try dst.appendSlice(allocator, &tag);
    const len_pos = dst.items.len;
    if (use_4b) {
        try dst.appendSlice(allocator, &.{ 0, 0, 0, 0 });
    } else {
        try dst.appendSlice(allocator, &.{ 0, 0 });
    }
    try encodeStructInto(allocator, dst, Child, val, opts, depth + 1);
    if (use_4b) {
        try wire.backpatchContainerLen4b(allocator, dst, len_pos);
    } else {
        try wire.backpatchContainerLen(allocator, dst, len_pos);
    }
}

fn encodeScalarPayload(
    allocator: Allocator,
    dst: *std.ArrayList(u8),
    comptime FT: type,
    comptime ov: WireOverride,
    val: FT,
) Error!void {
    const wt = comptime scalarWireType(FT, ov);
    switch (wt) {
        wire.WIRE_UINT => try wire.appendVarint(allocator, dst, @intCast(val)),
        wire.WIRE_SINT => try wire.appendVarint(allocator, dst, wire.encodeZigzag64(@intCast(val))),
        wire.WIRE_BOOL_FALSE => try dst.append(allocator, if (val) 1 else 0),
        wire.WIRE_FIXED32 => {
            var tmp: [4]u8 = undefined;
            wire.writeFixed32(&tmp, @intCast(val));
            try dst.appendSlice(allocator, &tmp);
        },
        wire.WIRE_SFIXED32 => {
            var tmp: [4]u8 = undefined;
            wire.writeSfixed32(&tmp, @intCast(val));
            try dst.appendSlice(allocator, &tmp);
        },
        wire.WIRE_FLOAT32 => {
            var tmp: [4]u8 = undefined;
            wire.writeFloat32(&tmp, val);
            try dst.appendSlice(allocator, &tmp);
        },
        wire.WIRE_FIXED64 => {
            var tmp: [8]u8 = undefined;
            wire.writeFixed64(&tmp, @intCast(val));
            try dst.appendSlice(allocator, &tmp);
        },
        wire.WIRE_SFIXED64 => {
            var tmp: [8]u8 = undefined;
            wire.writeSfixed64(&tmp, @intCast(val));
            try dst.appendSlice(allocator, &tmp);
        },
        wire.WIRE_FLOAT64 => {
            var tmp: [8]u8 = undefined;
            wire.writeFloat64(&tmp, val);
            try dst.appendSlice(allocator, &tmp);
        },
        wire.WIRE_STRING => {
            if (!wire.isValidUtf8(val)) return error.InvalidUtf8;
            try wire.appendVarint(allocator, dst, val.len);
            try dst.appendSlice(allocator, val);
        },
        wire.WIRE_BYTES => {
            try wire.appendVarint(allocator, dst, val.len);
            try dst.appendSlice(allocator, val);
        },
        else => @compileError("unsupported wire type in encodeScalarPayload"),
    }
}

fn encodeSlicePayload(
    allocator: Allocator,
    dst: *std.ArrayList(u8),
    comptime Elem: type,
    comptime ov: WireOverride,
    comptime key_ov: WireOverride,
    items: []const Elem,
    opts: EncodeOptions,
    depth: usize,
) Error!void {
    if (depth > wire.MAX_NESTING_DEPTH) return error.DepthLimitExceeded;
    const elem_wt = comptime elemWireType(Elem, ov);

    var hint: usize = 1 + wire.varintLen(items.len);
    if (comptime isMessageStruct(Elem)) {
        for (items) |item| {
            hint += 2 + estimateStructSize(Elem, item, 1);
            if (hint > 16_383) break;
        }
    } else if (comptime isByteSlice(Elem)) {
        for (items) |s| {
            hint += 2 + s.len;
            if (hint > 16_383) break;
        }
    }
    const use_4b = hint > 16_383;
    const len_pos = dst.items.len;
    if (use_4b) {
        try dst.appendSlice(allocator, &.{ 0, 0, 0, 0, elem_wt });
    } else {
        try dst.appendSlice(allocator, &.{ 0, 0, elem_wt });
    }
    try wire.appendVarint(allocator, dst, items.len);

    for (items) |item| {
        try encodeContainerElem(allocator, dst, Elem, ov, key_ov, item, opts, depth);
    }

    if (use_4b) {
        try wire.backpatchContainerLen4b(allocator, dst, len_pos);
    } else {
        try wire.backpatchContainerLen(allocator, dst, len_pos);
    }
}

fn encodeContainerElem(
    allocator: Allocator,
    dst: *std.ArrayList(u8),
    comptime Elem: type,
    comptime ov: WireOverride,
    comptime key_ov: WireOverride,
    val: Elem,
    opts: EncodeOptions,
    depth: usize,
) Error!void {
    if (comptime isSingleStructPtr(Elem)) {
        const Child = @typeInfo(Elem).pointer.child;
        try encodeUntaggedSubMsg(allocator, dst, Child, val.*, opts, depth);
        return;
    }
    if (comptime isMessageStruct(Elem)) {
        try encodeUntaggedSubMsg(allocator, dst, Elem, val, opts, depth);
        return;
    }
    if (comptime isMapType(Elem)) {
        try encodeMapPayload(allocator, dst, Elem, ov, key_ov, val, opts, depth + 1);
        return;
    }
    if (comptime isByteSlice(Elem)) {
        try encodeScalarPayload(allocator, dst, Elem, ov, val);
        return;
    }
    if (comptime isSliceType(Elem)) {
        const SubElem = @typeInfo(Elem).pointer.child;
        try encodeSlicePayload(allocator, dst, SubElem, ov, key_ov, val, opts, depth + 1);
        return;
    }
    try encodeScalarPayload(allocator, dst, Elem, ov, val);
}

fn encodeUntaggedSubMsg(
    allocator: Allocator,
    dst: *std.ArrayList(u8),
    comptime Child: type,
    val: Child,
    opts: EncodeOptions,
    depth: usize,
) Error!void {
    const hint = estimateStructSize(Child, val, 1);
    const use_4b = hint > 16_383;
    const len_pos = dst.items.len;
    if (use_4b) {
        try dst.appendSlice(allocator, &.{ 0, 0, 0, 0 });
    } else {
        try dst.appendSlice(allocator, &.{ 0, 0 });
    }
    try encodeStructInto(allocator, dst, Child, val, opts, depth + 1);
    if (use_4b) {
        try wire.backpatchContainerLen4b(allocator, dst, len_pos);
    } else {
        try wire.backpatchContainerLen(allocator, dst, len_pos);
    }
}

fn encodeMapPayload(
    allocator: Allocator,
    dst: *std.ArrayList(u8),
    comptime MapT: type,
    comptime val_ov: WireOverride,
    comptime key_ov: WireOverride,
    map: MapT,
    opts: EncodeOptions,
    depth: usize,
) Error!void {
    if (depth > wire.MAX_NESTING_DEPTH) return error.DepthLimitExceeded;
    const K = @FieldType(MapT.KV, "key");
    const V = @FieldType(MapT.KV, "value");
    const key_wt = comptime scalarWireType(K, key_ov);
    comptime {
        if (!wire.isValidMapKeyWireType(key_wt)) {
            @compileError("unsupported OmniBuf WireMap key type: " ++ @typeName(K));
        }
    }
    const val_wt = comptime elemWireType(V, val_ov);

    const len_pos = dst.items.len;
    try dst.appendSlice(allocator, &.{ 0, 0, key_wt, val_wt });
    const count = map.count();
    try wire.appendVarint(allocator, dst, count);

    if (opts.deterministic and count > 1) {
        const Entry = struct { k: K, v: V };
        const entries = try allocator.alloc(Entry, count);
        defer allocator.free(entries);
        var it = map.iterator();
        var i: usize = 0;
        while (it.next()) |e| : (i += 1) {
            entries[i] = .{ .k = e.key_ptr.*, .v = e.value_ptr.* };
        }
        const Cmp = struct {
            fn lessThan(_: void, a: Entry, b: Entry) bool {
                if (comptime isByteSlice(K)) {
                    return mem.order(u8, a.k, b.k) == .lt;
                } else if (comptime K == bool) {
                    return (!a.k) and b.k;
                } else {
                    return a.k < b.k;
                }
            }
        };
        mem.sort(Entry, entries, {}, Cmp.lessThan);
        for (entries) |e| {
            try encodeScalarPayload(allocator, dst, K, key_ov, e.k);
            try encodeContainerElem(allocator, dst, V, val_ov, key_ov, e.v, opts, depth);
        }
    } else {
        var it = map.iterator();
        while (it.next()) |e| {
            try encodeScalarPayload(allocator, dst, K, key_ov, e.key_ptr.*);
            try encodeContainerElem(allocator, dst, V, val_ov, key_ov, e.value_ptr.*, opts, depth);
        }
    }
    try wire.backpatchContainerLen(allocator, dst, len_pos);
}

// ============================================================================
// Zero-Alloc Fixed-Buffer Struct Encoder Fallback
// ============================================================================

fn encodeStructFixed(fenc: *encoder_mod.FixedBufferEncoder, comptime T: type, val: T, depth: usize) Error!void {
    if (depth > wire.MAX_NESTING_DEPTH) return error.DepthLimitExceeded;
    const info = @typeInfo(T).@"struct";
    inline for (info.field_names, info.field_types, 0..) |fname, FT, idx| {
        const meta = comptime getFieldMeta(T, idx, fname);
        const fval = @field(val, fname);
        const should_emit = if (meta.omitempty) !isFieldEmpty(FT, meta.wire_override, fval) else true;
        if (should_emit) {
            try encodeStructFieldFixed(fenc, meta.id, FT, meta.wire_override, fval, depth);
        }
    }
}

fn encodeStructFieldFixed(
    fenc: *encoder_mod.FixedBufferEncoder,
    comptime field_num: u32,
    comptime FT: type,
    comptime ov: WireOverride,
    val: FT,
    depth: usize,
) Error!void {
    if (@typeInfo(FT) == .optional) {
        const inner = val orelse return;
        try encodeStructFieldFixed(fenc, field_num, @typeInfo(FT).optional.child, ov, inner, depth);
        return;
    }
    if (comptime isSingleStructPtr(FT)) {
        const Child = @typeInfo(FT).pointer.child;
        try fenc.beginSubMsg(field_num);
        try encodeStructFixed(fenc, Child, val.*, depth + 1);
        try fenc.endSubMsg();
        return;
    }
    if (comptime isMessageStruct(FT)) {
        try fenc.beginSubMsg(field_num);
        try encodeStructFixed(fenc, FT, val, depth + 1);
        try fenc.endSubMsg();
        return;
    }
    if (comptime isByteSlice(FT)) {
        if (ov == .bytes) {
            try fenc.writeBytes(field_num, val);
        } else {
            try fenc.writeString(field_num, val);
        }
        return;
    }
    if (comptime isSliceType(FT)) {
        const Elem = @typeInfo(FT).pointer.child;
        const elem_wt = comptime elemWireType(Elem, ov);
        try fenc.writeTag(field_num, wire.WIRE_ARRAY);
        try fenc.beginContainer();
        try fenc.writeByte(elem_wt);
        try fenc.writeVarint(val.len);
        for (val) |item| {
            if (comptime isMessageStruct(Elem)) {
                try fenc.beginContainer();
                try encodeStructFixed(fenc, Elem, item, depth + 2);
                try fenc.endContainer();
            } else if (comptime isSingleStructPtr(Elem)) {
                try fenc.beginContainer();
                try encodeStructFixed(fenc, @typeInfo(Elem).pointer.child, item.*, depth + 2);
                try fenc.endContainer();
            } else if (comptime isByteSlice(Elem)) {
                if (ov != .bytes and !wire.isValidUtf8(item)) return error.InvalidUtf8;
                try fenc.writeVarint(item.len);
                try fenc.writeBytesRaw(item);
            } else {
                try encodeScalarFixed(fenc, Elem, ov, item);
            }
        }
        try fenc.endContainer();
        return;
    }
    if (comptime isMapType(FT)) {
        return error.BufferTooSmall;
    }
    if (FT == bool) {
        try fenc.writeBool(field_num, val);
        return;
    }
    const wt = comptime scalarWireType(FT, ov);
    try fenc.writeTag(field_num, wt);
    try encodeScalarFixed(fenc, FT, ov, val);
}

fn encodeScalarFixed(fenc: *encoder_mod.FixedBufferEncoder, comptime FT: type, comptime ov: WireOverride, val: FT) Error!void {
    const wt = comptime scalarWireType(FT, ov);
    switch (wt) {
        wire.WIRE_UINT => try fenc.writeVarint(@intCast(val)),
        wire.WIRE_SINT => try fenc.writeVarint(wire.encodeZigzag64(@intCast(val))),
        wire.WIRE_BOOL_FALSE => try fenc.writeByte(if (val) 1 else 0),
        wire.WIRE_FIXED32 => {
            var tmp: [4]u8 = undefined;
            wire.writeFixed32(&tmp, @intCast(val));
            try fenc.writeBytesRaw(&tmp);
        },
        wire.WIRE_SFIXED32 => {
            var tmp: [4]u8 = undefined;
            wire.writeSfixed32(&tmp, @intCast(val));
            try fenc.writeBytesRaw(&tmp);
        },
        wire.WIRE_FLOAT32 => {
            var tmp: [4]u8 = undefined;
            wire.writeFloat32(&tmp, val);
            try fenc.writeBytesRaw(&tmp);
        },
        wire.WIRE_FIXED64 => {
            var tmp: [8]u8 = undefined;
            wire.writeFixed64(&tmp, @intCast(val));
            try fenc.writeBytesRaw(&tmp);
        },
        wire.WIRE_SFIXED64 => {
            var tmp: [8]u8 = undefined;
            wire.writeSfixed64(&tmp, @intCast(val));
            try fenc.writeBytesRaw(&tmp);
        },
        wire.WIRE_FLOAT64 => {
            var tmp: [8]u8 = undefined;
            wire.writeFloat64(&tmp, val);
            try fenc.writeBytesRaw(&tmp);
        },
        else => @compileError("unsupported fixed scalar type"),
    }
}

// ============================================================================
// Go-Style Two-Phase Canonical Ascending-Field Fast Decoder
// ============================================================================

inline fn matchComptimeTag(data: []const u8, pos: usize, comptime field_num: u32, comptime wt: u8) bool {
    const tb = comptime comptimeTagBytes(field_num, wt);
    if (data.len - pos < tb.len) return false;
    if (tb.len == 1) return data[pos] == tb[0];
    return data[pos] == tb[0] and data[pos + 1] == tb[1];
}

inline fn readVarintFast(data: []const u8, pos: usize) ?wire.VarintResult {
    if (pos >= data.len) return null;
    const b0 = data[pos];
    if ((b0 & 1) != 0) {
        return .{ .value = @as(u64, b0 >> 1), .len = 1 };
    }
    return wire.decodeVarint(data[pos..]);
}

inline fn readContainerSliceFast(data: []const u8, pos: usize, min_len: usize) ?wire.SliceResult {
    const rem = data.len - pos;
    if (rem >= 2) {
        const u = mem.readInt(u16, data[pos..][0..2], .little);
        if ((u & 3) == 2) {
            const len: usize = u >> 2;
            const start = pos + 2;
            if (len < min_len or len > data.len - start) return null;
            return .{ .slice = data[start .. start + len], .next_pos = start + len };
        }
        if ((u & 1) != 0) {
            const len: usize = (u & 0xFF) >> 1;
            const start = pos + 1;
            if (len < min_len or len > data.len - start) return null;
            return .{ .slice = data[start .. start + len], .next_pos = start + len };
        }
    }
    return wire.readLenSlice(data, pos, min_len);
}

inline fn readLenSliceFast(data: []const u8, pos: usize) ?wire.SliceResult {
    if (pos >= data.len) return null;
    const b0 = data[pos];
    if ((b0 & 1) != 0) {
        const len: usize = b0 >> 1;
        const start = pos + 1;
        if (len > data.len - start) return null;
        return .{ .slice = data[start .. start + len], .next_pos = start + len };
    }
    return wire.readLenSlice(data, pos, 0);
}

/// Two-phase canonical ascending-field unmarshaler.
/// Returns `true` when `data` matched canonical ascending wire order and committed into `dst`.
/// Returns `false` (leaving `dst` untouched) if fallback to `decodeStructBodySlow` is needed.
fn tryDecodeCanonicalFast(
    allocator: Allocator,
    comptime T: type,
    dst: *T,
    data: []const u8,
    depth: usize,
    budget: *decoder_mod.DecodeBudget,
    comptime copy_slices: bool,
) Error!bool {
    if (depth > budget.max_depth) return error.DepthLimitExceeded;
    const info = @typeInfo(T).@"struct";
    const N = info.field_names.len;

    if (data.len == 0) {
        dst.* = defaultInit(T);
        return true;
    }

    // Phase 1: Pure read-only ascending scan without mutating `dst`.
    var staged = defaultInit(T);
    var sub_slices: [N]?[]const u8 = @splat(null);
    var arr_bodies: [N]?[]const u8 = @splat(null);
    var arr_headers: [N]wire.ArrayHeader = undefined;
    var pos: usize = 0;

    inline for (info.field_names, info.field_types, 0..) |fname, FT, idx| {
        const meta = comptime getFieldMeta(T, idx, fname);
        const is_opt = @typeInfo(FT) == .optional;
        const BaseT = if (is_opt) @typeInfo(FT).optional.child else FT;

        if (pos < data.len) {
            if (comptime BaseT == bool) {
                const tb_f = comptime comptimeTagBytes(meta.id, wire.WIRE_BOOL_FALSE);
                if (tb_f.len == 1) {
                    if ((data[pos] & ~@as(u8, 2)) == tb_f[0]) {
                        @field(staged, fname) = (data[pos] & 2) != 0;
                        pos += 1;
                    }
                } else if (data.len - pos >= 2 and (data[pos] & ~@as(u8, 4)) == tb_f[0] and data[pos + 1] == tb_f[1]) {
                    @field(staged, fname) = (data[pos] & 4) != 0;
                    pos += 2;
                }
            } else if (comptime isMessageStruct(BaseT)) {
                if (matchComptimeTag(data, pos, meta.id, wire.WIRE_SUB_MSG)) {
                    const tl = comptime comptimeTagLen(meta.id, wire.WIRE_SUB_MSG);
                    const res = readContainerSliceFast(data, pos + tl, 0) orelse return false;
                    sub_slices[idx] = res.slice;
                    pos = res.next_pos;
                }
            } else if (comptime isByteSlice(BaseT)) {
                const wt = if (meta.wire_override == .bytes) wire.WIRE_BYTES else wire.WIRE_STRING;
                if (matchComptimeTag(data, pos, meta.id, wt)) {
                    const tl = comptime comptimeTagLen(meta.id, wt);
                    const res = readLenSliceFast(data, pos + tl) orelse return false;
                    if (wt == wire.WIRE_STRING and !simd.isAsciiSimd(res.slice)) {
                        return false;
                    }
                    @field(staged, fname) = @constCast(res.slice);
                    pos = res.next_pos;
                }
            } else if (comptime isSliceType(BaseT)) {
                if (matchComptimeTag(data, pos, meta.id, wire.WIRE_ARRAY)) {
                    const tl = comptime comptimeTagLen(meta.id, wire.WIRE_ARRAY);
                    const res = readContainerSliceFast(data, pos + tl, 2) orelse return false;
                    const hdr = wire.parseArrayHeader(res.slice) orelse return false;
                    const Elem = @typeInfo(BaseT).pointer.child;
                    const exp_elem_wt = comptime elemWireType(Elem, meta.wire_override);
                    if (hdr.elem_type != exp_elem_wt) return false;
                    if (comptime (isByteSlice(Elem) and meta.wire_override != .bytes)) {
                        if (!simd.isAsciiSimd(res.slice[hdr.payload_offset..])) return false;
                    }
                    arr_bodies[idx] = res.slice;
                    arr_headers[idx] = hdr;
                    pos = res.next_pos;
                }
            } else {
                const wt = comptime scalarWireType(BaseT, meta.wire_override);
                if (matchComptimeTag(data, pos, meta.id, wt)) {
                    const tl = comptime comptimeTagLen(meta.id, wt);
                    const vpos = pos + tl;
                    switch (wt) {
                        wire.WIRE_UINT => {
                            const vr = readVarintFast(data, vpos) orelse return false;
                            @field(staged, fname) = @truncate(vr.value);
                            pos = vpos + vr.len;
                        },
                        wire.WIRE_SINT => {
                            const vr = readVarintFast(data, vpos) orelse return false;
                            @field(staged, fname) = @truncate(wire.decodeZigzag64(vr.value));
                            pos = vpos + vr.len;
                        },
                        wire.WIRE_FIXED32 => {
                            if (data.len - vpos < 4) return false;
                            @field(staged, fname) = castFixedInt(BaseT, mem.readInt(u32, data[vpos..][0..4], .little));
                            pos = vpos + 4;
                        },
                        wire.WIRE_SFIXED32 => {
                            if (data.len - vpos < 4) return false;
                            @field(staged, fname) = castFixedInt(BaseT, mem.readInt(i32, data[vpos..][0..4], .little));
                            pos = vpos + 4;
                        },
                        wire.WIRE_FLOAT32 => {
                            if (data.len - vpos < 4) return false;
                            @field(staged, fname) = @bitCast(mem.readInt(u32, data[vpos..][0..4], .little));
                            pos = vpos + 4;
                        },
                        wire.WIRE_FIXED64 => {
                            if (data.len - vpos < 8) return false;
                            @field(staged, fname) = castFixedInt(BaseT, mem.readInt(u64, data[vpos..][0..8], .little));
                            pos = vpos + 8;
                        },
                        wire.WIRE_SFIXED64 => {
                            if (data.len - vpos < 8) return false;
                            @field(staged, fname) = castFixedInt(BaseT, mem.readInt(i64, data[vpos..][0..8], .little));
                            pos = vpos + 8;
                        },
                        wire.WIRE_FLOAT64 => {
                            if (data.len - vpos < 8) return false;
                            @field(staged, fname) = @bitCast(mem.readInt(u64, data[vpos..][0..8], .little));
                            pos = vpos + 8;
                        },
                        else => return false,
                    }
                }
            }
        }
    }

    // Any remaining bytes mean out-of-order, duplicate, unknown, or Field #0 -> fall back cleanly.
    if (pos != data.len) return false;

    // Phase 2: Commit staged scalars & decode containers into `dst`.
    dst.* = staged;
    errdefer deinitValue(allocator, T, dst, copy_slices);

    // Clear slice/string pointers on `dst` before allocating owned copies so errdefer never frees borrowed data.
    if (comptime copy_slices) {
        inline for (info.field_names, info.field_types) |fname, FT| {
            const is_opt = @typeInfo(FT) == .optional;
            const BaseT = if (is_opt) @typeInfo(FT).optional.child else FT;
            if (comptime isByteSlice(BaseT)) {
                @field(dst.*, fname) = if (is_opt) null else &.{};
            }
        }
        inline for (info.field_names, info.field_types) |fname, FT| {
            const is_opt = @typeInfo(FT) == .optional;
            const BaseT = if (is_opt) @typeInfo(FT).optional.child else FT;
            if (comptime isByteSlice(BaseT)) {
                if (is_opt) {
                    if (@field(staged, fname)) |s| {
                        try budget.addAlloc(s.len);
                        @field(dst.*, fname) = if (s.len > 0) try allocator.dupe(u8, s) else &.{};
                    }
                } else {
                    const s = @field(staged, fname);
                    if (s.len > 0) {
                        try budget.addAlloc(s.len);
                        @field(dst.*, fname) = try allocator.dupe(u8, s);
                    }
                }
            }
        }
    }

    inline for (info.field_names, info.field_types, 0..) |fname, FT, idx| {
        const meta = comptime getFieldMeta(T, idx, fname);
        const is_opt = @typeInfo(FT) == .optional;
        const BaseT = if (is_opt) @typeInfo(FT).optional.child else FT;

        if (comptime isMessageStruct(BaseT)) {
            if (sub_slices[idx]) |sub_data| {
                if (is_opt) {
                    var child = defaultInit(BaseT);
                    errdefer deinitValue(allocator, BaseT, &child, copy_slices);
                    try decodeStructBody(allocator, BaseT, &child, sub_data, depth + 1, false, budget, copy_slices);
                    @field(dst.*, fname) = child;
                } else {
                    try decodeStructBody(allocator, BaseT, &@field(dst.*, fname), sub_data, depth + 1, false, budget, copy_slices);
                }
            }
        } else if (comptime (isSliceType(BaseT) and !isByteSlice(BaseT))) {
            if (arr_bodies[idx]) |body| {
                if (depth + 1 > budget.max_depth) return error.DepthLimitExceeded;
                const hdr = arr_headers[idx];
                const Elem = @typeInfo(BaseT).pointer.child;
                const decoded_slice = try decodeSliceFast(
                    allocator,
                    Elem,
                    meta.wire_override,
                    body,
                    hdr,
                    depth + 1,
                    budget,
                    copy_slices,
                );
                @field(dst.*, fname) = decoded_slice;
            }
        }
    }

    return true;
}

/// Tight specialized slice decoder used by the canonical fast path (SIMD varints + pre-validated ASCII).
fn decodeSliceFast(
    allocator: Allocator,
    comptime Elem: type,
    comptime ov: WireOverride,
    body: []const u8,
    hdr: wire.ArrayHeader,
    depth: usize,
    budget: *decoder_mod.DecodeBudget,
    comptime copy_slices: bool,
) Error![]Elem {
    try budget.addElements(hdr.count);
    if (hdr.count == 0) {
        if (hdr.payload_offset != body.len) return error.TrailingBytes;
        return &.{};
    }

    try budget.addAlloc(hdr.count *| @sizeOf(Elem));
    const slice = try allocator.alloc(Elem, hdr.count);
    var initialized: usize = 0;
    errdefer {
        if (comptime needsElemDeinit(Elem, copy_slices)) {
            for (slice[0..initialized]) |*e| deinitValue(allocator, Elem, e, copy_slices);
        }
        allocator.free(slice);
    }

    var p = hdr.payload_offset;

    if (comptime isByteSlice(Elem)) {
        // String arrays were bulk-ASCII-validated by `simd.isAsciiSimd` in Phase 1!
        for (0..hdr.count) |i| {
            const sres = readLenSliceFast(body, p) orelse return error.UnexpectedEof;
            if (copy_slices) {
                try budget.addAlloc(sres.slice.len);
                slice[i] = if (sres.slice.len > 0) try allocator.dupe(u8, sres.slice) else &.{};
            } else {
                slice[i] = @constCast(sres.slice);
            }
            initialized = i + 1;
            p = sres.next_pos;
        }
        if (p != body.len) return error.TrailingBytes;
        return slice;
    }

    if (comptime isMessageStruct(Elem)) {
        for (0..hdr.count) |i| {
            const eres = readContainerSliceFast(body, p, 0) orelse return error.UnexpectedEof;
            slice[i] = defaultInit(Elem);
            initialized = i + 1;
            try decodeStructBody(allocator, Elem, &slice[i], eres.slice, depth + 1, false, budget, copy_slices);
            p = eres.next_pos;
        }
        if (p != body.len) return error.TrailingBytes;
        return slice;
    }

    const wt = comptime scalarWireType(Elem, ov);
    if (comptime (Elem == u32 and wt == wire.WIRE_UINT)) {
        var i: usize = 0;
        while (i < hdr.count) {
            if (hdr.count - i >= 8 and body.len - p >= 8 and (body[p] & 1) != 0) {
                const k = simd.decode1ByteVarintsU32Simd(body[p..], slice[i..]);
                if (k > 0) {
                    p += k;
                    i += k;
                    continue;
                }
            }
            const vr = readVarintFast(body, p) orelse return error.InvalidVarint;
            slice[i] = @truncate(vr.value);
            p += vr.len;
            i += 1;
        }
        if (p != body.len) return error.TrailingBytes;
        return slice;
    }

    if (comptime (Elem == i32 and wt == wire.WIRE_SINT)) {
        var i: usize = 0;
        while (i < hdr.count) {
            if (hdr.count - i >= 8 and body.len - p >= 8 and (body[p] & 1) != 0) {
                const k = simd.decode1ByteVarintsI32Simd(body[p..], slice[i..]);
                if (k > 0) {
                    p += k;
                    i += k;
                    continue;
                }
            }
            const vr = readVarintFast(body, p) orelse return error.InvalidVarint;
            slice[i] = @truncate(wire.decodeZigzag64(vr.value));
            p += vr.len;
            i += 1;
        }
        if (p != body.len) return error.TrailingBytes;
        return slice;
    }

    if (comptime (Elem == bool and wt == wire.WIRE_BOOL_FALSE)) {
        if (!simd.allValidBoolBytesSimd(body[p..])) return error.InvalidBool;
        for (0..hdr.count) |i| {
            slice[i] = body[p + i] == 1;
        }
        return slice;
    }

    for (0..hdr.count) |i| {
        p = try decodeScalarPayload(allocator, Elem, ov, &slice[i], body, p, budget, copy_slices);
        initialized = i + 1;
    }
    if (p != body.len) return error.TrailingBytes;
    return slice;
}

// ============================================================================
// Single-Pass Raw-Pointer Canonical Borrowed Decoder + Flat Scalar Fast Path
// ============================================================================

const PtrSliceResult = struct {
    slice: []const u8,
    next: [*]const u8,
};

inline fn matchTagPtr(p: [*]const u8, end: [*]const u8, comptime field_num: u32, comptime wt: u8) bool {
    const tb = comptime comptimeTagBytes(field_num, wt);
    if (tb.len == 1) return p[0] == tb[0];
    const expected_u16 = comptime mem.readInt(u16, &tb, .little);
    return @intFromPtr(end) - @intFromPtr(p) >= 2 and mem.readInt(u16, p[0..2], .little) == expected_u16;
}

inline fn readVarintPtr(p: [*]const u8, end: [*]const u8) ?wire.VarintResult {
    const rem = @intFromPtr(end) - @intFromPtr(p);
    if (rem == 0) return null;
    const b0 = p[0];
    if ((b0 & 1) != 0) return .{ .value = @as(u64, b0 >> 1), .len = 1 };
    if ((b0 & 2) != 0) {
        if (rem < 2) return null;
        return .{ .value = @as(u64, mem.readInt(u16, p[0..2], .little) >> 2), .len = 2 };
    }
    if ((b0 & 4) != 0) {
        if (rem < 4) return null;
        return .{ .value = @as(u64, mem.readInt(u32, p[0..4], .little) >> 3), .len = 4 };
    }
    if (b0 == 0) {
        if (rem < 9) return null;
        return .{ .value = mem.readInt(u64, p[1..9], .little), .len = 9 };
    }
    return null;
}

inline fn readLenSlicePtr(p: [*]const u8, end: [*]const u8) ?PtrSliceResult {
    const rem = @intFromPtr(end) - @intFromPtr(p);
    if (rem == 0) return null;
    const b0 = p[0];
    if ((b0 & 1) != 0) {
        const len: usize = b0 >> 1;
        if (len > rem - 1) return null;
        const s = p + 1;
        return .{ .slice = s[0..len], .next = s + len };
    }
    const vr = readVarintPtr(p, end) orelse return null;
    const s = p + vr.len;
    const avail = @intFromPtr(end) - @intFromPtr(s);
    if (vr.value > avail) return null;
    const len: usize = @intCast(vr.value);
    return .{ .slice = s[0..len], .next = s + len };
}

inline fn readContainerSlicePtr(p: [*]const u8, end: [*]const u8, min_len: usize) ?PtrSliceResult {
    const rem = @intFromPtr(end) - @intFromPtr(p);
    if (rem >= 2) {
        const u = mem.readInt(u16, p[0..2], .little);
        if ((u & 3) == 2) {
            const len: usize = u >> 2;
            if (len < min_len or len > rem - 2) return null;
            const s = p + 2;
            return .{ .slice = s[0..len], .next = s + len };
        }
        if ((u & 1) != 0) {
            const len: usize = (u & 0xFF) >> 1;
            if (len < min_len or len > rem - 1) return null;
            const s = p + 1;
            return .{ .slice = s[0..len], .next = s + len };
        }
    }
    const vr = readVarintPtr(p, end) orelse return null;
    const s = p + vr.len;
    const avail = @intFromPtr(end) - @intFromPtr(s);
    if (vr.value < min_len or vr.value > avail) return null;
    const len: usize = @intCast(vr.value);
    return .{ .slice = s[0..len], .next = s + len };
}

/// Zero-allocation single-pass canonical borrowed decoder for flat scalar/string structs
/// (such as `Location` and `Neighbor`). Folds all string ASCII checks into `ascii_acc`
/// so callers pay only a single vector reduction across an entire packet.
inline fn tryDecodeFlatBorrowedAcc(comptime T: type, dst: *T, data: []const u8, ascii_acc: *simd.AsciiAcc) bool {
    const info = @typeInfo(T).@"struct";
    var p: [*]const u8 = data.ptr;
    const end: [*]const u8 = data.ptr + data.len;

    inline for (info.field_names, info.field_types, info.field_attrs, 0..) |fname, FT, fattr, idx| {
        const meta = comptime getFieldMeta(T, idx, fname);
        const is_opt = @typeInfo(FT) == .optional;
        const BaseT = if (is_opt) @typeInfo(FT).optional.child else FT;

        if (@intFromPtr(p) < @intFromPtr(end)) {
            if (comptime BaseT == bool) {
                const tb_f = comptime comptimeTagBytes(meta.id, wire.WIRE_BOOL_FALSE);
                if (tb_f.len == 1) {
                    if ((p[0] & ~@as(u8, 2)) == tb_f[0]) {
                        @field(dst.*, fname) = (p[0] & 2) != 0;
                        p += 1;
                    } else {
                        @field(dst.*, fname) = comptime fieldDefaultVal(FT, fattr);
                    }
                } else if (@intFromPtr(end) - @intFromPtr(p) >= 2 and (p[0] & ~@as(u8, 4)) == tb_f[0] and p[1] == tb_f[1]) {
                    @field(dst.*, fname) = (p[0] & 4) != 0;
                    p += 2;
                } else {
                    @field(dst.*, fname) = comptime fieldDefaultVal(FT, fattr);
                }
            } else if (comptime isByteSlice(BaseT)) {
                const wt = if (meta.wire_override == .bytes) wire.WIRE_BYTES else wire.WIRE_STRING;
                if (matchTagPtr(p, end, meta.id, wt)) {
                    const tl = comptime comptimeTagLen(meta.id, wt);
                    const res = readLenSlicePtr(p + tl, end) orelse return false;
                    if (wt == wire.WIRE_STRING) {
                        ascii_acc.add(res.slice);
                    }
                    @field(dst.*, fname) = @constCast(res.slice);
                    p = res.next;
                } else {
                    @field(dst.*, fname) = comptime fieldDefaultVal(FT, fattr);
                }
            } else {
                const wt = comptime scalarWireType(BaseT, meta.wire_override);
                if (matchTagPtr(p, end, meta.id, wt)) {
                    const tl = comptime comptimeTagLen(meta.id, wt);
                    const vp = p + tl;
                    switch (wt) {
                        wire.WIRE_UINT => {
                            const vr = readVarintPtr(vp, end) orelse return false;
                            @field(dst.*, fname) = @truncate(vr.value);
                            p = vp + vr.len;
                        },
                        wire.WIRE_SINT => {
                            const vr = readVarintPtr(vp, end) orelse return false;
                            @field(dst.*, fname) = @truncate(wire.decodeZigzag64(vr.value));
                            p = vp + vr.len;
                        },
                        wire.WIRE_FIXED32 => {
                            if (@intFromPtr(end) - @intFromPtr(vp) < 4) return false;
                            @field(dst.*, fname) = castFixedInt(BaseT, mem.readInt(u32, vp[0..4], .little));
                            p = vp + 4;
                        },
                        wire.WIRE_SFIXED32 => {
                            if (@intFromPtr(end) - @intFromPtr(vp) < 4) return false;
                            @field(dst.*, fname) = castFixedInt(BaseT, mem.readInt(i32, vp[0..4], .little));
                            p = vp + 4;
                        },
                        wire.WIRE_FLOAT32 => {
                            if (@intFromPtr(end) - @intFromPtr(vp) < 4) return false;
                            @field(dst.*, fname) = @bitCast(mem.readInt(u32, vp[0..4], .little));
                            p = vp + 4;
                        },
                        wire.WIRE_FIXED64 => {
                            if (@intFromPtr(end) - @intFromPtr(vp) < 8) return false;
                            @field(dst.*, fname) = castFixedInt(BaseT, mem.readInt(u64, vp[0..8], .little));
                            p = vp + 8;
                        },
                        wire.WIRE_SFIXED64 => {
                            if (@intFromPtr(end) - @intFromPtr(vp) < 8) return false;
                            @field(dst.*, fname) = castFixedInt(BaseT, mem.readInt(i64, vp[0..8], .little));
                            p = vp + 8;
                        },
                        wire.WIRE_FLOAT64 => {
                            if (@intFromPtr(end) - @intFromPtr(vp) < 8) return false;
                            @field(dst.*, fname) = @bitCast(mem.readInt(u64, vp[0..8], .little));
                            p = vp + 8;
                        },
                        else => return false,
                    }
                } else {
                    @field(dst.*, fname) = comptime fieldDefaultVal(FT, fattr);
                }
            }
        } else {
            @field(dst.*, fname) = comptime fieldDefaultVal(FT, fattr);
        }
    }

    return p == end;
}

inline fn tryDecodeFlatBorrowed(comptime T: type, dst: *T, data: []const u8) bool {
    var ascii_acc: simd.AsciiAcc = .{};
    if (!tryDecodeFlatBorrowedAcc(T, dst, data, &ascii_acc)) return false;
    return ascii_acc.ok();
}

/// Single-pass direct canonical borrowed decoder for structured messages (e.g. `PeerUpdate`).
/// Folds all string ASCII checks across the packet and nested flat structs into one deferred
/// `simd.AsciiAcc` check, falling back cleanly (with leak-free cleanup) on non-ASCII,
/// out-of-order, unknown, or Field #0 packets.
fn tryDecodeCanonicalBorrowed(
    allocator: Allocator,
    comptime T: type,
    dst: *T,
    data: []const u8,
    depth: usize,
    budget: *decoder_mod.DecodeBudget,
) Error!bool {
    if (depth > budget.max_depth) return error.DepthLimitExceeded;
    const info = @typeInfo(T).@"struct";

    if (data.len == 0) {
        dst.* = defaultInit(T);
        return true;
    }

    var allocated_mask: u32 = 0;
    var committed = false;
    defer if (!committed and allocated_mask != 0) {
        inline for (info.field_names, info.field_types, 0..) |fname, FT, idx| {
            if ((allocated_mask & (@as(u32, 1) << @intCast(idx))) != 0) {
                deinitValue(allocator, FT, &@field(dst.*, fname), false);
            }
        }
    };

    var ascii_acc: simd.AsciiAcc = .{};
    var p: [*]const u8 = data.ptr;
    const end: [*]const u8 = data.ptr + data.len;

    inline for (info.field_names, info.field_types, info.field_attrs, 0..) |fname, FT, fattr, idx| {
        const meta = comptime getFieldMeta(T, idx, fname);
        const is_opt = @typeInfo(FT) == .optional;
        const BaseT = if (is_opt) @typeInfo(FT).optional.child else FT;

        if (@intFromPtr(p) < @intFromPtr(end)) {
            if (comptime BaseT == bool) {
                const tb_f = comptime comptimeTagBytes(meta.id, wire.WIRE_BOOL_FALSE);
                if (tb_f.len == 1) {
                    if ((p[0] & ~@as(u8, 2)) == tb_f[0]) {
                        @field(dst.*, fname) = (p[0] & 2) != 0;
                        p += 1;
                    } else {
                        @field(dst.*, fname) = comptime fieldDefaultVal(FT, fattr);
                    }
                } else if (@intFromPtr(end) - @intFromPtr(p) >= 2 and (p[0] & ~@as(u8, 4)) == tb_f[0] and p[1] == tb_f[1]) {
                    @field(dst.*, fname) = (p[0] & 4) != 0;
                    p += 2;
                } else {
                    @field(dst.*, fname) = comptime fieldDefaultVal(FT, fattr);
                }
            } else if (comptime isMessageStruct(BaseT)) {
                if (matchTagPtr(p, end, meta.id, wire.WIRE_SUB_MSG)) {
                    const tl = comptime comptimeTagLen(meta.id, wire.WIRE_SUB_MSG);
                    const res = readContainerSlicePtr(p + tl, end, 0) orelse return false;
                    if (depth + 1 > budget.max_depth) return error.DepthLimitExceeded;
                    if (comptime isFlatCanonicalStruct(BaseT)) {
                        if (is_opt) {
                            var child: BaseT = undefined;
                            if (!tryDecodeFlatBorrowedAcc(BaseT, &child, res.slice, &ascii_acc)) {
                                @branchHint(.cold);
                                try decodeStructBodySlow(allocator, BaseT, &child, res.slice, depth + 1, false, budget, false);
                            }
                            @field(dst.*, fname) = child;
                        } else {
                            if (!tryDecodeFlatBorrowedAcc(BaseT, &@field(dst.*, fname), res.slice, &ascii_acc)) {
                                @branchHint(.cold);
                                try decodeStructBodySlow(allocator, BaseT, &@field(dst.*, fname), res.slice, depth + 1, false, budget, false);
                            }
                        }
                    } else {
                        if (is_opt) {
                            var child: BaseT = undefined;
                            try decodeStructBody(allocator, BaseT, &child, res.slice, depth + 1, false, budget, false);
                            @field(dst.*, fname) = child;
                        } else {
                            try decodeStructBody(allocator, BaseT, &@field(dst.*, fname), res.slice, depth + 1, false, budget, false);
                        }
                        if (comptime needsElemDeinit(BaseT, false)) {
                            allocated_mask |= (@as(u32, 1) << @intCast(idx));
                        }
                    }
                    p = res.next;
                } else {
                    @field(dst.*, fname) = comptime fieldDefaultVal(FT, fattr);
                }
            } else if (comptime isByteSlice(BaseT)) {
                const wt = if (meta.wire_override == .bytes) wire.WIRE_BYTES else wire.WIRE_STRING;
                if (matchTagPtr(p, end, meta.id, wt)) {
                    const tl = comptime comptimeTagLen(meta.id, wt);
                    const res = readLenSlicePtr(p + tl, end) orelse return false;
                    if (wt == wire.WIRE_STRING) {
                        ascii_acc.add(res.slice);
                    }
                    @field(dst.*, fname) = @constCast(res.slice);
                    p = res.next;
                } else {
                    @field(dst.*, fname) = comptime fieldDefaultVal(FT, fattr);
                }
            } else if (comptime isSliceType(BaseT)) {
                if (matchTagPtr(p, end, meta.id, wire.WIRE_ARRAY)) {
                    const tl = comptime comptimeTagLen(meta.id, wire.WIRE_ARRAY);
                    const res = readContainerSlicePtr(p + tl, end, 2) orelse return false;
                    if (depth + 1 > budget.max_depth) return error.DepthLimitExceeded;
                    const Elem = @typeInfo(BaseT).pointer.child;
                    const exp_elem_wt = comptime elemWireType(Elem, meta.wire_override);
                    const abody = res.slice;
                    const hdr = wire.parseArrayHeader(abody) orelse return error.InvalidArrayHeader;
                    if (hdr.elem_type != exp_elem_wt) return error.WireTypeMismatch;
                    const a_end = abody.ptr + abody.len;
                    const ap_start = abody.ptr + hdr.payload_offset;
                    const decoded_slice = try decodeSliceBorrowedDirect(
                        allocator,
                        Elem,
                        meta.wire_override,
                        ap_start,
                        a_end,
                        hdr.count,
                        depth + 1,
                        budget,
                        &ascii_acc,
                    );
                    if (decoded_slice.len > 0) allocated_mask |= (@as(u32, 1) << @intCast(idx));
                    @field(dst.*, fname) = decoded_slice;
                    p = res.next;
                } else {
                    @field(dst.*, fname) = comptime fieldDefaultVal(FT, fattr);
                }
            } else {
                const wt = comptime scalarWireType(BaseT, meta.wire_override);
                if (matchTagPtr(p, end, meta.id, wt)) {
                    const tl = comptime comptimeTagLen(meta.id, wt);
                    const vp = p + tl;
                    switch (wt) {
                        wire.WIRE_UINT => {
                            const vr = readVarintPtr(vp, end) orelse return false;
                            @field(dst.*, fname) = @truncate(vr.value);
                            p = vp + vr.len;
                        },
                        wire.WIRE_SINT => {
                            const vr = readVarintPtr(vp, end) orelse return false;
                            @field(dst.*, fname) = @truncate(wire.decodeZigzag64(vr.value));
                            p = vp + vr.len;
                        },
                        wire.WIRE_FIXED32 => {
                            if (@intFromPtr(end) - @intFromPtr(vp) < 4) return false;
                            @field(dst.*, fname) = castFixedInt(BaseT, mem.readInt(u32, vp[0..4], .little));
                            p = vp + 4;
                        },
                        wire.WIRE_SFIXED32 => {
                            if (@intFromPtr(end) - @intFromPtr(vp) < 4) return false;
                            @field(dst.*, fname) = castFixedInt(BaseT, mem.readInt(i32, vp[0..4], .little));
                            p = vp + 4;
                        },
                        wire.WIRE_FLOAT32 => {
                            if (@intFromPtr(end) - @intFromPtr(vp) < 4) return false;
                            @field(dst.*, fname) = @bitCast(mem.readInt(u32, vp[0..4], .little));
                            p = vp + 4;
                        },
                        wire.WIRE_FIXED64 => {
                            if (@intFromPtr(end) - @intFromPtr(vp) < 8) return false;
                            @field(dst.*, fname) = castFixedInt(BaseT, mem.readInt(u64, vp[0..8], .little));
                            p = vp + 8;
                        },
                        wire.WIRE_SFIXED64 => {
                            if (@intFromPtr(end) - @intFromPtr(vp) < 8) return false;
                            @field(dst.*, fname) = castFixedInt(BaseT, mem.readInt(i64, vp[0..8], .little));
                            p = vp + 8;
                        },
                        wire.WIRE_FLOAT64 => {
                            if (@intFromPtr(end) - @intFromPtr(vp) < 8) return false;
                            @field(dst.*, fname) = @bitCast(mem.readInt(u64, vp[0..8], .little));
                            p = vp + 8;
                        },
                        else => return false,
                    }
                } else {
                    @field(dst.*, fname) = comptime fieldDefaultVal(FT, fattr);
                }
            }
        } else {
            @field(dst.*, fname) = comptime fieldDefaultVal(FT, fattr);
        }
    }

    if (p != end or !ascii_acc.ok()) return false;
    committed = true;
    return true;
}

fn countTopSliceFields(comptime T: type) usize {
    const info = @typeInfo(T).@"struct";
    var count: usize = 0;
    inline for (info.field_types) |FT| {
        const BaseT = if (@typeInfo(FT) == .optional) @typeInfo(FT).optional.child else FT;
        if (isSliceType(BaseT) and !isByteSlice(BaseT)) count += 1;
    }
    return count;
}

fn maxTopSliceAlign(comptime T: type) usize {
    const info = @typeInfo(T).@"struct";
    var max_a: usize = 1;
    inline for (info.field_types) |FT| {
        const BaseT = if (@typeInfo(FT) == .optional) @typeInfo(FT).optional.child else FT;
        if (isSliceType(BaseT) and !isByteSlice(BaseT)) {
            const Elem = @typeInfo(BaseT).pointer.child;
            if (@alignOf(Elem) > max_a) max_a = @alignOf(Elem);
        }
    }
    return max_a;
}

/// Single-slab canonical borrowed decoder for arena/leaky lifetimes (`unmarshalBorrowedLeaky`).
/// Leverages OmniBuf's upfront `WireArray` element counts to allocate all top-level slices
/// in a single aligned allocation instead of one allocation per slice field.
fn tryDecodeCanonicalBorrowedSlab(
    allocator: Allocator,
    comptime T: type,
    dst: *T,
    data: []const u8,
    depth: usize,
    budget: *decoder_mod.DecodeBudget,
) Error!bool {
    if (depth > budget.max_depth) return error.DepthLimitExceeded;
    const info = @typeInfo(T).@"struct";

    if (data.len == 0) {
        dst.* = defaultInit(T);
        return true;
    }

    const num_slices = comptime countTopSliceFields(T);
    if (comptime (num_slices == 0 or num_slices > 32)) {
        return tryDecodeCanonicalBorrowed(allocator, T, dst, data, depth, budget);
    }

    const SliceSpan = struct {
        ap_start: [*]const u8,
        ap_end: [*]const u8,
        count: usize,
        offset: usize,
    };

    var spans: [num_slices]SliceSpan = undefined;
    var present_mask: u32 = 0;
    var submsg_alloc_mask: u32 = 0;
    var committed = false;
    defer if (!committed and submsg_alloc_mask != 0) {
        inline for (info.field_names, info.field_types, 0..) |fname, FT, idx| {
            if ((submsg_alloc_mask & (@as(u32, 1) << @intCast(idx))) != 0) {
                deinitValue(allocator, FT, &@field(dst.*, fname), false);
            }
        }
    };
    var slab_bytes: usize = 0;
    var ascii_acc: simd.AsciiAcc = .{};
    var p: [*]const u8 = data.ptr;
    const end: [*]const u8 = data.ptr + data.len;

    // Pass 1: Decode scalars + flat nested structs in-place and record slice headers (0 allocations).
    comptime var slice_idx_acc: usize = 0;
    inline for (info.field_names, info.field_types, info.field_attrs, 0..) |fname, FT, fattr, idx| {
        const meta = comptime getFieldMeta(T, idx, fname);
        const is_opt = @typeInfo(FT) == .optional;
        const BaseT = if (is_opt) @typeInfo(FT).optional.child else FT;

        if (comptime (isSliceType(BaseT) and !isByteSlice(BaseT))) {
            const s_idx = comptime slice_idx_acc;
            slice_idx_acc += 1;

            if (@intFromPtr(p) < @intFromPtr(end) and matchTagPtr(p, end, meta.id, wire.WIRE_ARRAY)) {
                const tl = comptime comptimeTagLen(meta.id, wire.WIRE_ARRAY);
                const res = readContainerSlicePtr(p + tl, end, 2) orelse return false;
                if (depth + 1 > budget.max_depth) return error.DepthLimitExceeded;
                const Elem = @typeInfo(BaseT).pointer.child;
                const exp_elem_wt = comptime elemWireType(Elem, meta.wire_override);
                const abody = res.slice;
                const hdr = wire.parseArrayHeader(abody) orelse return error.InvalidArrayHeader;
                if (hdr.elem_type != exp_elem_wt) return error.WireTypeMismatch;
                const count = hdr.count;
                const a_end = abody.ptr + abody.len;
                const ap_start = abody.ptr + hdr.payload_offset;
                try budget.addElements(count);
                if (count == 0) {
                    if (ap_start != a_end) return error.TrailingBytes;
                    @field(dst.*, fname) = &.{};
                } else {
                    if (comptime (isByteSlice(Elem) and meta.wire_override != .bytes)) {
                        ascii_acc.add(ap_start[0 .. @intFromPtr(a_end) - @intFromPtr(ap_start)]);
                    }
                    const elem_align: usize = @alignOf(Elem);
                    const align_mask: usize = elem_align - 1;
                    const aligned_slab = (std.math.add(usize, slab_bytes, align_mask) catch return error.AllocLimitExceeded) & ~align_mask;
                    const bytes = std.math.mul(usize, count, @sizeOf(Elem)) catch return error.AllocLimitExceeded;
                    const next_slab = std.math.add(usize, aligned_slab, bytes) catch return error.AllocLimitExceeded;
                    spans[s_idx] = .{
                        .ap_start = ap_start,
                        .ap_end = a_end,
                        .count = count,
                        .offset = aligned_slab,
                    };
                    slab_bytes = next_slab;
                    present_mask |= (@as(u32, 1) << @intCast(s_idx));
                }
                p = res.next;
            } else {
                @field(dst.*, fname) = comptime fieldDefaultVal(FT, fattr);
            }
        } else if (@intFromPtr(p) < @intFromPtr(end)) {
            if (comptime BaseT == bool) {
                const tb_f = comptime comptimeTagBytes(meta.id, wire.WIRE_BOOL_FALSE);
                if (tb_f.len == 1) {
                    if ((p[0] & ~@as(u8, 2)) == tb_f[0]) {
                        @field(dst.*, fname) = (p[0] & 2) != 0;
                        p += 1;
                    } else {
                        @field(dst.*, fname) = comptime fieldDefaultVal(FT, fattr);
                    }
                } else if (@intFromPtr(end) - @intFromPtr(p) >= 2 and (p[0] & ~@as(u8, 4)) == tb_f[0] and p[1] == tb_f[1]) {
                    @field(dst.*, fname) = (p[0] & 4) != 0;
                    p += 2;
                } else {
                    @field(dst.*, fname) = comptime fieldDefaultVal(FT, fattr);
                }
            } else if (comptime isMessageStruct(BaseT)) {
                if (matchTagPtr(p, end, meta.id, wire.WIRE_SUB_MSG)) {
                    const tl = comptime comptimeTagLen(meta.id, wire.WIRE_SUB_MSG);
                    const res = readContainerSlicePtr(p + tl, end, 0) orelse return false;
                    if (depth + 1 > budget.max_depth) return error.DepthLimitExceeded;
                    if (comptime isFlatCanonicalStruct(BaseT)) {
                        if (is_opt) {
                            var child: BaseT = undefined;
                            if (!tryDecodeFlatBorrowedAcc(BaseT, &child, res.slice, &ascii_acc)) {
                                try decodeStructBodySlow(allocator, BaseT, &child, res.slice, depth + 1, false, budget, false);
                            }
                            @field(dst.*, fname) = child;
                        } else {
                            if (!tryDecodeFlatBorrowedAcc(BaseT, &@field(dst.*, fname), res.slice, &ascii_acc)) {
                                try decodeStructBodySlow(allocator, BaseT, &@field(dst.*, fname), res.slice, depth + 1, false, budget, false);
                            }
                        }
                    } else {
                        if (is_opt) {
                            var child: BaseT = undefined;
                            try decodeStructBody(allocator, BaseT, &child, res.slice, depth + 1, false, budget, false);
                            @field(dst.*, fname) = child;
                        } else {
                            try decodeStructBody(allocator, BaseT, &@field(dst.*, fname), res.slice, depth + 1, false, budget, false);
                        }
                        if (comptime needsElemDeinit(BaseT, false)) {
                            submsg_alloc_mask |= (@as(u32, 1) << @intCast(idx));
                        }
                    }
                    p = res.next;
                } else {
                    @field(dst.*, fname) = comptime fieldDefaultVal(FT, fattr);
                }
            } else if (comptime isByteSlice(BaseT)) {
                const wt = if (meta.wire_override == .bytes) wire.WIRE_BYTES else wire.WIRE_STRING;
                if (matchTagPtr(p, end, meta.id, wt)) {
                    const tl = comptime comptimeTagLen(meta.id, wt);
                    const res = readLenSlicePtr(p + tl, end) orelse return false;
                    if (wt == wire.WIRE_STRING) {
                        ascii_acc.add(res.slice);
                    }
                    @field(dst.*, fname) = @constCast(res.slice);
                    p = res.next;
                } else {
                    @field(dst.*, fname) = comptime fieldDefaultVal(FT, fattr);
                }
            } else {
                const wt = comptime scalarWireType(BaseT, meta.wire_override);
                if (matchTagPtr(p, end, meta.id, wt)) {
                    const tl = comptime comptimeTagLen(meta.id, wt);
                    const vp = p + tl;
                    switch (wt) {
                        wire.WIRE_UINT => {
                            const vr = readVarintPtr(vp, end) orelse return false;
                            @field(dst.*, fname) = @truncate(vr.value);
                            p = vp + vr.len;
                        },
                        wire.WIRE_SINT => {
                            const vr = readVarintPtr(vp, end) orelse return false;
                            @field(dst.*, fname) = @truncate(wire.decodeZigzag64(vr.value));
                            p = vp + vr.len;
                        },
                        wire.WIRE_FIXED32 => {
                            if (@intFromPtr(end) - @intFromPtr(vp) < 4) return false;
                            @field(dst.*, fname) = castFixedInt(BaseT, mem.readInt(u32, vp[0..4], .little));
                            p = vp + 4;
                        },
                        wire.WIRE_SFIXED32 => {
                            if (@intFromPtr(end) - @intFromPtr(vp) < 4) return false;
                            @field(dst.*, fname) = castFixedInt(BaseT, mem.readInt(i32, vp[0..4], .little));
                            p = vp + 4;
                        },
                        wire.WIRE_FLOAT32 => {
                            if (@intFromPtr(end) - @intFromPtr(vp) < 4) return false;
                            @field(dst.*, fname) = @bitCast(mem.readInt(u32, vp[0..4], .little));
                            p = vp + 4;
                        },
                        wire.WIRE_FIXED64 => {
                            if (@intFromPtr(end) - @intFromPtr(vp) < 8) return false;
                            @field(dst.*, fname) = castFixedInt(BaseT, mem.readInt(u64, vp[0..8], .little));
                            p = vp + 8;
                        },
                        wire.WIRE_SFIXED64 => {
                            if (@intFromPtr(end) - @intFromPtr(vp) < 8) return false;
                            @field(dst.*, fname) = castFixedInt(BaseT, mem.readInt(i64, vp[0..8], .little));
                            p = vp + 8;
                        },
                        wire.WIRE_FLOAT64 => {
                            if (@intFromPtr(end) - @intFromPtr(vp) < 8) return false;
                            @field(dst.*, fname) = @bitCast(mem.readInt(u64, vp[0..8], .little));
                            p = vp + 8;
                        },
                        else => return false,
                    }
                } else {
                    @field(dst.*, fname) = comptime fieldDefaultVal(FT, fattr);
                }
            }
        } else {
            @field(dst.*, fname) = comptime fieldDefaultVal(FT, fattr);
        }
    }

    if (p != end or !ascii_acc.ok()) return false;

    // Pass 2: Single aligned slab allocation + direct in-place slice population.
    if (slab_bytes > 0) {
        try budget.addAlloc(slab_bytes);
        const slab_align = comptime mem.Alignment.fromByteUnits(maxTopSliceAlign(T));
        const slab = try allocator.alignedAlloc(u8, slab_align, slab_bytes);
        var filled_mask: u32 = 0;
        defer if (!committed) {
            comptime var cleanup_idx: usize = 0;
            inline for (info.field_types) |FT| {
                const is_opt = @typeInfo(FT) == .optional;
                const BaseT = if (is_opt) @typeInfo(FT).optional.child else FT;
                if (comptime (isSliceType(BaseT) and !isByteSlice(BaseT))) {
                    const s_idx = comptime cleanup_idx;
                    cleanup_idx += 1;
                    const Elem = @typeInfo(BaseT).pointer.child;
                    if (comptime needsElemDeinit(Elem, false)) {
                        if ((filled_mask & (@as(u32, 1) << @intCast(s_idx))) != 0) {
                            const sp = spans[s_idx];
                            const elem_ptr: [*]Elem = @ptrCast(@alignCast(slab.ptr + sp.offset));
                            for (elem_ptr[0..sp.count]) |*e| deinitValue(allocator, Elem, e, false);
                        }
                    }
                }
            }
            allocator.free(slab);
        };

        comptime var fill_idx: usize = 0;
        inline for (info.field_names, info.field_types, 0..) |fname, FT, idx| {
            const is_opt = @typeInfo(FT) == .optional;
            const BaseT = if (is_opt) @typeInfo(FT).optional.child else FT;
            if (comptime (isSliceType(BaseT) and !isByteSlice(BaseT))) {
                const s_idx = comptime fill_idx;
                fill_idx += 1;
                if ((present_mask & (@as(u32, 1) << @intCast(s_idx))) != 0) {
                    const meta = comptime getFieldMeta(T, idx, fname);
                    const Elem = @typeInfo(BaseT).pointer.child;
                    const sp = spans[s_idx];
                    const elem_ptr: [*]Elem = @ptrCast(@alignCast(slab.ptr + sp.offset));
                    const slice = elem_ptr[0..sp.count];
                    try fillSliceBorrowedDirect(
                        allocator,
                        Elem,
                        meta.wire_override,
                        slice,
                        sp.ap_start,
                        sp.ap_end,
                        depth + 1,
                        budget,
                        &ascii_acc,
                    );
                    filled_mask |= (@as(u32, 1) << @intCast(s_idx));
                    @field(dst.*, fname) = slice;
                }
            }
        }
        if (!ascii_acc.ok()) return false;
        committed = true;
        return true;
    }

    committed = true;
    return true;
}

/// Populates a pre-allocated `slice` directly from raw array element bytes.
inline fn fillSliceBorrowedDirect(
    allocator: Allocator,
    comptime Elem: type,
    comptime ov: WireOverride,
    slice: []Elem,
    ap_start: [*]const u8,
    ap_end: [*]const u8,
    depth: usize,
    budget: *decoder_mod.DecodeBudget,
    ascii_acc: *simd.AsciiAcc,
) Error!void {
    const count = slice.len;
    var ap = ap_start;

    if (comptime isByteSlice(Elem)) {
        if (ov != .bytes) {
            ascii_acc.add(ap_start[0 .. @intFromPtr(ap_end) - @intFromPtr(ap_start)]);
        }
        for (0..count) |i| {
            const sres = readLenSlicePtr(ap, ap_end) orelse return error.UnexpectedEof;
            slice[i] = @constCast(sres.slice);
            ap = sres.next;
        }
        if (ap != ap_end) return error.TrailingBytes;
        return;
    }

    if (comptime isMessageStruct(Elem)) {
        if (depth + 1 > budget.max_depth) return error.DepthLimitExceeded;
        if (comptime isFlatCanonicalStruct(Elem)) {
            for (0..count) |i| {
                const eres = readContainerSlicePtr(ap, ap_end, 0) orelse return error.UnexpectedEof;
                if (!tryDecodeFlatBorrowedAcc(Elem, &slice[i], eres.slice, ascii_acc)) {
                    try decodeStructBodySlow(allocator, Elem, &slice[i], eres.slice, depth + 1, false, budget, false);
                }
                ap = eres.next;
            }
        } else {
            var initialized: usize = 0;
            errdefer if (comptime needsElemDeinit(Elem, false)) {
                for (slice[0..initialized]) |*e| deinitValue(allocator, Elem, e, false);
            };
            for (0..count) |i| {
                const eres = readContainerSlicePtr(ap, ap_end, 0) orelse return error.UnexpectedEof;
                slice[i] = defaultInit(Elem);
                initialized = i + 1;
                try decodeStructBody(allocator, Elem, &slice[i], eres.slice, depth + 1, false, budget, false);
                ap = eres.next;
            }
        }
        if (ap != ap_end) return error.TrailingBytes;
        return;
    }

    const wt = comptime scalarWireType(Elem, ov);
    if (comptime (Elem == u32 and wt == wire.WIRE_UINT)) {
        var i: usize = 0;
        while (i < count) {
            const avail = @intFromPtr(ap_end) - @intFromPtr(ap);
            if (avail == 0) return error.InvalidVarint;
            const b0 = ap[0];
            if ((b0 & 1) != 0) {
                if (count - i >= 4 and avail >= 4) {
                    const k = simd.decode1ByteVarintsU32Simd(ap[0..avail], slice[i..count]);
                    if (k > 0) {
                        ap += k;
                        i += k;
                        continue;
                    }
                }
                slice[i] = @as(u32, b0 >> 1);
                ap += 1;
                i += 1;
                continue;
            }
            if ((b0 & 2) != 0) {
                if (avail < 2) return error.InvalidVarint;
                slice[i] = @as(u32, mem.readInt(u16, ap[0..2], .little) >> 2);
                ap += 2;
                i += 1;
                continue;
            }
            if ((b0 & 4) != 0) {
                if (avail < 4) return error.InvalidVarint;
                slice[i] = mem.readInt(u32, ap[0..4], .little) >> 3;
                ap += 4;
                i += 1;
                continue;
            }
            if (b0 == 0) {
                if (avail < 9) return error.InvalidVarint;
                slice[i] = @truncate(mem.readInt(u64, ap[1..9], .little));
                ap += 9;
                i += 1;
                continue;
            }
            return error.InvalidVarint;
        }
        if (ap != ap_end) return error.TrailingBytes;
        return;
    }

    if (comptime (Elem == i32 and wt == wire.WIRE_SINT)) {
        var i: usize = 0;
        while (i < count) {
            const avail = @intFromPtr(ap_end) - @intFromPtr(ap);
            if (count - i >= 4 and avail >= 4 and (ap[0] & 1) != 0) {
                const k = simd.decode1ByteVarintsI32Simd(ap[0..avail], slice[i..]);
                if (k > 0) {
                    ap += k;
                    i += k;
                    continue;
                }
            }
            const vr = readVarintPtr(ap, ap_end) orelse return error.InvalidVarint;
            slice[i] = @truncate(wire.decodeZigzag64(vr.value));
            ap += vr.len;
            i += 1;
        }
        if (ap != ap_end) return error.TrailingBytes;
        return;
    }

    if (comptime (Elem == bool and wt == wire.WIRE_BOOL_FALSE)) {
        const rem_len = @intFromPtr(ap_end) - @intFromPtr(ap_start);
        if (rem_len != count) return if (rem_len < count) error.UnexpectedEof else error.TrailingBytes;
        if (!simd.allValidBoolBytesSimd(ap_start[0..count])) return error.InvalidBool;
        for (0..count) |i| {
            slice[i] = ap_start[i] == 1;
        }
        return;
    }

    const rem_slice = ap_start[0 .. @intFromPtr(ap_end) - @intFromPtr(ap_start)];
    var pos: usize = 0;
    for (0..count) |i| {
        pos = try decodeScalarPayload(allocator, Elem, ov, &slice[i], rem_slice, pos, budget, false);
    }
    if (pos != rem_slice.len) return error.TrailingBytes;
}

/// Direct raw-pointer slice decoder for `tryDecodeCanonicalBorrowed`.
inline fn decodeSliceBorrowedDirect(
    allocator: Allocator,
    comptime Elem: type,
    comptime ov: WireOverride,
    ap_start: [*]const u8,
    ap_end: [*]const u8,
    count: usize,
    depth: usize,
    budget: *decoder_mod.DecodeBudget,
    ascii_acc: *simd.AsciiAcc,
) Error![]Elem {
    const remaining = @intFromPtr(ap_end) - @intFromPtr(ap_start);
    if (count == 0) {
        if (remaining != 0) return error.TrailingBytes;
        return &.{};
    }
    if (count > remaining) return error.InvalidArrayHeader;
    try budget.addElements(count);

    const alloc_bytes = std.math.mul(usize, count, @sizeOf(Elem)) catch return error.AllocLimitExceeded;
    try budget.addAlloc(alloc_bytes);
    const slice = try allocator.alloc(Elem, count);
    var initialized: usize = 0;
    errdefer {
        if (comptime needsElemDeinit(Elem, false)) {
            for (slice[0..initialized]) |*e| deinitValue(allocator, Elem, e, false);
        }
        allocator.free(slice);
    }

    var ap = ap_start;

    if (comptime isByteSlice(Elem)) {
        if (ov != .bytes) {
            ascii_acc.add(ap_start[0 .. @intFromPtr(ap_end) - @intFromPtr(ap_start)]);
        }
        for (0..count) |i| {
            const sres = readLenSlicePtr(ap, ap_end) orelse return error.UnexpectedEof;
            slice[i] = @constCast(sres.slice);
            ap = sres.next;
        }
        if (ap != ap_end) return error.TrailingBytes;
        return slice;
    }

    if (comptime isMessageStruct(Elem)) {
        if (depth + 1 > budget.max_depth) return error.DepthLimitExceeded;
        if (comptime isFlatCanonicalStruct(Elem)) {
            for (0..count) |i| {
                const eres = readContainerSlicePtr(ap, ap_end, 0) orelse return error.UnexpectedEof;
                if (!tryDecodeFlatBorrowedAcc(Elem, &slice[i], eres.slice, ascii_acc)) {
                    @branchHint(.cold);
                    try decodeStructBodySlow(allocator, Elem, &slice[i], eres.slice, depth + 1, false, budget, false);
                }
                ap = eres.next;
            }
        } else {
            for (0..count) |i| {
                const eres = readContainerSlicePtr(ap, ap_end, 0) orelse return error.UnexpectedEof;
                slice[i] = defaultInit(Elem);
                initialized = i + 1;
                try decodeStructBody(allocator, Elem, &slice[i], eres.slice, depth + 1, false, budget, false);
                ap = eres.next;
            }
        }
        if (ap != ap_end) return error.TrailingBytes;
        return slice;
    }

    const wt = comptime scalarWireType(Elem, ov);
    if (comptime (Elem == u32 and wt == wire.WIRE_UINT)) {
        var i: usize = 0;
        while (i < count) {
            const avail = @intFromPtr(ap_end) - @intFromPtr(ap);
            if (avail == 0) return error.InvalidVarint;
            const b0 = ap[0];
            if ((b0 & 1) != 0) {
                if (count - i >= 4 and avail >= 4) {
                    const k = simd.decode1ByteVarintsU32Simd(ap[0..avail], slice[i..count]);
                    if (k > 0) {
                        ap += k;
                        i += k;
                        continue;
                    }
                }
                slice[i] = @as(u32, b0 >> 1);
                ap += 1;
                i += 1;
                continue;
            }
            if ((b0 & 2) != 0) {
                if (avail < 2) return error.InvalidVarint;
                slice[i] = @as(u32, mem.readInt(u16, ap[0..2], .little) >> 2);
                ap += 2;
                i += 1;
                continue;
            }
            if ((b0 & 4) != 0) {
                if (avail < 4) return error.InvalidVarint;
                slice[i] = mem.readInt(u32, ap[0..4], .little) >> 3;
                ap += 4;
                i += 1;
                continue;
            }
            if (b0 == 0) {
                if (avail < 9) return error.InvalidVarint;
                slice[i] = @truncate(mem.readInt(u64, ap[1..9], .little));
                ap += 9;
                i += 1;
                continue;
            }
            return error.InvalidVarint;
        }
        if (ap != ap_end) return error.TrailingBytes;
        return slice;
    }

    if (comptime (Elem == i32 and wt == wire.WIRE_SINT)) {
        var i: usize = 0;
        while (i < count) {
            const avail = @intFromPtr(ap_end) - @intFromPtr(ap);
            if (count - i >= 4 and avail >= 4 and (ap[0] & 1) != 0) {
                const k = simd.decode1ByteVarintsI32Simd(ap[0..avail], slice[i..]);
                if (k > 0) {
                    ap += k;
                    i += k;
                    continue;
                }
            }
            const vr = readVarintPtr(ap, ap_end) orelse return error.InvalidVarint;
            slice[i] = @truncate(wire.decodeZigzag64(vr.value));
            ap += vr.len;
            i += 1;
        }
        if (ap != ap_end) return error.TrailingBytes;
        return slice;
    }

    if (comptime (Elem == bool and wt == wire.WIRE_BOOL_FALSE)) {
        const rem_len = @intFromPtr(ap_end) - @intFromPtr(ap_start);
        if (rem_len != count) return if (rem_len < count) error.UnexpectedEof else error.TrailingBytes;
        if (!simd.allValidBoolBytesSimd(ap_start[0..count])) return error.InvalidBool;
        for (0..count) |i| {
            slice[i] = ap_start[i] == 1;
        }
        return slice;
    }

    const rem_slice = ap_start[0 .. @intFromPtr(ap_end) - @intFromPtr(ap_start)];
    var pos: usize = 0;
    for (0..count) |i| {
        pos = try decodeScalarPayload(allocator, Elem, ov, &slice[i], rem_slice, pos, budget, false);
        initialized = i + 1;
    }
    if (pos != rem_slice.len) return error.TrailingBytes;
    return slice;
}

// ============================================================================
// Comptime-Specialized Decoder Entrypoint + General Tag-Switch Fallback
// ============================================================================

fn decodeStructBody(
    allocator: Allocator,
    comptime T: type,
    dst: *T,
    data: []const u8,
    depth: usize,
    merge: bool,
    budget: *decoder_mod.DecodeBudget,
    comptime copy_slices: bool,
) Error!void {
    if (!merge and comptime isCanonicalFastStruct(T, 0)) {
        if (comptime !copy_slices) {
            if (comptime isFlatCanonicalStruct(T)) {
                if (depth > budget.max_depth) return error.DepthLimitExceeded;
                if (tryDecodeFlatBorrowed(T, dst, data)) return;
            } else {
                const saved_budget = budget.*;
                if (try tryDecodeCanonicalBorrowed(allocator, T, dst, data, depth, budget)) return;
                budget.* = saved_budget;
            }
        } else {
            const saved_budget = budget.*;
            if (try tryDecodeCanonicalFast(allocator, T, dst, data, depth, budget, copy_slices)) {
                return;
            }
            budget.* = saved_budget;
        }
    }
    return decodeStructBodySlow(allocator, T, dst, data, depth, merge, budget, copy_slices);
}

fn decodeStructBodySlow(
    allocator: Allocator,
    comptime T: type,
    dst: *T,
    data: []const u8,
    depth: usize,
    merge: bool,
    budget: *decoder_mod.DecodeBudget,
    comptime copy_slices: bool,
) Error!void {
    if (depth > budget.max_depth) return error.DepthLimitExceeded;
    const info = @typeInfo(T).@"struct";
    if (!merge) {
        dst.* = defaultInit(T);
    }
    errdefer if (!merge) deinitValue(allocator, T, dst, copy_slices);

    var pos: usize = 0;
    tag_loop: while (pos < data.len) {
        const tag = wire.readTagAt(data, pos) orelse return error.InvalidTag;
        pos = tag.next_pos;
        if (tag.field_num == 0) {
            if (tag.wire_type != wire.WIRE_SUB_MSG) return error.InvalidField0;
            pos = try wire.validateField0WithMaxDepth(data, pos, depth, budget.max_depth);
            continue;
        }

        inline for (info.field_names, info.field_types, 0..) |fname, FT, idx| {
            const meta = comptime getFieldMeta(T, idx, fname);
            if (tag.field_num == meta.id) {
                pos = try decodeMatchedField(
                    allocator,
                    FT,
                    meta.wire_override,
                    meta.key_wire_override,
                    &@field(dst.*, fname),
                    data,
                    pos,
                    tag.wire_type,
                    depth,
                    budget,
                    copy_slices,
                );
                continue :tag_loop;
            }
        }
        pos = try wire.validateValue(data, pos, tag.wire_type, depth, budget.max_depth);
    }
}

fn decodeMatchedField(
    allocator: Allocator,
    comptime FT: type,
    comptime ov: WireOverride,
    comptime key_ov: WireOverride,
    field_ptr: *FT,
    data: []const u8,
    pos: usize,
    wt: u8,
    depth: usize,
    budget: *decoder_mod.DecodeBudget,
    comptime copy_slices: bool,
) Error!usize {
    if (@typeInfo(FT) == .optional) {
        const Inner = @typeInfo(FT).optional.child;
        if (comptime isSingleStructPtr(Inner)) {
            const Child = @typeInfo(Inner).pointer.child;
            if (wt != wire.WIRE_SUB_MSG) {
                return wire.validateValue(data, pos, wt, depth, budget.max_depth);
            }
            const res = wire.readLenSlice(data, pos, 0) orelse return error.UnexpectedEof;
            if (field_ptr.* == null) {
                try budget.addAlloc(@sizeOf(Child));
                const box = try allocator.create(Child);
                errdefer allocator.destroy(box);
                box.* = defaultInit(Child);
                field_ptr.* = box;
            }
            try decodeStructBody(allocator, Child, field_ptr.*.?, res.slice, depth + 1, true, budget, copy_slices);
            return res.next_pos;
        }
        if (comptime isMessageStruct(Inner)) {
            if (wt != wire.WIRE_SUB_MSG) {
                return wire.validateValue(data, pos, wt, depth, budget.max_depth);
            }
            const res = wire.readLenSlice(data, pos, 0) orelse return error.UnexpectedEof;
            if (field_ptr.* == null) {
                field_ptr.* = defaultInit(Inner);
            }
            try decodeStructBody(allocator, Inner, &field_ptr.*.?, res.slice, depth + 1, true, budget, copy_slices);
            return res.next_pos;
        }
        var inner_val = field_ptr.* orelse defaultInit(Inner);
        const next_pos = try decodeMatchedField(allocator, Inner, ov, key_ov, &inner_val, data, pos, wt, depth, budget, copy_slices);
        field_ptr.* = inner_val;
        return next_pos;
    }

    if (comptime isSingleStructPtr(FT)) {
        const Child = @typeInfo(FT).pointer.child;
        if (wt != wire.WIRE_SUB_MSG) {
            return wire.validateValue(data, pos, wt, depth, budget.max_depth);
        }
        const res = wire.readLenSlice(data, pos, 0) orelse return error.UnexpectedEof;
        try decodeStructBody(allocator, Child, field_ptr.*, res.slice, depth + 1, true, budget, copy_slices);
        return res.next_pos;
    }

    if (comptime isMessageStruct(FT)) {
        if (wt != wire.WIRE_SUB_MSG) {
            return wire.validateValue(data, pos, wt, depth, budget.max_depth);
        }
        const res = wire.readLenSlice(data, pos, 0) orelse return error.UnexpectedEof;
        try decodeStructBody(allocator, FT, field_ptr, res.slice, depth + 1, true, budget, copy_slices);
        return res.next_pos;
    }

    if (comptime isMapType(FT)) {
        if (wt != wire.WIRE_MAP) {
            return wire.validateValue(data, pos, wt, depth, budget.max_depth);
        }
        if (depth + 1 > budget.max_depth) return error.DepthLimitExceeded;
        const res = wire.readLenSlice(data, pos, 3) orelse return error.InvalidMapHeader;
        try decodeMapBody(allocator, FT, ov, key_ov, field_ptr, res.slice, depth + 1, budget, copy_slices);
        return res.next_pos;
    }

    if (comptime isByteSlice(FT)) {
        const exp_wt = if (ov == .bytes) wire.WIRE_BYTES else wire.WIRE_STRING;
        if (wt != exp_wt) {
            return wire.validateValue(data, pos, wt, depth, budget.max_depth);
        }
        if (ov == .bytes) {
            const res = wire.readLenSlice(data, pos, 0) orelse return error.UnexpectedEof;
            if (copy_slices) {
                try budget.addAlloc(res.slice.len);
                const duped: []u8 = if (res.slice.len > 0) try allocator.dupe(u8, res.slice) else &.{};
                if (field_ptr.*.len > 0) allocator.free(field_ptr.*);
                field_ptr.* = duped;
            } else {
                field_ptr.* = @constCast(res.slice);
            }
            return res.next_pos;
        } else {
            const res = try wire.readStrSlice(data, pos);
            if (copy_slices) {
                try budget.addAlloc(res.slice.len);
                const duped: []u8 = if (res.slice.len > 0) try allocator.dupe(u8, res.slice) else &.{};
                if (field_ptr.*.len > 0) allocator.free(field_ptr.*);
                field_ptr.* = duped;
            } else {
                field_ptr.* = @constCast(res.slice);
            }
            return res.next_pos;
        }
    }

    if (comptime isSliceType(FT)) {
        if (wt != wire.WIRE_ARRAY) {
            return wire.validateValue(data, pos, wt, depth, budget.max_depth);
        }
        if (depth + 1 > budget.max_depth) return error.DepthLimitExceeded;
        const res = wire.readLenSlice(data, pos, 2) orelse return error.InvalidArrayHeader;
        const Elem = @typeInfo(FT).pointer.child;
        try decodeSliceBody(allocator, FT, Elem, ov, key_ov, field_ptr, res.slice, depth + 1, budget, copy_slices);
        return res.next_pos;
    }

    if (FT == bool) {
        if (wt == wire.WIRE_BOOL_FALSE) {
            field_ptr.* = false;
            return pos;
        }
        if (wt == wire.WIRE_BOOL_TRUE) {
            field_ptr.* = true;
            return pos;
        }
        return wire.validateValue(data, pos, wt, depth, budget.max_depth);
    }

    const exp_wt = comptime scalarWireType(FT, ov);
    if (wt != exp_wt) {
        return wire.validateValue(data, pos, wt, depth, budget.max_depth);
    }
    return decodeScalarPayload(allocator, FT, ov, field_ptr, data, pos, budget, copy_slices);
}

fn decodeScalarPayload(
    allocator: Allocator,
    comptime FT: type,
    comptime ov: WireOverride,
    out: *FT,
    data: []const u8,
    pos: usize,
    budget: *decoder_mod.DecodeBudget,
    comptime copy_slices: bool,
) Error!usize {
    const wt = comptime scalarWireType(FT, ov);
    switch (wt) {
        wire.WIRE_UINT => {
            const vr = readVarintFast(data, pos) orelse return error.InvalidVarint;
            out.* = @truncate(vr.value);
            return pos + vr.len;
        },
        wire.WIRE_SINT => {
            const vr = readVarintFast(data, pos) orelse return error.InvalidVarint;
            out.* = @truncate(wire.decodeZigzag64(vr.value));
            return pos + vr.len;
        },
        wire.WIRE_BOOL_FALSE => {
            if (pos >= data.len) return error.UnexpectedEof;
            if (data[pos] > 1) return error.InvalidBool;
            out.* = data[pos] == 1;
            return pos + 1;
        },
        wire.WIRE_FIXED32 => {
            const v = wire.readFixed32(data[pos..]) orelse return error.UnexpectedEof;
            out.* = castFixedInt(FT, v);
            return pos + 4;
        },
        wire.WIRE_SFIXED32 => {
            const v = wire.readSfixed32(data[pos..]) orelse return error.UnexpectedEof;
            out.* = castFixedInt(FT, v);
            return pos + 4;
        },
        wire.WIRE_FLOAT32 => {
            out.* = wire.readFloat32(data[pos..]) orelse return error.UnexpectedEof;
            return pos + 4;
        },
        wire.WIRE_FIXED64 => {
            const v = wire.readFixed64(data[pos..]) orelse return error.UnexpectedEof;
            out.* = castFixedInt(FT, v);
            return pos + 8;
        },
        wire.WIRE_SFIXED64 => {
            const v = wire.readSfixed64(data[pos..]) orelse return error.UnexpectedEof;
            out.* = castFixedInt(FT, v);
            return pos + 8;
        },
        wire.WIRE_FLOAT64 => {
            out.* = wire.readFloat64(data[pos..]) orelse return error.UnexpectedEof;
            return pos + 8;
        },
        wire.WIRE_STRING => {
            const res = try wire.readStrSlice(data, pos);
            if (copy_slices) {
                try budget.addAlloc(res.slice.len);
                out.* = if (res.slice.len > 0) try allocator.dupe(u8, res.slice) else &.{};
            } else {
                out.* = @constCast(res.slice);
            }
            return res.next_pos;
        },
        wire.WIRE_BYTES => {
            const res = wire.readLenSlice(data, pos, 0) orelse return error.UnexpectedEof;
            if (copy_slices) {
                try budget.addAlloc(res.slice.len);
                out.* = if (res.slice.len > 0) try allocator.dupe(u8, res.slice) else &.{};
            } else {
                out.* = @constCast(res.slice);
            }
            return res.next_pos;
        },
        else => @compileError("unsupported wire type in decodeScalarPayload"),
    }
}

fn decodeSliceBody(
    allocator: Allocator,
    comptime SliceT: type,
    comptime Elem: type,
    comptime ov: WireOverride,
    comptime key_ov: WireOverride,
    field_ptr: *SliceT,
    body: []const u8,
    depth: usize,
    budget: *decoder_mod.DecodeBudget,
    comptime copy_slices: bool,
) Error!void {
    const hdr = wire.parseArrayHeader(body) orelse return error.InvalidArrayHeader;
    const exp_elem_wt = comptime elemWireType(Elem, ov);
    if (hdr.elem_type != exp_elem_wt) return error.WireTypeMismatch;
    try budget.addElements(hdr.count);
    if (hdr.count == 0) {
        if (hdr.payload_offset != body.len) return error.TrailingBytes;
        return;
    }

    const old_len = field_ptr.*.len;
    const new_len = old_len + hdr.count;
    try budget.addAlloc(hdr.count *| @sizeOf(Elem));

    const new_slice = try allocator.alloc(Elem, new_len);
    var initialized: usize = old_len;
    errdefer {
        if (comptime needsElemDeinit(Elem, copy_slices)) {
            for (new_slice[old_len..initialized]) |*e| deinitValue(allocator, Elem, e, copy_slices);
        }
        allocator.free(new_slice);
    }
    if (old_len > 0) {
        @memcpy(new_slice[0..old_len], field_ptr.*);
    }

    var p = hdr.payload_offset;
    if (comptime (Elem == u32 and exp_elem_wt == wire.WIRE_UINT)) {
        var i: usize = 0;
        while (i < hdr.count) {
            if (hdr.count - i >= 8 and body.len - p >= 8 and (body[p] & 1) != 0) {
                const k = simd.decode1ByteVarintsU32Simd(body[p..], new_slice[old_len + i ..]);
                if (k > 0) {
                    p += k;
                    i += k;
                    continue;
                }
            }
            const vr = readVarintFast(body, p) orelse return error.InvalidVarint;
            new_slice[old_len + i] = @truncate(vr.value);
            p += vr.len;
            i += 1;
        }
        if (p != body.len) return error.TrailingBytes;
        if (old_len > 0) allocator.free(field_ptr.*);
        field_ptr.* = new_slice;
        return;
    }

    for (0..hdr.count) |i| {
        const slot = &new_slice[old_len + i];
        p = try decodeContainerElem(allocator, Elem, ov, key_ov, slot, body, p, depth, budget, copy_slices);
        initialized = old_len + i + 1;
    }
    if (p != body.len) return error.TrailingBytes;

    if (old_len > 0) allocator.free(field_ptr.*);
    field_ptr.* = new_slice;
}

fn decodeContainerElem(
    allocator: Allocator,
    comptime Elem: type,
    comptime ov: WireOverride,
    comptime key_ov: WireOverride,
    out: *Elem,
    body: []const u8,
    p: usize,
    depth: usize,
    budget: *decoder_mod.DecodeBudget,
    comptime copy_slices: bool,
) Error!usize {
    if (comptime isSingleStructPtr(Elem)) {
        const Child = @typeInfo(Elem).pointer.child;
        const res = wire.readLenSlice(body, p, 0) orelse return error.UnexpectedEof;
        try budget.addAlloc(@sizeOf(Child));
        const box = try allocator.create(Child);
        errdefer allocator.destroy(box);
        box.* = defaultInit(Child);
        errdefer deinitValue(allocator, Child, box, copy_slices);
        try decodeStructBody(allocator, Child, box, res.slice, depth + 1, false, budget, copy_slices);
        out.* = box;
        return res.next_pos;
    }
    if (comptime isMessageStruct(Elem)) {
        const res = wire.readLenSlice(body, p, 0) orelse return error.UnexpectedEof;
        out.* = defaultInit(Elem);
        errdefer deinitValue(allocator, Elem, out, copy_slices);
        try decodeStructBody(allocator, Elem, out, res.slice, depth + 1, false, budget, copy_slices);
        return res.next_pos;
    }
    if (comptime isMapType(Elem)) {
        if (depth + 1 > budget.max_depth) return error.DepthLimitExceeded;
        const res = wire.readLenSlice(body, p, 3) orelse return error.InvalidMapHeader;
        out.* = .empty;
        errdefer deinitValue(allocator, Elem, out, copy_slices);
        try decodeMapBody(allocator, Elem, ov, key_ov, out, res.slice, depth + 1, budget, copy_slices);
        return res.next_pos;
    }
    if (comptime isByteSlice(Elem)) {
        return decodeScalarPayload(allocator, Elem, ov, out, body, p, budget, copy_slices);
    }
    if (comptime isSliceType(Elem)) {
        if (depth + 1 > budget.max_depth) return error.DepthLimitExceeded;
        const res = wire.readLenSlice(body, p, 2) orelse return error.InvalidArrayHeader;
        const SubElem = @typeInfo(Elem).pointer.child;
        out.* = &.{};
        errdefer deinitValue(allocator, Elem, out, copy_slices);
        try decodeSliceBody(allocator, Elem, SubElem, ov, key_ov, out, res.slice, depth + 1, budget, copy_slices);
        return res.next_pos;
    }
    return decodeScalarPayload(allocator, Elem, ov, out, body, p, budget, copy_slices);
}

fn decodeMapBody(
    allocator: Allocator,
    comptime MapT: type,
    comptime val_ov: WireOverride,
    comptime key_ov: WireOverride,
    map_ptr: *MapT,
    body: []const u8,
    depth: usize,
    budget: *decoder_mod.DecodeBudget,
    comptime copy_slices: bool,
) Error!void {
    const hdr = wire.parseMapHeader(body) orelse return error.InvalidMapHeader;
    const K = @FieldType(MapT.KV, "key");
    const V = @FieldType(MapT.KV, "value");
    const exp_key_wt = comptime scalarWireType(K, key_ov);
    const exp_val_wt = comptime elemWireType(V, val_ov);
    if (hdr.key_type != exp_key_wt or hdr.val_type != exp_val_wt) return error.WireTypeMismatch;
    try budget.addElements(hdr.count);
    try budget.addAlloc(hdr.count *| (@sizeOf(K) + @sizeOf(V) + 16));

    var p = hdr.payload_offset;
    for (0..hdr.count) |_| {
        var k: K = undefined;
        p = try decodeScalarPayload(allocator, K, key_ov, &k, body, p, budget, copy_slices);
        errdefer if (comptime (copy_slices and isByteSlice(K))) {
            if (k.len > 0) allocator.free(k);
        };

        var v: V = undefined;
        p = try decodeContainerElem(allocator, V, val_ov, key_ov, &v, body, p, depth, budget, copy_slices);
        errdefer deinitValue(allocator, V, &v, copy_slices);

        const gop = try map_ptr.getOrPut(allocator, k);
        if (gop.found_existing) {
            if (comptime (copy_slices and isByteSlice(K))) {
                if (k.len > 0) allocator.free(k);
            }
            deinitValue(allocator, V, gop.value_ptr, copy_slices);
            gop.value_ptr.* = v;
        } else {
            gop.key_ptr.* = k;
            gop.value_ptr.* = v;
        }
    }
    if (p != body.len) return error.TrailingBytes;
}

// ============================================================================
// Field #0 SchemaMeta Generation (Supports Recursive Types via Value Walk)
// ============================================================================

fn buildValueSchemaMeta(
    allocator: Allocator,
    comptime T: type,
    val: T,
    schema_depth: usize,
) Error!wire.SchemaMeta {
    var meta: wire.SchemaMeta = .{};
    errdefer meta.deinit(allocator);

    const tname = comptime getTypeName(T);
    if (tname.len > 0) {
        meta.type_name = try allocator.dupe(u8, tname);
    }

    const info = @typeInfo(T).@"struct";
    inline for (info.field_names, info.field_types, 0..) |fname, FT, idx| {
        const fmeta = comptime getFieldMeta(T, idx, fname);
        const dup_name = try allocator.dupe(u8, fmeta.schema_name);
        errdefer allocator.free(dup_name);
        try meta.fields.put(allocator, fmeta.id, dup_name);

        if (schema_depth + 3 <= wire.MAX_NESTING_DEPTH) {
            if (try buildFieldChildSchema(allocator, FT, @field(val, fname), schema_depth + 2)) |child| {
                errdefer {
                    child.deinit(allocator);
                    allocator.destroy(child);
                }
                try meta.children.put(allocator, fmeta.id, child);
            }
        }
    }
    return meta;
}

fn buildFieldChildSchema(
    allocator: Allocator,
    comptime FT: type,
    val: FT,
    schema_depth: usize,
) Error!?*wire.SchemaMeta {
    if (schema_depth > wire.MAX_NESTING_DEPTH) return null;

    if (@typeInfo(FT) == .optional) {
        const Inner = @typeInfo(FT).optional.child;
        if (val) |inner_val| {
            return buildFieldChildSchema(allocator, Inner, inner_val, schema_depth);
        }
        return null;
    }
    if (comptime isSingleStructPtr(FT)) {
        const Child = @typeInfo(FT).pointer.child;
        const ptr = try allocator.create(wire.SchemaMeta);
        errdefer allocator.destroy(ptr);
        ptr.* = try buildValueSchemaMeta(allocator, Child, val.*, schema_depth);
        return ptr;
    }
    if (comptime isMessageStruct(FT)) {
        const ptr = try allocator.create(wire.SchemaMeta);
        errdefer allocator.destroy(ptr);
        ptr.* = try buildValueSchemaMeta(allocator, FT, val, schema_depth);
        return ptr;
    }
    if (comptime isByteSlice(FT)) {
        return null;
    }
    if (comptime isSliceType(FT)) {
        const Elem = @typeInfo(FT).pointer.child;
        if (comptime !(isMessageStruct(Elem) or isSingleStructPtr(Elem) or isSliceType(Elem) or isMapType(Elem))) {
            return null;
        }
        var merged: ?*wire.SchemaMeta = null;
        errdefer if (merged) |m| {
            m.deinit(allocator);
            allocator.destroy(m);
        };
        for (val) |elem| {
            if (try buildFieldChildSchema(allocator, Elem, elem, schema_depth)) |c| {
                if (merged) |existing| {
                    defer {
                        c.deinit(allocator);
                        allocator.destroy(c);
                    }
                    try existing.mergeFrom(allocator, c);
                } else {
                    merged = c;
                }
            }
        }
        return merged;
    }
    if (comptime isMapType(FT)) {
        const V = @FieldType(FT.KV, "value");
        if (comptime !(isMessageStruct(V) or isSingleStructPtr(V) or isSliceType(V) or isMapType(V))) {
            return null;
        }
        var merged: ?*wire.SchemaMeta = null;
        errdefer if (merged) |m| {
            m.deinit(allocator);
            allocator.destroy(m);
        };
        var it = val.iterator();
        while (it.next()) |e| {
            if (try buildFieldChildSchema(allocator, V, e.value_ptr.*, schema_depth)) |c| {
                if (merged) |existing| {
                    defer {
                        c.deinit(allocator);
                        allocator.destroy(c);
                    }
                    try existing.mergeFrom(allocator, c);
                } else {
                    merged = c;
                }
            }
        }
        return merged;
    }
    return null;
}

// ============================================================================
// Unit Tests
// ============================================================================

test "comptime struct marshal/unmarshal with optionals, slices, nested structs, and maps" {
    const testing = std.testing;
    const gpa = testing.allocator;

    const Sub = struct {
        pub const omnibuf_type_name = "Sub";
        pub const omnibuf_fields = .{
            .id = .{ .id = 1, .name = "id" },
            .label = .{ .id = 2, .name = "label" },
            .score = .{ .id = 3, .name = "score", .wire = WireOverride.sint },
        };
        id: u32 = 0,
        label: []const u8 = "",
        score: i64 = 0,
    };

    const Sample = struct {
        pub const omnibuf_type_name = "Sample";
        pub const omnibuf_fields = .{
            .asn = .{ .id = 1, .name = "asn" },
            .router_id = .{ .id = 2, .name = "router_id" },
            .active = .{ .id = 3, .name = "active" },
            .rssi = .{ .id = 4, .name = "rssi", .wire = WireOverride.sint },
            .raw = .{ .id = 5, .name = "raw", .wire = WireOverride.bytes },
            .sub = .{ .id = 6, .name = "sub" },
            .tags = .{ .id = 7, .name = "tags" },
            .metrics = .{ .id = 8, .name = "metrics" },
        };
        asn: u32 = 0,
        router_id: []const u8 = "",
        active: bool = false,
        rssi: i32 = 0,
        raw: []const u8 = "",
        sub: ?Sub = null,
        tags: []const []const u8 = &.{},
        metrics: std.StringHashMapUnmanaged(u64) = .empty,
    };

    var metrics: std.StringHashMapUnmanaged(u64) = .empty;
    defer metrics.deinit(gpa);
    try metrics.put(gpa, "zeta", 2);
    try metrics.put(gpa, "alpha", 1);

    const orig = Sample{
        .asn = 64512,
        .router_id = "edge-fra01",
        .active = true,
        .rssi = -62,
        .raw = &.{ 0xDE, 0xAD, 0xBE, 0xEF },
        .sub = .{ .id = 7, .label = "nested", .score = -999 },
        .tags = &.{ "tier1", "ebgp" },
        .metrics = metrics,
    };

    const bytes = try marshalWithOptions(gpa, orig, .{ .deterministic = true, .self_describing = true });
    defer gpa.free(bytes);

    var decoded = try unmarshal(gpa, Sample, bytes);
    defer deinitDecoded(gpa, &decoded);

    try testing.expectEqual(orig.asn, decoded.asn);
    try testing.expectEqualStrings(orig.router_id, decoded.router_id);
    try testing.expectEqual(orig.active, decoded.active);
    try testing.expectEqual(orig.rssi, decoded.rssi);
    try testing.expectEqualSlices(u8, orig.raw, decoded.raw);
    try testing.expectEqual(orig.sub.?.id, decoded.sub.?.id);
    try testing.expectEqualStrings(orig.sub.?.label, decoded.sub.?.label);
    try testing.expectEqual(orig.sub.?.score, decoded.sub.?.score);
    try testing.expectEqual(@as(usize, 2), decoded.tags.len);
    try testing.expectEqualStrings("tier1", decoded.tags[0]);
    try testing.expectEqualStrings("ebgp", decoded.tags[1]);
    try testing.expectEqual(@as(?u64, 1), decoded.metrics.get("alpha"));
    try testing.expectEqual(@as(?u64, 2), decoded.metrics.get("zeta"));

    const blind = @import("blind.zig");
    const js = try blind.decodeBlindJson(gpa, bytes);
    defer gpa.free(js);
    try testing.expect(mem.indexOf(u8, js, "\"router_id\":\"edge-fra01\"") != null);
    try testing.expect(mem.indexOf(u8, js, "\"label\":\"nested\"") != null);
}

test "canonical fast path and slow fallback parity (including SIMD varint arrays and non-ASCII)" {
    const testing = std.testing;
    const gpa = testing.allocator;

    const FastMsg = struct {
        pub const omnibuf_fields = .{
            .id = .{ .id = 1 },
            .name = .{ .id = 2 },
            .active = .{ .id = 3 },
            .nums = .{ .id = 4 },
            .deltas = .{ .id = 5, .wire = WireOverride.sint },
            .flags = .{ .id = 6 },
        };
        id: u32 = 0,
        name: []const u8 = "",
        active: bool = false,
        nums: []const u32 = &.{},
        deltas: []const i32 = &.{},
        flags: []const bool = &.{},
    };

    var nums: [24]u32 = undefined;
    var deltas: [24]i32 = undefined;
    var flags: [24]bool = undefined;
    for (0..24) |i| {
        nums[i] = @intCast(i * 4);
        deltas[i] = @as(i32, @intCast(i * 3)) - 30;
        flags[i] = (i & 1) == 1;
    }

    // 1. Canonical ASCII fast path
    const orig = FastMsg{
        .id = 99,
        .name = "canonical-fast-ascii",
        .active = true,
        .nums = &nums,
        .deltas = &deltas,
        .flags = &flags,
    };
    const wire_bytes = try marshal(gpa, orig);
    defer gpa.free(wire_bytes);

    var dec_b = try unmarshalBorrowed(gpa, FastMsg, wire_bytes);
    defer deinitBorrowed(gpa, &dec_b);
    try testing.expectEqual(orig.id, dec_b.id);
    try testing.expectEqualStrings(orig.name, dec_b.name);
    try testing.expectEqual(orig.active, dec_b.active);
    try testing.expectEqualSlices(u32, orig.nums, dec_b.nums);
    try testing.expectEqualSlices(i32, orig.deltas, dec_b.deltas);
    try testing.expectEqualSlices(bool, orig.flags, dec_b.flags);

    // 2. Non-ASCII falls back seamlessly to full UTF-8 decoder
    var non_ascii = orig;
    non_ascii.name = "Frankfurt 🚀 日本語";
    const na_bytes = try marshal(gpa, non_ascii);
    defer gpa.free(na_bytes);

    var dec_na = try unmarshalBorrowed(gpa, FastMsg, na_bytes);
    defer deinitBorrowed(gpa, &dec_na);
    try testing.expectEqualStrings(non_ascii.name, dec_na.name);
    try testing.expectEqualSlices(u32, non_ascii.nums, dec_na.nums);
}

test "borrowed canonical fast paths reject malformed WireArray amplification before allocating" {
    const testing = std.testing;
    const gpa = testing.allocator;

    const Msg = struct {
        pub const omnibuf_fields = .{
            .nums = .{ .id = 1 },
        };
        nums: []const u32 = &.{},
    };

    // 7-byte packet: Field #1 WireArray (0x3B), len=5 (0x0B), elem=WIRE_UINT (0x00), count=1_000_000 (4B varint), 0 elem bytes.
    var bad_pkt: [7]u8 = undefined;
    bad_pkt[0] = (((1 << 4) | wire.WIRE_ARRAY) << 1) | 1;
    bad_pkt[1] = (5 << 1) | 1;
    bad_pkt[2] = wire.WIRE_UINT;
    var vbuf: [9]u8 = undefined;
    const n = wire.encodeVarint(&vbuf, 1_000_000);
    try testing.expectEqual(@as(usize, 4), n);
    @memcpy(bad_pkt[3..7], vbuf[0..n]);

    const tight_opts = DecodeOptions{ .max_alloc_bytes = 64, .max_elements = 10_000_000 };
    try testing.expectError(error.InvalidArrayHeader, unmarshalBorrowedWithOptions(gpa, Msg, &bad_pkt, tight_opts));
    try testing.expectError(error.InvalidArrayHeader, unmarshalBorrowedLeakyWithOptions(gpa, Msg, &bad_pkt, tight_opts));
    try testing.expectError(error.InvalidArrayHeader, unmarshalWithOptions(gpa, Msg, &bad_pkt, tight_opts));

    // Also test fixed-width scalar array where count != remaining / 4.
    const FixedMsg = struct {
        pub const omnibuf_fields = .{
            .vals = .{ .id = 1, .wire = WireOverride.fixed32 },
        };
        vals: []const u32 = &.{},
    };
    var bad_fixed: [9]u8 = undefined;
    bad_fixed[0] = (((1 << 4) | wire.WIRE_ARRAY) << 1) | 1;
    bad_fixed[1] = (7 << 1) | 1;
    bad_fixed[2] = wire.WIRE_FIXED32;
    bad_fixed[3] = (2 << 1) | 1; // claims 2 fixed32 elements (needs 8 bytes)
    @memset(bad_fixed[4..9], 0); // only 5 bytes remaining
    try testing.expectError(error.InvalidArrayHeader, unmarshalBorrowedWithOptions(gpa, FixedMsg, &bad_fixed, tight_opts));
    try testing.expectError(error.InvalidArrayHeader, unmarshalBorrowedLeakyWithOptions(gpa, FixedMsg, &bad_fixed, tight_opts));
}

test "borrowed canonical fast paths restore budget and avoid slab leaks on non-ASCII fallback" {
    const testing = std.testing;
    const gpa = testing.allocator;

    const FlatSub = struct {
        pub const omnibuf_fields = .{
            .label = .{ .id = 1 },
        };
        label: []const u8 = "",
    };

    const Msg = struct {
        pub const omnibuf_fields = .{
            .nums = .{ .id = 1 },
            .name = .{ .id = 2 },
            .subs = .{ .id = 3 },
        };
        nums: []const u32 = &.{},
        name: []const u8 = "",
        subs: []const FlatSub = &.{},
    };

    // Case 1: non-ASCII top-level string after a slice field triggers fallback.
    // Exact element budget = 4 (would fail if fast path double-charged before fallback).
    const orig1 = Msg{
        .nums = &.{ 10, 20, 30, 40 },
        .name = "M\xc3\xbcnchen",
        .subs = &.{},
    };
    const bytes1 = try marshal(gpa, orig1);
    defer gpa.free(bytes1);

    const exact_opts = DecodeOptions{
        .max_elements = 4,
        .max_alloc_bytes = 4 * @sizeOf(u32),
    };
    var dec1 = try unmarshalBorrowedWithOptions(gpa, Msg, bytes1, exact_opts);
    defer deinitBorrowed(gpa, &dec1);
    try testing.expectEqualSlices(u32, orig1.nums, dec1.nums);
    try testing.expectEqualStrings(orig1.name, dec1.name);

    var dec1_leaky = try unmarshalBorrowedLeakyWithOptions(gpa, Msg, bytes1, exact_opts);
    defer deinitBorrowed(gpa, &dec1_leaky);
    try testing.expectEqualSlices(u32, orig1.nums, dec1_leaky.nums);
    try testing.expectEqualStrings(orig1.name, dec1_leaky.name);

    // Case 2: non-ASCII inside a []FlatSub triggers Pass 2 fallback in slab decoder.
    // Using testing.allocator proves zero slab leak on fallback.
    const orig2 = Msg{
        .nums = &.{ 1, 2 },
        .name = "ascii",
        .subs = &.{.{ .label = "Z\xc3\xbcrich" }},
    };
    const bytes2 = try marshal(gpa, orig2);
    defer gpa.free(bytes2);

    const opts2 = DecodeOptions{
        .max_elements = 3,
        .max_alloc_bytes = 2 * @sizeOf(u32) + @sizeOf(FlatSub),
    };
    var dec2 = try unmarshalBorrowedLeakyWithOptions(gpa, Msg, bytes2, opts2);
    defer deinitBorrowed(gpa, &dec2);
    try testing.expectEqualSlices(u32, orig2.nums, dec2.nums);
    try testing.expectEqual(@as(usize, 1), dec2.subs.len);
    try testing.expectEqualStrings("Z\xc3\xbcrich", dec2.subs[0].label);
}

test "narrower integer fields with fixed32/fixed64 wire overrides truncate cleanly" {
    const testing = std.testing;
    const gpa = testing.allocator;

    const NarrowMsg = struct {
        pub const omnibuf_fields = .{
            .a = .{ .id = 1, .wire = WireOverride.fixed32 },
            .b = .{ .id = 2, .wire = WireOverride.sfixed32 },
            .c = .{ .id = 3, .wire = WireOverride.fixed64 },
            .d = .{ .id = 4, .wire = WireOverride.sfixed64 },
        };
        a: u8 = 0,
        b: i16 = 0,
        c: u16 = 0,
        d: i8 = 0,
    };

    // Encode full-width values that exceed the narrower destination types.
    var enc = encoder_mod.Encoder.init(gpa);
    defer enc.deinit();
    try enc.writeFixed32(1, 0x1234_5678);
    try enc.writeSfixed32(2, @bitCast(@as(u32, 0x7654_FEDC)));
    try enc.writeFixed64(3, 0x0123_4567_89AB_CDEF);
    try enc.writeSfixed64(4, @bitCast(@as(u64, 0x1122_3344_5566_77FE)));

    const d_owned = try unmarshal(gpa, NarrowMsg, enc.bytes());
    const d_borrowed = try unmarshalBorrowed(gpa, NarrowMsg, enc.bytes());
    const d_leaky = try unmarshalBorrowedLeaky(gpa, NarrowMsg, enc.bytes());

    for ([_]NarrowMsg{ d_owned, d_borrowed, d_leaky }) |d| {
        try testing.expectEqual(@as(u8, 0x78), d.a);
        try testing.expectEqual(@as(i16, @bitCast(@as(u16, 0xFEDC))), d.b);
        try testing.expectEqual(@as(u16, 0xCDEF), d.c);
        try testing.expectEqual(@as(i8, -2), d.d);
    }
}

test "tryDecodeCanonicalBorrowed preserves non-empty default on omitted slice field" {
    const testing = std.testing;
    const gpa = testing.allocator;

    const DefaultSliceMsg = struct {
        pub const omnibuf_fields = .{
            .id = .{ .id = 1 },
            .nums = .{ .id = 2 },
            .tag = .{ .id = 3 },
        };
        id: u32 = 0,
        nums: []const u32 = &.{ 7, 8, 9 },
        tag: []const u8 = "",
    };

    // Encode only id=1 and tag="ok", omitting nums.
    var enc = encoder_mod.Encoder.init(gpa);
    defer enc.deinit();
    try enc.writeUint(1, 42);
    try enc.writeString(3, "ok");

    const dec = try unmarshalBorrowed(gpa, DefaultSliceMsg, enc.bytes());
    try testing.expectEqual(@as(u32, 42), dec.id);
    try testing.expectEqualSlices(u32, &.{ 7, 8, 9 }, dec.nums);
    try testing.expectEqualStrings("ok", dec.tag);
}
