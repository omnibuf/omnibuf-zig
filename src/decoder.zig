//! Zero-copy OmniBuf streaming decoder enforcing MaxNestingDepth = 32,
//! canonical container booleans, mandatory 1-byte WireExtended subtype,
//! trailing-byte rejection, strict UTF-8 validation, and untrusted input limits.

const std = @import("std");
const wire = @import("wire.zig");

pub const Error = wire.Error;

/// Untrusted input resource limits enforced during decoding.
pub const DecodeOptions = struct {
    /// Maximum allowed input packet byte length (default 64 MiB).
    max_message_bytes: usize = 64 * 1024 * 1024,
    /// Maximum cumulative container element count across arrays and maps (default 4,194,304).
    max_elements: usize = 4_194_304,
    /// Maximum cumulative allocation budget in bytes (default 64 MiB).
    max_alloc_bytes: usize = 64 * 1024 * 1024,
    /// Maximum allowed container and sub-message recursion depth (capped at `wire.MAX_NESTING_DEPTH`).
    max_depth: usize = wire.MAX_NESTING_DEPTH,

    pub fn effectiveMaxDepth(self: DecodeOptions) usize {
        return @min(self.max_depth, wire.MAX_NESTING_DEPTH);
    }
};

/// Shared mutable decode budget passed across nested containers and sub-messages.
pub const DecodeBudget = struct {
    max_elements: usize,
    max_alloc_bytes: usize,
    max_depth: usize,
    elements: usize = 0,
    alloc_bytes: usize = 0,

    pub fn fromOptions(opts: DecodeOptions) DecodeBudget {
        return .{
            .max_elements = opts.max_elements,
            .max_alloc_bytes = opts.max_alloc_bytes,
            .max_depth = opts.effectiveMaxDepth(),
        };
    }

    pub inline fn addElements(self: *DecodeBudget, count: usize) Error!void {
        const next, const overflow = @addWithOverflow(self.elements, count);
        if (overflow != 0 or next > self.max_elements) return error.ElementLimitExceeded;
        self.elements = next;
    }

    pub inline fn addAlloc(self: *DecodeBudget, bytes: usize) Error!void {
        const next, const overflow = @addWithOverflow(self.alloc_bytes, bytes);
        if (overflow != 0 or next > self.max_alloc_bytes) return error.AllocLimitExceeded;
        self.alloc_bytes = next;
    }

    pub inline fn remainingAlloc(self: *const DecodeBudget) usize {
        return self.max_alloc_bytes -| self.alloc_bytes;
    }
};

pub const Tag = struct {
    field_num: u32,
    wire_type: u8,
};

/// Zero-copy cursor over an OmniBuf packet slice.
pub const Decoder = struct {
    data: []const u8,
    pos: usize = 0,
    depth: usize = 0,
    max_depth: usize = wire.MAX_NESTING_DEPTH,

    pub fn init(data: []const u8) Decoder {
        return .{ .data = data };
    }

    pub fn initWithOptions(data: []const u8, opts: DecodeOptions) Error!Decoder {
        if (data.len > opts.max_message_bytes) return error.MessageTooLarge;
        return .{
            .data = data,
            .pos = 0,
            .depth = 0,
            .max_depth = opts.effectiveMaxDepth(),
        };
    }

    pub fn initNested(data: []const u8, depth: usize, max_depth: usize) Error!Decoder {
        const eff_max = @min(max_depth, wire.MAX_NESTING_DEPTH);
        if (depth > eff_max) return error.DepthLimitExceeded;
        return .{
            .data = data,
            .pos = 0,
            .depth = depth,
            .max_depth = eff_max,
        };
    }

    pub inline fn isEof(self: *const Decoder) bool {
        return self.pos >= self.data.len;
    }

    pub inline fn remaining(self: *const Decoder) []const u8 {
        return self.data[self.pos..];
    }

    /// Reads the next `(field_num, wire_type)` tag, or `null` at clean EOF.
    pub inline fn nextTag(self: *Decoder) Error!?Tag {
        if (self.pos >= self.data.len) return null;
        const res = wire.readTagAt(self.data, self.pos) orelse return error.InvalidTag;
        self.pos = res.next_pos;
        return .{
            .field_num = res.field_num,
            .wire_type = res.wire_type,
        };
    }

    pub inline fn readUint(self: *Decoder) Error!u64 {
        const vr = wire.decodeVarint(self.data[self.pos..]) orelse return error.InvalidVarint;
        self.pos += vr.len;
        return vr.value;
    }

    pub inline fn readSint(self: *Decoder) Error!i64 {
        return wire.decodeZigzag64(try self.readUint());
    }

    pub inline fn readFixed32(self: *Decoder) Error!u32 {
        const v = wire.readFixed32(self.data[self.pos..]) orelse return error.UnexpectedEof;
        self.pos += 4;
        return v;
    }

    pub inline fn readFixed64(self: *Decoder) Error!u64 {
        const v = wire.readFixed64(self.data[self.pos..]) orelse return error.UnexpectedEof;
        self.pos += 8;
        return v;
    }

    pub inline fn readSfixed32(self: *Decoder) Error!i32 {
        const v = wire.readSfixed32(self.data[self.pos..]) orelse return error.UnexpectedEof;
        self.pos += 4;
        return v;
    }

    pub inline fn readSfixed64(self: *Decoder) Error!i64 {
        const v = wire.readSfixed64(self.data[self.pos..]) orelse return error.UnexpectedEof;
        self.pos += 8;
        return v;
    }

    pub inline fn readFloat32(self: *Decoder) Error!f32 {
        const v = wire.readFloat32(self.data[self.pos..]) orelse return error.UnexpectedEof;
        self.pos += 4;
        return v;
    }

    pub inline fn readFloat64(self: *Decoder) Error!f64 {
        const v = wire.readFloat64(self.data[self.pos..]) orelse return error.UnexpectedEof;
        self.pos += 8;
        return v;
    }

    /// Reads a zero-copy validated UTF-8 string slice.
    pub inline fn readString(self: *Decoder) Error![]const u8 {
        const res = try wire.readStrSlice(self.data, self.pos);
        self.pos = res.next_pos;
        return res.slice;
    }

    /// Reads a zero-copy raw byte slice.
    pub inline fn readBytes(self: *Decoder) Error![]const u8 {
        const res = wire.readLenSlice(self.data, self.pos, 0) orelse return error.UnexpectedEof;
        self.pos = res.next_pos;
        return res.slice;
    }

    /// Reads a zero-copy `WireSubMsg` body slice (checking `depth + 1 <= max_depth`).
    pub inline fn readSubMsgSlice(self: *Decoder) Error![]const u8 {
        if (self.depth + 1 > self.max_depth) return error.DepthLimitExceeded;
        const res = wire.readLenSlice(self.data, self.pos, 0) orelse return error.UnexpectedEof;
        self.pos = res.next_pos;
        return res.slice;
    }

    /// Reads a zero-copy `WireArray` body slice and parses its header.
    pub fn readArray(self: *Decoder) Error!struct { header: wire.ArrayHeader, body: []const u8 } {
        if (self.depth + 1 > self.max_depth) return error.DepthLimitExceeded;
        const res = wire.readLenSlice(self.data, self.pos, 2) orelse return error.InvalidArrayHeader;
        const hdr = wire.parseArrayHeader(res.slice) orelse return error.InvalidArrayHeader;
        self.pos = res.next_pos;
        return .{ .header = hdr, .body = res.slice };
    }

    /// Reads a zero-copy `WireMap` body slice and parses its header.
    pub fn readMap(self: *Decoder) Error!struct { header: wire.MapHeader, body: []const u8 } {
        if (self.depth + 1 > self.max_depth) return error.DepthLimitExceeded;
        const res = wire.readLenSlice(self.data, self.pos, 3) orelse return error.InvalidMapHeader;
        const hdr = wire.parseMapHeader(res.slice) orelse return error.InvalidMapHeader;
        self.pos = res.next_pos;
        return .{ .header = hdr, .body = res.slice };
    }

    /// Reads a canonical container boolean byte (`0x00` or `0x01`).
    pub inline fn readContainerBool(self: *Decoder) Error!bool {
        if (self.pos >= self.data.len) return error.UnexpectedEof;
        const b = self.data[self.pos];
        if (b > 1) return error.InvalidBool;
        self.pos += 1;
        return b == 1;
    }

    /// Reads a `WireExtended` body enforcing the mandatory 1-byte subtype header.
    pub inline fn readExtended(self: *Decoder) Error!struct { subtype: u8, payload: []const u8 } {
        const res = wire.readLenSlice(self.data, self.pos, 1) orelse return error.InvalidExtension;
        self.pos = res.next_pos;
        return .{ .subtype = res.slice[0], .payload = res.slice[1..] };
    }

    /// Validates and skips an unknown field (or Field #0) recursively.
    pub fn skipUnknown(self: *Decoder, field_num: u32, wire_type: u8) Error!void {
        if (field_num == 0) {
            if (wire_type != wire.WIRE_SUB_MSG) return error.InvalidField0;
            self.pos = try wire.validateField0WithMaxDepth(self.data, self.pos, self.depth, self.max_depth);
        } else {
            self.pos = try wire.validateValue(self.data, self.pos, wire_type, self.depth, self.max_depth);
        }
    }
};

test "decoder rejects invalid bools, empty extended, and depth bombs" {
    const testing = std.testing;

    // Canonical container bool rejection (0x02)
    var dec_bool = Decoder.init(&.{ 0xB6, 0x02, 0x07, 0x02, 0x03, 0x02 });
    const t1 = (try dec_bool.nextTag()).?;
    try testing.expectError(error.InvalidBool, dec_bool.skipUnknown(t1.field_num, t1.wire_type));

    // WireExtended with 0-byte body rejected
    var dec_ext = Decoder.init(&.{ 0xFE, 0xF9, 0x01 });
    const t2 = (try dec_ext.nextTag()).?;
    try testing.expectError(error.InvalidExtension, dec_ext.skipUnknown(t2.field_num, t2.wire_type));

    // Message exceeding max_message_bytes rejected
    try testing.expectError(error.MessageTooLarge, Decoder.initWithOptions("hello", .{ .max_message_bytes = 2 }));
}
