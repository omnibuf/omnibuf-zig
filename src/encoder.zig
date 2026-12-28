//! Single-pass OmniBuf encoder with container length backpatching,
//! Field #0 SchemaMeta support, deterministic map ordering, and both
//! allocator-backed (`Encoder`) and zero-alloc (`FixedBufferEncoder`) paths.

const std = @import("std");
const mem = std.mem;
const Allocator = mem.Allocator;
const wire = @import("wire.zig");

pub const Error = wire.Error;

/// Options controlling OmniBuf encoding behavior.
pub const EncodeOptions = struct {
    /// Emit WireMap entries sorted in canonical order (UTF-8 byte order for strings, ascending for ints/bools).
    deterministic: bool = true,
    /// Prepend a Field #0 (`omnibuf.v1.SchemaMeta`) header so schema-less decoders resolve field names.
    self_describing: bool = false,
};

const INLINE_STACK_SLOTS: usize = wire.MAX_NESTING_DEPTH * 2;

/// Single-pass allocator-backed OmniBuf encoder with inline container backpatch stack.
pub const Encoder = struct {
    allocator: Allocator,
    buf: std.ArrayList(u8) = .empty,
    len_stack: [INLINE_STACK_SLOTS]usize = undefined,
    len_overflow: std.ArrayList(usize) = .empty,
    depth: usize = 0,

    pub fn init(allocator: Allocator) Encoder {
        return .{ .allocator = allocator };
    }

    pub fn initCapacity(allocator: Allocator, cap: usize) Allocator.Error!Encoder {
        var enc = Encoder.init(allocator);
        try enc.buf.ensureTotalCapacity(allocator, cap);
        return enc;
    }

    pub fn deinit(self: *Encoder) void {
        self.buf.deinit(self.allocator);
        self.len_overflow.deinit(self.allocator);
    }

    pub fn reset(self: *Encoder) void {
        self.buf.clearRetainingCapacity();
        self.len_overflow.clearRetainingCapacity();
        self.depth = 0;
    }

    pub fn bytes(self: *const Encoder) []const u8 {
        return self.buf.items;
    }

    pub fn toOwnedSlice(self: *Encoder) Allocator.Error![]u8 {
        self.depth = 0;
        return self.buf.toOwnedSlice(self.allocator);
    }

    pub inline fn writeRaw(self: *Encoder, raw: []const u8) Allocator.Error!void {
        try self.buf.appendSlice(self.allocator, raw);
    }

    pub inline fn writeTag(self: *Encoder, field_num: u32, wire_type: u8) Allocator.Error!void {
        try wire.appendTag(self.allocator, &self.buf, field_num, wire_type);
    }

    pub inline fn writeVarint(self: *Encoder, v: u64) Allocator.Error!void {
        try wire.appendVarint(self.allocator, &self.buf, v);
    }

    pub inline fn writeUint(self: *Encoder, field_num: u32, v: u64) Allocator.Error!void {
        try self.writeTag(field_num, wire.WIRE_UINT);
        try self.writeVarint(v);
    }

    pub inline fn writeSint(self: *Encoder, field_num: u32, v: i64) Allocator.Error!void {
        try self.writeTag(field_num, wire.WIRE_SINT);
        try self.writeVarint(wire.encodeZigzag64(v));
    }

    pub inline fn writeBool(self: *Encoder, field_num: u32, v: bool) Allocator.Error!void {
        try self.writeTag(field_num, if (v) wire.WIRE_BOOL_TRUE else wire.WIRE_BOOL_FALSE);
    }

    pub inline fn writeFixed32(self: *Encoder, field_num: u32, v: u32) Allocator.Error!void {
        try self.writeTag(field_num, wire.WIRE_FIXED32);
        var tmp: [4]u8 = undefined;
        wire.writeFixed32(&tmp, v);
        try self.buf.appendSlice(self.allocator, &tmp);
    }

    pub inline fn writeFixed64(self: *Encoder, field_num: u32, v: u64) Allocator.Error!void {
        try self.writeTag(field_num, wire.WIRE_FIXED64);
        var tmp: [8]u8 = undefined;
        wire.writeFixed64(&tmp, v);
        try self.buf.appendSlice(self.allocator, &tmp);
    }

    pub inline fn writeSfixed32(self: *Encoder, field_num: u32, v: i32) Allocator.Error!void {
        try self.writeTag(field_num, wire.WIRE_SFIXED32);
        var tmp: [4]u8 = undefined;
        wire.writeSfixed32(&tmp, v);
        try self.buf.appendSlice(self.allocator, &tmp);
    }

    pub inline fn writeSfixed64(self: *Encoder, field_num: u32, v: i64) Allocator.Error!void {
        try self.writeTag(field_num, wire.WIRE_SFIXED64);
        var tmp: [8]u8 = undefined;
        wire.writeSfixed64(&tmp, v);
        try self.buf.appendSlice(self.allocator, &tmp);
    }

    pub inline fn writeFloat32(self: *Encoder, field_num: u32, v: f32) Allocator.Error!void {
        try self.writeTag(field_num, wire.WIRE_FLOAT32);
        var tmp: [4]u8 = undefined;
        wire.writeFloat32(&tmp, v);
        try self.buf.appendSlice(self.allocator, &tmp);
    }

    pub inline fn writeFloat64(self: *Encoder, field_num: u32, v: f64) Allocator.Error!void {
        try self.writeTag(field_num, wire.WIRE_FLOAT64);
        var tmp: [8]u8 = undefined;
        wire.writeFloat64(&tmp, v);
        try self.buf.appendSlice(self.allocator, &tmp);
    }

    pub inline fn writeString(self: *Encoder, field_num: u32, s: []const u8) Error!void {
        if (!wire.isValidUtf8(s)) return error.InvalidUtf8;
        try self.writeTag(field_num, wire.WIRE_STRING);
        try self.writeVarint(s.len);
        try self.buf.appendSlice(self.allocator, s);
    }

    pub inline fn writeBytes(self: *Encoder, field_num: u32, b: []const u8) Allocator.Error!void {
        try self.writeTag(field_num, wire.WIRE_BYTES);
        try self.writeVarint(b.len);
        try self.buf.appendSlice(self.allocator, b);
    }

    pub fn writeField0(self: *Encoder, meta: *const wire.SchemaMeta) Error!void {
        try meta.appendField0(self.allocator, &self.buf);
    }

    fn pushLenPos(self: *Encoder, pos: usize) Allocator.Error!void {
        if (self.depth < INLINE_STACK_SLOTS) {
            self.len_stack[self.depth] = pos;
        } else {
            try self.len_overflow.append(self.allocator, pos);
        }
        self.depth += 1;
    }

    fn popLenPos(self: *Encoder) usize {
        std.debug.assert(self.depth > 0);
        self.depth -= 1;
        if (self.depth < INLINE_STACK_SLOTS) {
            return self.len_stack[self.depth];
        }
        return self.len_overflow.pop().?;
    }

    /// Reserves a 2-byte length slot for an untagged container.
    pub fn beginContainer(self: *Encoder) Allocator.Error!void {
        const pos = self.buf.items.len;
        try self.pushLenPos(pos);
        try self.buf.appendSlice(self.allocator, &.{ 0, 0 });
    }

    /// Closes the current container and backpatches its byte length.
    pub fn endContainer(self: *Encoder) Allocator.Error!void {
        const len_pos = self.popLenPos();
        try wire.backpatchContainerLen(self.allocator, &self.buf, len_pos);
    }

    /// Begins a `WireSubMsg` field.
    pub fn beginSubMsg(self: *Encoder, field_num: u32) Allocator.Error!void {
        try self.writeTag(field_num, wire.WIRE_SUB_MSG);
        try self.beginContainer();
    }

    /// Ends the current `WireSubMsg` field.
    pub fn endSubMsg(self: *Encoder) Allocator.Error!void {
        try self.endContainer();
    }

    /// Begins a `WireArray` field with known `elem_type` and `count`.
    pub fn beginArray(self: *Encoder, field_num: u32, elem_type: u8, count: usize) Allocator.Error!void {
        try self.writeTag(field_num, wire.WIRE_ARRAY);
        try self.beginContainer();
        try self.buf.append(self.allocator, elem_type);
        try self.writeVarint(count);
    }

    /// Ends the current `WireArray` field.
    pub fn endArray(self: *Encoder) Allocator.Error!void {
        try self.endContainer();
    }

    /// Begins a `WireMap` field with known `key_type`, `val_type`, and `count`.
    pub fn beginMap(self: *Encoder, field_num: u32, key_type: u8, val_type: u8, count: usize) Allocator.Error!void {
        try self.writeTag(field_num, wire.WIRE_MAP);
        try self.beginContainer();
        try self.buf.appendSlice(self.allocator, &.{ key_type, val_type });
        try self.writeVarint(count);
    }

    /// Ends the current `WireMap` field.
    pub fn endMap(self: *Encoder) Allocator.Error!void {
        try self.endContainer();
    }

    /// Writes a `WireArray(WireString)` field with strict UTF-8 validation.
    pub fn writeStringArray(self: *Encoder, field_num: u32, items: []const []const u8) Error!void {
        try self.beginArray(field_num, wire.WIRE_STRING, items.len);
        for (items) |s| {
            if (!wire.isValidUtf8(s)) return error.InvalidUtf8;
            try self.writeVarint(s.len);
            try self.buf.appendSlice(self.allocator, s);
        }
        try self.endArray();
    }

    /// Writes a `WireArray(WireUint)` field from `u32` elements.
    pub fn writeUint32Array(self: *Encoder, field_num: u32, items: []const u32) Allocator.Error!void {
        try self.beginArray(field_num, wire.WIRE_UINT, items.len);
        for (items) |v| {
            try self.writeVarint(v);
        }
        try self.endArray();
    }

    /// Writes a `WireArray(WireBoolFalse)` field with canonical `0x00`/`0x01` elements.
    pub fn writeBoolArray(self: *Encoder, field_num: u32, items: []const bool) Allocator.Error!void {
        try self.beginArray(field_num, wire.WIRE_BOOL_FALSE, items.len);
        try self.buf.ensureUnusedCapacity(self.allocator, items.len);
        for (items) |b| {
            self.buf.appendAssumeCapacity(if (b) 1 else 0);
        }
        try self.endArray();
    }

    /// Writes a `WireMap(WireString, WireUint)` field in deterministic UTF-8 byte order when requested.
    pub fn writeStringUintMap(
        self: *Encoder,
        field_num: u32,
        entries: []const struct { key: []const u8, val: u64 },
        deterministic: bool,
    ) Error!void {
        try self.beginMap(field_num, wire.WIRE_STRING, wire.WIRE_UINT, entries.len);
        if (deterministic and entries.len > 1) {
            const idx = try self.allocator.alloc(usize, entries.len);
            defer self.allocator.free(idx);
            for (idx, 0..) |*slot, i| slot.* = i;
            const Ctx = struct {
                items: @TypeOf(entries),
                pub fn lessThan(ctx: @This(), a: usize, b: usize) bool {
                    return mem.order(u8, ctx.items[a].key, ctx.items[b].key) == .lt;
                }
            };
            mem.sort(usize, idx, Ctx{ .items = entries }, Ctx.lessThan);
            for (idx) |i| {
                const e = entries[i];
                if (!wire.isValidUtf8(e.key)) return error.InvalidUtf8;
                try self.writeVarint(e.key.len);
                try self.buf.appendSlice(self.allocator, e.key);
                try self.writeVarint(e.val);
            }
        } else {
            for (entries) |e| {
                if (!wire.isValidUtf8(e.key)) return error.InvalidUtf8;
                try self.writeVarint(e.key.len);
                try self.buf.appendSlice(self.allocator, e.key);
                try self.writeVarint(e.val);
            }
        }
        try self.endMap();
    }
};

/// Zero-allocation single-pass OmniBuf encoder writing into a caller-provided fixed byte buffer.
pub const FixedBufferEncoder = struct {
    buf: []u8,
    pos: usize = 0,
    len_stack: [INLINE_STACK_SLOTS]usize = undefined,
    depth: usize = 0,

    pub fn init(buf: []u8) FixedBufferEncoder {
        return .{ .buf = buf };
    }

    pub fn reset(self: *FixedBufferEncoder) void {
        self.pos = 0;
        self.depth = 0;
    }

    pub fn written(self: *const FixedBufferEncoder) []const u8 {
        return self.buf[0..self.pos];
    }

    pub inline fn writeBytesRaw(self: *FixedBufferEncoder, src: []const u8) Error!void {
        if (self.buf.len - self.pos < src.len) return error.BufferTooSmall;
        @memcpy(self.buf[self.pos..][0..src.len], src);
        self.pos += src.len;
    }

    pub inline fn writeByte(self: *FixedBufferEncoder, b: u8) Error!void {
        if (self.pos >= self.buf.len) return error.BufferTooSmall;
        self.buf[self.pos] = b;
        self.pos += 1;
    }

    pub inline fn writeVarint(self: *FixedBufferEncoder, v: u64) Error!void {
        var tmp: [9]u8 = undefined;
        const n = wire.encodeVarint(&tmp, v);
        try self.writeBytesRaw(tmp[0..n]);
    }

    pub inline fn writeTag(self: *FixedBufferEncoder, field_num: u32, wire_type: u8) Error!void {
        const tag: u64 = (@as(u64, field_num) << 4) | @as(u64, wire_type & 0x0F);
        try self.writeVarint(tag);
    }

    pub inline fn writeUint(self: *FixedBufferEncoder, field_num: u32, v: u64) Error!void {
        try self.writeTag(field_num, wire.WIRE_UINT);
        try self.writeVarint(v);
    }

    pub inline fn writeSint(self: *FixedBufferEncoder, field_num: u32, v: i64) Error!void {
        try self.writeTag(field_num, wire.WIRE_SINT);
        try self.writeVarint(wire.encodeZigzag64(v));
    }

    pub inline fn writeBool(self: *FixedBufferEncoder, field_num: u32, v: bool) Error!void {
        try self.writeTag(field_num, if (v) wire.WIRE_BOOL_TRUE else wire.WIRE_BOOL_FALSE);
    }

    pub inline fn writeFixed32(self: *FixedBufferEncoder, field_num: u32, v: u32) Error!void {
        try self.writeTag(field_num, wire.WIRE_FIXED32);
        var tmp: [4]u8 = undefined;
        wire.writeFixed32(&tmp, v);
        try self.writeBytesRaw(&tmp);
    }

    pub inline fn writeFixed64(self: *FixedBufferEncoder, field_num: u32, v: u64) Error!void {
        try self.writeTag(field_num, wire.WIRE_FIXED64);
        var tmp: [8]u8 = undefined;
        wire.writeFixed64(&tmp, v);
        try self.writeBytesRaw(&tmp);
    }

    pub inline fn writeSfixed32(self: *FixedBufferEncoder, field_num: u32, v: i32) Error!void {
        try self.writeTag(field_num, wire.WIRE_SFIXED32);
        var tmp: [4]u8 = undefined;
        wire.writeSfixed32(&tmp, v);
        try self.writeBytesRaw(&tmp);
    }

    pub inline fn writeSfixed64(self: *FixedBufferEncoder, field_num: u32, v: i64) Error!void {
        try self.writeTag(field_num, wire.WIRE_SFIXED64);
        var tmp: [8]u8 = undefined;
        wire.writeSfixed64(&tmp, v);
        try self.writeBytesRaw(&tmp);
    }

    pub inline fn writeFloat32(self: *FixedBufferEncoder, field_num: u32, v: f32) Error!void {
        try self.writeTag(field_num, wire.WIRE_FLOAT32);
        var tmp: [4]u8 = undefined;
        wire.writeFloat32(&tmp, v);
        try self.writeBytesRaw(&tmp);
    }

    pub inline fn writeFloat64(self: *FixedBufferEncoder, field_num: u32, v: f64) Error!void {
        try self.writeTag(field_num, wire.WIRE_FLOAT64);
        var tmp: [8]u8 = undefined;
        wire.writeFloat64(&tmp, v);
        try self.writeBytesRaw(&tmp);
    }

    pub inline fn writeString(self: *FixedBufferEncoder, field_num: u32, s: []const u8) Error!void {
        if (!wire.isValidUtf8(s)) return error.InvalidUtf8;
        try self.writeTag(field_num, wire.WIRE_STRING);
        try self.writeVarint(s.len);
        try self.writeBytesRaw(s);
    }

    pub inline fn writeBytes(self: *FixedBufferEncoder, field_num: u32, b: []const u8) Error!void {
        try self.writeTag(field_num, wire.WIRE_BYTES);
        try self.writeVarint(b.len);
        try self.writeBytesRaw(b);
    }

    pub fn beginContainer(self: *FixedBufferEncoder) Error!void {
        if (self.depth >= INLINE_STACK_SLOTS) return error.DepthLimitExceeded;
        if (self.buf.len - self.pos < 2) return error.BufferTooSmall;
        self.len_stack[self.depth] = self.pos;
        self.depth += 1;
        self.buf[self.pos] = 0;
        self.buf[self.pos + 1] = 0;
        self.pos += 2;
    }

    pub fn endContainer(self: *FixedBufferEncoder) Error!void {
        std.debug.assert(self.depth > 0);
        self.depth -= 1;
        const len_pos = self.len_stack[self.depth];
        const header_end = len_pos + 2;
        const sub_len = self.pos - header_end;
        if (sub_len <= 16_383) {
            wire.putOverlong2bVarint(self.buf[len_pos..][0..2], @intCast(sub_len));
            return;
        }
        if (sub_len <= 536_870_911) {
            if (self.buf.len - self.pos < 2) return error.BufferTooSmall;
            mem.copyBackwards(u8, self.buf[len_pos + 4 .. self.pos + 2], self.buf[len_pos + 2 .. self.pos]);
            const u: u32 = (@as(u32, @intCast(sub_len)) << 3) | 4;
            mem.writeInt(u32, self.buf[len_pos..][0..4], u, .little);
            self.pos += 2;
        } else {
            if (self.buf.len - self.pos < 7) return error.BufferTooSmall;
            mem.copyBackwards(u8, self.buf[len_pos + 9 .. self.pos + 7], self.buf[len_pos + 2 .. self.pos]);
            self.buf[len_pos] = 0x00;
            mem.writeInt(u64, self.buf[len_pos + 1 ..][0..8], @intCast(sub_len), .little);
            self.pos += 7;
        }
    }

    pub fn beginSubMsg(self: *FixedBufferEncoder, field_num: u32) Error!void {
        try self.writeTag(field_num, wire.WIRE_SUB_MSG);
        try self.beginContainer();
    }

    pub fn endSubMsg(self: *FixedBufferEncoder) Error!void {
        try self.endContainer();
    }
};

test "encoder single-pass backpatching across 2b and 4b thresholds" {
    const testing = std.testing;
    const gpa = testing.allocator;

    var enc = Encoder.init(gpa);
    defer enc.deinit();

    try enc.writeUint(1, 42);
    try enc.beginSubMsg(2);
    try enc.writeString(1, "hello");
    try enc.endSubMsg();
    try enc.writeBool(3, true);

    try wire.validateMessage(enc.bytes());

    // Test >16383 byte container shifting 2b -> 4b
    var big_enc = Encoder.init(gpa);
    defer big_enc.deinit();
    const payload = try gpa.alloc(u8, 17_000);
    defer gpa.free(payload);
    @memset(payload, 'a');

    try big_enc.beginSubMsg(1);
    try big_enc.writeString(1, payload);
    try big_enc.endSubMsg();
    try wire.validateMessage(big_enc.bytes());

    // Zero-alloc fixed buffer encoder parity
    var stack_buf: [128]u8 = undefined;
    var fenc = FixedBufferEncoder.init(&stack_buf);
    try fenc.writeUint(1, 42);
    try fenc.beginSubMsg(2);
    try fenc.writeString(1, "hello");
    try fenc.endSubMsg();
    try fenc.writeBool(3, true);
    try testing.expectEqualSlices(u8, enc.bytes(), fenc.written());
}
