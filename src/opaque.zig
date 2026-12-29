//! Zero-copy `Opaque` OmniBuf packet view supporting O(1) header-hopping field lookups,
//! nested sub-message hops, and single-allocation partial field splicing without decoding
//! untouched fields.

const std = @import("std");
const mem = std.mem;
const Allocator = mem.Allocator;
const wire = @import("wire.zig");
const encoder_mod = @import("encoder.zig");

pub const Error = wire.Error;

/// Reference to a located field payload inside a raw OmniBuf packet.
pub const FieldRef = struct {
    field_num: u32,
    wire_type: u8,
    /// Start offset of the field's tag in the packet.
    tag_start: usize,
    /// Start offset of the field's payload (immediately after the tag).
    payload_start: usize,
    /// Exclusive end offset of the field's payload in the packet.
    payload_end: usize,
    /// Slice starting at `payload_start` to `payload_end`.
    payload: []const u8,
};

/// A replacement entry for multi-field splicing.
pub const SplicePatch = struct {
    field_num: u32,
    /// Complete encoded field bytes (including tag and payload), or empty slice to remove the field.
    encoded_field: []const u8,
};

const FIXED_WIRE_WIDTH = [10]u8{ 0, 0, 0, 0, 4, 8, 4, 8, 4, 8 };

/// Low-latency O(1) field skipper for `Opaque` header-hopping loops.
inline fn hopValueFast(raw: []const u8, pos: usize, wt: u8) ?usize {
    const n = raw.len;
    if (wt >= wire.WIRE_STRING) {
        if (pos >= n) return null;
        const lb = raw[pos];
        if ((lb & 1) != 0) {
            const len: usize = lb >> 1;
            const start = pos + 1;
            if (len > n - start) return null;
            return start + len;
        }
        if ((lb & 2) != 0) {
            if (n - pos < 2) return null;
            const len: usize = mem.readInt(u16, raw[pos..][0..2], .little) >> 2;
            const start = pos + 2;
            if (len > n - start) return null;
            return start + len;
        }
        const res = wire.readLenSlice(raw, pos, 0) orelse return null;
        return res.next_pos;
    }
    if (wt >= wire.WIRE_BOOL_FALSE) {
        const w: usize = FIXED_WIRE_WIDTH[wt];
        if (n - pos < w) return null;
        return pos + w;
    }
    // WIRE_UINT (0) or WIRE_SINT (1)
    if (pos >= n) return null;
    const b = raw[pos];
    if ((b & 1) != 0) return pos + 1;
    if ((b & 2) != 0) return if (n - pos >= 2) pos + 2 else null;
    if ((b & 4) != 0) return if (n - pos >= 4) pos + 4 else null;
    if (b == 0) return if (n - pos >= 9) pos + 9 else null;
    return null;
}

/// Zero-allocation forward cursor over top-level field spans in an `Opaque` packet.
pub const Cursor = struct {
    raw: []const u8,
    pos: usize = 0,

    pub inline fn next(self: *Cursor) Error!?FieldRef {
        const raw = self.raw;
        const n = raw.len;
        if (self.pos >= n) return null;

        const tag_start = self.pos;
        const b0 = raw[self.pos];
        var fnum: u32 = undefined;
        var wt: u8 = undefined;
        if ((b0 & 1) != 0) {
            fnum = @as(u32, b0 >> 5);
            wt = (b0 >> 1) & 0x0F;
            self.pos += 1;
        } else if ((b0 & 2) != 0) {
            if (n - self.pos < 2) return error.InvalidTag;
            const u = mem.readInt(u16, raw[self.pos..][0..2], .little) >> 2;
            fnum = @as(u32, u >> 4);
            wt = @intCast(u & 0x0F);
            self.pos += 2;
        } else {
            const tag = wire.readTagAt(raw, self.pos) orelse return error.InvalidTag;
            fnum = tag.field_num;
            wt = tag.wire_type;
            self.pos = tag.next_pos;
        }
        const payload_start = self.pos;

        const field_end = if (fnum == 0) blk: {
            @branchHint(.unlikely);
            if (wt != wire.WIRE_SUB_MSG) return error.InvalidField0;
            break :blk try wire.validateField0(raw, self.pos, 0);
        } else blk: {
            break :blk hopValueFast(raw, self.pos, wt) orelse return error.UnexpectedEof;
        };
        self.pos = field_end;

        return .{
            .field_num = fnum,
            .wire_type = wt,
            .tag_start = tag_start,
            .payload_start = payload_start,
            .payload_end = field_end,
            .payload = raw[payload_start..field_end],
        };
    }
};

/// Zero-copy read/splice view over a raw OmniBuf packet slice.
///
/// Reads borrow directly from `raw` with zero heap allocations.
/// Mutations can be applied via `spliceField` / `spliceFieldBuf` / `spliceFieldWithWriter`
/// or staged via `OpaqueEditor` without decoding untouched fields.
pub const Opaque = struct {
    raw: []const u8,

    pub inline fn init(raw: []const u8) Opaque {
        return .{ .raw = raw };
    }

    /// Validates the entire packet recursively and returns an `Opaque` view.
    pub fn initValidated(raw: []const u8) Error!Opaque {
        try wire.validateMessage(raw);
        return .{ .raw = raw };
    }

    /// Returns the underlying raw packet bytes.
    pub inline fn bytes(self: Opaque) []const u8 {
        return self.raw;
    }

    /// Returns a zero-allocation forward cursor over top-level fields.
    pub inline fn cursor(self: Opaque) Cursor {
        return .{ .raw = self.raw };
    }

    /// Directly replaces a single already-located `FieldRef` span in one exact allocation
    /// (caller guarantees the field appeared once; use `spliceField` when duplicate fields may exist).
    pub inline fn spliceLocatedField(
        self: Opaque,
        allocator: Allocator,
        ref: FieldRef,
        encoded_field: []const u8,
    ) Allocator.Error![]u8 {
        const pre = ref.tag_start;
        const post = self.raw.len - ref.payload_end;
        const out = try allocator.alloc(u8, pre + encoded_field.len + post);
        if (pre > 0) @memcpy(out[0..pre], self.raw[0..pre]);
        if (encoded_field.len > 0) @memcpy(out[pre..][0..encoded_field.len], encoded_field);
        if (post > 0) @memcpy(out[pre + encoded_field.len ..][0..post], self.raw[ref.payload_end..]);
        return out;
    }

    /// Directly replaces a single already-located `FieldRef` span using a zero-copy writer callback.
    pub inline fn spliceLocatedFieldWithWriter(
        self: Opaque,
        allocator: Allocator,
        ref: FieldRef,
        replacement_len: usize,
        writer_ctx: anytype,
    ) Error![]u8 {
        const pre = ref.tag_start;
        const post = self.raw.len - ref.payload_end;
        const out = try allocator.alloc(u8, pre + replacement_len + post);
        errdefer allocator.free(out);
        if (pre > 0) @memcpy(out[0..pre], self.raw[0..pre]);
        if (replacement_len > 0) try writer_ctx.write(out[pre..][0..replacement_len]);
        if (post > 0) @memcpy(out[pre + replacement_len ..][0..post], self.raw[ref.payload_end..]);
        return out;
    }

    /// Locates `target_field` by hopping field headers in O(1) per field.
    /// Scans to the end of `raw` so concatenated messages obey last-write-wins semantics.
    pub inline fn getField(self: Opaque, target_field: u32) ?FieldRef {
        return self.getFieldMask(target_field, 0xFFFF);
    }

    /// Locates `target_field` matching `wire_type_mask` (`@as(u16, 1) << wt`).
    pub inline fn getFieldMask(self: Opaque, target_field: u32, wire_type_mask: u16) ?FieldRef {
        const raw = self.raw;
        const n = raw.len;
        var pos: usize = 0;
        var found: ?FieldRef = null;

        while (pos < n) {
            const tag_start = pos;
            const b0 = raw[pos];
            var fnum: u32 = undefined;
            var wt: u8 = undefined;
            if ((b0 & 1) != 0) {
                fnum = @as(u32, b0 >> 5);
                wt = (b0 >> 1) & 0x0F;
                pos += 1;
            } else if ((b0 & 2) != 0) {
                if (n - pos < 2) return null;
                const u = mem.readInt(u16, raw[pos..][0..2], .little) >> 2;
                fnum = @as(u32, u >> 4);
                wt = @intCast(u & 0x0F);
                pos += 2;
            } else {
                const tag = wire.readTagAt(raw, pos) orelse return null;
                fnum = tag.field_num;
                wt = tag.wire_type;
                pos = tag.next_pos;
            }
            const payload_start = pos;

            if (fnum == 0) {
                @branchHint(.unlikely);
                if (wt != wire.WIRE_SUB_MSG) return null;
                const end = wire.validateField0(raw, pos, 0) catch return null;
                if (target_field == 0 and (wire_type_mask & (@as(u16, 1) << @intCast(wt))) != 0) {
                    found = .{
                        .field_num = 0,
                        .wire_type = wt,
                        .tag_start = tag_start,
                        .payload_start = payload_start,
                        .payload_end = end,
                        .payload = raw[payload_start..end],
                    };
                }
                pos = end;
                continue;
            }

            const end = hopValueFast(raw, pos, wt) orelse return null;
            if (fnum == target_field and (wire_type_mask & (@as(u16, 1) << @intCast(wt))) != 0) {
                found = .{
                    .field_num = fnum,
                    .wire_type = wt,
                    .tag_start = tag_start,
                    .payload_start = payload_start,
                    .payload_end = end,
                    .payload = raw[payload_start..end],
                };
            }
            pos = end;
        }
        return found;
    }

    pub inline fn getUint(self: Opaque, field_num: u32) ?u64 {
        const f = self.getFieldMask(field_num, @as(u16, 1) << wire.WIRE_UINT) orelse return null;
        const vr = wire.decodeVarint(f.payload) orelse return null;
        return vr.value;
    }

    pub inline fn getSint(self: Opaque, field_num: u32) ?i64 {
        const f = self.getFieldMask(field_num, @as(u16, 1) << wire.WIRE_SINT) orelse return null;
        const vr = wire.decodeVarint(f.payload) orelse return null;
        return wire.decodeZigzag64(vr.value);
    }

    pub inline fn getBool(self: Opaque, field_num: u32) ?bool {
        const mask: u16 = (@as(u16, 1) << wire.WIRE_BOOL_FALSE) | (@as(u16, 1) << wire.WIRE_BOOL_TRUE);
        const f = self.getFieldMask(field_num, mask) orelse return null;
        return f.wire_type == wire.WIRE_BOOL_TRUE;
    }

    pub inline fn getFixed32(self: Opaque, field_num: u32) ?u32 {
        const f = self.getFieldMask(field_num, @as(u16, 1) << wire.WIRE_FIXED32) orelse return null;
        return wire.readFixed32(f.payload);
    }

    pub inline fn getFixed64(self: Opaque, field_num: u32) ?u64 {
        const f = self.getFieldMask(field_num, @as(u16, 1) << wire.WIRE_FIXED64) orelse return null;
        return wire.readFixed64(f.payload);
    }

    pub inline fn getSfixed32(self: Opaque, field_num: u32) ?i32 {
        const f = self.getFieldMask(field_num, @as(u16, 1) << wire.WIRE_SFIXED32) orelse return null;
        return wire.readSfixed32(f.payload);
    }

    pub inline fn getSfixed64(self: Opaque, field_num: u32) ?i64 {
        const f = self.getFieldMask(field_num, @as(u16, 1) << wire.WIRE_SFIXED64) orelse return null;
        return wire.readSfixed64(f.payload);
    }

    pub inline fn getFloat32(self: Opaque, field_num: u32) ?f32 {
        const f = self.getFieldMask(field_num, @as(u16, 1) << wire.WIRE_FLOAT32) orelse return null;
        return wire.readFloat32(f.payload);
    }

    pub inline fn getFloat64(self: Opaque, field_num: u32) ?f64 {
        const f = self.getFieldMask(field_num, @as(u16, 1) << wire.WIRE_FLOAT64) orelse return null;
        return wire.readFloat64(f.payload);
    }

    /// Tight single-register lookup returning the length-stripped body slice for a length-prefixed wire type.
    inline fn findLenBodyFast(self: Opaque, target_field: u32, comptime expected_wt: u8) ?[]const u8 {
        const raw = self.raw;
        const n = raw.len;
        var pos: usize = 0;
        var found: ?[]const u8 = null;

        while (pos < n) {
            const b0 = raw[pos];
            var fnum: u32 = undefined;
            var wt: u8 = undefined;
            if ((b0 & 1) != 0) {
                fnum = @as(u32, b0 >> 5);
                wt = (b0 >> 1) & 0x0F;
                pos += 1;
            } else if ((b0 & 2) != 0) {
                if (n - pos < 2) return null;
                const u = mem.readInt(u16, raw[pos..][0..2], .little) >> 2;
                fnum = @as(u32, u >> 4);
                wt = @intCast(u & 0x0F);
                pos += 2;
            } else {
                const tag = wire.readTagAt(raw, pos) orelse return null;
                fnum = tag.field_num;
                wt = tag.wire_type;
                pos = tag.next_pos;
            }

            if (fnum == 0) {
                @branchHint(.unlikely);
                if (wt != wire.WIRE_SUB_MSG) return null;
                pos = wire.validateField0(raw, pos, 0) catch return null;
                continue;
            }

            if (wt >= wire.WIRE_STRING) {
                if (pos >= n) return null;
                const lb = raw[pos];
                var body_start: usize = undefined;
                var end: usize = undefined;
                if ((lb & 1) != 0) {
                    const len: usize = lb >> 1;
                    body_start = pos + 1;
                    if (len > n - body_start) return null;
                    end = body_start + len;
                } else if ((lb & 2) != 0) {
                    if (n - pos < 2) return null;
                    const len: usize = mem.readInt(u16, raw[pos..][0..2], .little) >> 2;
                    body_start = pos + 2;
                    if (len > n - body_start) return null;
                    end = body_start + len;
                } else {
                    const res = wire.readLenSlice(raw, pos, 0) orelse return null;
                    body_start = res.next_pos - res.slice.len;
                    end = res.next_pos;
                }
                if (fnum == target_field and wt == expected_wt) {
                    found = raw[body_start..end];
                }
                pos = end;
            } else if (wt >= wire.WIRE_BOOL_FALSE) {
                const w: usize = FIXED_WIRE_WIDTH[wt];
                if (n - pos < w) return null;
                pos += w;
            } else {
                if (pos >= n) return null;
                const b = raw[pos];
                if ((b & 1) != 0) {
                    pos += 1;
                } else if ((b & 2) != 0) {
                    if (n - pos < 2) return null;
                    pos += 2;
                } else if ((b & 4) != 0) {
                    if (n - pos < 4) return null;
                    pos += 4;
                } else if (b == 0) {
                    if (n - pos < 9) return null;
                    pos += 9;
                } else {
                    return null;
                }
            }
        }
        return found;
    }

    /// Zero-copy validated UTF-8 string lookup borrowing directly from `raw`.
    pub inline fn getString(self: Opaque, field_num: u32) ?[]const u8 {
        const s = self.findLenBodyFast(field_num, wire.WIRE_STRING) orelse return null;
        if (!wire.isValidUtf8(s)) return null;
        return s;
    }

    /// Zero-copy raw byte slice lookup borrowing directly from `raw`.
    pub inline fn getBytes(self: Opaque, field_num: u32) ?[]const u8 {
        return self.findLenBodyFast(field_num, wire.WIRE_BYTES);
    }

    /// Zero-copy nested hop into a `WireSubMsg` field.
    /// Returns a nested `Opaque` view borrowing the last matching sub-message body.
    pub inline fn getSubMsg(self: Opaque, field_num: u32) ?Opaque {
        const sub = self.findLenBodyFast(field_num, wire.WIRE_SUB_MSG) orelse return null;
        return Opaque.init(sub);
    }

    /// Zero-copy nested string lookup (`sub_msg_field.target_field`), handling merged sub-messages.
    pub fn getNestedString(self: Opaque, sub_msg_field: u32, target_field: u32) ?[]const u8 {
        var pos: usize = 0;
        const n = self.raw.len;
        var last: ?[]const u8 = null;

        while (pos < n) {
            const tag = wire.readTagAt(self.raw, pos) orelse return null;
            pos = tag.next_pos;
            if (tag.field_num == 0) {
                if (tag.wire_type != wire.WIRE_SUB_MSG) return null;
                pos = wire.validateField0(self.raw, pos, 0) catch return null;
                continue;
            }
            if (tag.field_num == sub_msg_field and tag.wire_type == wire.WIRE_SUB_MSG) {
                const sub = wire.readLenSlice(self.raw, pos, 0) orelse return null;
                if (Opaque.init(sub.slice).getString(target_field)) |s| {
                    last = s;
                }
                pos = sub.next_pos;
                continue;
            }
            pos = hopValueFast(self.raw, pos, tag.wire_type) orelse return null;
        }
        return last;
    }

    /// Returns the total element count of a `WireArray` field across concatenated segments.
    pub fn getArrayLen(self: Opaque, field_num: u32) usize {
        var total: usize = 0;
        var pos: usize = 0;
        const n = self.raw.len;

        while (pos < n) {
            const tag = wire.readTagAt(self.raw, pos) orelse return 0;
            pos = tag.next_pos;
            if (tag.field_num == 0) {
                if (tag.wire_type != wire.WIRE_SUB_MSG) return 0;
                pos = wire.validateField0(self.raw, pos, 0) catch return 0;
                continue;
            }
            if (tag.field_num == field_num and tag.wire_type == wire.WIRE_ARRAY) {
                const res = wire.readLenSlice(self.raw, pos, 2) orelse return 0;
                const hdr = wire.parseArrayHeader(res.slice) orelse return 0;
                total += hdr.count;
                pos = res.next_pos;
                continue;
            }
            pos = hopValueFast(self.raw, pos, tag.wire_type) orelse return 0;
        }
        return total;
    }

    /// Zero-copy lookup of the `index`-th element inside a `WireArray(WireSubMsg)` field.
    pub fn getSubMsgArrayElem(self: Opaque, field_num: u32, index: usize) ?Opaque {
        var rem_idx = index;
        var pos: usize = 0;
        const n = self.raw.len;

        while (pos < n) {
            const tag = wire.readTagAt(self.raw, pos) orelse return null;
            pos = tag.next_pos;
            if (tag.field_num == 0) {
                if (tag.wire_type != wire.WIRE_SUB_MSG) return null;
                pos = wire.validateField0(self.raw, pos, 0) catch return null;
                continue;
            }
            if (tag.field_num == field_num and tag.wire_type == wire.WIRE_ARRAY) {
                const res = wire.readLenSlice(self.raw, pos, 2) orelse return null;
                const hdr = wire.parseArrayHeader(res.slice) orelse return null;
                if (hdr.elem_type != wire.WIRE_SUB_MSG) return null;
                if (rem_idx < hdr.count) {
                    var p = hdr.payload_offset;
                    for (0..hdr.count) |i| {
                        const elem = wire.readLenSlice(res.slice, p, 0) orelse return null;
                        if (i == rem_idx) return Opaque.init(elem.slice);
                        p = elem.next_pos;
                    }
                    return null;
                }
                rem_idx -= hdr.count;
                pos = res.next_pos;
                continue;
            }
            pos = hopValueFast(self.raw, pos, tag.wire_type) orelse return null;
        }
        return null;
    }

    const ScanSpan = struct {
        hits: usize = 0,
        first_start: usize = 0,
        first_end: usize = 0,
        removed_bytes: usize = 0,
    };

    inline fn scanFieldSpans(self: Opaque, field_num: u32) Error!ScanSpan {
        const raw = self.raw;
        const n = raw.len;
        var pos: usize = 0;
        var span: ScanSpan = .{};

        while (pos < n) {
            const field_start = pos;
            const b0 = raw[pos];
            var fnum: u32 = undefined;
            var wt: u8 = undefined;
            if ((b0 & 1) != 0) {
                fnum = @as(u32, b0 >> 5);
                wt = (b0 >> 1) & 0x0F;
                pos += 1;
            } else if ((b0 & 2) != 0) {
                if (n - pos < 2) return error.InvalidTag;
                const u = mem.readInt(u16, raw[pos..][0..2], .little) >> 2;
                fnum = @as(u32, u >> 4);
                wt = @intCast(u & 0x0F);
                pos += 2;
            } else {
                const tag = wire.readTagAt(raw, pos) orelse return error.InvalidTag;
                fnum = tag.field_num;
                wt = tag.wire_type;
                pos = tag.next_pos;
            }

            const field_end = if (fnum == 0) blk: {
                @branchHint(.unlikely);
                if (wt != wire.WIRE_SUB_MSG) return error.InvalidField0;
                break :blk try wire.validateField0(raw, pos, 0);
            } else blk: {
                break :blk hopValueFast(raw, pos, wt) orelse return error.UnexpectedEof;
            };
            pos = field_end;

            if (fnum == field_num) {
                if (span.hits == 0) {
                    span.first_start = field_start;
                    span.first_end = field_end;
                }
                span.hits += 1;
                span.removed_bytes += field_end - field_start;
            }
        }
        return span;
    }

    /// Splices a single field replacement into `raw` in a single exact allocation without
    /// decoding untouched fields. Untouched byte ranges are copied verbatim via `@memcpy`.
    pub fn spliceField(
        self: Opaque,
        allocator: Allocator,
        field_num: u32,
        encoded_field: []const u8,
    ) Error![]u8 {
        const Writer = struct {
            bytes: []const u8,
            pub inline fn write(ctx: @This(), dst: []u8) Error!void {
                @memcpy(dst, ctx.bytes);
            }
        };
        return self.spliceFieldWithWriter(allocator, field_num, encoded_field.len, Writer{ .bytes = encoded_field });
    }

    /// Single-allocation direct splice that writes `replacement_len` bytes directly into the
    /// exact output buffer via `writer_ctx.write(dst_slice)` with zero intermediate buffers.
    pub fn spliceFieldWithWriter(
        self: Opaque,
        allocator: Allocator,
        field_num: u32,
        replacement_len: usize,
        writer_ctx: anytype,
    ) Error![]u8 {
        const raw = self.raw;
        const span = try self.scanFieldSpans(field_num);
        const total_len = raw.len - span.removed_bytes + replacement_len;
        const out = try allocator.alloc(u8, total_len);
        errdefer allocator.free(out);

        if (span.hits == 1) {
            const pre = span.first_start;
            const post = raw.len - span.first_end;
            if (pre > 0) @memcpy(out[0..pre], raw[0..pre]);
            if (replacement_len > 0) try writer_ctx.write(out[pre..][0..replacement_len]);
            if (post > 0) @memcpy(out[pre + replacement_len ..][0..post], raw[span.first_end..]);
            return out;
        }
        if (span.hits == 0) {
            if (raw.len > 0) @memcpy(out[0..raw.len], raw);
            if (replacement_len > 0) try writer_ctx.write(out[raw.len..][0..replacement_len]);
            return out;
        }

        // Rare path: multiple concatenated occurrences of `field_num`.
        var pos: usize = 0;
        var out_pos: usize = 0;
        var clean_start: usize = 0;
        var emitted = false;
        while (pos < raw.len) {
            const field_start = pos;
            const tag = wire.readTagAt(raw, pos) orelse return error.InvalidTag;
            pos = tag.next_pos;
            const field_end = if (tag.field_num == 0)
                try wire.validateField0(raw, pos, 0)
            else
                hopValueFast(raw, pos, tag.wire_type) orelse return error.UnexpectedEof;
            pos = field_end;

            if (tag.field_num == field_num) {
                if (clean_start < field_start) {
                    const len = field_start - clean_start;
                    @memcpy(out[out_pos..][0..len], raw[clean_start..field_start]);
                    out_pos += len;
                }
                if (!emitted) {
                    if (replacement_len > 0) {
                        try writer_ctx.write(out[out_pos..][0..replacement_len]);
                        out_pos += replacement_len;
                    }
                    emitted = true;
                }
                clean_start = field_end;
            }
        }
        if (clean_start < raw.len) {
            const len = raw.len - clean_start;
            @memcpy(out[out_pos..][0..len], raw[clean_start..]);
            out_pos += len;
        }
        std.debug.assert(out_pos == total_len);
        return out;
    }

    /// Appends the spliced packet for a single field replacement into `dst`.
    pub fn spliceFieldInto(
        self: Opaque,
        allocator: Allocator,
        dst: *std.ArrayList(u8),
        field_num: u32,
        encoded_field: []const u8,
    ) Error!void {
        const n = self.raw.len;
        var pos: usize = 0;
        var clean_start: usize = 0;
        var emitted = false;

        while (pos < n) {
            const field_start = pos;
            const tag = wire.readTagAt(self.raw, pos) orelse return error.InvalidTag;
            pos = tag.next_pos;

            const field_end = if (tag.field_num == 0) blk: {
                if (tag.wire_type != wire.WIRE_SUB_MSG) return error.InvalidField0;
                break :blk try wire.validateField0(self.raw, pos, 0);
            } else blk: {
                break :blk hopValueFast(self.raw, pos, tag.wire_type) orelse return error.UnexpectedEof;
            };
            pos = field_end;

            if (tag.field_num == field_num) {
                if (clean_start < field_start) {
                    try dst.appendSlice(allocator, self.raw[clean_start..field_start]);
                }
                if (!emitted) {
                    if (encoded_field.len > 0) {
                        try dst.appendSlice(allocator, encoded_field);
                    }
                    emitted = true;
                }
                clean_start = field_end;
            }
        }

        if (clean_start < n) {
            try dst.appendSlice(allocator, self.raw[clean_start..n]);
        }
        if (!emitted and encoded_field.len > 0) {
            try dst.appendSlice(allocator, encoded_field);
        }
    }

    /// Zero-allocation single-field splice into a caller-provided fixed buffer `out_buf`.
    pub fn spliceFieldBuf(
        self: Opaque,
        out_buf: []u8,
        field_num: u32,
        encoded_field: []const u8,
    ) Error![]const u8 {
        var out_pos: usize = 0;
        const raw = self.raw;
        const n = raw.len;
        var pos: usize = 0;
        var clean_start: usize = 0;
        var emitted = false;

        while (pos < n) {
            const field_start = pos;
            const b0 = raw[pos];
            var fnum: u32 = undefined;
            var wt: u8 = undefined;
            if ((b0 & 1) != 0) {
                fnum = @as(u32, b0 >> 5);
                wt = (b0 >> 1) & 0x0F;
                pos += 1;
            } else if ((b0 & 2) != 0) {
                if (n - pos < 2) return error.InvalidTag;
                const u = mem.readInt(u16, raw[pos..][0..2], .little) >> 2;
                fnum = @as(u32, u >> 4);
                wt = @intCast(u & 0x0F);
                pos += 2;
            } else {
                const tag = wire.readTagAt(raw, pos) orelse return error.InvalidTag;
                fnum = tag.field_num;
                wt = tag.wire_type;
                pos = tag.next_pos;
            }

            const field_end = if (fnum == 0) blk: {
                @branchHint(.unlikely);
                if (wt != wire.WIRE_SUB_MSG) return error.InvalidField0;
                break :blk try wire.validateField0(raw, pos, 0);
            } else blk: {
                break :blk hopValueFast(raw, pos, wt) orelse return error.UnexpectedEof;
            };
            pos = field_end;

            if (fnum == field_num) {
                if (clean_start < field_start) {
                    const chunk = raw[clean_start..field_start];
                    if (out_buf.len - out_pos < chunk.len) return error.BufferTooSmall;
                    @memcpy(out_buf[out_pos..][0..chunk.len], chunk);
                    out_pos += chunk.len;
                }
                if (!emitted) {
                    if (encoded_field.len > 0) {
                        if (out_buf.len - out_pos < encoded_field.len) return error.BufferTooSmall;
                        @memcpy(out_buf[out_pos..][0..encoded_field.len], encoded_field);
                        out_pos += encoded_field.len;
                    }
                    emitted = true;
                }
                clean_start = field_end;
            }
        }

        if (clean_start < n) {
            const chunk = raw[clean_start..n];
            if (out_buf.len - out_pos < chunk.len) return error.BufferTooSmall;
            @memcpy(out_buf[out_pos..][0..chunk.len], chunk);
            out_pos += chunk.len;
        }
        if (!emitted and encoded_field.len > 0) {
            if (out_buf.len - out_pos < encoded_field.len) return error.BufferTooSmall;
            @memcpy(out_buf[out_pos..][0..encoded_field.len], encoded_field);
            out_pos += encoded_field.len;
        }
        return out_buf[0..out_pos];
    }

    /// Splices multiple field patches in a single pass over `raw`.
    /// Validates every field header in `raw` and appends any patched fields not previously present.
    pub fn spliceFields(
        self: Opaque,
        allocator: Allocator,
        patches: []const SplicePatch,
    ) Error![]u8 {
        if (patches.len == 0) {
            return allocator.dupe(u8, self.raw);
        }
        if (patches.len == 1) {
            return self.spliceField(allocator, patches[0].field_num, patches[0].encoded_field);
        }
        var extra: usize = 32;
        for (patches) |p| extra += p.encoded_field.len;

        var out: std.ArrayList(u8) = .empty;
        errdefer out.deinit(allocator);
        try out.ensureTotalCapacity(allocator, self.raw.len + extra);

        const emitted = try allocator.alloc(bool, patches.len);
        defer allocator.free(emitted);
        @memset(emitted, false);

        const n = self.raw.len;
        var pos: usize = 0;
        var clean_start: usize = 0;

        while (pos < n) {
            const field_start = pos;
            const tag = wire.readTagAt(self.raw, pos) orelse return error.InvalidTag;
            pos = tag.next_pos;

            const field_end = if (tag.field_num == 0) blk: {
                if (tag.wire_type != wire.WIRE_SUB_MSG) return error.InvalidField0;
                break :blk try wire.validateField0(self.raw, pos, 0);
            } else blk: {
                break :blk hopValueFast(self.raw, pos, tag.wire_type) orelse return error.UnexpectedEof;
            };
            pos = field_end;

            var patch_idx: ?usize = null;
            for (patches, 0..) |patch, idx| {
                if (patch.field_num == tag.field_num) {
                    patch_idx = idx;
                    break;
                }
            }

            if (patch_idx) |idx| {
                if (clean_start < field_start) {
                    try out.appendSlice(allocator, self.raw[clean_start..field_start]);
                }
                if (!emitted[idx]) {
                    if (patches[idx].encoded_field.len > 0) {
                        try out.appendSlice(allocator, patches[idx].encoded_field);
                    }
                    emitted[idx] = true;
                }
                clean_start = field_end;
            }
        }

        if (clean_start < n) {
            try out.appendSlice(allocator, self.raw[clean_start..n]);
        }
        for (patches, 0..) |patch, idx| {
            if (!emitted[idx] and patch.encoded_field.len > 0) {
                try out.appendSlice(allocator, patch.encoded_field);
            }
        }
        return out.toOwnedSlice(allocator);
    }

    /// Returns a freshly allocated copy of `raw` after validating its framing.
    pub fn marshal(self: Opaque, allocator: Allocator) Error![]u8 {
        try wire.validateMessage(self.raw);
        return allocator.dupe(u8, self.raw);
    }
};

/// Stateful editor wrapping an `Opaque` view so callers can stage multiple typed
/// field updates and emit the spliced packet via `marshal`.
pub const OpaqueEditor = struct {
    allocator: Allocator,
    view: Opaque,
    patches: std.ArrayList(SplicePatch) = .empty,

    pub fn init(allocator: Allocator, raw: []const u8) OpaqueEditor {
        return .{
            .allocator = allocator,
            .view = Opaque.init(raw),
        };
    }

    pub fn deinit(self: *OpaqueEditor) void {
        for (self.patches.items) |p| {
            if (p.encoded_field.len > 0) self.allocator.free(p.encoded_field);
        }
        self.patches.deinit(self.allocator);
    }

    pub fn setRawField(self: *OpaqueEditor, field_num: u32, encoded_field: []u8) Allocator.Error!void {
        for (self.patches.items) |*p| {
            if (p.field_num == field_num) {
                if (p.encoded_field.len > 0) self.allocator.free(p.encoded_field);
                p.encoded_field = encoded_field;
                return;
            }
        }
        try self.patches.append(self.allocator, .{
            .field_num = field_num,
            .encoded_field = encoded_field,
        });
    }

    pub fn setUint(self: *OpaqueEditor, field_num: u32, v: u64) Allocator.Error!void {
        var enc = encoder_mod.Encoder.init(self.allocator);
        errdefer enc.deinit();
        try enc.writeUint(field_num, v);
        const raw = try enc.toOwnedSlice();
        errdefer if (raw.len > 0) self.allocator.free(raw);
        try self.setRawField(field_num, raw);
    }

    pub fn setSint(self: *OpaqueEditor, field_num: u32, v: i64) Allocator.Error!void {
        var enc = encoder_mod.Encoder.init(self.allocator);
        errdefer enc.deinit();
        try enc.writeSint(field_num, v);
        const raw = try enc.toOwnedSlice();
        errdefer if (raw.len > 0) self.allocator.free(raw);
        try self.setRawField(field_num, raw);
    }

    pub fn setBool(self: *OpaqueEditor, field_num: u32, v: bool) Allocator.Error!void {
        var enc = encoder_mod.Encoder.init(self.allocator);
        errdefer enc.deinit();
        try enc.writeBool(field_num, v);
        const raw = try enc.toOwnedSlice();
        errdefer if (raw.len > 0) self.allocator.free(raw);
        try self.setRawField(field_num, raw);
    }

    pub fn setString(self: *OpaqueEditor, field_num: u32, s: []const u8) Error!void {
        var enc = encoder_mod.Encoder.init(self.allocator);
        errdefer enc.deinit();
        try enc.writeString(field_num, s);
        const raw = try enc.toOwnedSlice();
        errdefer if (raw.len > 0) self.allocator.free(raw);
        try self.setRawField(field_num, raw);
    }

    pub fn setSubMsgBody(self: *OpaqueEditor, field_num: u32, sub_body: []const u8) Allocator.Error!void {
        var enc = try encoder_mod.Encoder.initCapacity(self.allocator, sub_body.len + 16);
        errdefer enc.deinit();
        try enc.writeTag(field_num, wire.WIRE_SUB_MSG);
        try enc.writeVarint(sub_body.len);
        try enc.writeRaw(sub_body);
        const raw = try enc.toOwnedSlice();
        errdefer if (raw.len > 0) self.allocator.free(raw);
        try self.setRawField(field_num, raw);
    }

    /// Emits the spliced OmniBuf packet into a newly allocated buffer.
    pub fn marshal(self: *const OpaqueEditor) Error![]u8 {
        return self.view.spliceFields(self.allocator, self.patches.items);
    }
};

test "opaque zero-copy lookup, nested hop, and field splicing" {
    const testing = std.testing;
    const gpa = testing.allocator;

    var enc = encoder_mod.Encoder.init(gpa);
    defer enc.deinit();
    try enc.writeUint(1, 64512);
    try enc.writeString(2, "edge-rtr-fra01");
    try enc.beginSubMsg(9);
    try enc.writeString(1, "eu-central-1");
    try enc.writeString(3, "Frankfurt");
    try enc.writeUint(4, 42);
    try enc.endSubMsg();
    try enc.writeUint(11, 100);

    const view = Opaque.init(enc.bytes());
    try testing.expectEqual(@as(?u64, 64512), view.getUint(1));
    try testing.expectEqualStrings("edge-rtr-fra01", view.getString(2).?);
    const loc = view.getSubMsg(9).?;
    try testing.expectEqualStrings("Frankfurt", loc.getString(3).?);
    try testing.expectEqual(@as(?u64, 42), loc.getUint(4));
    try testing.expectEqualStrings("Frankfurt", view.getNestedString(9, 3).?);
    try testing.expectEqual(@as(?u64, 100), view.getUint(11));

    // Zero-alloc fixed-buffer splice of sequence field 11 -> 101
    var field_buf: [16]u8 = undefined;
    var fenc = encoder_mod.FixedBufferEncoder.init(&field_buf);
    try fenc.writeUint(11, 101);
    var out_buf: [256]u8 = undefined;
    const spliced = try view.spliceFieldBuf(&out_buf, 11, fenc.written());
    const view2 = Opaque.init(spliced);
    try testing.expectEqual(@as(?u64, 101), view2.getUint(11));
    try testing.expectEqualStrings("Frankfurt", view2.getSubMsg(9).?.getString(3).?);
    try testing.expectEqual(@as(?u64, 64512), view2.getUint(1));

    // OpaqueEditor multi-field splice + append new field 12
    var editor = OpaqueEditor.init(gpa, enc.bytes());
    defer editor.deinit();
    try editor.setUint(11, 999);
    try editor.setString(12, "added");
    const edited = try editor.marshal();
    defer gpa.free(edited);
    const view3 = Opaque.init(edited);
    try testing.expectEqual(@as(?u64, 999), view3.getUint(11));
    try testing.expectEqualStrings("added", view3.getString(12).?);
    try testing.expectEqualStrings("Frankfurt", view3.getNestedString(9, 3).?);
}

test "OpaqueEditor setters do not leak slices on OOM" {
    const testing = std.testing;
    const gpa = testing.allocator;

    var fail_index: usize = 0;
    while (fail_index < 64) : (fail_index += 1) {
        var fa = testing.FailingAllocator.init(gpa, .{ .fail_index = fail_index });
        var editor = OpaqueEditor.init(fa.allocator(), &.{});
        defer editor.deinit();
        editor.setUint(1, 123) catch |err| {
            try testing.expectEqual(error.OutOfMemory, err);
            continue;
        };
        editor.setSint(2, -456) catch |err| {
            try testing.expectEqual(error.OutOfMemory, err);
            continue;
        };
        editor.setBool(3, true) catch |err| {
            try testing.expectEqual(error.OutOfMemory, err);
            continue;
        };
        editor.setString(4, "hello") catch |err| {
            try testing.expectEqual(error.OutOfMemory, err);
            continue;
        };
        editor.setSubMsgBody(5, &.{}) catch |err| {
            try testing.expectEqual(error.OutOfMemory, err);
            continue;
        };
        break;
    }
}
