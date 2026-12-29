//! Comprehensive unit test suite covering OmniBuf Wire Specification v1 DRAFT-1
//! invariants, containers, comptime structs, Opaque splicing, and blind JSON decoding.

const std = @import("std");
const testing = std.testing;
const mem = std.mem;
const omnibuf = @import("root.zig");
const wire = omnibuf.wire;

test "64-bit tag and length wraparound rejection" {
    // 9-byte tag (1<<36)|(1<<4)|WIRE_UINT that would wrap to field #1 if narrowed to u32
    const bad_tag = [_]u8{ 0x00, 0x10, 0x00, 0x00, 0x00, 0x10, 0x00, 0x00, 0x00, 0x03 };
    try testing.expect(wire.readTagAt(&bad_tag, 0) == null);
    try testing.expectError(error.InvalidTag, wire.validateMessage(&bad_tag));

    // Field #6 WireString with 9-byte byteLen = (1<<32)+2
    const bad_str_len = [_]u8{ 0xD5, 0x00, 0x02, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 'a', 'b' };
    try testing.expectError(error.UnexpectedEof, wire.validateMessage(&bad_str_len));

    // Field #10 WireArray(WireUint) with 9-byte count = (1<<32)+1
    const bad_arr_cnt = [_]u8{ 0xB6, 0x02, 0x17, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x03 };
    try testing.expectError(error.InvalidArrayHeader, wire.validateMessage(&bad_arr_cnt));
}

test "fixed32, fixed64, sfixed32, sfixed64, float32, float64 little-endian helpers" {
    var b4: [4]u8 = undefined;
    var b8: [8]u8 = undefined;

    wire.writeFixed32(&b4, 0xDEADBEEF);
    try testing.expectEqualSlices(u8, &.{ 0xEF, 0xBE, 0xAD, 0xDE }, &b4);
    try testing.expectEqual(@as(?u32, 0xDEADBEEF), wire.readFixed32(&b4));

    wire.writeSfixed32(&b4, -123456);
    try testing.expectEqual(@as(?i32, -123456), wire.readSfixed32(&b4));

    wire.writeFixed64(&b8, 0xCAFEBABE_12345678);
    try testing.expectEqual(@as(?u64, 0xCAFEBABE_12345678), wire.readFixed64(&b8));

    wire.writeSfixed64(&b8, -9876543210123);
    try testing.expectEqual(@as(?i64, -9876543210123), wire.readSfixed64(&b8));

    const neg_zero_f32: f32 = -0.0;
    wire.writeFloat32(&b4, neg_zero_f32);
    try testing.expectEqual(@as(u32, 0x8000_0000), @as(u32, @bitCast(wire.readFloat32(&b4).?)));

    const neg_zero_f64: f64 = -0.0;
    wire.writeFloat64(&b8, neg_zero_f64);
    try testing.expectEqual(@as(u64, 0x8000_0000_0000_0000), @as(u64, @bitCast(wire.readFloat64(&b8).?)));
}

test "MaxNestingDepth = 32 enforced for sub-messages, arrays, and Field #0" {
    const gpa = testing.allocator;

    // Build 33 nested WireSubMsg layers (exceeds MAX_NESTING_DEPTH = 32)
    var buf: std.ArrayList(u8) = .empty;
    defer buf.deinit(gpa);
    try wire.appendTag(gpa, &buf, 1, wire.WIRE_UINT);
    try wire.appendVarint(gpa, &buf, 7);

    for (0..33) |_| {
        var next: std.ArrayList(u8) = .empty;
        errdefer next.deinit(gpa);
        try wire.appendTag(gpa, &next, 1, wire.WIRE_SUB_MSG);
        try wire.appendVarint(gpa, &next, buf.items.len);
        try next.appendSlice(gpa, buf.items);
        buf.deinit(gpa);
        buf = next;
    }

    try testing.expectError(error.DepthLimitExceeded, wire.validateMessage(buf.items));
    try testing.expectError(error.DepthLimitExceeded, omnibuf.decodeBlind(gpa, buf.items));

    // 32 nested layers must succeed
    var ok_buf: std.ArrayList(u8) = .empty;
    defer ok_buf.deinit(gpa);
    try wire.appendTag(gpa, &ok_buf, 1, wire.WIRE_UINT);
    try wire.appendVarint(gpa, &ok_buf, 7);
    for (0..32) |_| {
        var next: std.ArrayList(u8) = .empty;
        errdefer next.deinit(gpa);
        try wire.appendTag(gpa, &next, 1, wire.WIRE_SUB_MSG);
        try wire.appendVarint(gpa, &next, ok_buf.items.len);
        try next.appendSlice(gpa, ok_buf.items);
        ok_buf.deinit(gpa);
        ok_buf = next;
    }
    try wire.validateMessage(ok_buf.items);
}

test "container trailing bytes, canonical bools, and mandatory WireExtended subtype" {
    // WireArray(WireUint) count=1 with trailing extra varint byte
    const arr_trailing = [_]u8{ 0xB6, 0x02, 0x09, 0x00, 0x03, 0x03, 0x05 };
    try testing.expectError(error.TrailingBytes, wire.validateMessage(&arr_trailing));

    // WireMap(WireString, WireUint) count=1 with trailing byte
    const map_trailing = [_]u8{ 0x3A, 0x03, 0x0F, 0x0A, 0x00, 0x03, 0x03, 'k', 0x03, 0x01 };
    try testing.expectError(error.TrailingBytes, wire.validateMessage(&map_trailing));

    // WireMap(WireBoolFalse, WireUint) with key byte 0x02
    const map_bad_bool = [_]u8{ 0x7A, 0x03, 0x0B, 0x02, 0x00, 0x03, 0x02, 0x03 };
    try testing.expectError(error.InvalidBool, wire.validateMessage(&map_bad_bool));

    // WireExtended with 0-byte body (missing mandatory 1-byte subtype)
    const ext_empty = [_]u8{ 0xFE, 0xF9, 0x01 };
    try testing.expectError(error.InvalidExtension, wire.validateMessage(&ext_empty));

    // WireExtended with 1-byte subtype passes structural validation, rejected as UnknownExtension in blind decode
    const ext_valid = [_]u8{ 0xFE, 0xF9, 0x03, 0x42 };
    try wire.validateMessage(&ext_valid);
    try testing.expectError(error.UnknownExtension, omnibuf.decodeBlind(testing.allocator, &ext_valid));
}

test "deterministic WireMap UTF-8 byte order (U+FF01 before U+1F680)" {
    const gpa = testing.allocator;

    const MapHolder = struct {
        pub const omnibuf_fields = .{
            .items = .{ .id = 1, .name = "items" },
        };
        items: std.StringHashMapUnmanaged(u64) = .empty,
    };

    var m: std.StringHashMapUnmanaged(u64) = .empty;
    defer m.deinit(gpa);
    const k_astral = "🚀_astral_1f680"; // 0xF0 ...
    const k_fullwidth = "！_fullwidth_ff01"; // 0xEF ...
    try m.put(gpa, k_astral, 2);
    try m.put(gpa, k_fullwidth, 1);

    const encoded = try omnibuf.marshalWithOptions(gpa, MapHolder{ .items = m }, .{ .deterministic = true });
    defer gpa.free(encoded);

    const idx_ff01 = mem.indexOf(u8, encoded, k_fullwidth).?;
    const idx_1f680 = mem.indexOf(u8, encoded, k_astral).?;
    try testing.expect(idx_ff01 < idx_1f680);

    const js = try omnibuf.decodeBlindJson(gpa, encoded);
    defer gpa.free(js);
    try testing.expect(mem.indexOf(u8, js, k_fullwidth).? < mem.indexOf(u8, js, k_astral).?);
}

test "comptime codec auto-numbered structs, marshalBuf zero-alloc, and unmarshalBorrowed" {
    const gpa = testing.allocator;

    // Struct without `omnibuf_fields` uses 1-based field order automatically
    const AutoMsg = struct {
        id: u32 = 0,
        name: []const u8 = "",
        delta: i32 = 0,
        active: bool = false,
        ratio: f64 = 0.0,
    };

    const orig = AutoMsg{
        .id = 42,
        .name = "zero-alloc-zig",
        .delta = -77,
        .active = true,
        .ratio = 3.25,
    };

    var stack_buf: [128]u8 = undefined;
    const wire_slice = try omnibuf.marshalBuf(&stack_buf, orig);

    const borrowed = try omnibuf.unmarshalBorrowed(gpa, AutoMsg, wire_slice);
    try testing.expectEqual(orig.id, borrowed.id);
    try testing.expectEqualStrings(orig.name, borrowed.name);
    try testing.expectEqual(orig.delta, borrowed.delta);
    try testing.expectEqual(orig.active, borrowed.active);
    try testing.expectEqual(orig.ratio, borrowed.ratio);
    // Verify string slice borrows directly from `wire_slice`
    try testing.expect(@intFromPtr(borrowed.name.ptr) >= @intFromPtr(wire_slice.ptr));
    try testing.expect(@intFromPtr(borrowed.name.ptr) < @intFromPtr(wire_slice.ptr) + wire_slice.len);
}

test "recursive TreeNode self-describing Field #0 and round-trip" {
    const gpa = testing.allocator;

    const Node = struct {
        const Self = @This();
        pub const omnibuf_type_name = "TreeNode";
        pub const omnibuf_fields = .{
            .id = .{ .id = 1, .name = "id" },
            .name = .{ .id = 2, .name = "name" },
            .weight = .{ .id = 3, .name = "weight", .wire = omnibuf.WireOverride.sint },
            .primary = .{ .id = 4, .name = "primary" },
        };
        id: u32 = 0,
        name: []const u8 = "",
        weight: i64 = 0,
        primary: ?*Self = null,
    };

    var leaf = Node{ .id = 3, .name = "leaf", .weight = -7 };
    var mid = Node{ .id = 2, .name = "mid", .weight = 42, .primary = &leaf };
    const root = Node{ .id = 1, .name = "root", .weight = -500, .primary = &mid };

    const bytes = try omnibuf.marshalWithOptions(gpa, root, .{ .self_describing = true });
    defer gpa.free(bytes);

    var dec = try omnibuf.unmarshal(gpa, Node, bytes);
    defer omnibuf.deinitDecoded(gpa, &dec);

    try testing.expectEqual(@as(u32, 1), dec.id);
    try testing.expectEqualStrings("root", dec.name);
    try testing.expectEqual(@as(i64, -500), dec.weight);
    try testing.expectEqualStrings("mid", dec.primary.?.name);
    try testing.expectEqualStrings("leaf", dec.primary.?.primary.?.name);

    const js = try omnibuf.decodeBlindJson(gpa, bytes);
    defer gpa.free(js);
    try testing.expect(mem.indexOf(u8, js, "\"primary\":{\"id\":2") != null);
    try testing.expect(mem.indexOf(u8, js, "\"name\":\"leaf\"") != null);
}

test "concatenated messages: last-write-wins, submsg merge, array append, map merge" {
    const gpa = testing.allocator;

    const Inner = struct {
        pub const omnibuf_fields = .{
            .a = .{ .id = 1 },
            .b = .{ .id = 2 },
        };
        a: u32 = 0,
        b: []const u8 = "",
    };

    const Outer = struct {
        pub const omnibuf_fields = .{
            .x = .{ .id = 1 },
            .sub = .{ .id = 2 },
            .nums = .{ .id = 3 },
            .kv = .{ .id = 4 },
        };
        x: u32 = 0,
        sub: ?Inner = null,
        nums: []const u32 = &.{},
        kv: std.StringHashMapUnmanaged(u64) = .empty,
    };

    var enc1 = omnibuf.Encoder.init(gpa);
    defer enc1.deinit();
    try enc1.writeUint(1, 10);
    try enc1.beginSubMsg(2);
    try enc1.writeUint(1, 100);
    try enc1.endSubMsg();
    try enc1.writeUint32Array(3, &.{ 1, 2 });
    try enc1.writeStringUintMap(4, &.{ .{ .key = "a", .val = 1 }, .{ .key = "b", .val = 2 } }, true);

    var enc2 = omnibuf.Encoder.init(gpa);
    defer enc2.deinit();
    try enc2.writeUint(1, 20);
    try enc2.beginSubMsg(2);
    try enc2.writeString(2, "merged");
    try enc2.endSubMsg();
    try enc2.writeUint32Array(3, &.{ 3, 4 });
    try enc2.writeStringUintMap(4, &.{ .{ .key = "b", .val = 99 }, .{ .key = "c", .val = 3 } }, true);

    const concat = try mem.concat(gpa, u8, &.{ enc1.bytes(), enc2.bytes() });
    defer gpa.free(concat);

    var dec = try omnibuf.unmarshal(gpa, Outer, concat);
    defer omnibuf.deinitDecoded(gpa, &dec);

    try testing.expectEqual(@as(u32, 20), dec.x);
    try testing.expectEqual(@as(u32, 100), dec.sub.?.a);
    try testing.expectEqualStrings("merged", dec.sub.?.b);
    try testing.expectEqualSlices(u32, &.{ 1, 2, 3, 4 }, dec.nums);
    try testing.expectEqual(@as(?u64, 1), dec.kv.get("a"));
    try testing.expectEqual(@as(?u64, 99), dec.kv.get("b"));
    try testing.expectEqual(@as(?u64, 3), dec.kv.get("c"));
}

test "DecodeOptions untrusted resource limits" {
    const gpa = testing.allocator;

    var enc = omnibuf.Encoder.init(gpa);
    defer enc.deinit();
    try enc.writeUint32Array(1, &.{ 1, 2, 3, 4, 5, 6, 7, 8 });

    const Holder = struct {
        nums: []const u32 = &.{},
    };

    try testing.expectError(
        error.MessageTooLarge,
        omnibuf.unmarshalWithOptions(gpa, Holder, enc.bytes(), .{ .max_message_bytes = 4 }),
    );
    try testing.expectError(
        error.ElementLimitExceeded,
        omnibuf.unmarshalWithOptions(gpa, Holder, enc.bytes(), .{ .max_elements = 4 }),
    );
    try testing.expectError(
        error.AllocLimitExceeded,
        omnibuf.unmarshalWithOptions(gpa, Holder, enc.bytes(), .{ .max_alloc_bytes = 8 }),
    );
}

test "blind decode rejects shape mismatch, name collision, segment smuggling, and non-finite JSON floats" {
    const gpa = testing.allocator;

    // Field #1 appears as WireUint then WireString -> ShapeMismatch
    const shape_conflict = [_]u8{ 0x21, 0x03, 0x35, 0x03, 'x' };
    try testing.expectError(error.ShapeMismatch, omnibuf.decodeBlind(gpa, &shape_conflict));

    // Field #0 names both #1 and #2 as "dup" -> DuplicateFieldName
    const dup_name = [_]u8{
        0x19, 0x42, 0x00, 0x5D, 0x36, 0x00, 0x00, 0x0A, 0x05,
        0x03, 0x07, 'd',  'u',  'p',  0x05, 0x07, 'd',  'u',
        'p',  0x21, 0x03, 0x41, 0x05,
    };
    try testing.expectError(error.DuplicateFieldName, omnibuf.decodeBlind(gpa, &dup_name));

    // Two F8SubMsg segments [0x21] and [0x55] that would smuggle across boundary if not validated per-segment
    const smuggling = [_]u8{ 0x32, 0x02, 0x03, 0x21, 0x32, 0x02, 0x03, 0x55 };
    try testing.expectError(error.InvalidVarint, omnibuf.decodeBlind(gpa, &smuggling));

    // Non-finite float returns NonFiniteFloat in decodeBlindJson
    var enc = omnibuf.Encoder.init(gpa);
    defer enc.deinit();
    try enc.writeFloat64(1, std.math.inf(f64));
    try testing.expectError(error.NonFiniteFloat, omnibuf.decodeBlindJson(gpa, enc.bytes()));

    // Canonical float thresholds: 1e-5 -> decimal, 1e21 -> scientific, -0.0 -> -0
    var fenc = omnibuf.Encoder.init(gpa);
    defer fenc.deinit();
    try fenc.writeFloat64(1, 1e-5);
    try fenc.writeFloat64(2, 1e21);
    try fenc.writeFloat32(3, -0.0);
    const fjs = try omnibuf.decodeBlindJson(gpa, fenc.bytes());
    defer gpa.free(fjs);
    try testing.expectEqualStrings("{\"field_1\":0.00001,\"field_2\":1e+21,\"field_3\":-0}", fjs);
}

test "Opaque splicing grow, shrink, delete, and validation" {
    const gpa = testing.allocator;

    var enc = omnibuf.Encoder.init(gpa);
    defer enc.deinit();
    try enc.writeUint(1, 7);
    try enc.writeString(2, "short");
    try enc.writeUint(3, 99);

    const view = try omnibuf.Opaque.initValidated(enc.bytes());

    // Grow field #2 from 5B to 200B
    const big = try gpa.alloc(u8, 200);
    defer gpa.free(big);
    @memset(big, 'z');
    var rep = omnibuf.Encoder.init(gpa);
    defer rep.deinit();
    try rep.writeString(2, big);

    const grown = try view.spliceField(gpa, 2, rep.bytes());
    defer gpa.free(grown);
    const v_grown = try omnibuf.Opaque.initValidated(grown);
    try testing.expectEqual(@as(?u64, 7), v_grown.getUint(1));
    try testing.expectEqualStrings(big, v_grown.getString(2).?);
    try testing.expectEqual(@as(?u64, 99), v_grown.getUint(3));

    // Shrink field #2 back to "x"
    var small_rep = omnibuf.Encoder.init(gpa);
    defer small_rep.deinit();
    try small_rep.writeString(2, "x");
    const shrunk = try v_grown.spliceField(gpa, 2, small_rep.bytes());
    defer gpa.free(shrunk);
    try testing.expect(shrunk.len < grown.len);
    const v_shrunk = try omnibuf.Opaque.initValidated(shrunk);
    try testing.expectEqualStrings("x", v_shrunk.getString(2).?);

    // Delete field #2 via empty replacement slice
    const deleted = try v_shrunk.spliceField(gpa, 2, "");
    defer gpa.free(deleted);
    const v_del = try omnibuf.Opaque.initValidated(deleted);
    try testing.expect(v_del.getString(2) == null);
    try testing.expectEqual(@as(?u64, 7), v_del.getUint(1));
    try testing.expectEqual(@as(?u64, 99), v_del.getUint(3));
}

test "marshalInto and unmarshalBorrowedLeaky round-trip, UTF-8, large containers, and fallbacks" {
    const gpa = testing.allocator;

    const Nested = struct {
        pub const omnibuf_fields = .{
            .label = .{ .id = 1 },
            .score = .{ .id = 2 },
        };
        label: []const u8 = "",
        score: u32 = 0,
    };

    const Packet = struct {
        pub const omnibuf_fields = .{
            .id = .{ .id = 1 },
            .name = .{ .id = 2 },
            .tags = .{ .id = 3 },
            .nums = .{ .id = 4 },
            .meta = .{ .id = 5 },
            .items = .{ .id = 6 },
        };
        id: u64 = 0,
        name: []const u8 = "",
        tags: []const []const u8 = &.{},
        nums: []const u32 = &.{},
        meta: Nested = .{},
        items: []const Nested = &.{},
    };

    var arena = std.heap.ArenaAllocator.init(gpa);
    defer arena.deinit();

    var buf: std.ArrayList(u8) = .empty;
    defer buf.deinit(gpa);

    // 1. Canonical ASCII round-trip via marshalInto + unmarshalBorrowedLeaky
    const p1 = Packet{
        .id = 42,
        .name = "edge-rtr-01",
        .tags = &.{ "alpha", "beta", "gamma" },
        .nums = &.{ 1, 2, 3, 4, 167772160, 3232235520 },
        .meta = .{ .label = "fra5", .score = 99 },
        .items = &.{
            .{ .label = "peer-a", .score = 10 },
            .{ .label = "peer-b", .score = 20 },
        },
    };
    const b1 = try omnibuf.marshalInto(gpa, &buf, p1);
    const d1 = try omnibuf.unmarshalBorrowedLeaky(arena.allocator(), Packet, b1);
    try testing.expectEqual(@as(u64, 42), d1.id);
    try testing.expectEqualStrings("edge-rtr-01", d1.name);
    try testing.expectEqual(@as(usize, 3), d1.tags.len);
    try testing.expectEqualStrings("gamma", d1.tags[2]);
    try testing.expectEqualSlices(u32, p1.nums, d1.nums);
    try testing.expectEqualStrings("fra5", d1.meta.label);
    try testing.expectEqual(@as(usize, 2), d1.items.len);
    try testing.expectEqualStrings("peer-b", d1.items[1].label);
    _ = arena.reset(.retain_capacity);

    // 2. Non-ASCII valid UTF-8 fallback in top-level string, string array, and nested struct
    const p_utf8 = Packet{
        .id = 7,
        .name = "München-🚀",
        .tags = &.{ "café", "東京" },
        .nums = &.{ 5, 6, 7, 8 },
        .meta = .{ .label = "Zürich", .score = 12 },
        .items = &.{.{ .label = "naïve", .score = 3 }},
    };
    const b_utf8 = try omnibuf.marshalInto(gpa, &buf, p_utf8);
    const d_utf8 = try omnibuf.unmarshalBorrowedLeaky(arena.allocator(), Packet, b_utf8);
    try testing.expectEqualStrings("München-🚀", d_utf8.name);
    try testing.expectEqualStrings("東京", d_utf8.tags[1]);
    try testing.expectEqualStrings("Zürich", d_utf8.meta.label);
    try testing.expectEqualStrings("naïve", d_utf8.items[0].label);
    _ = arena.reset(.retain_capacity);

    // 3. Large >16 KiB container shift via marshalInto
    const big = try gpa.alloc(u8, 20_000);
    defer gpa.free(big);
    @memset(big, 'x');
    const p_big = Packet{
        .id = 100,
        .name = "big",
        .tags = &.{"t"},
        .nums = &.{1},
        .meta = .{ .label = big, .score = 7 },
        .items = &.{.{ .label = "ok", .score = 1 }},
    };
    const b_big = try omnibuf.marshalInto(gpa, &buf, p_big);
    const d_big = try omnibuf.unmarshalBorrowedLeaky(arena.allocator(), Packet, b_big);
    try testing.expectEqual(@as(usize, 20_000), d_big.meta.label.len);
    try testing.expectEqual(@as(u32, 7), d_big.meta.score);
    _ = arena.reset(.retain_capacity);

    // 4. Invalid UTF-8 rejected in both marshalInto and unmarshalBorrowedLeaky
    const bad_utf8 = [_]u8{ 0xFF, 0xFE };
    const p_bad = Packet{ .name = &bad_utf8 };
    try testing.expectError(error.InvalidUtf8, omnibuf.marshalInto(gpa, &buf, p_bad));

    var raw_bad: std.ArrayList(u8) = .empty;
    defer raw_bad.deinit(gpa);
    try omnibuf.wire.appendTag(gpa, &raw_bad, 2, omnibuf.WIRE_STRING);
    try omnibuf.wire.appendVarint(gpa, &raw_bad, 2);
    try raw_bad.appendSlice(gpa, &bad_utf8);
    try testing.expectError(
        error.InvalidUtf8,
        omnibuf.unmarshalBorrowedLeaky(arena.allocator(), Packet, raw_bad.items),
    );
    _ = arena.reset(.retain_capacity);

    // 5. Out-of-order + self-describing Field #0 fallback
    const sd = try omnibuf.marshalWithOptions(gpa, p1, .{ .self_describing = true });
    defer gpa.free(sd);
    const d_sd = try omnibuf.unmarshalBorrowedLeaky(arena.allocator(), Packet, sd);
    try testing.expectEqual(@as(u64, 42), d_sd.id);
    try testing.expectEqualStrings("peer-a", d_sd.items[0].label);
    _ = arena.reset(.retain_capacity);

    // 6. DecodeOptions budget enforcement
    const b1_budget = try omnibuf.marshalInto(gpa, &buf, p1);
    try testing.expectError(
        error.ElementLimitExceeded,
        omnibuf.unmarshalBorrowedLeakyWithOptions(arena.allocator(), Packet, b1_budget, .{ .max_elements = 2 }),
    );
    try testing.expectError(
        error.AllocLimitExceeded,
        omnibuf.unmarshalBorrowedLeakyWithOptions(arena.allocator(), Packet, b1_budget, .{ .max_alloc_bytes = 8 }),
    );
}
