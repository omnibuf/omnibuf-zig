//! Schema-less OmniBuf packet inspection (`decodeBlind` and `decodeBlindJson`).
//!
//! Performs a preliminary `Field #0` (`omnibuf.v1.SchemaMeta`) scan pass so
//! trailing metadata resolves earlier fields consistently, validates field shape
//! invariants across concatenated segments, and emits canonical JSON with exact
//! 64-bit integers, Ryu shortest floats, Base64 bytes, and UTF-8 sorted object keys.

const std = @import("std");
const mem = std.mem;
const Allocator = mem.Allocator;
const wire = @import("wire.zig");
const decoder_mod = @import("decoder.zig");

pub const Error = wire.Error;
pub const SchemaMeta = wire.SchemaMeta;

/// Dynamic value returned by `decodeBlind`.
pub const BlindValue = union(enum) {
    bool_val: bool,
    uint_val: u64,
    int_val: i64,
    float32_val: f32,
    float64_val: f64,
    string_val: []u8,
    bytes_val: []u8,
    array_val: std.ArrayList(BlindValue),
    object_val: BlindObject,

    pub fn deinit(self: *BlindValue, allocator: Allocator) void {
        switch (self.*) {
            .string_val => |s| if (s.len > 0) allocator.free(s),
            .bytes_val => |b| if (b.len > 0) allocator.free(b),
            .array_val => |*arr| {
                for (arr.items) |*item| item.deinit(allocator);
                arr.deinit(allocator);
            },
            .object_val => |*obj| obj.deinit(allocator),
            else => {},
        }
    }
};

/// Map of field/map key strings to dynamic `BlindValue`s.
pub const BlindObject = struct {
    map: std.StringHashMapUnmanaged(BlindValue) = .empty,

    pub fn deinit(self: *BlindObject, allocator: Allocator) void {
        var it = self.map.iterator();
        while (it.next()) |entry| {
            if (entry.key_ptr.*.len > 0) allocator.free(entry.key_ptr.*);
            entry.value_ptr.deinit(allocator);
        }
        self.map.deinit(allocator);
        self.map = .empty;
    }

    pub fn get(self: *const BlindObject, key: []const u8) ?BlindValue {
        return self.map.get(key);
    }

    pub fn count(self: *const BlindObject) usize {
        return self.map.count();
    }

    /// Inserts `val` under `key` (duping `key` only when new, freeing any previous value).
    pub fn putOwned(self: *BlindObject, allocator: Allocator, key: []const u8, val: BlindValue) Allocator.Error!void {
        if (self.map.getPtr(key)) |existing| {
            existing.deinit(allocator);
            existing.* = val;
            return;
        }
        const owned_key = if (key.len > 0) try allocator.dupe(u8, key) else "";
        errdefer if (owned_key.len > 0) allocator.free(owned_key);
        try self.map.putNoClobber(allocator, owned_key, val);
    }
};

/// Options controlling `decodeBlindWithOptions`.
pub const DecodeBlindOptions = struct {
    inherited_schema: ?*const SchemaMeta = null,
    decode: decoder_mod.DecodeOptions = .{},
};

const BlindSchemaLayer = struct {
    local: *const SchemaMeta,
    parent: ?*const BlindSchemaLayer = null,

    fn fieldName(self: *const BlindSchemaLayer, field_num: u32) []const u8 {
        var cur: ?*const BlindSchemaLayer = self;
        while (cur) |layer| {
            if (layer.local.fields.get(field_num)) |name| {
                return name;
            }
            cur = layer.parent;
        }
        return "";
    }
};

fn resolveChildLayers(
    allocator: Allocator,
    schema: ?*const BlindSchemaLayer,
    field_num: u32,
    out: *std.ArrayList(*const SchemaMeta),
) Allocator.Error!void {
    const s = schema orelse return;
    try resolveChildLayers(allocator, s.parent, field_num, out);
    if (s.local.children.get(field_num)) |child| {
        try out.append(allocator, child);
    }
}

fn decodeWithLayers(
    allocator: Allocator,
    data: []const u8,
    layers: []const *const SchemaMeta,
    parent: ?*const BlindSchemaLayer,
    depth: usize,
    budget: *decoder_mod.DecodeBudget,
) Error!BlindObject {
    if (layers.len == 0) {
        return decodeBlindInner(allocator, data, parent, depth, budget);
    }
    const node: BlindSchemaLayer = .{
        .local = layers[0],
        .parent = parent,
    };
    return decodeWithLayers(allocator, data, layers[1..], &node, depth, budget);
}

// ============================================================================
// Wire Shape Consistency Checking (Spec §2)
// ============================================================================

const BlindShape = struct {
    wt: u8,
    key_wt: u8 = 0,
    any_map: bool = false,
    elem: ?*BlindShape = null,

    fn deinit(self: *BlindShape, allocator: Allocator) void {
        if (self.elem) |e| {
            e.deinit(allocator);
            allocator.destroy(e);
            self.elem = null;
        }
    }

    fn clone(self: *const BlindShape, allocator: Allocator) Allocator.Error!BlindShape {
        var out: BlindShape = .{
            .wt = self.wt,
            .key_wt = self.key_wt,
            .any_map = self.any_map,
            .elem = null,
        };
        if (self.elem) |e| {
            const cp = try allocator.create(BlindShape);
            errdefer allocator.destroy(cp);
            cp.* = try e.clone(allocator);
            out.elem = cp;
        }
        return out;
    }
};

fn unifyShapes(allocator: Allocator, a_opt: ?*const BlindShape, b_opt: ?*const BlindShape) Allocator.Error!?BlindShape {
    const a = a_opt orelse {
        const b = b_opt orelse return null;
        return try b.clone(allocator);
    };
    const b = b_opt orelse return try a.clone(allocator);
    if (a.wt != b.wt) return null;
    if (a.wt == wire.WIRE_MAP) {
        if (a.any_map) return try b.clone(allocator);
        if (b.any_map) return try a.clone(allocator);
        if (a.key_wt != b.key_wt) return null;
    }
    if (a.wt != wire.WIRE_ARRAY and a.wt != wire.WIRE_MAP) {
        return try a.clone(allocator);
    }
    if (a.elem == null and b.elem == null) {
        return .{ .wt = a.wt, .key_wt = a.key_wt, .any_map = false, .elem = null };
    }
    var unified = (try unifyShapes(allocator, a.elem, b.elem)) orelse return null;
    errdefer unified.deinit(allocator);
    const ep = try allocator.create(BlindShape);
    ep.* = unified;
    return .{ .wt = a.wt, .key_wt = a.key_wt, .any_map = false, .elem = ep };
}

fn parseBlindFieldShape(
    allocator: Allocator,
    data: []const u8,
    pos: usize,
    wt: u8,
    depth: usize,
    max_depth: usize,
) Error!BlindShape {
    const norm_wt = if (wt == wire.WIRE_BOOL_TRUE) wire.WIRE_BOOL_FALSE else wt;
    if (norm_wt != wire.WIRE_ARRAY and norm_wt != wire.WIRE_MAP) {
        return .{ .wt = norm_wt };
    }
    const res = try parseBlindContainerShape(allocator, data, pos, norm_wt, depth, max_depth);
    return res.shape;
}

fn skipBlindMapKey(body: []const u8, p: usize, key_wt: u8) Error!usize {
    switch (key_wt) {
        wire.WIRE_STRING => return (try wire.readStrSlice(body, p)).next_pos,
        wire.WIRE_UINT, wire.WIRE_SINT => {
            const vr = wire.decodeVarint(body[p..]) orelse return error.InvalidVarint;
            return p + vr.len;
        },
        wire.WIRE_FIXED32, wire.WIRE_SFIXED32 => {
            if (body.len - p < 4) return error.UnexpectedEof;
            return p + 4;
        },
        wire.WIRE_FIXED64, wire.WIRE_SFIXED64 => {
            if (body.len - p < 8) return error.UnexpectedEof;
            return p + 8;
        },
        wire.WIRE_BOOL_FALSE => {
            if (p >= body.len) return error.UnexpectedEof;
            if (body[p] > 1) return error.InvalidBool;
            return p + 1;
        },
        else => return error.InvalidMapHeader,
    }
}

fn parseBlindContainerShape(
    allocator: Allocator,
    data: []const u8,
    pos: usize,
    wt: u8,
    depth: usize,
    max_depth: usize,
) Error!struct { shape: BlindShape, next_pos: usize } {
    if (depth + 1 > max_depth) return error.DepthLimitExceeded;
    if (wt == wire.WIRE_ARRAY) {
        const res = wire.readLenSlice(data, pos, 2) orelse return error.InvalidArrayHeader;
        const hdr = wire.parseArrayHeader(res.slice) orelse return error.InvalidArrayHeader;
        if (hdr.elem_type != wire.WIRE_ARRAY and hdr.elem_type != wire.WIRE_MAP) {
            const ep = try allocator.create(BlindShape);
            ep.* = .{ .wt = hdr.elem_type };
            return .{
                .shape = .{ .wt = wire.WIRE_ARRAY, .elem = ep },
                .next_pos = res.next_pos,
            };
        }
        if (hdr.count == 0) {
            if (hdr.payload_offset != res.slice.len) return error.TrailingBytes;
            const ep = try allocator.create(BlindShape);
            ep.* = .{
                .wt = hdr.elem_type,
                .any_map = hdr.elem_type == wire.WIRE_MAP,
            };
            return .{
                .shape = .{ .wt = wire.WIRE_ARRAY, .elem = ep },
                .next_pos = res.next_pos,
            };
        }
        var merged: ?BlindShape = null;
        errdefer if (merged) |*m| m.deinit(allocator);
        var p = hdr.payload_offset;
        for (0..hdr.count) |_| {
            var elem_res = try parseBlindContainerShape(allocator, res.slice, p, hdr.elem_type, depth + 1, max_depth);
            defer elem_res.shape.deinit(allocator);
            const next_merged = (try unifyShapes(
                allocator,
                if (merged) |*m| m else null,
                &elem_res.shape,
            )) orelse return error.ShapeMismatch;
            if (merged) |*m| m.deinit(allocator);
            merged = next_merged;
            p = elem_res.next_pos;
        }
        if (p != res.slice.len) return error.TrailingBytes;
        const ep: ?*BlindShape = if (merged) |m| blk: {
            const ptr = try allocator.create(BlindShape);
            ptr.* = m;
            merged = null;
            break :blk ptr;
        } else null;
        return .{
            .shape = .{ .wt = wire.WIRE_ARRAY, .elem = ep },
            .next_pos = res.next_pos,
        };
    }

    const res = wire.readLenSlice(data, pos, 3) orelse return error.InvalidMapHeader;
    const hdr = wire.parseMapHeader(res.slice) orelse return error.InvalidMapHeader;
    if (hdr.val_type != wire.WIRE_ARRAY and hdr.val_type != wire.WIRE_MAP) {
        const ep = try allocator.create(BlindShape);
        ep.* = .{ .wt = hdr.val_type };
        return .{
            .shape = .{ .wt = wire.WIRE_MAP, .key_wt = hdr.key_type, .elem = ep },
            .next_pos = res.next_pos,
        };
    }
    if (hdr.count == 0) {
        if (hdr.payload_offset != res.slice.len) return error.TrailingBytes;
        const ep = try allocator.create(BlindShape);
        ep.* = .{
            .wt = hdr.val_type,
            .any_map = hdr.val_type == wire.WIRE_MAP,
        };
        return .{
            .shape = .{ .wt = wire.WIRE_MAP, .key_wt = hdr.key_type, .elem = ep },
            .next_pos = res.next_pos,
        };
    }
    var merged: ?BlindShape = null;
    errdefer if (merged) |*m| m.deinit(allocator);
    var p = hdr.payload_offset;
    for (0..hdr.count) |_| {
        const after_k = try skipBlindMapKey(res.slice, p, hdr.key_type);
        var val_res = try parseBlindContainerShape(allocator, res.slice, after_k, hdr.val_type, depth + 1, max_depth);
        defer val_res.shape.deinit(allocator);
        const next_merged = (try unifyShapes(
            allocator,
            if (merged) |*m| m else null,
            &val_res.shape,
        )) orelse return error.ShapeMismatch;
        if (merged) |*m| m.deinit(allocator);
        merged = next_merged;
        p = val_res.next_pos;
    }
    if (p != res.slice.len) return error.TrailingBytes;
    const ep: ?*BlindShape = if (merged) |m| blk: {
        const ptr = try allocator.create(BlindShape);
        ptr.* = m;
        merged = null;
        break :blk ptr;
    } else null;
    return .{
        .shape = .{ .wt = wire.WIRE_MAP, .key_wt = hdr.key_type, .elem = ep },
        .next_pos = res.next_pos,
    };
}

// ============================================================================
// Core Blind Decoder
// ============================================================================

/// Decodes any OmniBuf packet without a compile-time schema.
pub fn decodeBlind(allocator: Allocator, packet: []const u8) Error!BlindObject {
    return decodeBlindWithOptions(allocator, packet, .{});
}

/// Decodes any OmniBuf packet without a compile-time schema using explicit options.
pub fn decodeBlindWithOptions(allocator: Allocator, packet: []const u8, opts: DecodeBlindOptions) Error!BlindObject {
    if (packet.len > opts.decode.max_message_bytes) return error.MessageTooLarge;
    var budget = decoder_mod.DecodeBudget.fromOptions(opts.decode);
    if (opts.inherited_schema) |inherited| {
        const root_layer: BlindSchemaLayer = .{ .local = inherited };
        return decodeBlindInner(allocator, packet, &root_layer, 0, &budget);
    }
    return decodeBlindInner(allocator, packet, null, 0, &budget);
}

const SubMsgAccum = struct {
    name: []const u8,
    borrowed: ?[]const u8 = null,
    owned: std.ArrayList(u8) = .empty,

    fn deinit(self: *SubMsgAccum, allocator: Allocator) void {
        self.owned.deinit(allocator);
    }

    fn slice(self: *const SubMsgAccum) []const u8 {
        if (self.borrowed) |b| return b;
        return self.owned.items;
    }
};

fn decodeBlindInner(
    allocator: Allocator,
    data: []const u8,
    inherited: ?*const BlindSchemaLayer,
    depth: usize,
    budget: *decoder_mod.DecodeBudget,
) Error!BlindObject {
    if (depth > budget.max_depth) return error.DepthLimitExceeded;
    if (data.len == 0) return .{};

    // Pass 1: Pre-scan all Field #0 blocks so trailing metadata resolves earlier fields consistently.
    var local_schema: ?SchemaMeta = null;
    defer if (local_schema) |*ls| ls.deinit(allocator);

    var scan: usize = 0;
    while (scan < data.len) {
        const tag = wire.readTagAt(data, scan) orelse return error.InvalidTag;
        scan = tag.next_pos;
        if (tag.field_num == 0) {
            if (tag.wire_type != wire.WIRE_SUB_MSG) return error.InvalidField0;
            const res = wire.readLenSlice(data, scan, 0) orelse return error.InvalidField0;
            const avail = budget.remainingAlloc();
            if (res.slice.len > avail) return error.AllocLimitExceeded;
            var rem_schema = avail;
            var block = try wire.decodeSchemaMeta(allocator, res.slice, depth + 1, budget.max_depth, &rem_schema);
            const used = @max(avail -| rem_schema, res.slice.len);
            try budget.addAlloc(used);
            if (local_schema) |*existing| {
                defer block.deinit(allocator);
                try existing.mergeFrom(allocator, &block);
            } else {
                local_schema = block;
            }
            scan = res.next_pos;
        } else {
            scan = wire.fastSkipValue(data, scan, tag.wire_type) orelse return error.UnexpectedEof;
        }
    }

    var active_node: BlindSchemaLayer = undefined;
    const active_schema: ?*const BlindSchemaLayer = if (local_schema) |*ls| blk: {
        active_node = .{ .local = ls, .parent = inherited };
        break :blk &active_node;
    } else inherited;

    var out: BlindObject = .{};
    errdefer out.deinit(allocator);

    var shapes: std.AutoHashMapUnmanaged(u32, BlindShape) = .empty;
    defer {
        var sit = shapes.valueIterator();
        while (sit.next()) |sp| sp.deinit(allocator);
        shapes.deinit(allocator);
    }

    var owners: std.StringHashMapUnmanaged(u32) = .empty;
    defer {
        var kit = owners.keyIterator();
        while (kit.next()) |kp| {
            if (kp.*.len > 0) allocator.free(kp.*);
        }
        owners.deinit(allocator);
    }

    var sub_packets: std.AutoHashMapUnmanaged(u32, SubMsgAccum) = .empty;
    defer {
        var spit = sub_packets.valueIterator();
        while (spit.next()) |acc| acc.deinit(allocator);
        sub_packets.deinit(allocator);
    }

    var pos: usize = 0;
    while (pos < data.len) {
        const tag = wire.readTagAt(data, pos) orelse return error.InvalidTag;
        pos = tag.next_pos;

        if (tag.field_num == 0) {
            const res = wire.readLenSlice(data, pos, 0) orelse return error.InvalidField0;
            pos = res.next_pos;
            continue;
        }

        const resolved = if (active_schema) |s| s.fieldName(tag.field_num) else "";
        var fallback_buf: [32]u8 = undefined;
        const name: []const u8 = if (resolved.len > 0)
            resolved
        else
            std.fmt.bufPrint(&fallback_buf, "field_{d}", .{tag.field_num}) catch unreachable;

        // Enforce unique field names across distinct field numbers.
        if (owners.get(name)) |owner| {
            if (owner != tag.field_num) return error.DuplicateFieldName;
        } else {
            try budget.addAlloc(@sizeOf(BlindValue) + name.len + 16);
            const dup_name = if (name.len > 0) try allocator.dupe(u8, name) else "";
            errdefer if (dup_name.len > 0) allocator.free(dup_name);
            try owners.put(allocator, dup_name, tag.field_num);
        }
        const canonical_name = owners.getKey(name).?;

        // Enforce wire shape consistency across repeated occurrences of the same field.
        {
            var shape = try parseBlindFieldShape(allocator, data, pos, tag.wire_type, depth, budget.max_depth);
            errdefer shape.deinit(allocator);
            if (shapes.getPtr(tag.field_num)) |prev_shape| {
                const unified = (try unifyShapes(allocator, prev_shape, &shape)) orelse return error.ShapeMismatch;
                shape.deinit(allocator);
                prev_shape.deinit(allocator);
                prev_shape.* = unified;
            } else {
                try shapes.put(allocator, tag.field_num, shape);
            }
        }

        switch (tag.wire_type) {
            wire.WIRE_UINT => {
                const vr = wire.decodeVarint(data[pos..]) orelse return error.InvalidVarint;
                pos += vr.len;
                try out.putOwned(allocator, canonical_name, .{ .uint_val = vr.value });
            },
            wire.WIRE_SINT => {
                const vr = wire.decodeVarint(data[pos..]) orelse return error.InvalidVarint;
                pos += vr.len;
                try out.putOwned(allocator, canonical_name, .{ .int_val = wire.decodeZigzag64(vr.value) });
            },
            wire.WIRE_BOOL_FALSE => {
                try out.putOwned(allocator, canonical_name, .{ .bool_val = false });
            },
            wire.WIRE_BOOL_TRUE => {
                try out.putOwned(allocator, canonical_name, .{ .bool_val = true });
            },
            wire.WIRE_FIXED32 => {
                const v = wire.readFixed32(data[pos..]) orelse return error.UnexpectedEof;
                pos += 4;
                try out.putOwned(allocator, canonical_name, .{ .uint_val = v });
            },
            wire.WIRE_SFIXED32 => {
                const v = wire.readSfixed32(data[pos..]) orelse return error.UnexpectedEof;
                pos += 4;
                try out.putOwned(allocator, canonical_name, .{ .int_val = v });
            },
            wire.WIRE_FLOAT32 => {
                const v = wire.readFloat32(data[pos..]) orelse return error.UnexpectedEof;
                pos += 4;
                try out.putOwned(allocator, canonical_name, .{ .float32_val = v });
            },
            wire.WIRE_FIXED64 => {
                const v = wire.readFixed64(data[pos..]) orelse return error.UnexpectedEof;
                pos += 8;
                try out.putOwned(allocator, canonical_name, .{ .uint_val = v });
            },
            wire.WIRE_SFIXED64 => {
                const v = wire.readSfixed64(data[pos..]) orelse return error.UnexpectedEof;
                pos += 8;
                try out.putOwned(allocator, canonical_name, .{ .int_val = v });
            },
            wire.WIRE_FLOAT64 => {
                const v = wire.readFloat64(data[pos..]) orelse return error.UnexpectedEof;
                pos += 8;
                try out.putOwned(allocator, canonical_name, .{ .float64_val = v });
            },
            wire.WIRE_STRING => {
                const sres = try wire.readStrSlice(data, pos);
                try budget.addAlloc(sres.slice.len);
                const duped: []u8 = if (sres.slice.len > 0) try allocator.dupe(u8, sres.slice) else &.{};
                errdefer if (duped.len > 0) allocator.free(duped);
                try out.putOwned(allocator, canonical_name, .{ .string_val = duped });
                pos = sres.next_pos;
            },
            wire.WIRE_BYTES => {
                const bres = wire.readLenSlice(data, pos, 0) orelse return error.UnexpectedEof;
                try budget.addAlloc(bres.slice.len);
                const duped: []u8 = if (bres.slice.len > 0) try allocator.dupe(u8, bres.slice) else &.{};
                errdefer if (duped.len > 0) allocator.free(duped);
                try out.putOwned(allocator, canonical_name, .{ .bytes_val = duped });
                pos = bres.next_pos;
            },
            wire.WIRE_SUB_MSG => {
                const sub_res = wire.readLenSlice(data, pos, 0) orelse return error.UnexpectedEof;
                if (sub_packets.getPtr(tag.field_num)) |acc| {
                    if (acc.borrowed) |first_seg| {
                        // Spec §2: validate each concatenated segment independently against its own boundary.
                        try wire.validateMessageWithMaxDepth(first_seg, depth + 1, budget.max_depth);
                        try wire.validateMessageWithMaxDepth(sub_res.slice, depth + 1, budget.max_depth);
                        try budget.addAlloc(first_seg.len +| sub_res.slice.len);
                        try acc.owned.ensureTotalCapacity(allocator, first_seg.len + sub_res.slice.len);
                        acc.owned.appendSliceAssumeCapacity(first_seg);
                        acc.owned.appendSliceAssumeCapacity(sub_res.slice);
                        acc.borrowed = null;
                    } else {
                        try wire.validateMessageWithMaxDepth(sub_res.slice, depth + 1, budget.max_depth);
                        try budget.addAlloc(sub_res.slice.len);
                        try acc.owned.appendSlice(allocator, sub_res.slice);
                    }
                } else {
                    try sub_packets.put(allocator, tag.field_num, .{
                        .name = canonical_name,
                        .borrowed = sub_res.slice,
                    });
                }
                pos = sub_res.next_pos;
            },
            wire.WIRE_ARRAY => {
                const ares = wire.readLenSlice(data, pos, 2) orelse return error.InvalidArrayHeader;
                var child_layers: std.ArrayList(*const SchemaMeta) = .empty;
                defer child_layers.deinit(allocator);
                try resolveChildLayers(allocator, active_schema, tag.field_num, &child_layers);

                const arr_ptr = if (out.map.getPtr(canonical_name)) |existing| blk: {
                    if (existing.* != .array_val) return error.ShapeMismatch;
                    break :blk &existing.array_val;
                } else blk: {
                    const owned_key = if (canonical_name.len > 0) try allocator.dupe(u8, canonical_name) else "";
                    errdefer if (owned_key.len > 0) allocator.free(owned_key);
                    const gop = try out.map.getOrPut(allocator, owned_key);
                    std.debug.assert(!gop.found_existing);
                    gop.key_ptr.* = owned_key;
                    gop.value_ptr.* = .{ .array_val = .empty };
                    break :blk &gop.value_ptr.array_val;
                };
                try decodeArrayBlind(allocator, arr_ptr, ares.slice, child_layers.items, depth + 1, budget);
                pos = ares.next_pos;
            },
            wire.WIRE_MAP => {
                if (depth + 1 > budget.max_depth) return error.DepthLimitExceeded;
                const mres = wire.readLenSlice(data, pos, 3) orelse return error.InvalidMapHeader;
                var child_layers: std.ArrayList(*const SchemaMeta) = .empty;
                defer child_layers.deinit(allocator);
                try resolveChildLayers(allocator, active_schema, tag.field_num, &child_layers);

                const obj_ptr = if (out.map.getPtr(canonical_name)) |existing| blk: {
                    if (existing.* != .object_val) return error.ShapeMismatch;
                    break :blk &existing.object_val;
                } else blk: {
                    const owned_key = if (canonical_name.len > 0) try allocator.dupe(u8, canonical_name) else "";
                    errdefer if (owned_key.len > 0) allocator.free(owned_key);
                    const gop = try out.map.getOrPut(allocator, owned_key);
                    std.debug.assert(!gop.found_existing);
                    gop.key_ptr.* = owned_key;
                    gop.value_ptr.* = .{ .object_val = .{} };
                    break :blk &gop.value_ptr.object_val;
                };
                try decodeMapBodyBlind(allocator, obj_ptr, mres.slice, child_layers.items, depth + 1, budget);
                pos = mres.next_pos;
            },
            wire.WIRE_EXTENDED => {
                _ = wire.readLenSlice(data, pos, 1) orelse return error.InvalidExtension;
                return error.UnknownExtension;
            },
            else => return error.InvalidWireType,
        }
    }

    var spit = sub_packets.iterator();
    while (spit.next()) |entry| {
        const fnum = entry.key_ptr.*;
        const acc = entry.value_ptr;
        var child_layers: std.ArrayList(*const SchemaMeta) = .empty;
        defer child_layers.deinit(allocator);
        try resolveChildLayers(allocator, active_schema, fnum, &child_layers);
        var child_obj = try decodeWithLayers(allocator, acc.slice(), child_layers.items, null, depth + 1, budget);
        errdefer child_obj.deinit(allocator);
        try out.putOwned(allocator, acc.name, .{ .object_val = child_obj });
    }

    return out;
}

fn decodeArrayBlind(
    allocator: Allocator,
    dst: *std.ArrayList(BlindValue),
    body: []const u8,
    child_layers: []const *const SchemaMeta,
    depth: usize,
    budget: *decoder_mod.DecodeBudget,
) Error!void {
    if (depth > budget.max_depth) return error.DepthLimitExceeded;
    const hdr = wire.parseArrayHeader(body) orelse return error.InvalidArrayHeader;
    try budget.addElements(hdr.count);
    try budget.addAlloc(hdr.count *| @sizeOf(BlindValue));
    try dst.ensureUnusedCapacity(allocator, @min(hdr.count, 4096));

    var p = hdr.payload_offset;
    for (0..hdr.count) |_| {
        switch (hdr.elem_type) {
            wire.WIRE_ARRAY => {
                const nested = wire.readLenSlice(body, p, 2) orelse return error.InvalidArrayHeader;
                var inner: std.ArrayList(BlindValue) = .empty;
                errdefer {
                    for (inner.items) |*item| item.deinit(allocator);
                    inner.deinit(allocator);
                }
                try decodeArrayBlind(allocator, &inner, nested.slice, child_layers, depth + 1, budget);
                try dst.append(allocator, .{ .array_val = inner });
                p = nested.next_pos;
            },
            wire.WIRE_MAP => {
                const nested = wire.readLenSlice(body, p, 3) orelse return error.InvalidMapHeader;
                var inner: BlindObject = .{};
                errdefer inner.deinit(allocator);
                try decodeMapBodyBlind(allocator, &inner, nested.slice, child_layers, depth + 1, budget);
                try dst.append(allocator, .{ .object_val = inner });
                p = nested.next_pos;
            },
            else => {
                var vres = try decodeContainerValBlind(allocator, body, p, hdr.elem_type, child_layers, depth, budget);
                errdefer vres.val.deinit(allocator);
                try dst.append(allocator, vres.val);
                p = vres.next_pos;
            },
        }
    }
    if (p != body.len) return error.TrailingBytes;
}

fn decodeMapBodyBlind(
    allocator: Allocator,
    dst: *BlindObject,
    body: []const u8,
    child_layers: []const *const SchemaMeta,
    depth: usize,
    budget: *decoder_mod.DecodeBudget,
) Error!void {
    if (depth > budget.max_depth) return error.DepthLimitExceeded;
    const hdr = wire.parseMapHeader(body) orelse return error.InvalidMapHeader;
    try budget.addElements(hdr.count);
    try budget.addAlloc(hdr.count *| (@sizeOf(BlindValue) + 24));

    var p = hdr.payload_offset;
    var key_buf: [64]u8 = undefined;
    for (0..hdr.count) |_| {
        const kres = try decodeMapKeyBlind(body, p, hdr.key_type, &key_buf, budget);
        var vres = try decodeContainerValBlind(allocator, body, kres.next_pos, hdr.val_type, child_layers, depth, budget);
        errdefer vres.val.deinit(allocator);
        try dst.putOwned(allocator, kres.key, vres.val);
        p = vres.next_pos;
    }
    if (p != body.len) return error.TrailingBytes;
}

fn decodeMapKeyBlind(
    body: []const u8,
    p: usize,
    key_wt: u8,
    num_buf: *[64]u8,
    budget: *decoder_mod.DecodeBudget,
) Error!struct { key: []const u8, next_pos: usize } {
    switch (key_wt) {
        wire.WIRE_STRING => {
            const s = try wire.readStrSlice(body, p);
            try budget.addAlloc(s.slice.len);
            return .{ .key = s.slice, .next_pos = s.next_pos };
        },
        wire.WIRE_UINT => {
            const vr = wire.decodeVarint(body[p..]) orelse return error.InvalidVarint;
            const s = std.fmt.bufPrint(num_buf, "{d}", .{vr.value}) catch unreachable;
            return .{ .key = s, .next_pos = p + vr.len };
        },
        wire.WIRE_SINT => {
            const vr = wire.decodeVarint(body[p..]) orelse return error.InvalidVarint;
            const s = std.fmt.bufPrint(num_buf, "{d}", .{wire.decodeZigzag64(vr.value)}) catch unreachable;
            return .{ .key = s, .next_pos = p + vr.len };
        },
        wire.WIRE_FIXED32 => {
            const v = wire.readFixed32(body[p..]) orelse return error.UnexpectedEof;
            const s = std.fmt.bufPrint(num_buf, "{d}", .{v}) catch unreachable;
            return .{ .key = s, .next_pos = p + 4 };
        },
        wire.WIRE_SFIXED32 => {
            const v = wire.readSfixed32(body[p..]) orelse return error.UnexpectedEof;
            const s = std.fmt.bufPrint(num_buf, "{d}", .{v}) catch unreachable;
            return .{ .key = s, .next_pos = p + 4 };
        },
        wire.WIRE_FIXED64 => {
            const v = wire.readFixed64(body[p..]) orelse return error.UnexpectedEof;
            const s = std.fmt.bufPrint(num_buf, "{d}", .{v}) catch unreachable;
            return .{ .key = s, .next_pos = p + 8 };
        },
        wire.WIRE_SFIXED64 => {
            const v = wire.readSfixed64(body[p..]) orelse return error.UnexpectedEof;
            const s = std.fmt.bufPrint(num_buf, "{d}", .{v}) catch unreachable;
            return .{ .key = s, .next_pos = p + 8 };
        },
        wire.WIRE_BOOL_FALSE => {
            if (p >= body.len) return error.UnexpectedEof;
            return switch (body[p]) {
                0 => .{ .key = "false", .next_pos = p + 1 },
                1 => .{ .key = "true", .next_pos = p + 1 },
                else => return error.InvalidBool,
            };
        },
        else => return error.InvalidMapHeader,
    }
}

fn decodeContainerValBlind(
    allocator: Allocator,
    body: []const u8,
    p: usize,
    val_wt: u8,
    child_layers: []const *const SchemaMeta,
    depth: usize,
    budget: *decoder_mod.DecodeBudget,
) Error!struct { val: BlindValue, next_pos: usize } {
    switch (val_wt) {
        wire.WIRE_UINT => {
            const vr = wire.decodeVarint(body[p..]) orelse return error.InvalidVarint;
            return .{ .val = .{ .uint_val = vr.value }, .next_pos = p + vr.len };
        },
        wire.WIRE_SINT => {
            const vr = wire.decodeVarint(body[p..]) orelse return error.InvalidVarint;
            return .{ .val = .{ .int_val = wire.decodeZigzag64(vr.value) }, .next_pos = p + vr.len };
        },
        wire.WIRE_BOOL_FALSE => {
            if (p >= body.len) return error.UnexpectedEof;
            return switch (body[p]) {
                0 => .{ .val = .{ .bool_val = false }, .next_pos = p + 1 },
                1 => .{ .val = .{ .bool_val = true }, .next_pos = p + 1 },
                else => return error.InvalidBool,
            };
        },
        wire.WIRE_FIXED32 => {
            const v = wire.readFixed32(body[p..]) orelse return error.UnexpectedEof;
            return .{ .val = .{ .uint_val = v }, .next_pos = p + 4 };
        },
        wire.WIRE_SFIXED32 => {
            const v = wire.readSfixed32(body[p..]) orelse return error.UnexpectedEof;
            return .{ .val = .{ .int_val = v }, .next_pos = p + 4 };
        },
        wire.WIRE_FLOAT32 => {
            const v = wire.readFloat32(body[p..]) orelse return error.UnexpectedEof;
            return .{ .val = .{ .float32_val = v }, .next_pos = p + 4 };
        },
        wire.WIRE_FIXED64 => {
            const v = wire.readFixed64(body[p..]) orelse return error.UnexpectedEof;
            return .{ .val = .{ .uint_val = v }, .next_pos = p + 8 };
        },
        wire.WIRE_SFIXED64 => {
            const v = wire.readSfixed64(body[p..]) orelse return error.UnexpectedEof;
            return .{ .val = .{ .int_val = v }, .next_pos = p + 8 };
        },
        wire.WIRE_FLOAT64 => {
            const v = wire.readFloat64(body[p..]) orelse return error.UnexpectedEof;
            return .{ .val = .{ .float64_val = v }, .next_pos = p + 8 };
        },
        wire.WIRE_STRING => {
            const s = try wire.readStrSlice(body, p);
            try budget.addAlloc(s.slice.len);
            const duped: []u8 = if (s.slice.len > 0) try allocator.dupe(u8, s.slice) else &.{};
            return .{ .val = .{ .string_val = duped }, .next_pos = s.next_pos };
        },
        wire.WIRE_BYTES => {
            const b = wire.readLenSlice(body, p, 0) orelse return error.UnexpectedEof;
            try budget.addAlloc(b.slice.len);
            const duped: []u8 = if (b.slice.len > 0) try allocator.dupe(u8, b.slice) else &.{};
            return .{ .val = .{ .bytes_val = duped }, .next_pos = b.next_pos };
        },
        wire.WIRE_SUB_MSG => {
            const sub = wire.readLenSlice(body, p, 0) orelse return error.UnexpectedEof;
            const obj = try decodeWithLayers(allocator, sub.slice, child_layers, null, depth + 1, budget);
            return .{ .val = .{ .object_val = obj }, .next_pos = sub.next_pos };
        },
        wire.WIRE_ARRAY => {
            const nested = wire.readLenSlice(body, p, 2) orelse return error.InvalidArrayHeader;
            var arr: std.ArrayList(BlindValue) = .empty;
            errdefer {
                for (arr.items) |*item| item.deinit(allocator);
                arr.deinit(allocator);
            }
            try decodeArrayBlind(allocator, &arr, nested.slice, child_layers, depth + 1, budget);
            return .{ .val = .{ .array_val = arr }, .next_pos = nested.next_pos };
        },
        wire.WIRE_MAP => {
            const nested = wire.readLenSlice(body, p, 3) orelse return error.InvalidMapHeader;
            var obj: BlindObject = .{};
            errdefer obj.deinit(allocator);
            try decodeMapBodyBlind(allocator, &obj, nested.slice, child_layers, depth + 1, budget);
            return .{ .val = .{ .object_val = obj }, .next_pos = nested.next_pos };
        },
        wire.WIRE_EXTENDED => {
            _ = wire.readLenSlice(body, p, 1) orelse return error.InvalidExtension;
            return error.UnknownExtension;
        },
        else => return error.InvalidWireType,
    }
}

// ============================================================================
// Canonical Blind JSON Serialization
// ============================================================================

/// Decodes `packet` without a schema and serializes the result to canonical JSON.
/// Returns `error.NonFiniteFloat` if the packet contains `NaN` or `Infinity`.
pub fn decodeBlindJson(allocator: Allocator, packet: []const u8) Error![]u8 {
    return decodeBlindJsonWithOptions(allocator, packet, .{});
}

pub fn decodeBlindJsonWithOptions(allocator: Allocator, packet: []const u8, opts: DecodeBlindOptions) Error![]u8 {
    var obj = try decodeBlindWithOptions(allocator, packet, opts);
    defer obj.deinit(allocator);
    return stringifyBlindJson(allocator, &obj);
}

/// Serializes a `BlindObject` to canonical JSON (UTF-8 sorted keys, exact 64-bit integers,
/// Ryu shortest floats with `[1e-6, 1e21)` decimal notation and `-0`, Base64 bytes).
pub fn stringifyBlindJson(allocator: Allocator, obj: *const BlindObject) Error![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    try out.ensureTotalCapacity(allocator, obj.count() * 24 + 2);
    var has_non_finite = false;
    try writeBlindObjectJson(allocator, &out, obj, &has_non_finite);
    if (has_non_finite) return error.NonFiniteFloat;
    return out.toOwnedSlice(allocator);
}

fn writeEscapedJsonStr(allocator: Allocator, dst: *std.ArrayList(u8), s: []const u8) Allocator.Error!void {
    try dst.append(allocator, '"');
    for (s) |c| {
        switch (c) {
            '"' => try dst.appendSlice(allocator, "\\\""),
            '\\' => try dst.appendSlice(allocator, "\\\\"),
            0x08 => try dst.appendSlice(allocator, "\\b"),
            0x0c => try dst.appendSlice(allocator, "\\f"),
            '\n' => try dst.appendSlice(allocator, "\\n"),
            '\r' => try dst.appendSlice(allocator, "\\r"),
            '\t' => try dst.appendSlice(allocator, "\\t"),
            0x00...0x07, 0x0b, 0x0e...0x1f => {
                var esc: [6]u8 = undefined;
                const slice = std.fmt.bufPrint(&esc, "\\u{x:0>4}", .{c}) catch unreachable;
                try dst.appendSlice(allocator, slice);
            },
            else => try dst.append(allocator, c),
        }
    }
    try dst.append(allocator, '"');
}

fn writeCanonicalFloat(allocator: Allocator, dst: *std.ArrayList(u8), comptime T: type, f: T, has_non_finite: *bool) Allocator.Error!void {
    if (!std.math.isFinite(f)) {
        has_non_finite.* = true;
        try dst.appendSlice(allocator, "null");
        return;
    }
    const is_neg = std.math.signbit(f);
    if (f == 0.0) {
        try dst.appendSlice(allocator, if (is_neg) "-0" else "0");
        return;
    }

    var ryu_buf: [64]u8 = undefined;
    const sci = std.fmt.float.render(&ryu_buf, f, .{ .mode = .scientific }) catch unreachable;
    const body = if (sci.len > 0 and sci[0] == '-') sci[1..] else sci;

    const e_idx = mem.indexOfAny(u8, body, "eE") orelse {
        if (is_neg) try dst.append(allocator, '-');
        if (mem.endsWith(u8, body, ".0")) {
            try dst.appendSlice(allocator, body[0 .. body.len - 2]);
        } else {
            try dst.appendSlice(allocator, body);
        }
        return;
    };

    const mant = body[0..e_idx];
    const raw_exp = std.fmt.parseInt(i32, body[e_idx + 1 ..], 10) catch 0;

    var digits: [32]u8 = undefined;
    var dlen: usize = 0;
    var dot_pos: usize = mant.len;
    for (mant, 0..) |b, idx| {
        if (b == '.') {
            dot_pos = idx;
        } else {
            digits[dlen] = b;
            dlen += 1;
        }
    }
    var lead: usize = 0;
    while (lead < dlen and digits[lead] == '0') : (lead += 1) {}
    const sci_exp: i32 = raw_exp + @as(i32, @intCast(dot_pos)) - @as(i32, @intCast(lead)) - 1;
    var end: usize = dlen;
    while (end > lead + 1 and digits[end - 1] == '0') : (end -= 1) {}
    const sig = digits[lead..end];

    if (is_neg) try dst.append(allocator, '-');

    if (sci_exp >= -6 and sci_exp <= 20) {
        const point_pos = sci_exp + 1;
        if (point_pos <= 0) {
            try dst.appendSlice(allocator, "0.");
            const zeros: usize = @intCast(-point_pos);
            for (0..zeros) |_| try dst.append(allocator, '0');
            try dst.appendSlice(allocator, sig);
        } else if (@as(usize, @intCast(point_pos)) >= sig.len) {
            try dst.appendSlice(allocator, sig);
            const zeros: usize = @as(usize, @intCast(point_pos)) - sig.len;
            for (0..zeros) |_| try dst.append(allocator, '0');
        } else {
            const pp: usize = @intCast(point_pos);
            try dst.appendSlice(allocator, sig[0..pp]);
            try dst.append(allocator, '.');
            try dst.appendSlice(allocator, sig[pp..]);
        }
    } else {
        try dst.append(allocator, sig[0]);
        if (sig.len > 1) {
            try dst.append(allocator, '.');
            try dst.appendSlice(allocator, sig[1..]);
        }
        if (sci_exp >= 0) {
            try dst.appendSlice(allocator, "e+");
        } else {
            try dst.append(allocator, 'e');
        }
        var exp_buf: [16]u8 = undefined;
        const exp_str = std.fmt.bufPrint(&exp_buf, "{d}", .{sci_exp}) catch unreachable;
        try dst.appendSlice(allocator, exp_str);
    }
}

fn writeBlindValueJson(
    allocator: Allocator,
    dst: *std.ArrayList(u8),
    val: *const BlindValue,
    has_non_finite: *bool,
) Allocator.Error!void {
    switch (val.*) {
        .bool_val => |b| try dst.appendSlice(allocator, if (b) "true" else "false"),
        .uint_val => |u| {
            var buf: [32]u8 = undefined;
            const s = std.fmt.bufPrint(&buf, "{d}", .{u}) catch unreachable;
            try dst.appendSlice(allocator, s);
        },
        .int_val => |i| {
            var buf: [32]u8 = undefined;
            const s = std.fmt.bufPrint(&buf, "{d}", .{i}) catch unreachable;
            try dst.appendSlice(allocator, s);
        },
        .float32_val => |f| try writeCanonicalFloat(allocator, dst, f32, f, has_non_finite),
        .float64_val => |f| try writeCanonicalFloat(allocator, dst, f64, f, has_non_finite),
        .string_val => |s| try writeEscapedJsonStr(allocator, dst, s),
        .bytes_val => |b| {
            const b64_len = std.base64.standard.Encoder.calcSize(b.len);
            const b64_buf = try allocator.alloc(u8, b64_len);
            defer allocator.free(b64_buf);
            const encoded = std.base64.standard.Encoder.encode(b64_buf, b);
            try writeEscapedJsonStr(allocator, dst, encoded);
        },
        .array_val => |arr| {
            try dst.append(allocator, '[');
            for (arr.items, 0..) |*item, i| {
                if (i > 0) try dst.append(allocator, ',');
                try writeBlindValueJson(allocator, dst, item, has_non_finite);
            }
            try dst.append(allocator, ']');
        },
        .object_val => |*obj| try writeBlindObjectJson(allocator, dst, obj, has_non_finite),
    }
}

fn writeBlindObjectJson(
    allocator: Allocator,
    dst: *std.ArrayList(u8),
    obj: *const BlindObject,
    has_non_finite: *bool,
) Allocator.Error!void {
    const count = obj.map.count();
    if (count == 0) {
        try dst.appendSlice(allocator, "{}");
        return;
    }

    const keys = try allocator.alloc([]const u8, count);
    defer allocator.free(keys);
    var kit = obj.map.keyIterator();
    var idx: usize = 0;
    while (kit.next()) |kp| : (idx += 1) {
        keys[idx] = kp.*;
    }

    const KeySort = struct {
        fn lessThan(_: void, a: []const u8, b: []const u8) bool {
            return mem.order(u8, a, b) == .lt;
        }
    };
    mem.sort([]const u8, keys, {}, KeySort.lessThan);

    try dst.append(allocator, '{');
    for (keys, 0..) |k, i| {
        if (i > 0) try dst.append(allocator, ',');
        try writeEscapedJsonStr(allocator, dst, k);
        try dst.append(allocator, ':');
        const v_ptr = obj.map.getPtr(k).?;
        try writeBlindValueJson(allocator, dst, v_ptr, has_non_finite);
    }
    try dst.append(allocator, '}');
}

test "blind decode resolves trailing Field #0 and canonical floats" {
    const testing = std.testing;
    const gpa = testing.allocator;
    const encoder_mod = @import("encoder.zig");

    var enc = encoder_mod.Encoder.init(gpa);
    defer enc.deinit();

    // Emit field #1 and #2 BEFORE Field #0 metadata!
    try enc.writeUint(1, 64512);
    try enc.writeString(2, "Frankfurt");
    try enc.writeFloat64(3, -0.0);
    try enc.writeFloat64(4, 1e-5);
    try enc.writeBytes(5, "hi");

    var meta: SchemaMeta = .{};
    defer meta.deinit(gpa);
    meta.type_name = try gpa.dupe(u8, "Sample");
    try meta.fields.put(gpa, 1, try gpa.dupe(u8, "asn"));
    try meta.fields.put(gpa, 2, try gpa.dupe(u8, "city"));
    try meta.fields.put(gpa, 3, try gpa.dupe(u8, "neg_zero"));
    try meta.fields.put(gpa, 4, try gpa.dupe(u8, "small"));
    try meta.fields.put(gpa, 5, try gpa.dupe(u8, "raw"));
    try enc.writeField0(&meta);

    const js = try decodeBlindJson(gpa, enc.bytes());
    defer gpa.free(js);

    try testing.expectEqualStrings(
        "{\"asn\":64512,\"city\":\"Frankfurt\",\"neg_zero\":-0,\"raw\":\"aGk=\",\"small\":0.00001}",
        js,
    );
}

test "BlindObject and decodeBlind are OOM-safe without uninitialized map entries" {
    const testing = std.testing;
    const gpa = testing.allocator;
    const encoder_mod = @import("encoder.zig");

    var enc = encoder_mod.Encoder.init(gpa);
    defer enc.deinit();
    try enc.writeUint(1, 42);
    try enc.writeString(2, "hello");
    try enc.writeTag(3, wire.WIRE_ARRAY);
    const arr_len_pos = enc.buf.items.len;
    try enc.buf.appendSlice(gpa, &.{ 0, 0, wire.WIRE_UINT });
    try enc.writeVarint(2);
    try enc.writeVarint(10);
    try enc.writeVarint(20);
    try wire.backpatchContainerLen(gpa, &enc.buf, arr_len_pos);

    try enc.writeTag(4, wire.WIRE_MAP);
    const map_len_pos = enc.buf.items.len;
    try enc.buf.appendSlice(gpa, &.{ 0, 0, wire.WIRE_STRING, wire.WIRE_UINT });
    try enc.writeVarint(1);
    try enc.writeVarint(3);
    try enc.writeRaw("key");
    try enc.writeVarint(99);
    try wire.backpatchContainerLen(gpa, &enc.buf, map_len_pos);

    var fail_index: usize = 0;
    while (fail_index < 256) : (fail_index += 1) {
        var fa = testing.FailingAllocator.init(gpa, .{ .fail_index = fail_index });
        if (decodeBlind(fa.allocator(), enc.bytes())) |obj_val| {
            var obj = obj_val;
            obj.deinit(fa.allocator());
            break;
        } else |err| {
            try testing.expectEqual(error.OutOfMemory, err);
        }
    }
}
