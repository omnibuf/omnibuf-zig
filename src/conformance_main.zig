//! Native Zig OmniBuf conformance test adapter binary (`conformance-zig`).
//!
//! Communicates with `conformance-runner` over 4-byte little-endian length-prefixed
//! stdin/stdout OmniBuf frames, implementing Tier 3 (comptime annotated structs)
//! and Tier 4 (schema-less blind inspection).

const std = @import("std");
const mem = std.mem;
const Io = std.Io;
const Allocator = mem.Allocator;
const omnibuf = @import("omnibuf");

const MAX_FRAME_BYTES: usize = 16 * 1024 * 1024;
const WIRE_FORMAT_JSON: u32 = 2;

const TIER_PLUGIN: u32 = 1;
const TIER_PROTOBUF_TYPES: u32 = 2;
const TIER_ANNOTATED_STRUCT: u32 = 3;
const TIER_BLIND: u32 = 4;

// ============================================================================
// IPC Framing Messages
// ============================================================================

const ConformanceRequest = struct {
    pub const omnibuf_type_name = "ConformanceRequest";
    pub const omnibuf_fields = .{
        .test_name = .{ .id = 1, .name = "test_name" },
        .message_type = .{ .id = 2, .name = "message_type" },
        .tier = .{ .id = 3, .name = "tier" },
        .requested_output_format = .{ .id = 4, .name = "requested_output_format" },
        .omnibuf_payload = .{ .id = 5, .name = "omnibuf_payload", .wire = omnibuf.WireOverride.bytes },
        .json_payload = .{ .id = 6, .name = "json_payload" },
        .self_describing = .{ .id = 7, .name = "self_describing" },
        .test_opaque_splice = .{ .id = 8, .name = "test_opaque_splice" },
        .test_opaque_splice_shrink = .{ .id = 9, .name = "test_opaque_splice_shrink" },
    };

    test_name: []const u8 = "",
    message_type: []const u8 = "",
    tier: u32 = 0,
    requested_output_format: u32 = 0,
    omnibuf_payload: []const u8 = "",
    json_payload: []const u8 = "",
    self_describing: bool = false,
    test_opaque_splice: bool = false,
    test_opaque_splice_shrink: bool = false,
};

const ConformanceResponse = struct {
    pub const omnibuf_type_name = "ConformanceResponse";
    pub const omnibuf_fields = .{
        .parse_error = .{ .id = 1, .name = "parse_error", .omitempty = true },
        .serialize_error = .{ .id = 2, .name = "serialize_error", .omitempty = true },
        .runtime_error = .{ .id = 3, .name = "runtime_error", .omitempty = true },
        .skipped = .{ .id = 4, .name = "skipped", .omitempty = true },
        .omnibuf_payload = .{ .id = 5, .name = "omnibuf_payload", .wire = omnibuf.WireOverride.bytes, .omitempty = true },
        .json_payload = .{ .id = 6, .name = "json_payload", .omitempty = true },
    };

    parse_error: []const u8 = "",
    serialize_error: []const u8 = "",
    runtime_error: []const u8 = "",
    skipped: []const u8 = "",
    omnibuf_payload: []const u8 = "",
    json_payload: []const u8 = "",
};

// ============================================================================
// Tier 3 Canonical Annotated Structs
// ============================================================================

const Location = struct {
    pub const omnibuf_type_name = "Location";
    pub const omnibuf_fields = .{
        .region = .{ .id = 1, .name = "region" },
        .datacenter = .{ .id = 2, .name = "datacenter" },
        .city = .{ .id = 3, .name = "city" },
        .rack = .{ .id = 4, .name = "rack" },
        .latitude = .{ .id = 5, .name = "latitude" },
        .longitude = .{ .id = 6, .name = "longitude" },
    };

    region: []const u8 = "",
    datacenter: []const u8 = "",
    city: []const u8 = "",
    rack: u32 = 0,
    latitude: f32 = 0.0,
    longitude: f32 = 0.0,
};

const Neighbor = struct {
    pub const omnibuf_type_name = "Neighbor";
    pub const omnibuf_fields = .{
        .peer_asn = .{ .id = 1, .name = "peer_asn" },
        .router = .{ .id = 2, .name = "router" },
        .latency_us = .{ .id = 3, .name = "latency_us" },
        .established = .{ .id = 4, .name = "established" },
    };

    peer_asn: u32 = 0,
    router: []const u8 = "",
    latency_us: u32 = 0,
    established: bool = false,
};

const PeerUpdate = struct {
    pub const omnibuf_type_name = "PeerUpdate";
    pub const omnibuf_fields = .{
        .asn = .{ .id = 1, .name = "asn" },
        .router_id = .{ .id = 2, .name = "router_id" },
        .active = .{ .id = 3, .name = "active" },
        .uptime_sec = .{ .id = 4, .name = "uptime_sec" },
        .rssi_dbm = .{ .id = 5, .name = "rssi_dbm", .wire = omnibuf.WireOverride.sint },
        .cpu_load = .{ .id = 6, .name = "cpu_load" },
        .tags = .{ .id = 7, .name = "tags" },
        .prefixes = .{ .id = 8, .name = "prefixes" },
        .location = .{ .id = 9, .name = "location" },
        .neighbors = .{ .id = 10, .name = "neighbors" },
        .sequence = .{ .id = 11, .name = "sequence" },
    };

    asn: u32 = 0,
    router_id: []const u8 = "",
    active: bool = false,
    uptime_sec: u64 = 0,
    rssi_dbm: i32 = 0,
    cpu_load: f64 = 0.0,
    tags: []const []const u8 = &.{},
    prefixes: []const u32 = &.{},
    location: Location = .{},
    neighbors: []const Neighbor = &.{},
    sequence: u64 = 0,
};

const AllTypesSubMsg = struct {
    pub const omnibuf_type_name = "AllTypesSubMsg";
    pub const omnibuf_fields = .{
        .id = .{ .id = 1, .name = "id" },
        .label = .{ .id = 2, .name = "label" },
        .flag = .{ .id = 3, .name = "flag" },
        .score = .{ .id = 4, .name = "score", .wire = omnibuf.WireOverride.sint },
    };

    id: u32 = 0,
    label: []const u8 = "",
    flag: bool = false,
    score: i64 = 0,
};

const TestAllTypes = struct {
    pub const omnibuf_type_name = "TestAllTypes";
    pub const omnibuf_fields = .{
        .f1_uint32 = .{ .id = 1, .name = "f1_uint32" },
        .f2_uint64 = .{ .id = 2, .name = "f2_uint64" },
        .f3_sint32 = .{ .id = 3, .name = "f3_sint32", .wire = omnibuf.WireOverride.sint },
        .f4_sint64 = .{ .id = 4, .name = "f4_sint64", .wire = omnibuf.WireOverride.sint },
        .f5_bool = .{ .id = 5, .name = "f5_bool" },
        .f6_string = .{ .id = 6, .name = "f6_string" },
        .f7_bytes = .{ .id = 7, .name = "f7_bytes", .wire = omnibuf.WireOverride.bytes },
        .f8_sub_msg = .{ .id = 8, .name = "f8_sub_msg" },
        .f9_string_arr = .{ .id = 9, .name = "f9_string_arr" },
        .f10_uint32_arr = .{ .id = 10, .name = "f10_uint32_arr" },
        .f11_sub_msg_arr = .{ .id = 11, .name = "f11_sub_msg_arr" },
        .f12_map_str_uint = .{ .id = 12, .name = "f12_map_str_uint" },
        .f13_float32 = .{ .id = 13, .name = "f13_float32" },
        .f14_float64 = .{ .id = 14, .name = "f14_float64" },
        .f15_fixed32 = .{ .id = 15, .name = "f15_fixed32", .wire = omnibuf.WireOverride.fixed32 },
        .f16_fixed64 = .{ .id = 16, .name = "f16_fixed64", .wire = omnibuf.WireOverride.fixed64 },
        .f20_overflow_str = .{ .id = 20, .name = "f20_overflow_str" },
    };

    f1_uint32: u32 = 0,
    f2_uint64: u64 = 0,
    f3_sint32: i32 = 0,
    f4_sint64: i64 = 0,
    f5_bool: bool = false,
    f6_string: []const u8 = "",
    f7_bytes: []const u8 = "",
    f8_sub_msg: ?AllTypesSubMsg = null,
    f9_string_arr: []const []const u8 = &.{},
    f10_uint32_arr: []const u32 = &.{},
    f11_sub_msg_arr: []const AllTypesSubMsg = &.{},
    f12_map_str_uint: std.StringHashMapUnmanaged(u64) = .empty,
    f13_float32: f32 = 0.0,
    f14_float64: f64 = 0.0,
    f15_fixed32: u32 = 0,
    f16_fixed64: u64 = 0,
    f20_overflow_str: []const u8 = "",
};

const TreeNode = struct {
    pub const omnibuf_type_name = "TreeNode";
    pub const omnibuf_fields = .{
        .id = .{ .id = 1, .name = "id" },
        .name = .{ .id = 2, .name = "name" },
        .weight = .{ .id = 3, .name = "weight", .wire = omnibuf.WireOverride.sint },
        .primary = .{ .id = 4, .name = "primary" },
        .children = .{ .id = 5, .name = "children" },
        .branches = .{ .id = 6, .name = "branches" },
        .labels = .{ .id = 7, .name = "labels" },
    };

    id: u32 = 0,
    name: []const u8 = "",
    weight: i64 = 0,
    primary: ?*TreeNode = null,
    children: []const TreeNode = &.{},
    branches: []const *TreeNode = &.{},
    labels: std.StringHashMapUnmanaged(u64) = .empty,
};

const NestedNIC = struct {
    pub const omnibuf_type_name = "NestedNIC";
    pub const omnibuf_fields = .{
        .if_index = .{ .id = 1, .name = "if_index" },
        .mac = .{ .id = 2, .name = "mac" },
        .ips = .{ .id = 3, .name = "ips" },
    };

    if_index: u32 = 0,
    mac: []const u8 = "",
    ips: []const u32 = &.{},
};

const NestedServer = struct {
    pub const omnibuf_type_name = "NestedServer";
    pub const omnibuf_fields = .{
        .server_id = .{ .id = 1, .name = "server_id" },
        .hostname = .{ .id = 2, .name = "hostname" },
        .nics = .{ .id = 3, .name = "nics" },
    };

    server_id: u32 = 0,
    hostname: []const u8 = "",
    nics: []const NestedNIC = &.{},
};

const NestedRack = struct {
    pub const omnibuf_type_name = "NestedRack";
    pub const omnibuf_fields = .{
        .rack_id = .{ .id = 1, .name = "rack_id" },
        .zone = .{ .id = 2, .name = "zone" },
        .servers = .{ .id = 3, .name = "servers" },
    };

    rack_id: u32 = 0,
    zone: []const u8 = "",
    servers: []const NestedServer = &.{},
};

const NestedCluster = struct {
    pub const omnibuf_type_name = "NestedCluster";
    pub const omnibuf_fields = .{
        .cluster_name = .{ .id = 1, .name = "cluster_name" },
        .racks = .{ .id = 2, .name = "racks" },
        .epoch = .{ .id = 3, .name = "epoch" },
    };

    cluster_name: []const u8 = "",
    racks: []const NestedRack = &.{},
    epoch: u64 = 0,
};

// ============================================================================
// IPC Loop
// ============================================================================

pub fn main(init: std.process.Init) !void {
    const gpa = init.gpa;
    const io = init.io;

    var in_buf: [64 * 1024]u8 = undefined;
    var stdin_reader: Io.File.Reader = .initStreaming(.stdin(), io, &in_buf);
    const reader = &stdin_reader.interface;

    var out_buf: [64 * 1024]u8 = undefined;
    var stdout_writer: Io.File.Writer = .initStreaming(.stdout(), io, &out_buf);
    const writer = &stdout_writer.interface;

    var req_arena = std.heap.ArenaAllocator.init(gpa);
    defer req_arena.deinit();

    while (true) {
        _ = req_arena.reset(.retain_capacity);
        const alloc = req_arena.allocator();

        var len_bytes: [4]u8 = undefined;
        const n_read = try reader.readSliceShort(&len_bytes);
        if (n_read == 0) break;
        if (n_read < 4) {
            try reader.readSliceAll(len_bytes[n_read..]);
        }

        const size = mem.readInt(u32, &len_bytes, .little);
        if (size > MAX_FRAME_BYTES) return error.FrameTooLarge;

        const payload = try alloc.alloc(u8, size);
        if (size > 0) {
            try reader.readSliceAll(payload);
        }

        const req = try omnibuf.unmarshal(alloc, ConformanceRequest, payload);
        const resp = handleRequest(alloc, &req);

        const resp_bytes = try omnibuf.marshal(alloc, resp);
        var out_len: [4]u8 = undefined;
        mem.writeInt(u32, &out_len, @intCast(resp_bytes.len), .little);
        try writer.writeAll(&out_len);
        if (resp_bytes.len > 0) {
            try writer.writeAll(resp_bytes);
        }
        try writer.flush();
    }
}

fn handleRequest(alloc: Allocator, req: *const ConformanceRequest) ConformanceResponse {
    return switch (req.tier) {
        TIER_BLIND => handleBlindTier(alloc, req),
        TIER_ANNOTATED_STRUCT => handleStructTier(alloc, req),
        TIER_PLUGIN => .{ .skipped = "plugin tier not applicable to pure-Zig comptime package" },
        TIER_PROTOBUF_TYPES => .{ .skipped = "protobuf types tier not applicable to pure-Zig comptime package" },
        else => .{ .runtime_error = "unsupported tier" },
    };
}

fn handleBlindTier(alloc: Allocator, req: *const ConformanceRequest) ConformanceResponse {
    if (req.requested_output_format == WIRE_FORMAT_JSON) {
        const js = omnibuf.decodeBlindJson(alloc, req.omnibuf_payload) catch |err| {
            if (err == error.NonFiniteFloat) {
                return .{ .json_payload = "{}" };
            }
            return .{ .parse_error = @errorName(err) };
        };
        return .{ .json_payload = js };
    }
    var obj = omnibuf.decodeBlind(alloc, req.omnibuf_payload) catch |err| {
        return .{ .parse_error = @errorName(err) };
    };
    obj.deinit(alloc);
    return .{};
}

fn handleStructTier(alloc: Allocator, req: *const ConformanceRequest) ConformanceResponse {
    const opts = omnibuf.EncodeOptions{
        .deterministic = true,
        .self_describing = req.self_describing,
    };

    if (mem.eql(u8, req.message_type, "omnibuf.bench.PeerUpdate")) {
        var msg = PeerUpdate{
            .asn = 999_999,
            .router_id = "stale-router",
            .active = true,
            .uptime_sec = 123,
            .rssi_dbm = -70,
            .cpu_load = 12.5,
            .tags = &.{"stale-tag"},
            .prefixes = &.{999},
            .location = .{
                .region = "stale-region",
                .datacenter = "stale-dc",
                .city = "stale-city",
                .rack = 999,
                .latitude = 1.0,
                .longitude = 2.0,
            },
            .neighbors = &.{.{
                .peer_asn = 999,
                .router = "stale-neighbor",
                .latency_us = 5,
                .established = true,
            }},
            .sequence = 999_999,
        };
        return roundTripStruct(alloc, PeerUpdate, &msg, req.omnibuf_payload, opts);
    }

    if (mem.eql(u8, req.message_type, "omnibuf.conformance.TreeNode")) {
        var msg = TreeNode{
            .id = 999,
            .name = "stale-root",
            .weight = -999,
        };
        return roundTripStruct(alloc, TreeNode, &msg, req.omnibuf_payload, opts);
    }

    if (mem.eql(u8, req.message_type, "omnibuf.conformance.NestedCluster")) {
        var msg = NestedCluster{
            .cluster_name = "stale-cluster",
            .epoch = 999,
        };
        return roundTripStruct(alloc, NestedCluster, &msg, req.omnibuf_payload, opts);
    }

    var msg = TestAllTypes{
        .f1_uint32 = 999_999,
        .f5_bool = true,
        .f6_string = "stale-str",
        .f7_bytes = &.{0xFF},
        .f8_sub_msg = .{
            .id = 999,
            .label = "stale-sub",
            .flag = true,
            .score = -999,
        },
        .f9_string_arr = &.{"stale"},
        .f10_uint32_arr = &.{999},
        .f20_overflow_str = "stale-overflow",
    };
    return roundTripStruct(alloc, TestAllTypes, &msg, req.omnibuf_payload, opts);
}

fn roundTripStruct(
    alloc: Allocator,
    comptime T: type,
    msg: *T,
    payload: []const u8,
    opts: omnibuf.EncodeOptions,
) ConformanceResponse {
    omnibuf.unmarshalInto(alloc, msg, payload) catch |err| {
        return .{ .parse_error = @errorName(err) };
    };
    const out = omnibuf.marshalWithOptions(alloc, msg.*, opts) catch |err| {
        return .{ .serialize_error = @errorName(err) };
    };
    return .{ .omnibuf_payload = out };
}
