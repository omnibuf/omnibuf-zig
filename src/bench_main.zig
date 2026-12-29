//! PeerUpdate benchmark suite comparing:
//!   - OmniBuf (Zig Comptime) with Opaque zero-decode views for lookup & mutation
//!   - Protobuf (LEB128 Wire) in pure Zig
//!   - JSON (std.json) in pure Zig
//!
//! Writes structured results to `testdata/benchmarks.json`.

const std = @import("std");
const builtin = @import("builtin");
const mem = std.mem;
const Io = std.Io;
const Allocator = mem.Allocator;
const omnibuf = @import("omnibuf");

// ============================================================================
// PeerUpdate Schema (Canonical OmniBuf Benchmark Workload)
// ============================================================================

const Location = struct {
    pub const omnibuf_type_name = "omnibuf.bench.Location";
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
    pub const omnibuf_type_name = "omnibuf.bench.Neighbor";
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
    pub const omnibuf_type_name = "omnibuf.bench.PeerUpdate";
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

const SAMPLE_TAGS = [_][]const u8{ "tier1", "ebgp", "eu-central", "ixp-de-cix" };
const SAMPLE_PREFIXES = [_]u32{ 167772160, 172032000, 3232235520, 2886729728, 134744072, 134743040 };
const SAMPLE_NEIGHBORS = [_]Neighbor{
    .{ .peer_asn = 3356, .router = "ae0.fra1.level3.net", .latency_us = 850, .established = true },
    .{ .peer_asn = 1299, .router = "ffm-b5-link.telia.net", .latency_us = 920, .established = true },
    .{ .peer_asn = 174, .router = "be2040.ccr41.fra03.atlas.cogentco.com", .latency_us = 1120, .established = true },
    .{ .peer_asn = 2914, .router = "ae-12.r24.frnkge08.de.bb.gin.ntt.net", .latency_us = 980, .established = false },
};

fn createSamplePeerUpdate() PeerUpdate {
    return .{
        .asn = 64512,
        .router_id = "edge-rtr-fra01.core.backbone.net",
        .active = true,
        .uptime_sec = 1849203,
        .rssi_dbm = -62,
        .cpu_load = 0.42875,
        .tags = &SAMPLE_TAGS,
        .prefixes = &SAMPLE_PREFIXES,
        .location = .{
            .region = "eu-central-1",
            .datacenter = "FRA-Equinix-FR5",
            .city = "Frankfurt",
            .rack = 42,
            .latitude = 50.1109,
            .longitude = 8.6821,
        },
        .neighbors = &SAMPLE_NEIGHBORS,
        .sequence = 9876543210,
    };
}

// ============================================================================
// Checksum & Anti-DCE Sinks
// ============================================================================

inline fn mixU64(h: u64, v: u64) u64 {
    return h ^ (v +% 0x9e3779b97f4a7c15 +% (h << 6) +% (h >> 2));
}

inline fn mixStr(h: u64, s: []const u8) u64 {
    const acc = mixU64(h, s.len);
    var fnv: u64 = 14695981039346656037;
    for (s) |c| {
        fnv ^= c;
        fnv *%= 1099511628211;
    }
    return mixU64(acc, fnv);
}

fn computePeerChecksum(p: *const PeerUpdate) u64 {
    var h: u64 = 0xcbf29ce484222325;
    h = mixU64(h, p.asn);
    h = mixStr(h, p.router_id);
    h = mixU64(h, if (p.active) 1 else 0);
    h = mixU64(h, p.uptime_sec);
    h = mixU64(h, @bitCast(@as(i64, p.rssi_dbm)));
    h = mixU64(h, @as(u64, @bitCast(p.cpu_load)));

    h = mixU64(h, p.tags.len);
    for (p.tags) |t| h = mixStr(h, t);

    h = mixU64(h, p.prefixes.len);
    for (p.prefixes) |pref| h = mixU64(h, pref);

    h = mixStr(h, p.location.region);
    h = mixStr(h, p.location.datacenter);
    h = mixStr(h, p.location.city);
    h = mixU64(h, p.location.rack);
    h = mixU64(h, @as(u32, @bitCast(p.location.latitude)));
    h = mixU64(h, @as(u32, @bitCast(p.location.longitude)));

    h = mixU64(h, p.neighbors.len);
    for (p.neighbors) |nb| {
        h = mixU64(h, nb.peer_asn);
        h = mixStr(h, nb.router);
        h = mixU64(h, nb.latency_us);
        h = mixU64(h, if (nb.established) 1 else 0);
    }
    h = mixU64(h, p.sequence);
    return h;
}

inline fn digestPeerLight(p: *const PeerUpdate) u64 {
    return @as(u64, p.asn) ^
        p.router_id.len ^
        @as(u64, if (p.active) 1 else 0) ^
        p.uptime_sec ^
        @as(u64, @bitCast(@as(i64, p.rssi_dbm))) ^
        @as(u64, @bitCast(p.cpu_load)) ^
        p.tags.len ^
        p.prefixes.len ^
        p.neighbors.len ^
        p.sequence ^
        p.location.region.len ^
        p.location.datacenter.len ^
        p.location.city.len ^
        p.location.rack;
}

// ============================================================================
// Protobuf LEB128 Wire Codec (Canonical proto3 for PeerUpdate, 341B)
// ============================================================================

const pb_leb128 = struct {
    inline fn leb128Size(v_in: u64) usize {
        var v = v_in;
        var n: usize = 1;
        while (v >= 0x80) : (n += 1) {
            v >>= 7;
        }
        return n;
    }

    inline fn appendLeb128(allocator: Allocator, dst: *std.ArrayList(u8), v_in: u64) Allocator.Error!void {
        try dst.ensureUnusedCapacity(allocator, 10);
        var v = v_in;
        while (v >= 0x80) {
            dst.appendAssumeCapacity(@intCast((v & 0x7F) | 0x80));
            v >>= 7;
        }
        dst.appendAssumeCapacity(@intCast(v));
    }

    inline fn readLeb128(data: []const u8, pos: *usize) !u64 {
        var result: u64 = 0;
        var shift: u6 = 0;
        var i: usize = 0;
        while (i < 10) : (i += 1) {
            if (pos.* >= data.len) return error.UnexpectedEof;
            const b = data[pos.*];
            pos.* += 1;
            if (i == 9 and b > 1) return error.InvalidVarint;
            result |= @as(u64, b & 0x7F) << shift;
            if ((b & 0x80) == 0) return result;
            shift += 7;
        }
        return error.InvalidVarint;
    }

    fn appendStrField(allocator: Allocator, dst: *std.ArrayList(u8), fnum: u32, s: []const u8) !void {
        if (!omnibuf.wire.isValidUtf8(s)) return error.InvalidUtf8;
        if (s.len == 0) return;
        try appendLeb128(allocator, dst, (@as(u64, fnum) << 3) | 2);
        try appendLeb128(allocator, dst, s.len);
        try dst.appendSlice(allocator, s);
    }

    fn locationBodySize(loc: *const Location) usize {
        var sz: usize = 0;
        if (loc.region.len > 0) sz += 1 + leb128Size(loc.region.len) + loc.region.len;
        if (loc.datacenter.len > 0) sz += 1 + leb128Size(loc.datacenter.len) + loc.datacenter.len;
        if (loc.city.len > 0) sz += 1 + leb128Size(loc.city.len) + loc.city.len;
        if (loc.rack != 0) sz += 1 + leb128Size(loc.rack);
        if (@as(u32, @bitCast(loc.latitude)) != 0) sz += 5;
        if (@as(u32, @bitCast(loc.longitude)) != 0) sz += 5;
        return sz;
    }

    fn neighborBodySize(nb: *const Neighbor) usize {
        var sz: usize = 0;
        if (nb.peer_asn != 0) sz += 1 + leb128Size(nb.peer_asn);
        if (nb.router.len > 0) sz += 1 + leb128Size(nb.router.len) + nb.router.len;
        if (nb.latency_us != 0) sz += 1 + leb128Size(nb.latency_us);
        if (nb.established) sz += 2;
        return sz;
    }

    fn encodePeerUpdateInto(allocator: Allocator, out: *std.ArrayList(u8), msg: *const PeerUpdate) ![]const u8 {
        out.clearRetainingCapacity();
        try out.ensureTotalCapacity(allocator, 512);

        if (msg.asn != 0) {
            try appendLeb128(allocator, out, (1 << 3) | 0);
            try appendLeb128(allocator, out, msg.asn);
        }
        try appendStrField(allocator, out, 2, msg.router_id);
        if (msg.active) {
            try out.appendSlice(allocator, &.{ (3 << 3) | 0, 1 });
        }
        if (msg.uptime_sec != 0) {
            try appendLeb128(allocator, out, (4 << 3) | 0);
            try appendLeb128(allocator, out, msg.uptime_sec);
        }
        if (msg.rssi_dbm != 0) {
            try appendLeb128(allocator, out, (5 << 3) | 0);
            try appendLeb128(allocator, out, omnibuf.wire.encodeZigzag32(msg.rssi_dbm));
        }
        const cpu_bits: u64 = @bitCast(msg.cpu_load);
        if (cpu_bits != 0) {
            try out.append(allocator, (6 << 3) | 1);
            var tmp: [8]u8 = undefined;
            mem.writeInt(u64, &tmp, cpu_bits, .little);
            try out.appendSlice(allocator, &tmp);
        }
        for (msg.tags) |tag| {
            if (!omnibuf.wire.isValidUtf8(tag)) return error.InvalidUtf8;
            try appendLeb128(allocator, out, (7 << 3) | 2);
            try appendLeb128(allocator, out, tag.len);
            try out.appendSlice(allocator, tag);
        }
        if (msg.prefixes.len > 0) {
            var packed_len: usize = 0;
            for (msg.prefixes) |p| packed_len += leb128Size(p);
            try appendLeb128(allocator, out, (8 << 3) | 2);
            try appendLeb128(allocator, out, packed_len);
            for (msg.prefixes) |p| try appendLeb128(allocator, out, p);
        }
        const loc_sz = locationBodySize(&msg.location);
        try appendLeb128(allocator, out, (9 << 3) | 2);
        try appendLeb128(allocator, out, loc_sz);
        try appendStrField(allocator, out, 1, msg.location.region);
        try appendStrField(allocator, out, 2, msg.location.datacenter);
        try appendStrField(allocator, out, 3, msg.location.city);
        if (msg.location.rack != 0) {
            try appendLeb128(allocator, out, (4 << 3) | 0);
            try appendLeb128(allocator, out, msg.location.rack);
        }
        const lat_bits: u32 = @bitCast(msg.location.latitude);
        if (lat_bits != 0) {
            try out.append(allocator, (5 << 3) | 5);
            var tmp: [4]u8 = undefined;
            mem.writeInt(u32, &tmp, lat_bits, .little);
            try out.appendSlice(allocator, &tmp);
        }
        const lon_bits: u32 = @bitCast(msg.location.longitude);
        if (lon_bits != 0) {
            try out.append(allocator, (6 << 3) | 5);
            var tmp: [4]u8 = undefined;
            mem.writeInt(u32, &tmp, lon_bits, .little);
            try out.appendSlice(allocator, &tmp);
        }
        for (msg.neighbors) |*nb| {
            const nb_sz = neighborBodySize(nb);
            try appendLeb128(allocator, out, (10 << 3) | 2);
            try appendLeb128(allocator, out, nb_sz);
            if (nb.peer_asn != 0) {
                try appendLeb128(allocator, out, (1 << 3) | 0);
                try appendLeb128(allocator, out, nb.peer_asn);
            }
            try appendStrField(allocator, out, 2, nb.router);
            if (nb.latency_us != 0) {
                try appendLeb128(allocator, out, (3 << 3) | 0);
                try appendLeb128(allocator, out, nb.latency_us);
            }
            if (nb.established) {
                try out.appendSlice(allocator, &.{ (4 << 3) | 0, 1 });
            }
        }
        if (msg.sequence != 0) {
            try appendLeb128(allocator, out, (11 << 3) | 0);
            try appendLeb128(allocator, out, msg.sequence);
        }
        return out.items;
    }

    fn encodePeerUpdate(allocator: Allocator, msg: *const PeerUpdate) ![]u8 {
        var out: std.ArrayList(u8) = .empty;
        errdefer out.deinit(allocator);
        _ = try encodePeerUpdateInto(allocator, &out, msg);
        return out.toOwnedSlice(allocator);
    }

    fn readLenSlicePb(data: []const u8, pos: *usize) ![]const u8 {
        const len64 = try readLeb128(data, pos);
        if (len64 > data.len - pos.*) return error.UnexpectedEof;
        const len: usize = @intCast(len64);
        const s = data[pos.* .. pos.* + len];
        pos.* += len;
        return s;
    }

    fn decodeLocationBorrowed(data: []const u8, out: *Location) !void {
        var pos: usize = 0;
        while (pos < data.len) {
            const tag = try readLeb128(data, &pos);
            const fnum = tag >> 3;
            const wt = tag & 7;
            switch (fnum) {
                1 => {
                    if (wt != 2) return error.InvalidWireType;
                    const s = try readLenSlicePb(data, &pos);
                    if (!omnibuf.wire.isValidUtf8(s)) return error.InvalidUtf8;
                    out.region = s;
                },
                2 => {
                    if (wt != 2) return error.InvalidWireType;
                    const s = try readLenSlicePb(data, &pos);
                    if (!omnibuf.wire.isValidUtf8(s)) return error.InvalidUtf8;
                    out.datacenter = s;
                },
                3 => {
                    if (wt != 2) return error.InvalidWireType;
                    const s = try readLenSlicePb(data, &pos);
                    if (!omnibuf.wire.isValidUtf8(s)) return error.InvalidUtf8;
                    out.city = s;
                },
                4 => {
                    if (wt != 0) return error.InvalidWireType;
                    out.rack = @truncate(try readLeb128(data, &pos));
                },
                5 => {
                    if (wt != 5 or data.len - pos < 4) return error.UnexpectedEof;
                    out.latitude = @bitCast(mem.readInt(u32, data[pos..][0..4], .little));
                    pos += 4;
                },
                6 => {
                    if (wt != 5 or data.len - pos < 4) return error.UnexpectedEof;
                    out.longitude = @bitCast(mem.readInt(u32, data[pos..][0..4], .little));
                    pos += 4;
                },
                else => return error.InvalidTag,
            }
        }
    }

    fn decodeNeighborBorrowed(data: []const u8) !Neighbor {
        var nb: Neighbor = .{};
        var pos: usize = 0;
        while (pos < data.len) {
            const tag = try readLeb128(data, &pos);
            const fnum = tag >> 3;
            const wt = tag & 7;
            switch (fnum) {
                1 => {
                    if (wt != 0) return error.InvalidWireType;
                    nb.peer_asn = @truncate(try readLeb128(data, &pos));
                },
                2 => {
                    if (wt != 2) return error.InvalidWireType;
                    const s = try readLenSlicePb(data, &pos);
                    if (!omnibuf.wire.isValidUtf8(s)) return error.InvalidUtf8;
                    nb.router = s;
                },
                3 => {
                    if (wt != 0) return error.InvalidWireType;
                    nb.latency_us = @truncate(try readLeb128(data, &pos));
                },
                4 => {
                    if (wt != 0) return error.InvalidWireType;
                    nb.established = (try readLeb128(data, &pos)) != 0;
                },
                else => return error.InvalidTag,
            }
        }
        return nb;
    }

    fn decodePeerUpdate(allocator: Allocator, data: []const u8) !PeerUpdate {
        var msg: PeerUpdate = .{};
        errdefer omnibuf.deinitBorrowed(allocator, &msg);

        var tags_list: std.ArrayList([]const u8) = .empty;
        errdefer tags_list.deinit(allocator);
        var prefixes_list: std.ArrayList(u32) = .empty;
        errdefer prefixes_list.deinit(allocator);
        var neighbors_list: std.ArrayList(Neighbor) = .empty;
        errdefer neighbors_list.deinit(allocator);

        var pos: usize = 0;
        while (pos < data.len) {
            const tag = try readLeb128(data, &pos);
            const fnum = tag >> 3;
            const wt = tag & 7;
            switch (fnum) {
                1 => {
                    if (wt != 0) return error.InvalidWireType;
                    msg.asn = @truncate(try readLeb128(data, &pos));
                },
                2 => {
                    if (wt != 2) return error.InvalidWireType;
                    const s = try readLenSlicePb(data, &pos);
                    if (!omnibuf.wire.isValidUtf8(s)) return error.InvalidUtf8;
                    msg.router_id = s;
                },
                3 => {
                    if (wt != 0) return error.InvalidWireType;
                    msg.active = (try readLeb128(data, &pos)) != 0;
                },
                4 => {
                    if (wt != 0) return error.InvalidWireType;
                    msg.uptime_sec = try readLeb128(data, &pos);
                },
                5 => {
                    if (wt != 0) return error.InvalidWireType;
                    msg.rssi_dbm = omnibuf.wire.decodeZigzag32(@truncate(try readLeb128(data, &pos)));
                },
                6 => {
                    if (wt != 1 or data.len - pos < 8) return error.UnexpectedEof;
                    msg.cpu_load = @bitCast(mem.readInt(u64, data[pos..][0..8], .little));
                    pos += 8;
                },
                7 => {
                    if (wt != 2) return error.InvalidWireType;
                    const s = try readLenSlicePb(data, &pos);
                    if (!omnibuf.wire.isValidUtf8(s)) return error.InvalidUtf8;
                    try tags_list.append(allocator, s);
                },
                8 => {
                    if (wt == 2) {
                        const pbody = try readLenSlicePb(data, &pos);
                        var pp: usize = 0;
                        while (pp < pbody.len) {
                            try prefixes_list.append(allocator, @truncate(try readLeb128(pbody, &pp)));
                        }
                    } else if (wt == 0) {
                        try prefixes_list.append(allocator, @truncate(try readLeb128(data, &pos)));
                    } else {
                        return error.InvalidWireType;
                    }
                },
                9 => {
                    if (wt != 2) return error.InvalidWireType;
                    const lbody = try readLenSlicePb(data, &pos);
                    try decodeLocationBorrowed(lbody, &msg.location);
                },
                10 => {
                    if (wt != 2) return error.InvalidWireType;
                    const nbody = try readLenSlicePb(data, &pos);
                    try neighbors_list.append(allocator, try decodeNeighborBorrowed(nbody));
                },
                11 => {
                    if (wt != 0) return error.InvalidWireType;
                    msg.sequence = try readLeb128(data, &pos);
                },
                else => return error.InvalidTag,
            }
        }

        msg.tags = try tags_list.toOwnedSlice(allocator);
        msg.prefixes = try prefixes_list.toOwnedSlice(allocator);
        msg.neighbors = try neighbors_list.toOwnedSlice(allocator);
        return msg;
    }
};

// ============================================================================
// JSON (std.json) Codec
// ============================================================================

fn encodePeerJson(allocator: Allocator, msg: *const PeerUpdate) ![]u8 {
    var out: Io.Writer.Allocating = .init(allocator);
    errdefer out.deinit();
    var jw: std.json.Stringify = .{ .writer = &out.writer };
    try jw.write(msg.*);
    return out.toOwnedSlice();
}

fn encodePeerJsonInto(out: *Io.Writer.Allocating, msg: *const PeerUpdate) ![]const u8 {
    out.clearRetainingCapacity();
    var jw: std.json.Stringify = .{ .writer = &out.writer };
    try jw.write(msg.*);
    return out.written();
}

// ============================================================================
// Benchmark Harness
// ============================================================================

const BenchRow = struct {
    name: []const u8,
    ns_per_op: u64,
    ops_per_sec: u64,
    wire_bytes: ?usize = null,
    highlight: bool = false,
    baseline: bool = false,
};

const BenchCategory = struct {
    id: []const u8,
    title: []const u8,
    results: []BenchRow,
};

fn runBench(
    io: Io,
    smoke: bool,
    name: []const u8,
    comptime func: anytype,
    ctx: anytype,
    highlight: bool,
    baseline: bool,
    wire_bytes: ?usize,
) !BenchRow {
    const warmup_ns: i96 = if (smoke) 2 * std.time.ns_per_ms else 50 * std.time.ns_per_ms;
    const target_ns: i96 = if (smoke) 5 * std.time.ns_per_ms else 250 * std.time.ns_per_ms;
    const warmup_batch: usize = if (smoke) 16 else 256;

    const w_start = Io.Clock.awake.now(io);
    while (true) {
        for (0..warmup_batch) |_| {
            const sink = try func(ctx);
            std.mem.doNotOptimizeAway(sink);
        }
        if (w_start.durationTo(Io.Clock.awake.now(io)).nanoseconds >= warmup_ns) break;
    }

    var iters: usize = if (smoke) 32 else 512;
    var elapsed_ns: i96 = 0;
    while (true) {
        const t0 = Io.Clock.awake.now(io);
        for (0..iters) |_| {
            const sink = try func(ctx);
            std.mem.doNotOptimizeAway(sink);
        }
        const t1 = Io.Clock.awake.now(io);
        elapsed_ns = t0.durationTo(t1).nanoseconds;
        if (elapsed_ns >= target_ns) break;
        iters *= 2;
    }

    const raw_ns: f64 = @as(f64, @floatFromInt(elapsed_ns)) / @as(f64, @floatFromInt(iters));
    const ns_per_op: u64 = @max(@as(u64, 1), @as(u64, @intFromFloat(@round(raw_ns))));
    const ops_per_sec: u64 = @as(u64, @intFromFloat(@round(1_000_000_000.0 / @max(0.1, raw_ns))));

    return .{
        .name = name,
        .ns_per_op = ns_per_op,
        .ops_per_sec = ops_per_sec,
        .wire_bytes = wire_bytes,
        .highlight = highlight,
        .baseline = baseline,
    };
}

fn detectPlatform() []const u8 {
    return switch (builtin.os.tag) {
        .macos => "darwin",
        .linux => "linux",
        .windows => "windows",
        else => @tagName(builtin.os.tag),
    };
}

fn detectArch() []const u8 {
    return switch (builtin.cpu.arch) {
        .aarch64 => "arm64",
        .x86_64 => "amd64",
        else => @tagName(builtin.cpu.arch),
    };
}

fn detectCpuModel(allocator: Allocator, io: Io) []const u8 {
    if (builtin.os.tag == .macos) {
        const res = std.process.run(allocator, io, .{
            .argv = &.{ "sysctl", "-n", "machdep.cpu.brand_string" },
        }) catch return "Apple Silicon";
        defer allocator.free(res.stderr);
        const trimmed = mem.trim(u8, res.stdout, " \t\r\n");
        if (trimmed.len > 0) {
            return allocator.dupe(u8, trimmed) catch return "Apple Silicon";
        }
        allocator.free(res.stdout);
        return "Apple Silicon";
    }
    return builtin.cpu.model.name;
}

fn formatBenchmarksJson(
    allocator: Allocator,
    runtime: []const u8,
    platform: []const u8,
    arch: []const u8,
    cpu: []const u8,
    categories: []const BenchCategory,
) ![]u8 {
    var out: Io.Writer.Allocating = .init(allocator);
    errdefer out.deinit();
    const w = &out.writer;

    try w.print(
        \\{{
        \\  "language": "zig",
        \\  "runtime": "{s}",
        \\  "platform": "{s}",
        \\  "arch": "{s}",
        \\  "cpu": "{s}",
        \\  "workload": "PeerUpdate",
        \\  "categories": [
        \\
    , .{ runtime, platform, arch, cpu });

    for (categories, 0..) |cat, ci| {
        try w.print(
            \\    {{
            \\      "id": "{s}",
            \\      "title": "{s}",
            \\      "unit": "ns",
            \\      "results": [
            \\
        , .{ cat.id, cat.title });

        for (cat.results, 0..) |r, ri| {
            try w.print(
                \\        {{
                \\          "name": "{s}",
                \\          "nsPerOp": {d},
                \\          "opsPerSec": {d}
            , .{ r.name, r.ns_per_op, r.ops_per_sec });

            if (r.wire_bytes) |wb| {
                try w.print(",\n          \"wireBytes\": {d}", .{wb});
            }
            if (r.highlight) {
                try w.writeAll(",\n          \"highlight\": true");
            }
            if (r.baseline) {
                try w.writeAll(",\n          \"baseline\": true");
            }
            try w.print("\n        }}{s}\n", .{if (ri + 1 < cat.results.len) "," else ""});
        }

        try w.print("      ]\n    }}{s}\n", .{if (ci + 1 < categories.len) "," else ""});
    }

    try w.writeAll("  ]\n}\n");
    return out.toOwnedSlice();
}

fn sortAndPrintCategory(writer: *Io.Writer, cat: *BenchCategory) !void {
    const Cmp = struct {
        fn lessThan(_: void, a: BenchRow, b: BenchRow) bool {
            return a.ns_per_op < b.ns_per_op;
        }
    };
    mem.sort(BenchRow, cat.results, {}, Cmp.lessThan);

    try writer.print("\n{s}\n", .{cat.title});
    try writer.writeAll("----------------------------------------------------------------------------\n");
    for (cat.results) |r| {
        if (r.wire_bytes) |wb| {
            try writer.print("  {s:<26} {d:>8} ns/op   {d:>11} ops/s   ({d} B)\n", .{
                r.name, r.ns_per_op, r.ops_per_sec, wb,
            });
        } else {
            try writer.print("  {s:<26} {d:>8} ns/op   {d:>11} ops/s\n", .{
                r.name, r.ns_per_op, r.ops_per_sec,
            });
        }
    }
    try writer.flush();
}

// ============================================================================
// Main Benchmark Entrypoint
// ============================================================================

pub fn main(init: std.process.Init) !void {
    const gpa = init.gpa;
    const arena = init.arena.allocator();
    const io = init.io;

    const args = try init.minimal.args.toSlice(arena);
    var smoke = false;
    var out_path: []const u8 = "testdata/benchmarks.json";
    for (args[1..]) |arg| {
        if (mem.eql(u8, arg, "--smoke")) {
            smoke = true;
        } else {
            out_path = arg;
        }
    }

    var stdout_buf: [8192]u8 = undefined;
    var stdout_w: Io.File.Writer = .initStreaming(.stdout(), io, &stdout_buf);
    const out = &stdout_w.interface;

    // 1. Build sample fixtures
    const sample = createSamplePeerUpdate();
    const expected_sample_cs = computePeerChecksum(&sample);

    const omni_bytes = try omnibuf.marshal(gpa, sample);
    defer gpa.free(omni_bytes);
    const pb_bytes = try pb_leb128.encodePeerUpdate(gpa, &sample);
    defer gpa.free(pb_bytes);
    const json_bytes = try encodePeerJson(gpa, &sample);
    defer gpa.free(json_bytes);

    if (omni_bytes.len != 366) {
        std.debug.print("omnibuf-bench: expected 366B OmniBuf packet, got {d}\n", .{omni_bytes.len});
        return error.WireSizeMismatch;
    }
    if (pb_bytes.len != 341) {
        std.debug.print("omnibuf-bench: expected 341B Protobuf packet, got {d}\n", .{pb_bytes.len});
        return error.WireSizeMismatch;
    }

    // Verify full round-trip checksums before timing
    {
        var d1 = try omnibuf.unmarshalBorrowed(gpa, PeerUpdate, omni_bytes);
        defer omnibuf.deinitBorrowed(gpa, &d1);
        if (computePeerChecksum(&d1) != expected_sample_cs) return error.ChecksumMismatch;

        var verify_arena = std.heap.ArenaAllocator.init(gpa);
        defer verify_arena.deinit();
        const d1_leaky = try omnibuf.unmarshalBorrowedLeaky(verify_arena.allocator(), PeerUpdate, omni_bytes);
        if (computePeerChecksum(&d1_leaky) != expected_sample_cs) return error.ChecksumMismatch;

        var d2 = try pb_leb128.decodePeerUpdate(gpa, pb_bytes);
        defer omnibuf.deinitBorrowed(gpa, &d2);
        if (computePeerChecksum(&d2) != expected_sample_cs) return error.ChecksumMismatch;

        const d3 = try std.json.parseFromSlice(PeerUpdate, gpa, json_bytes, .{});
        defer d3.deinit();
        if (computePeerChecksum(&d3.value) != expected_sample_cs) return error.ChecksumMismatch;
    }

    // Workload 5: Large Embedded Message Encode (>16 KiB container length shifts)
    const big_dc = try arena.alloc(u8, 20480);
    @memset(big_dc, 'd');
    const big_router = try arena.alloc(u8, 18432);
    @memset(big_router, 'n');
    var shifted_neighbors = SAMPLE_NEIGHBORS;
    shifted_neighbors[0].router = big_router;
    var shifted_sample = sample;
    shifted_sample.location.datacenter = big_dc;
    shifted_sample.neighbors = &shifted_neighbors;
    const expected_shifted_cs = computePeerChecksum(&shifted_sample);

    const shifted_omni = try omnibuf.marshal(gpa, shifted_sample);
    defer gpa.free(shifted_omni);
    const shifted_pb = try pb_leb128.encodePeerUpdate(gpa, &shifted_sample);
    defer gpa.free(shifted_pb);
    const shifted_json = try encodePeerJson(gpa, &shifted_sample);
    defer gpa.free(shifted_json);

    {
        var s1 = try omnibuf.unmarshalBorrowed(gpa, PeerUpdate, shifted_omni);
        defer omnibuf.deinitBorrowed(gpa, &s1);
        if (computePeerChecksum(&s1) != expected_shifted_cs) return error.ChecksumMismatch;

        var s2 = try pb_leb128.decodePeerUpdate(gpa, shifted_pb);
        defer omnibuf.deinitBorrowed(gpa, &s2);
        if (computePeerChecksum(&s2) != expected_shifted_cs) return error.ChecksumMismatch;

        const s3 = try std.json.parseFromSlice(PeerUpdate, gpa, shifted_json, .{});
        defer s3.deinit();
        if (computePeerChecksum(&s3.value) != expected_shifted_cs) return error.ChecksumMismatch;
    }

    // Workload 6: Embedded Message Growth (32 trailing neighbors, location grows to >16 KiB)
    const neighbors_32 = try arena.alloc(Neighbor, 32);
    for (0..8) |rep| {
        @memcpy(neighbors_32[rep * 4 ..][0..4], &SAMPLE_NEIGHBORS);
    }
    var routing_32 = sample;
    routing_32.neighbors = neighbors_32;

    const routing_32_omni = try omnibuf.marshal(gpa, routing_32);
    defer gpa.free(routing_32_omni);
    const routing_32_pb = try pb_leb128.encodePeerUpdate(gpa, &routing_32);
    defer gpa.free(routing_32_pb);
    const routing_32_json = try encodePeerJson(gpa, &routing_32);
    defer gpa.free(routing_32_json);

    var expected_grown = routing_32;
    expected_grown.location.datacenter = big_dc;
    const expected_grown_cs = computePeerChecksum(&expected_grown);

    // Upfront verification for mutate_sequence and mutate_embedded_grow
    const grown_omni_bytes_len: usize = blk: {
        const view = omnibuf.Opaque.init(routing_32_omni);
        const loc_view = view.getSubMsg(9) orelse return error.MissingField;
        const new_loc = Location{
            .region = loc_view.getString(1) orelse "",
            .datacenter = big_dc,
            .city = loc_view.getString(3) orelse "",
            .rack = @intCast(loc_view.getUint(4) orelse 0),
            .latitude = loc_view.getFloat32(5) orelse 0.0,
            .longitude = loc_view.getFloat32(6) orelse 0.0,
        };
        const loc_body = try omnibuf.marshal(gpa, new_loc);
        defer gpa.free(loc_body);
        var fenc_list: std.ArrayList(u8) = .empty;
        defer fenc_list.deinit(gpa);
        try fenc_list.ensureTotalCapacity(gpa, loc_body.len + 16);
        try omnibuf.wire.appendTag(gpa, &fenc_list, 9, omnibuf.WIRE_SUB_MSG);
        try omnibuf.wire.appendVarint(gpa, &fenc_list, loc_body.len);
        try fenc_list.appendSlice(gpa, loc_body);
        const spliced = try view.spliceField(gpa, 9, fenc_list.items);
        defer gpa.free(spliced);
        var dec = try omnibuf.unmarshal(gpa, PeerUpdate, spliced);
        defer omnibuf.deinitDecoded(gpa, &dec);
        if (computePeerChecksum(&dec) != expected_grown_cs) return error.ChecksumMismatch;
        break :blk spliced.len;
    };

    const grown_pb_bytes_len: usize = blk: {
        var gp = try pb_leb128.decodePeerUpdate(gpa, routing_32_pb);
        defer omnibuf.deinitBorrowed(gpa, &gp);
        gp.location.datacenter = big_dc;
        const enc = try pb_leb128.encodePeerUpdate(gpa, &gp);
        defer gpa.free(enc);
        break :blk enc.len;
    };

    const grown_json_bytes_len: usize = blk: {
        var gj = try std.json.parseFromSlice(PeerUpdate, gpa, routing_32_json, .{});
        defer gj.deinit();
        gj.value.location.datacenter = big_dc;
        const enc = try encodePeerJson(gpa, &gj.value);
        defer gpa.free(enc);
        break :blk enc.len;
    };

    const opt_label: []const u8 = switch (builtin.mode) {
        .debug => "Debug",
        .safe => "ReleaseSafe",
        .fast => "ReleaseFast",
        .small => "ReleaseSmall",
    };
    const runtime = try std.fmt.allocPrint(arena, "Zig {s} ({s})", .{
        builtin.zig_version_string,
        opt_label,
    });
    const platform = detectPlatform();
    const arch = detectArch();
    const cpu = detectCpuModel(arena, io);

    try out.print("============================================================================\n", .{});
    try out.print("OmniBuf-Zig Benchmark Suite ({s} / {s}-{s} / {s})\n", .{ runtime, platform, arch, cpu });
    try out.print("Workload: PeerUpdate (OmniBuf = {d}B, Protobuf = {d}B, JSON = {d}B)\n", .{
        omni_bytes.len, pb_bytes.len, json_bytes.len,
    });
    try out.print("============================================================================\n", .{});
    try out.flush();

    const EncodeBufCtx = struct { alloc: Allocator, buf: *std.ArrayList(u8), msg: *const PeerUpdate };
    const EncodeJsonCtx = struct { writer: *Io.Writer.Allocating, msg: *const PeerUpdate };
    const DecodeArenaCtx = struct { arena: *std.heap.ArenaAllocator, bytes: []const u8 };
    const DecodeCtx = struct { alloc: Allocator, bytes: []const u8 };
    const GrowCtx = struct { alloc: Allocator, bytes: []const u8, dc: []const u8 };

    var enc_buf: std.ArrayList(u8) = .empty;
    defer enc_buf.deinit(gpa);
    try enc_buf.ensureTotalCapacity(gpa, 1024);

    var json_writer: Io.Writer.Allocating = .init(gpa);
    defer json_writer.deinit();

    var dec_arena = std.heap.ArenaAllocator.init(gpa);
    defer dec_arena.deinit();

    // Category 1: encode (symmetrical reusable output buffer across all codecs)
    var enc_rows = [_]BenchRow{
        try runBench(io, smoke, "OmniBuf (Zig Comptime)", struct {
            fn f(c: EncodeBufCtx) !usize {
                const b = try omnibuf.marshalInto(c.alloc, c.buf, c.msg.*);
                return b.len;
            }
        }.f, EncodeBufCtx{ .alloc = gpa, .buf = &enc_buf, .msg = &sample }, true, true, omni_bytes.len),
        try runBench(io, smoke, "Protobuf (LEB128 Wire)", struct {
            fn f(c: EncodeBufCtx) !usize {
                const b = try pb_leb128.encodePeerUpdateInto(c.alloc, c.buf, c.msg);
                return b.len;
            }
        }.f, EncodeBufCtx{ .alloc = gpa, .buf = &enc_buf, .msg = &sample }, false, false, pb_bytes.len),
        try runBench(io, smoke, "JSON (std.json)", struct {
            fn f(c: EncodeJsonCtx) !usize {
                const b = try encodePeerJsonInto(c.writer, c.msg);
                return b.len;
            }
        }.f, EncodeJsonCtx{ .writer = &json_writer, .msg = &sample }, false, false, json_bytes.len),
    };
    var cat_encode = BenchCategory{ .id = "encode", .title = "Full Message Encode Speed", .results = &enc_rows };
    try sortAndPrintCategory(out, &cat_encode);

    // Category 2: decode (symmetrical request-scoped ArenaAllocator with retained capacity across all codecs)
    var dec_rows = [_]BenchRow{
        try runBench(io, smoke, "OmniBuf (Zig Comptime)", struct {
            fn f(c: DecodeArenaCtx) !u64 {
                defer _ = c.arena.reset(.retain_capacity);
                const msg = try omnibuf.unmarshalBorrowedLeaky(c.arena.allocator(), PeerUpdate, c.bytes);
                return digestPeerLight(&msg);
            }
        }.f, DecodeArenaCtx{ .arena = &dec_arena, .bytes = omni_bytes }, true, true, null),
        try runBench(io, smoke, "Protobuf (LEB128 Wire)", struct {
            fn f(c: DecodeArenaCtx) !u64 {
                defer _ = c.arena.reset(.retain_capacity);
                const msg = try pb_leb128.decodePeerUpdate(c.arena.allocator(), c.bytes);
                return digestPeerLight(&msg);
            }
        }.f, DecodeArenaCtx{ .arena = &dec_arena, .bytes = pb_bytes }, false, false, null),
        try runBench(io, smoke, "JSON (std.json)", struct {
            fn f(c: DecodeArenaCtx) !u64 {
                defer _ = c.arena.reset(.retain_capacity);
                const msg = try std.json.parseFromSliceLeaky(PeerUpdate, c.arena.allocator(), c.bytes, .{});
                return digestPeerLight(&msg);
            }
        }.f, DecodeArenaCtx{ .arena = &dec_arena, .bytes = json_bytes }, false, false, null),
    };
    var cat_decode = BenchCategory{ .id = "decode", .title = "Full Message Decode Speed", .results = &dec_rows };
    try sortAndPrintCategory(out, &cat_decode);

    // Category 3: lookup_city
    var lookup_rows = [_]BenchRow{
        try runBench(io, smoke, "OmniBuf (Zig Comptime)", struct {
            fn f(c: DecodeCtx) !usize {
                const view = omnibuf.Opaque.init(c.bytes);
                const loc = view.getSubMsg(9) orelse return error.MissingField;
                const city = loc.getString(3) orelse return error.MissingField;
                if (!mem.eql(u8, city, "Frankfurt")) return error.UnexpectedValue;
                return city.len;
            }
        }.f, DecodeCtx{ .alloc = gpa, .bytes = omni_bytes }, true, true, null),
        try runBench(io, smoke, "Protobuf (LEB128 Wire)", struct {
            fn f(c: DecodeArenaCtx) !usize {
                defer _ = c.arena.reset(.retain_capacity);
                const msg = try pb_leb128.decodePeerUpdate(c.arena.allocator(), c.bytes);
                if (!mem.eql(u8, msg.location.city, "Frankfurt")) return error.UnexpectedValue;
                return msg.location.city.len;
            }
        }.f, DecodeArenaCtx{ .arena = &dec_arena, .bytes = pb_bytes }, false, false, null),
        try runBench(io, smoke, "JSON (std.json)", struct {
            fn f(c: DecodeArenaCtx) !usize {
                defer _ = c.arena.reset(.retain_capacity);
                const msg = try std.json.parseFromSliceLeaky(PeerUpdate, c.arena.allocator(), c.bytes, .{});
                if (!mem.eql(u8, msg.location.city, "Frankfurt")) return error.UnexpectedValue;
                return msg.location.city.len;
            }
        }.f, DecodeArenaCtx{ .arena = &dec_arena, .bytes = json_bytes }, false, false, null),
    };
    var cat_lookup = BenchCategory{ .id = "lookup_city", .title = "Read a Single Nested Field", .results = &lookup_rows };
    try sortAndPrintCategory(out, &cat_lookup);

    // Category 4: mutate_sequence
    var mutate_rows = [_]BenchRow{
        try runBench(io, smoke, "OmniBuf (Zig Comptime)", struct {
            fn f(c: DecodeCtx) !usize {
                const view = omnibuf.Opaque.init(c.bytes);
                var cur = view.cursor();
                var loc_raw: ?[]const u8 = null;
                var seq_ref: ?omnibuf.FieldRef = null;
                var seq_hits: usize = 0;
                while (try cur.next()) |field| {
                    if (field.field_num == 9 and field.wire_type == omnibuf.WIRE_SUB_MSG) {
                        const sub = omnibuf.wire.readLenSlice(field.payload, 0, 0) orelse return error.UnexpectedEof;
                        loc_raw = sub.slice;
                    } else if (field.field_num == 11 and field.wire_type == omnibuf.WIRE_UINT) {
                        seq_ref = field;
                        seq_hits += 1;
                    }
                }
                const loc = omnibuf.Opaque.init(loc_raw orelse return error.MissingField);
                const city = loc.getString(3) orelse return error.MissingField;
                if (!mem.eql(u8, city, "Frankfurt")) return error.UnexpectedValue;
                const sr = seq_ref orelse return error.MissingField;
                const seq = (omnibuf.wire.decodeVarint(sr.payload) orelse return error.InvalidVarint).value;
                var fbuf: [16]u8 = undefined;
                var flen: usize = 0;
                flen += omnibuf.wire.putVarintRaw(fbuf[0..].ptr, (11 << 4) | omnibuf.WIRE_UINT);
                flen += omnibuf.wire.putVarintRaw(fbuf[flen..].ptr, seq + 1);
                const spliced = if (seq_hits == 1)
                    try view.spliceLocatedField(c.alloc, sr, fbuf[0..flen])
                else
                    try view.spliceField(c.alloc, 11, fbuf[0..flen]);
                defer c.alloc.free(spliced);
                return spliced.len;
            }
        }.f, DecodeCtx{ .alloc = gpa, .bytes = omni_bytes }, true, true, null),
        try runBench(io, smoke, "Protobuf (LEB128 Wire)", struct {
            fn f(c: DecodeCtx) !usize {
                var msg = try pb_leb128.decodePeerUpdate(c.alloc, c.bytes);
                defer omnibuf.deinitBorrowed(c.alloc, &msg);
                if (!mem.eql(u8, msg.location.city, "Frankfurt")) return error.UnexpectedValue;
                msg.sequence += 1;
                const enc = try pb_leb128.encodePeerUpdate(c.alloc, &msg);
                defer c.alloc.free(enc);
                return enc.len;
            }
        }.f, DecodeCtx{ .alloc = gpa, .bytes = pb_bytes }, false, false, null),
        try runBench(io, smoke, "JSON (std.json)", struct {
            fn f(c: DecodeCtx) !usize {
                var parsed = try std.json.parseFromSlice(PeerUpdate, c.alloc, c.bytes, .{});
                defer parsed.deinit();
                if (!mem.eql(u8, parsed.value.location.city, "Frankfurt")) return error.UnexpectedValue;
                parsed.value.sequence += 1;
                const enc = try encodePeerJson(c.alloc, &parsed.value);
                defer c.alloc.free(enc);
                return enc.len;
            }
        }.f, DecodeCtx{ .alloc = gpa, .bytes = json_bytes }, false, false, null),
    };
    var cat_mutate = BenchCategory{ .id = "mutate_sequence", .title = "Selective Single-Field Mutation", .results = &mutate_rows };
    try sortAndPrintCategory(out, &cat_mutate);

    // Category 5: encode_nested_shift (symmetrical reusable output buffer across all codecs)
    var shift_buf: std.ArrayList(u8) = .empty;
    defer shift_buf.deinit(gpa);
    try shift_buf.ensureTotalCapacity(gpa, 40960);
    var shift_rows = [_]BenchRow{
        try runBench(io, smoke, "OmniBuf (Zig Comptime)", struct {
            fn f(c: EncodeBufCtx) !usize {
                const b = try omnibuf.marshalInto(c.alloc, c.buf, c.msg.*);
                return b.len;
            }
        }.f, EncodeBufCtx{ .alloc = gpa, .buf = &shift_buf, .msg = &shifted_sample }, true, true, shifted_omni.len),
        try runBench(io, smoke, "Protobuf (LEB128 Wire)", struct {
            fn f(c: EncodeBufCtx) !usize {
                const b = try pb_leb128.encodePeerUpdateInto(c.alloc, c.buf, c.msg);
                return b.len;
            }
        }.f, EncodeBufCtx{ .alloc = gpa, .buf = &shift_buf, .msg = &shifted_sample }, false, false, shifted_pb.len),
        try runBench(io, smoke, "JSON (std.json)", struct {
            fn f(c: EncodeJsonCtx) !usize {
                const b = try encodePeerJsonInto(c.writer, c.msg);
                return b.len;
            }
        }.f, EncodeJsonCtx{ .writer = &json_writer, .msg = &shifted_sample }, false, false, shifted_json.len),
    };
    var cat_shift = BenchCategory{ .id = "encode_nested_shift", .title = "Large Embedded Message Encode", .results = &shift_rows };
    try sortAndPrintCategory(out, &cat_shift);

    // Category 6: mutate_embedded_grow
    var grow_rows = [_]BenchRow{
        try runBench(io, smoke, "OmniBuf (Zig Comptime)", struct {
            fn f(c: GrowCtx) !usize {
                const view = omnibuf.Opaque.init(c.bytes);
                var cur = view.cursor();
                var loc_ref: ?omnibuf.FieldRef = null;
                var loc_hits: usize = 0;
                while (try cur.next()) |field| {
                    if (field.field_num == 9 and field.wire_type == omnibuf.WIRE_SUB_MSG) {
                        loc_ref = field;
                        loc_hits += 1;
                    }
                }
                const lr = loc_ref orelse return error.MissingField;
                const sub = omnibuf.wire.readLenSlice(lr.payload, 0, 0) orelse return error.UnexpectedEof;
                var new_loc = try omnibuf.unmarshalBorrowed(c.alloc, Location, sub.slice);
                new_loc.datacenter = c.dc;

                const body_len = try omnibuf.exactWireSize(new_loc);
                const tag_len = omnibuf.wire.varintLen((9 << 4) | omnibuf.WIRE_SUB_MSG);
                const hdr_len = omnibuf.wire.containerLenWidth(body_len);
                const field_len = tag_len + hdr_len + body_len;

                const LocWriter = struct {
                    loc: Location,
                    body_len: usize,
                    pub inline fn write(ctx: @This(), dst: []u8) omnibuf.Error!void {
                        var p = dst.ptr;
                        p += omnibuf.wire.putVarintRaw(p, (9 << 4) | omnibuf.WIRE_SUB_MSG);
                        p += omnibuf.wire.putContainerLenRaw(p, ctx.body_len);
                        _ = omnibuf.writeStructRawUnchecked(p, ctx.loc);
                    }
                };
                const lw = LocWriter{ .loc = new_loc, .body_len = body_len };
                const spliced = if (loc_hits == 1)
                    try view.spliceLocatedFieldWithWriter(c.alloc, lr, field_len, lw)
                else
                    try view.spliceFieldWithWriter(c.alloc, 9, field_len, lw);
                defer c.alloc.free(spliced);
                return spliced.len;
            }
        }.f, GrowCtx{ .alloc = gpa, .bytes = routing_32_omni, .dc = big_dc }, true, true, grown_omni_bytes_len),
        try runBench(io, smoke, "Protobuf (LEB128 Wire)", struct {
            fn f(c: GrowCtx) !usize {
                var msg = try pb_leb128.decodePeerUpdate(c.alloc, c.bytes);
                defer omnibuf.deinitBorrowed(c.alloc, &msg);
                msg.location.datacenter = c.dc;
                const enc = try pb_leb128.encodePeerUpdate(c.alloc, &msg);
                defer c.alloc.free(enc);
                return enc.len;
            }
        }.f, GrowCtx{ .alloc = gpa, .bytes = routing_32_pb, .dc = big_dc }, false, false, grown_pb_bytes_len),
        try runBench(io, smoke, "JSON (std.json)", struct {
            fn f(c: GrowCtx) !usize {
                var parsed = try std.json.parseFromSlice(PeerUpdate, c.alloc, c.bytes, .{});
                defer parsed.deinit();
                parsed.value.location.datacenter = c.dc;
                const enc = try encodePeerJson(c.alloc, &parsed.value);
                defer c.alloc.free(enc);
                return enc.len;
            }
        }.f, GrowCtx{ .alloc = gpa, .bytes = routing_32_json, .dc = big_dc }, false, false, grown_json_bytes_len),
    };
    var cat_grow = BenchCategory{ .id = "mutate_embedded_grow", .title = "Embedded Message Growth", .results = &grow_rows };
    try sortAndPrintCategory(out, &cat_grow);

    const categories = [_]BenchCategory{ cat_encode, cat_decode, cat_lookup, cat_mutate, cat_shift, cat_grow };
    const json_report = try formatBenchmarksJson(arena, runtime, platform, arch, cpu, &categories);

    if (Io.Dir.path.dirname(out_path)) |dir_name| {
        try Io.Dir.cwd().createDirPath(io, dir_name);
    }
    const file = try Io.Dir.cwd().createFile(io, out_path, .{});
    defer file.close(io);
    try file.writeStreamingAll(io, json_report);

    try out.print("\nWrote structured benchmark results to {s}\n", .{out_path});
    try out.flush();
}
