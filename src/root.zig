//! Pure Zig implementation of OmniBuf Wire Specification v1 DRAFT-1.
//!
//! Provides TZCNT prefix-varints, single-pass encoding with container length backpatching,
//! strict streaming decoding, comptime struct reflection codecs, zero-copy `Opaque` views
//! with partial field splicing, and schema-less `decodeBlind` / `decodeBlindJson`.

const std = @import("std");

pub const wire = @import("wire.zig");
pub const simd = @import("simd.zig");
pub const encoder = @import("encoder.zig");
pub const decoder = @import("decoder.zig");
pub const comptime_codec = @import("comptime_codec.zig");
pub const blind = @import("blind.zig");
pub const @"opaque" = @import("opaque.zig");

// Core error and limits
pub const Error = wire.Error;
pub const MAX_NESTING_DEPTH = wire.MAX_NESTING_DEPTH;
pub const MAX_FIELD_NUMBER = wire.MAX_FIELD_NUMBER;

// Wire type constants
pub const WIRE_UINT = wire.WIRE_UINT;
pub const WIRE_SINT = wire.WIRE_SINT;
pub const WIRE_BOOL_FALSE = wire.WIRE_BOOL_FALSE;
pub const WIRE_BOOL_TRUE = wire.WIRE_BOOL_TRUE;
pub const WIRE_FIXED32 = wire.WIRE_FIXED32;
pub const WIRE_FIXED64 = wire.WIRE_FIXED64;
pub const WIRE_SFIXED32 = wire.WIRE_SFIXED32;
pub const WIRE_SFIXED64 = wire.WIRE_SFIXED64;
pub const WIRE_FLOAT32 = wire.WIRE_FLOAT32;
pub const WIRE_FLOAT64 = wire.WIRE_FLOAT64;
pub const WIRE_STRING = wire.WIRE_STRING;
pub const WIRE_BYTES = wire.WIRE_BYTES;
pub const WIRE_SUB_MSG = wire.WIRE_SUB_MSG;
pub const WIRE_ARRAY = wire.WIRE_ARRAY;
pub const WIRE_MAP = wire.WIRE_MAP;
pub const WIRE_EXTENDED = wire.WIRE_EXTENDED;

// Field #0 schema metadata
pub const SchemaMeta = wire.SchemaMeta;
pub const readField0SchemaMeta = wire.readField0SchemaMeta;

// Encoder / Decoder
pub const EncodeOptions = encoder.EncodeOptions;
pub const Encoder = encoder.Encoder;
pub const FixedBufferEncoder = encoder.FixedBufferEncoder;
pub const DecodeOptions = decoder.DecodeOptions;
pub const Decoder = decoder.Decoder;

// Comptime Struct Codec
pub const WireOverride = comptime_codec.WireOverride;
pub const FieldMeta = comptime_codec.FieldMeta;
pub const marshal = comptime_codec.marshal;
pub const marshalWithOptions = comptime_codec.marshalWithOptions;
pub const marshalInto = comptime_codec.marshalInto;
pub const marshalAppend = comptime_codec.marshalAppend;
pub const marshalBuf = comptime_codec.marshalBuf;
pub const marshalIntoExact = comptime_codec.marshalIntoExact;
pub const exactWireSize = comptime_codec.exactWireSize;
pub const writeStructRawUnchecked = comptime_codec.writeStructRawUnchecked;
pub const unmarshal = comptime_codec.unmarshal;
pub const unmarshalWithOptions = comptime_codec.unmarshalWithOptions;
pub const unmarshalBorrowed = comptime_codec.unmarshalBorrowed;
pub const unmarshalBorrowedWithOptions = comptime_codec.unmarshalBorrowedWithOptions;
pub const unmarshalBorrowedLeaky = comptime_codec.unmarshalBorrowedLeaky;
pub const unmarshalBorrowedLeakyWithOptions = comptime_codec.unmarshalBorrowedLeakyWithOptions;
pub const unmarshalInto = comptime_codec.unmarshalInto;
pub const deinitDecoded = comptime_codec.deinitDecoded;
pub const deinitBorrowed = comptime_codec.deinitBorrowed;

// Blind Inspection
pub const BlindValue = blind.BlindValue;
pub const BlindObject = blind.BlindObject;
pub const DecodeBlindOptions = blind.DecodeBlindOptions;
pub const decodeBlind = blind.decodeBlind;
pub const decodeBlindWithOptions = blind.decodeBlindWithOptions;
pub const decodeBlindJson = blind.decodeBlindJson;
pub const decodeBlindJsonWithOptions = blind.decodeBlindJsonWithOptions;
pub const stringifyBlindJson = blind.stringifyBlindJson;

// Zero-copy Opaque views
pub const Opaque = @"opaque".Opaque;
pub const OpaqueEditor = @"opaque".OpaqueEditor;
pub const FieldRef = @"opaque".FieldRef;
pub const SplicePatch = @"opaque".SplicePatch;

test {
    std.testing.refAllDecls(@This());
    _ = @import("tests.zig");
}
