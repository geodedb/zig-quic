// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2024-2025 CodePros

//! QUIC Transport Parameters encode/decode (subset) RFC 9000 §7.4/§18.1.
const std = @import("std");
const varint = @import("quic_varint");

/// Preferred address structure per RFC 9000 §9.6 and §18.2.
pub const PreferredAddress = struct {
    ipv4_addr: ?struct {
        ip: [4]u8,
        port: u16,
    } = null,
    ipv6_addr: ?struct {
        ip: [16]u8,
        port: u16,
    } = null,
    connection_id: []const u8,
    stateless_reset_token: [16]u8,
};

/// Parse preferred address from raw bytes per RFC 9000 §9.6.
pub fn parsePreferredAddress(data: []const u8) !PreferredAddress {
    if (data.len < 41) return error.InvalidPreferredAddress;

    var result = PreferredAddress{
        .connection_id = undefined,
        .stateless_reset_token = undefined,
    };

    var pos: usize = 0;

    // IPv4 address (4 bytes) + port (2 bytes)
    const ipv4_bytes = data[pos .. pos + 4];
    pos += 4;
    const ipv4_port = (@as(u16, data[pos]) << 8) | data[pos + 1];
    pos += 2;

    // Check if IPv4 is present (not all zeros)
    var has_ipv4 = false;
    for (ipv4_bytes) |b| {
        if (b != 0) {
            has_ipv4 = true;
            break;
        }
    }

    if (has_ipv4) {
        result.ipv4_addr = .{
            .ip = ipv4_bytes[0..4].*,
            .port = ipv4_port,
        };
    }

    // IPv6 address (16 bytes) + port (2 bytes)
    const ipv6_bytes = data[pos .. pos + 16];
    pos += 16;
    const ipv6_port = (@as(u16, data[pos]) << 8) | data[pos + 1];
    pos += 2;

    // Check if IPv6 is present
    var has_ipv6 = false;
    for (ipv6_bytes) |b| {
        if (b != 0) {
            has_ipv6 = true;
            break;
        }
    }

    if (has_ipv6) {
        result.ipv6_addr = .{
            .ip = ipv6_bytes[0..16].*,
            .port = ipv6_port,
        };
    }

    // Connection ID length and value
    const cid_len = data[pos];
    pos += 1;
    if (pos + cid_len > data.len) return error.InvalidPreferredAddress;
    result.connection_id = data[pos .. pos + cid_len];
    pos += cid_len;

    // Stateless reset token (16 bytes)
    if (pos + 16 > data.len) return error.InvalidPreferredAddress;
    @memcpy(&result.stateless_reset_token, data[pos .. pos + 16]);

    return result;
}

/// Transport Parameter identifiers used in TLS QUIC handshake.
pub const Id = enum(u64) {
    original_destination_connection_id = 0x00,
    max_idle_timeout = 0x01,
    stateless_reset_token = 0x02,
    max_udp_payload_size = 0x03,
    initial_max_data = 0x04,
    initial_max_stream_data_bidi_local = 0x05,
    initial_max_stream_data_bidi_remote = 0x06,
    initial_max_stream_data_uni = 0x07,
    initial_max_streams_bidi = 0x08,
    initial_max_streams_uni = 0x09,
    ack_delay_exponent = 0x0a,
    max_ack_delay = 0x0b,
    disable_active_migration = 0x0c,
    preferred_address = 0x0d,
    active_connection_id_limit = 0x0e,
    initial_source_connection_id = 0x0f,
    retry_source_connection_id = 0x10,
    max_datagram_frame_size = 0x20, // RFC 9221 §3
};

/// The value that RFC 9221 §3 recommends to accept every DATAGRAM frame that
/// fits in a QUIC packet; max_udp_payload_size then bounds the frame.
pub const any_datagram_frame_size: u64 = 65535;

/// How much an endpoint's peer may send on a new stream of each type (RFC
/// 9000 §18.2). "Local" and "remote" are the view of the endpoint that sent
/// the parameters. An omitted limit is 0.
pub const StreamDataLimits = struct {
    /// Bidirectional streams that the sender of the parameters opens.
    bidi_local: u64 = 0,
    /// Bidirectional streams that the receiver of the parameters opens.
    bidi_remote: u64 = 0,
    /// Unidirectional streams that the receiver of the parameters opens.
    uni: u64 = 0,
};

/// Parsed QUIC Transport Parameters (subset) with encode/decode helpers.
/// Encoding follows the TLS `quic_transport_parameters` extension defined in
/// RFC 9001 §8 and the transport parameter registry in RFC 9000 §18.2.
pub const TransportParams = struct {
    // Greasing and other fields omitted for now.
    original_destination_connection_id: ?[]u8 = null, // owned
    max_idle_timeout: ?u64 = null,
    stateless_reset_token: ?[16]u8 = null,
    max_udp_payload_size: ?u64 = null,
    initial_max_data: ?u64 = null,
    initial_max_stream_data_bidi_local: ?u64 = null,
    initial_max_stream_data_bidi_remote: ?u64 = null,
    initial_max_stream_data_uni: ?u64 = null,
    initial_max_streams_bidi: ?u64 = null,
    initial_max_streams_uni: ?u64 = null,
    ack_delay_exponent: ?u64 = null,
    max_ack_delay: ?u64 = null,
    disable_active_migration: bool = false,
    active_connection_id_limit: ?u64 = null,
    initial_source_connection_id: ?[]u8 = null, // owned
    retry_source_connection_id: ?[]u8 = null, // owned
    preferred_address_raw: ?[]u8 = null, // owned raw bytes (structure parse deferred)
    /// Largest DATAGRAM frame accepted, type and length included. Omitted
    /// or 0: DATAGRAM is not supported (RFC 9221 §3).
    max_datagram_frame_size: ?u64 = null,

    /// Free any owned fields and poison the struct.
    pub fn deinit(self: *TransportParams, alloc: std.mem.Allocator) void {
        if (self.original_destination_connection_id) |b| alloc.free(b);
        if (self.initial_source_connection_id) |b| alloc.free(b);
        if (self.retry_source_connection_id) |b| alloc.free(b);
        if (self.preferred_address_raw) |b| alloc.free(b);
        self.* = undefined;
    }

    /// Encode to the TLS transport parameters extension format. Each parameter
    /// is emitted using QUIC varints for the identifier and value length as
    /// mandated by RFC 9000 §18.1.
    pub fn encode(self: *const TransportParams, alloc: std.mem.Allocator) ![]u8 {
        var out: std.ArrayList(u8) = .empty;
        errdefer out.deinit(alloc);
        const w = @import("compat").arrayListWriter(&out, alloc);
        var tmp: [16]u8 = undefined;

        // Helper to write a TLV with raw value bytes
        const writeTlv = struct {
            fn raw(id: Id, value: []const u8, w_: anytype) !void {
                var ibuf: [16]u8 = undefined;
                var lbuf: [16]u8 = undefined;
                const id_n = try varint.encode(@intFromEnum(id), &ibuf);
                const ln = try varint.encode(value.len, &lbuf);
                try w_.writeAll(ibuf[0..id_n]);
                try w_.writeAll(lbuf[0..ln]);
                try w_.writeAll(value);
            }
        };

        // Values with u64 payloads
        if (self.max_idle_timeout) |v| try writeTlv.raw(.max_idle_timeout, blk: {
            const n = try varint.encode(v, &tmp);
            break :blk tmp[0..n];
        }, w);
        if (self.initial_max_data) |v| try writeTlv.raw(.initial_max_data, blk: {
            const n = try varint.encode(v, &tmp);
            break :blk tmp[0..n];
        }, w);
        if (self.max_udp_payload_size) |v| try writeTlv.raw(.max_udp_payload_size, blk: {
            const n = try varint.encode(v, &tmp);
            break :blk tmp[0..n];
        }, w);
        if (self.initial_max_stream_data_bidi_local) |v| try writeTlv.raw(.initial_max_stream_data_bidi_local, blk: {
            const n = try varint.encode(v, &tmp);
            break :blk tmp[0..n];
        }, w);
        if (self.initial_max_stream_data_bidi_remote) |v| try writeTlv.raw(.initial_max_stream_data_bidi_remote, blk: {
            const n = try varint.encode(v, &tmp);
            break :blk tmp[0..n];
        }, w);
        if (self.initial_max_stream_data_uni) |v| try writeTlv.raw(.initial_max_stream_data_uni, blk: {
            const n = try varint.encode(v, &tmp);
            break :blk tmp[0..n];
        }, w);
        if (self.initial_max_streams_bidi) |v| try writeTlv.raw(.initial_max_streams_bidi, blk: {
            const n = try varint.encode(v, &tmp);
            break :blk tmp[0..n];
        }, w);
        if (self.initial_max_streams_uni) |v| try writeTlv.raw(.initial_max_streams_uni, blk: {
            const n = try varint.encode(v, &tmp);
            break :blk tmp[0..n];
        }, w);
        if (self.ack_delay_exponent) |v| try writeTlv.raw(.ack_delay_exponent, blk: {
            const n = try varint.encode(v, &tmp);
            break :blk tmp[0..n];
        }, w);
        if (self.max_ack_delay) |v| try writeTlv.raw(.max_ack_delay, blk: {
            const n = try varint.encode(v, &tmp);
            break :blk tmp[0..n];
        }, w);
        if (self.active_connection_id_limit) |v| try writeTlv.raw(.active_connection_id_limit, blk: {
            const n = try varint.encode(v, &tmp);
            break :blk tmp[0..n];
        }, w);
        if (self.max_datagram_frame_size) |v| try writeTlv.raw(.max_datagram_frame_size, blk: {
            const n = try varint.encode(v, &tmp);
            break :blk tmp[0..n];
        }, w);

        if (self.disable_active_migration) {
            // Length 0
            var ibuf: [16]u8 = undefined;
            const id_n = try varint.encode(@intFromEnum(Id.disable_active_migration), &ibuf);
            try w.writeAll(ibuf[0..id_n]);
            const zero: [1]u8 = .{0x00};
            try w.writeAll(&zero);
        }
        if (self.original_destination_connection_id) |v| {
            try writeTlv.raw(.original_destination_connection_id, v, w);
        }
        if (self.initial_source_connection_id) |v| try writeTlv.raw(.initial_source_connection_id, v, w);
        if (self.retry_source_connection_id) |v| try writeTlv.raw(.retry_source_connection_id, v, w);
        if (self.stateless_reset_token) |tok| {
            try writeTlv.raw(.stateless_reset_token, &tok, w);
        }
        if (self.preferred_address_raw) |v| try writeTlv.raw(.preferred_address, v, w);

        return out.toOwnedSlice(alloc);
    }

    /// Fail when a parameter occurs twice, known or not (RFC 9000 §7.4).
    /// Sorted, because a ClientHello has room for thousands of parameters.
    fn refuseRepeated(alloc: std.mem.Allocator, bytes: []const u8) !void {
        var ids: std.ArrayList(u64) = .empty;
        defer ids.deinit(alloc);
        var i: usize = 0;
        while (i < bytes.len) {
            const id = varint.decode(bytes[i..]) catch return error.Malformed;
            i += id.n;
            const len = varint.decode(bytes[i..]) catch return error.Malformed;
            i += len.n;
            if (len.value > bytes.len - i) return error.Malformed;
            i += @intCast(len.value);
            try ids.append(alloc, id.value);
        }
        std.mem.sortUnstable(u64, ids.items, {}, std.sort.asc(u64));
        for (ids.items, 0..) |id, n| {
            if (n > 0 and ids.items[n - 1] == id) return error.Duplicate;
        }
    }

    /// Decode from the TLS transport parameters extension format.
    pub fn decode(alloc: std.mem.Allocator, bytes: []const u8) !TransportParams {
        try refuseRepeated(alloc, bytes);
        var tp: TransportParams = .{};
        var i: usize = 0;
        while (i < bytes.len) {
            const id_dec = varint.decode(bytes[i..]) catch return error.Malformed;
            i += id_dec.n;
            if (i > bytes.len) return error.Malformed;
            const len_dec = varint.decode(bytes[i..]) catch return error.Malformed;
            i += len_dec.n;
            const l: usize = @intCast(len_dec.value);
            if (i + l > bytes.len) return error.Malformed;
            const val = bytes[i .. i + l];
            i += l;
            const idv: u64 = id_dec.value;
            switch (idv) {
                @intFromEnum(Id.original_destination_connection_id) => {
                    tp.original_destination_connection_id = try alloc.dupe(u8, val);
                },
                @intFromEnum(Id.max_idle_timeout) => tp.max_idle_timeout = try readVarint(val),
                @intFromEnum(Id.stateless_reset_token) => {
                    if (val.len != 16) return error.Malformed;
                    var tok: [16]u8 = undefined;
                    @memcpy(&tok, val[0..16]);
                    tp.stateless_reset_token = tok;
                },
                @intFromEnum(Id.max_udp_payload_size) => tp.max_udp_payload_size = try readVarint(val),
                @intFromEnum(Id.initial_max_data) => tp.initial_max_data = try readVarint(val),
                @intFromEnum(Id.initial_max_stream_data_bidi_local) => tp.initial_max_stream_data_bidi_local = try readVarint(val),
                @intFromEnum(Id.initial_max_stream_data_bidi_remote) => tp.initial_max_stream_data_bidi_remote = try readVarint(val),
                @intFromEnum(Id.initial_max_stream_data_uni) => tp.initial_max_stream_data_uni = try readVarint(val),
                @intFromEnum(Id.initial_max_streams_bidi) => tp.initial_max_streams_bidi = try readVarint(val),
                @intFromEnum(Id.initial_max_streams_uni) => tp.initial_max_streams_uni = try readVarint(val),
                @intFromEnum(Id.ack_delay_exponent) => tp.ack_delay_exponent = try readVarint(val),
                @intFromEnum(Id.max_ack_delay) => tp.max_ack_delay = try readVarint(val),
                @intFromEnum(Id.disable_active_migration) => {
                    if (val.len != 0) return error.Malformed;
                    tp.disable_active_migration = true;
                },
                @intFromEnum(Id.active_connection_id_limit) => tp.active_connection_id_limit = try readVarint(val),
                @intFromEnum(Id.max_datagram_frame_size) => tp.max_datagram_frame_size = try readVarint(val),
                @intFromEnum(Id.initial_source_connection_id) => {
                    tp.initial_source_connection_id = try alloc.dupe(u8, val);
                },
                @intFromEnum(Id.retry_source_connection_id) => {
                    tp.retry_source_connection_id = try alloc.dupe(u8, val);
                },
                @intFromEnum(Id.preferred_address) => {
                    // Minimal structural check: must be at least IPv4+port+IPv6+port+cid_len+token (4+2+16+2+1+16=41)
                    if (val.len < 41) return error.Malformed;
                    tp.preferred_address_raw = try alloc.dupe(u8, val);
                },
                else => {
                    // Unknown: ignore for now per RFC (MAY ignore unknown/grease)
                },
            }
        }
        return tp;
    }

    // =========================================================================
    // Validation Helpers (RFC 9000 §7.4, §18.2)
    // =========================================================================

    /// Validate that all required transport parameters are present.
    /// Per RFC 9000 §7.3:
    /// - Both endpoints send initial_source_connection_id
    /// - A server also sends original_destination_connection_id
    /// - A server sends retry_source_connection_id if, and only if, it sent a Retry
    pub fn validate(self: *const TransportParams, is_server: bool, retry_sent: bool) error{MissingRequiredParameter}!void {
        if (self.initial_source_connection_id == null) return error.MissingRequiredParameter;
        if (is_server) {
            if (self.original_destination_connection_id == null) return error.MissingRequiredParameter;
            if (retry_sent != (self.retry_source_connection_id != null)) return error.MissingRequiredParameter;
        }

        // RFC 9000 section 18.2 permits a server to omit its reset token.
        // Presence is optional; decode still validates any supplied token.
    }

    /// Whether a parameter is present that a client must not send. A server
    /// treats it as a TRANSPORT_PARAMETER_ERROR (RFC 9000 §18.2).
    pub fn hasServerOnly(self: *const TransportParams) bool {
        return self.original_destination_connection_id != null or
            self.preferred_address_raw != null or
            self.retry_source_connection_id != null or
            self.stateless_reset_token != null;
    }

    pub fn streamDataLimits(self: *const TransportParams) StreamDataLimits {
        return .{
            .bidi_local = self.initial_max_stream_data_bidi_local orelse 0,
            .bidi_remote = self.initial_max_stream_data_bidi_remote orelse 0,
            .uni = self.initial_max_stream_data_uni orelse 0,
        };
    }

    /// Check that parameter values are within RFC-specified limits.
    /// RFC 9000 §18.2 defines valid ranges for various parameters.
    pub fn checkLimits(self: *const TransportParams) error{InvalidTransportParams}!void {
        // RFC 9000 §18.2: max_udp_payload_size MUST be >= 1200
        if (self.max_udp_payload_size) |v| {
            if (v < 1200) return error.InvalidTransportParams;
        }

        // RFC 9000 §18.2: ack_delay_exponent MUST be <= 20
        if (self.ack_delay_exponent) |v| {
            if (v > 20) return error.InvalidTransportParams;
        }

        // RFC 9000 §18.2: max_ack_delay MUST be < 2^14 (16384)
        if (self.max_ack_delay) |v| {
            if (v >= 16384) return error.InvalidTransportParams;
        }

        // RFC 9000 §18.2: active_connection_id_limit MUST be >= 2
        if (self.active_connection_id_limit) |v| {
            if (v < 2) return error.InvalidTransportParams;
        }

        // RFC 9000 §4.6: Max stream counts must be <= 2^60
        const max_streams_limit: u64 = 1 << 60;
        if (self.initial_max_streams_bidi) |v| {
            if (v > max_streams_limit) return error.InvalidTransportParams;
        }
        if (self.initial_max_streams_uni) |v| {
            if (v > max_streams_limit) return error.InvalidTransportParams;
        }

        // RFC 9000 §4.1: Flow control limits must be <= 2^62-1
        const max_flow_control_limit: u64 = (1 << 62) - 1;
        if (self.initial_max_data) |v| {
            if (v > max_flow_control_limit) return error.InvalidTransportParams;
        }
        if (self.initial_max_stream_data_bidi_local) |v| {
            if (v > max_flow_control_limit) return error.InvalidTransportParams;
        }
        if (self.initial_max_stream_data_bidi_remote) |v| {
            if (v > max_flow_control_limit) return error.InvalidTransportParams;
        }
        if (self.initial_max_stream_data_uni) |v| {
            if (v > max_flow_control_limit) return error.InvalidTransportParams;
        }
    }

    /// Get default value for max_udp_payload_size if not set.
    /// RFC 9000 §18.2: Default is 65527 (max IPv6 datagram - IPv6 header - UDP header)
    pub fn getMaxUdpPayloadSize(self: *const TransportParams) u64 {
        return self.max_udp_payload_size orelse 65527;
    }

    /// Get default value for ack_delay_exponent if not set.
    /// RFC 9000 §18.2: Default is 3
    pub fn getAckDelayExponent(self: *const TransportParams) u64 {
        return self.ack_delay_exponent orelse 3;
    }

    /// Get default value for max_ack_delay if not set.
    /// RFC 9000 §18.2: Default is 25 milliseconds
    pub fn getMaxAckDelay(self: *const TransportParams) u64 {
        return self.max_ack_delay orelse 25;
    }

    /// Get default value for active_connection_id_limit if not set.
    /// RFC 9000 §18.2: Default is 2
    pub fn getActiveConnectionIdLimit(self: *const TransportParams) u64 {
        return self.active_connection_id_limit orelse 2;
    }
};

fn readVarint(b: []const u8) !u64 {
    const dec = try varint.decode(b);
    if (dec.n != b.len) return error.Malformed;
    return dec.value;
}
