// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 CodePros

//! QPACK field sections without a dynamic table (RFC 9204).
//!
//! Neither the client nor the server sends SETTINGS_QPACK_MAX_TABLE_CAPACITY,
//! so the capacity is 0 and a peer that refers to the dynamic table is in
//! error (§3.2.3). `FieldIterator` reads what a peer sent: it allocates
//! nothing and checks every length against the input.

const std = @import("std");
const h3v = @import("h3_varint");
pub const huffman = @import("h3_huffman");

pub const Entry = struct { name: []const u8, value: []const u8 };

/// Generated from the text of RFC 9204 Appendix A;
/// tests/test_h3_robustness.zig compares it with that text.
pub const static_table = [99]Entry{
    .{ .name = ":authority", .value = "" }, // 0
    .{ .name = ":path", .value = "/" }, // 1
    .{ .name = "age", .value = "0" }, // 2
    .{ .name = "content-disposition", .value = "" }, // 3
    .{ .name = "content-length", .value = "0" }, // 4
    .{ .name = "cookie", .value = "" }, // 5
    .{ .name = "date", .value = "" }, // 6
    .{ .name = "etag", .value = "" }, // 7
    .{ .name = "if-modified-since", .value = "" }, // 8
    .{ .name = "if-none-match", .value = "" }, // 9
    .{ .name = "last-modified", .value = "" }, // 10
    .{ .name = "link", .value = "" }, // 11
    .{ .name = "location", .value = "" }, // 12
    .{ .name = "referer", .value = "" }, // 13
    .{ .name = "set-cookie", .value = "" }, // 14
    .{ .name = ":method", .value = "CONNECT" }, // 15
    .{ .name = ":method", .value = "DELETE" }, // 16
    .{ .name = ":method", .value = "GET" }, // 17
    .{ .name = ":method", .value = "HEAD" }, // 18
    .{ .name = ":method", .value = "OPTIONS" }, // 19
    .{ .name = ":method", .value = "POST" }, // 20
    .{ .name = ":method", .value = "PUT" }, // 21
    .{ .name = ":scheme", .value = "http" }, // 22
    .{ .name = ":scheme", .value = "https" }, // 23
    .{ .name = ":status", .value = "103" }, // 24
    .{ .name = ":status", .value = "200" }, // 25
    .{ .name = ":status", .value = "304" }, // 26
    .{ .name = ":status", .value = "404" }, // 27
    .{ .name = ":status", .value = "503" }, // 28
    .{ .name = "accept", .value = "*/*" }, // 29
    .{ .name = "accept", .value = "application/dns-message" }, // 30
    .{ .name = "accept-encoding", .value = "gzip, deflate, br" }, // 31
    .{ .name = "accept-ranges", .value = "bytes" }, // 32
    .{ .name = "access-control-allow-headers", .value = "cache-control" }, // 33
    .{ .name = "access-control-allow-headers", .value = "content-type" }, // 34
    .{ .name = "access-control-allow-origin", .value = "*" }, // 35
    .{ .name = "cache-control", .value = "max-age=0" }, // 36
    .{ .name = "cache-control", .value = "max-age=2592000" }, // 37
    .{ .name = "cache-control", .value = "max-age=604800" }, // 38
    .{ .name = "cache-control", .value = "no-cache" }, // 39
    .{ .name = "cache-control", .value = "no-store" }, // 40
    .{ .name = "cache-control", .value = "public, max-age=31536000" }, // 41
    .{ .name = "content-encoding", .value = "br" }, // 42
    .{ .name = "content-encoding", .value = "gzip" }, // 43
    .{ .name = "content-type", .value = "application/dns-message" }, // 44
    .{ .name = "content-type", .value = "application/javascript" }, // 45
    .{ .name = "content-type", .value = "application/json" }, // 46
    .{ .name = "content-type", .value = "application/x-www-form-urlencoded" }, // 47
    .{ .name = "content-type", .value = "image/gif" }, // 48
    .{ .name = "content-type", .value = "image/jpeg" }, // 49
    .{ .name = "content-type", .value = "image/png" }, // 50
    .{ .name = "content-type", .value = "text/css" }, // 51
    .{ .name = "content-type", .value = "text/html; charset=utf-8" }, // 52
    .{ .name = "content-type", .value = "text/plain" }, // 53
    .{ .name = "content-type", .value = "text/plain;charset=utf-8" }, // 54
    .{ .name = "range", .value = "bytes=0-" }, // 55
    .{ .name = "strict-transport-security", .value = "max-age=31536000" }, // 56
    .{ .name = "strict-transport-security", .value = "max-age=31536000; includesubdomains" }, // 57
    .{ .name = "strict-transport-security", .value = "max-age=31536000; includesubdomains; preload" }, // 58
    .{ .name = "vary", .value = "accept-encoding" }, // 59
    .{ .name = "vary", .value = "origin" }, // 60
    .{ .name = "x-content-type-options", .value = "nosniff" }, // 61
    .{ .name = "x-xss-protection", .value = "1; mode=block" }, // 62
    .{ .name = ":status", .value = "100" }, // 63
    .{ .name = ":status", .value = "204" }, // 64
    .{ .name = ":status", .value = "206" }, // 65
    .{ .name = ":status", .value = "302" }, // 66
    .{ .name = ":status", .value = "400" }, // 67
    .{ .name = ":status", .value = "403" }, // 68
    .{ .name = ":status", .value = "421" }, // 69
    .{ .name = ":status", .value = "425" }, // 70
    .{ .name = ":status", .value = "500" }, // 71
    .{ .name = "accept-language", .value = "" }, // 72
    .{ .name = "access-control-allow-credentials", .value = "FALSE" }, // 73
    .{ .name = "access-control-allow-credentials", .value = "TRUE" }, // 74
    .{ .name = "access-control-allow-headers", .value = "*" }, // 75
    .{ .name = "access-control-allow-methods", .value = "get" }, // 76
    .{ .name = "access-control-allow-methods", .value = "get, post, options" }, // 77
    .{ .name = "access-control-allow-methods", .value = "options" }, // 78
    .{ .name = "access-control-expose-headers", .value = "content-length" }, // 79
    .{ .name = "access-control-request-headers", .value = "content-type" }, // 80
    .{ .name = "access-control-request-method", .value = "get" }, // 81
    .{ .name = "access-control-request-method", .value = "post" }, // 82
    .{ .name = "alt-svc", .value = "clear" }, // 83
    .{ .name = "authorization", .value = "" }, // 84
    .{ .name = "content-security-policy", .value = "script-src 'none'; object-src 'none'; base-uri 'none'" }, // 85
    .{ .name = "early-data", .value = "1" }, // 86
    .{ .name = "expect-ct", .value = "" }, // 87
    .{ .name = "forwarded", .value = "" }, // 88
    .{ .name = "if-range", .value = "" }, // 89
    .{ .name = "origin", .value = "" }, // 90
    .{ .name = "purpose", .value = "prefetch" }, // 91
    .{ .name = "server", .value = "" }, // 92
    .{ .name = "timing-allow-origin", .value = "*" }, // 93
    .{ .name = "upgrade-insecure-requests", .value = "1" }, // 94
    .{ .name = "user-agent", .value = "" }, // 95
    .{ .name = "x-forwarded-for", .value = "" }, // 96
    .{ .name = "x-frame-options", .value = "deny" }, // 97
    .{ .name = "x-frame-options", .value = "sameorigin" }, // 98
};

/// Static table entries used by name.
pub const static_index = struct {
    pub const content_length = 4;
    pub const status = 24;
    pub const status_200 = 25;
};

/// The peer broke RFC 9204; a connection error of type
/// QPACK_DECOMPRESSION_FAILED (§2.2).
pub const Error = error{QpackDecompressionFailed};

/// A name or a value as it was sent. `FieldIterator` has checked its Huffman
/// coding, so also one that is never decoded is valid.
pub const String = struct {
    bytes: []const u8,
    huffman_coded: bool = false,

    /// Copy the decoded string into `out`. `error.NoSpaceLeft` if it is longer.
    pub fn decode(self: String, out: []u8) (Error || error{NoSpaceLeft})![]u8 {
        if (self.huffman_coded) return huffman.decode(self.bytes, out) catch |err| switch (err) {
            error.NoSpaceLeft => |e| e,
            error.InvalidHuffman => error.QpackDecompressionFailed,
        };
        if (self.bytes.len > out.len) return error.NoSpaceLeft;
        @memcpy(out[0..self.bytes.len], self.bytes);
        return out[0..self.bytes.len];
    }

    /// Like `decode`, but fill `out` with the start of a longer string. That is
    /// enough to compare it with strings shorter than `out`.
    pub fn decodePrefix(self: String, out: []u8) Error![]u8 {
        const part = String{
            .bytes = if (self.huffman_coded) self.bytes else self.bytes[0..@min(self.bytes.len, out.len)],
            .huffman_coded = self.huffman_coded,
        };
        return part.decode(out) catch |err| switch (err) {
            // The Huffman decoder stops when `out` is full.
            error.NoSpaceLeft => out,
            error.QpackDecompressionFailed => |e| e,
        };
    }
};

pub const Field = struct { name: String, value: String };

/// Check a whole field section. A fault in it concerns the connection, so it
/// comes before anything that is wrong with the message.
pub fn validate(section: []const u8) Error!void {
    var fields = try FieldIterator.init(section);
    while (try fields.next()) |_| {}
}

pub const FieldIterator = struct {
    section: []const u8,
    off: usize,

    /// Start reading an encoded field section (RFC 9204 §4.5.1).
    pub fn init(section: []const u8) Error!FieldIterator {
        var self = FieldIterator{ .section = section, .off = 0 };
        // A Required Insert Count above 0 needs a dynamic table.
        if (try self.int(8) != 0) return error.QpackDecompressionFailed;
        // With a set sign bit the Base would be negative.
        if (try self.peek() & 0x80 != 0) return error.QpackDecompressionFailed;
        _ = try self.int(7);
        return self;
    }

    /// The next field line (RFC 9204 §4.5.2 to §4.5.6), or null at the end.
    pub fn next(self: *FieldIterator) Error!?Field {
        if (self.off == self.section.len) return null;
        const first = try self.peek();
        if (first & 0x80 != 0) {
            // Indexed Field Line: 1 T Index(6+)
            if (first & 0x40 == 0) return error.QpackDecompressionFailed;
            const entry = try staticEntry(try self.int(6));
            return .{ .name = .{ .bytes = entry.name }, .value = .{ .bytes = entry.value } };
        }
        if (first & 0x40 != 0) {
            // Literal Field Line with Name Reference: 0 1 N T NameIndex(4+)
            if (first & 0x10 == 0) return error.QpackDecompressionFailed;
            const entry = try staticEntry(try self.int(4));
            return .{ .name = .{ .bytes = entry.name }, .value = try self.string(7) };
        }
        if (first & 0x20 != 0) {
            // Literal Field Line with Literal Name: 0 0 1 N H NameLen(3+)
            const name = try self.string(3);
            return .{ .name = name, .value = try self.string(7) };
        }
        // Both post-base forms refer to the dynamic table.
        return error.QpackDecompressionFailed;
    }

    fn staticEntry(index: u64) Error!Entry {
        if (index >= static_table.len) return error.QpackDecompressionFailed;
        return static_table[@intCast(index)];
    }

    fn peek(self: *const FieldIterator) Error!u8 {
        if (self.off >= self.section.len) return error.QpackDecompressionFailed;
        return self.section[self.off];
    }

    /// A string literal whose length has a `prefix_bits` prefix. The Huffman
    /// flag is the bit above the prefix (RFC 9204 §4.1.2).
    fn string(self: *FieldIterator, prefix_bits: u4) Error!String {
        const coded = (try self.peek() >> @intCast(prefix_bits)) & 1 != 0;
        const len = try self.int(prefix_bits);
        if (len > self.section.len - self.off) return error.QpackDecompressionFailed;
        const start = self.off;
        self.off += @intCast(len);
        const bytes = self.section[start..self.off];
        if (coded) huffman.validate(bytes) catch return error.QpackDecompressionFailed;
        return .{ .bytes = bytes, .huffman_coded = coded };
    }

    /// A prefixed integer (RFC 7541 §5.1) of at most 62 bits (RFC 9204 §4.1.1).
    fn int(self: *FieldIterator, prefix_bits: u4) Error!u64 {
        const max: u8 = @intCast((@as(u16, 1) << prefix_bits) - 1);
        var value: u64 = try self.peek() & max;
        self.off += 1;
        if (value < max) return value;
        var shift: u6 = 0;
        while (true) : (shift += 7) {
            // Nine groups hold 63 bits. More are never needed.
            if (shift > 56) return error.QpackDecompressionFailed;
            const byte = try self.peek();
            self.off += 1;
            value += @as(u64, byte & 0x7f) << shift;
            if (byte & 0x80 == 0) break;
        }
        if (value >= 1 << 62) return error.QpackDecompressionFailed;
        return value;
    }
};

/// Append a field line with the name of static entry `index` and a literal
/// value. Returns the length, or `error.NoSpaceLeft`.
pub fn encodeStaticName(index: u64, value: []const u8, out: []u8) error{NoSpaceLeft}!usize {
    var name = [_]u8{0} ** 11;
    name[0] = 0x50; // 0 1 N=0 T=1
    const name_len = h3v.encPref(index, &name, 4);
    var length = [_]u8{0} ** 11; // H=0
    const length_len = h3v.encPref(value.len, &length, 7);
    const total = name_len + length_len + value.len;
    if (total > out.len) return error.NoSpaceLeft;
    @memcpy(out[0..name_len], name[0..name_len]);
    @memcpy(out[name_len..][0..length_len], length[0..length_len]);
    @memcpy(out[name_len + length_len ..][0..value.len], value);
    return total;
}
