// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2024-2025 CodePros

//! Address validation tokens (RFC 9000 §8.1).
//!
//! A server recognizes a token by its HMAC, and the kind of token by its first
//! byte (§8.1.1). What a token is bound to depends on the kind:
//! - Retry (§8.1.2): the client's address and port, and the connection ID that
//!   the server chose for the Retry packet.
//! - NEW_TOKEN (§8.1.3): the client's address only. The port of a later
//!   connection is unlikely to be the same.
//!
//! Layout: kind (1), time of issue and expiry in ms since the epoch (8 each),
//! port (2), then address, original DCID and Retry SCID, each behind its length
//! (1), then the HMAC-SHA256 (32) over a label and all of it. Integers are
//! big-endian. Clients treat a token as opaque, so the layout may change between
//! releases. A change needs a new version in Kind.label.

const std = @import("std");
const backend = @import("crypto_backend");

pub const RetryTokenCache = @import("retry_token_cache.zig").RetryTokenCache;

const mac_len = 32;
const max_cid_len = 20; // RFC 9000 §17.2
const fixed_len = 1 + 8 + 8 + 2; // kind, time of issue, expiry, port
const max_signed_len = fixed_len + (1 + 16) + 2 * (1 + max_cid_len);

/// How far ahead the clock of another server that shares the secret may be.
/// Servers that use NTP differ by much less. A token from further in the future
/// was issued by a clock that was wrong, and would outlive its lifetime.
const max_clock_skew_ms = 5_000;

/// The first byte of a token.
const Kind = enum(u8) {
    retry = 1,
    new_token = 2,

    /// Goes into the HMAC in front of the token, so that a token of one kind or
    /// layout never authenticates as another. Up to v0.1.60 (version 1) there
    /// was no label: servers of that release refuse these tokens, and the
    /// reverse.
    fn label(self: Kind) []const u8 {
        return switch (self) {
            .retry => "zig-quic token v2 retry",
            .new_token => "zig-quic token v2 new_token",
        };
    }
};

const Fields = struct {
    issued_ms: u64,
    expiry_ms: u64,
    port: u16 = 0,
    ip: []const u8,
    original_dcid: []const u8 = "",
    retry_scid: []const u8 = "",
};

/// What a Retry token is bound to.
pub const RetryBinding = struct {
    ip: []const u8,
    port: u16,
    /// The Source Connection ID of the Retry packet, which the client uses as
    /// the Destination Connection ID from then on.
    retry_scid: []const u8,
};

pub const RetryToken = struct {
    /// Identifies the token in a RetryTokenCache.
    id: RetryTokenCache.Id,
    expiry_ms: u64,
    /// The Destination Connection ID of the client's first Initial packet.
    /// Points into the token.
    original_dcid: []const u8,
};

pub const RetryCheck = union(enum) {
    valid: RetryToken,
    /// A Retry token of this server that has expired, that was issued in the
    /// future, or that belongs to another address, port or connection ID. The client that sends it has
    /// used up its one Retry (RFC 9000 §8.1.2).
    refused,
    /// Anything else. It counts as no token (RFC 9000 §8.1.3).
    not_retry,
};

/// Create a Retry token. The caller frees it.
pub fn encodeRetry(
    allocator: std.mem.Allocator,
    binding: RetryBinding,
    original_dcid: []const u8,
    secret: []const u8,
    now_ms: u64,
    validity_ms: u64,
) ![]u8 {
    return seal(allocator, .retry, .{
        .issued_ms = now_ms,
        .expiry_ms = now_ms +| validity_ms,
        .port = binding.port,
        .ip = binding.ip,
        .original_dcid = original_dcid,
        .retry_scid = binding.retry_scid,
    }, secret);
}

pub fn checkRetry(token: []const u8, binding: RetryBinding, secret: []const u8, now_ms: u64) RetryCheck {
    const fields = open(token, .retry, secret) orelse return .not_retry;
    var port: [2]u8 = undefined;
    var bound_port: [2]u8 = undefined;
    std.mem.writeInt(u16, &port, binding.port, .big);
    std.mem.writeInt(u16, &bound_port, fields.port, .big);
    const same_ip = eqlConstantTime(fields.ip, binding.ip);
    const same_port = eqlConstantTime(&bound_port, &port);
    const same_cid = eqlConstantTime(fields.retry_scid, binding.retry_scid);
    if (!same_ip or !same_port or !same_cid or !isCurrent(fields, now_ms)) return .refused;
    return .{ .valid = .{
        .id = token[token.len - mac_len ..][0..@sizeOf(RetryTokenCache.Id)].*,
        .expiry_ms = fields.expiry_ms,
        .original_dcid = fields.original_dcid,
    } };
}

/// Create a token for a NEW_TOKEN frame. The caller frees it.
///
/// No endpoint sends NEW_TOKEN frames yet (NEWGAP-08). One that does must also
/// make each token unique across all clients (RFC 9000 §8.1.3): this one is
/// the same for two calls with equal arguments.
pub fn encodeNewToken(allocator: std.mem.Allocator, ip: []const u8, secret: []const u8, now_ms: u64, validity_ms: u64) ![]u8 {
    return seal(allocator, .new_token, .{ .issued_ms = now_ms, .expiry_ms = now_ms +| validity_ms, .ip = ip }, secret);
}

pub fn verifyNewToken(token: []const u8, ip: []const u8, secret: []const u8, now_ms: u64) bool {
    const fields = open(token, .new_token, secret) orelse return false;
    return eqlConstantTime(fields.ip, ip) and isCurrent(fields, now_ms);
}

fn isCurrent(fields: Fields, now_ms: u64) bool {
    return fields.issued_ms <= now_ms +| max_clock_skew_ms and now_ms <= fields.expiry_ms;
}

/// The HMAC over the label of `kind` and the signed part of a token.
fn authenticate(kind: Kind, signed: []const u8, secret: []const u8, mac: *[mac_len]u8) !void {
    var buf: [32 + max_signed_len]u8 = undefined;
    const label = kind.label();
    @memcpy(buf[0..label.len], label);
    @memcpy(buf[label.len..][0..signed.len], signed);
    _ = backend.Mac.hmac(.sha256, secret, buf[0 .. label.len + signed.len], mac) catch return error.HmacFailed;
}

fn seal(allocator: std.mem.Allocator, kind: Kind, fields: Fields, secret: []const u8) ![]u8 {
    if (fields.ip.len != 4 and fields.ip.len != 16) return error.InvalidIpLength;
    if (fields.original_dcid.len > max_cid_len or fields.retry_scid.len > max_cid_len) return error.InvalidCidLength;

    const parts = [_][]const u8{ fields.ip, fields.original_dcid, fields.retry_scid };
    var signed_len: usize = fixed_len;
    for (parts) |part| signed_len += 1 + part.len;
    const token = try allocator.alloc(u8, signed_len + mac_len);
    errdefer allocator.free(token);

    token[0] = @intFromEnum(kind);
    std.mem.writeInt(u64, token[1..9], fields.issued_ms, .big);
    std.mem.writeInt(u64, token[9..17], fields.expiry_ms, .big);
    std.mem.writeInt(u16, token[17..19], fields.port, .big);
    var pos: usize = fixed_len;
    for (parts) |part| {
        token[pos] = @intCast(part.len);
        @memcpy(token[pos + 1 ..][0..part.len], part);
        pos += 1 + part.len;
    }
    try authenticate(kind, token[0..signed_len], secret, token[signed_len..][0..mac_len]);
    return token;
}

/// The fields of a token that was sealed as `kind` with `secret`. Nothing in the
/// token but its length is looked at before its HMAC is verified. The slices
/// point into `token`.
fn open(token: []const u8, kind: Kind, secret: []const u8) ?Fields {
    if (token.len < fixed_len + mac_len or token.len > max_signed_len + mac_len) return null;
    const signed = token[0 .. token.len - mac_len];
    var mac: [mac_len]u8 = undefined;
    authenticate(kind, signed, secret, &mac) catch return null;
    // fips-exempt: non-security — constant-time compare, not a FIPS algorithm.
    if (!std.crypto.timing_safe.eql([mac_len]u8, mac, token[signed.len..][0..mac_len].*)) return null;

    // seal wrote it, so these checks only guard the slices.
    var parts: [3][]const u8 = undefined;
    var pos: usize = fixed_len;
    for (&parts) |*part| {
        if (pos >= signed.len) return null;
        const len = signed[pos];
        pos += 1;
        if (len > signed.len - pos) return null;
        part.* = signed[pos..][0..len];
        pos += len;
    }
    if (pos != signed.len) return null;
    return .{
        .issued_ms = std.mem.readInt(u64, signed[1..9], .big),
        .expiry_ms = std.mem.readInt(u64, signed[9..17], .big),
        .port = std.mem.readInt(u16, signed[17..19], .big),
        .ip = parts[0],
        .original_dcid = parts[1],
        .retry_scid = parts[2],
    };
}

/// Only the lengths, which are not secret, affect how long this takes.
fn eqlConstantTime(a: []const u8, b: []const u8) bool {
    if (a.len != b.len) return false;
    var diff: u8 = 0;
    for (a, b) |x, y| diff |= x ^ y;
    return diff == 0;
}
