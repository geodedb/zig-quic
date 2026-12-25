// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 CodePros

//! Builds the ClientHello messages (RFC 8446 §4.1.2) that the TLS context
//! tests send to a server.

const std = @import("std");
const compat = @import("compat");
const ks = @import("quic_tls");
const transport_params = @import("quic_transport_params");

const Bytes = std.ArrayList(u8);

/// ed25519 and ecdsa_secp256r1_sha256.
pub const default_signature_schemes = [_]u16{ 0x0807, 0x0403 };

const x25519_group: u16 = 0x001d;

/// Extension types (RFC 8446 §4.2, RFC 7301, RFC 9001 §8.2).
const ext = struct {
    const supported_groups: u16 = 0x000a;
    const signature_algorithms: u16 = 0x000d;
    const alpn: u16 = 0x0010;
    const pre_shared_key: u16 = 0x0029;
    const supported_versions: u16 = 0x002b;
    const cookie: u16 = 0x002c;
    const psk_key_exchange_modes: u16 = 0x002d;
    const key_share: u16 = 0x0033;
    const quic_transport_parameters: u16 = 0x0039;
};

pub const Options = struct {
    alpn: ?[]const []const u8 = null,
    signature_schemes: []const u16 = default_signature_schemes[0..],
    psk_identity: ?[]const u8 = null,
    key_share_group: u16 = x25519_group,
    key_share_bytes: []const u8,
    /// Null picks one. The second ClientHello repeats the first one's.
    random: ?[32]u8 = null,
    /// Echo of the cookie in a HelloRetryRequest.
    cookie: ?[]const u8 = null,
    /// RFC 9001 §8.2 makes the extension mandatory.
    with_transport_params: bool = true,
};

/// The message with its handshake header. The caller frees it.
pub fn build(alloc: std.mem.Allocator, options: Options) ![]u8 {
    var extensions: Bytes = .empty;
    defer extensions.deinit(alloc);
    try appendExtensions(&extensions, alloc, options);

    var random: [32]u8 = undefined;
    if (options.random) |fixed| random = fixed else compat.randomBytes(&random);

    var body: Bytes = .empty;
    defer body.deinit(alloc);
    try body.appendSlice(alloc, &.{ 0x03, 0x03 }); // legacy_version
    try body.appendSlice(alloc, &random);
    try body.append(alloc, 0); // no session ID
    try body.appendSlice(alloc, &.{ 0x00, 0x02, 0x13, 0x01 }); // TLS_AES_128_GCM_SHA256
    try body.appendSlice(alloc, &.{ 0x01, 0x00 }); // no compression
    try appendVector(&body, alloc, extensions.items);

    const message = try alloc.alloc(u8, 4 + body.items.len);
    message[0] = 0x01; // client_hello
    std.mem.writeInt(u24, message[1..4], @intCast(body.items.len), .big);
    @memcpy(message[4..], body.items);
    return message;
}

pub fn x25519PublicKey() ![32]u8 {
    var sk: [32]u8 = undefined;
    compat.randomBytes(&sk);
    return std.crypto.dh.X25519.recoverPublicKey(sk);
}

/// A ClientHello with a fresh X25519 share.
pub fn buildStandard(
    alloc: std.mem.Allocator,
    alpn: ?[]const []const u8,
    signature_schemes: []const u16,
    psk_identity: ?[]const u8,
) ![]u8 {
    const pk = try x25519PublicKey();
    return build(alloc, .{
        .alpn = alpn,
        .signature_schemes = signature_schemes,
        .psk_identity = psk_identity,
        .key_share_bytes = &pk,
    });
}

fn appendExtensions(out: *Bytes, alloc: std.mem.Allocator, options: Options) !void {
    try appendExtension(out, alloc, ext.supported_versions, &.{ 0x02, 0x03, 0x04 }); // TLS 1.3
    try appendSupportedGroups(out, alloc, options.key_share_group);
    if (options.signature_schemes.len != 0) try appendSignatureSchemes(out, alloc, options.signature_schemes);
    try appendKeyShare(out, alloc, options.key_share_group, options.key_share_bytes);
    if (options.alpn) |names| {
        if (names.len != 0) try appendAlpn(out, alloc, names);
    }
    if (options.with_transport_params) try appendTransportParams(out, alloc);
    if (options.cookie) |cookie| try appendVectorExtension(out, alloc, ext.cookie, cookie);
    // pre_shared_key has to be the last extension (RFC 8446 §4.2.11).
    if (options.psk_identity) |identity| try appendPreSharedKey(out, alloc, identity);
}

fn appendSupportedGroups(out: *Bytes, alloc: std.mem.Allocator, group: u16) !void {
    var groups: Bytes = .empty;
    defer groups.deinit(alloc);
    try appendU16(&groups, alloc, group);
    // Also name x25519, so that the server can ask for it with a retry.
    if (group != x25519_group) try appendU16(&groups, alloc, x25519_group);
    try appendVectorExtension(out, alloc, ext.supported_groups, groups.items);
}

fn appendSignatureSchemes(out: *Bytes, alloc: std.mem.Allocator, schemes: []const u16) !void {
    var list: Bytes = .empty;
    defer list.deinit(alloc);
    for (schemes) |scheme| try appendU16(&list, alloc, scheme);
    try appendVectorExtension(out, alloc, ext.signature_algorithms, list.items);
}

fn appendKeyShare(out: *Bytes, alloc: std.mem.Allocator, group: u16, key: []const u8) !void {
    var entry: Bytes = .empty;
    defer entry.deinit(alloc);
    try appendU16(&entry, alloc, group);
    try appendVector(&entry, alloc, key);
    try appendVectorExtension(out, alloc, ext.key_share, entry.items);
}

fn appendAlpn(out: *Bytes, alloc: std.mem.Allocator, names: []const []const u8) !void {
    var list: Bytes = .empty;
    defer list.deinit(alloc);
    for (names) |name| {
        std.debug.assert(name.len != 0 and name.len <= std.math.maxInt(u8));
        try list.append(alloc, @intCast(name.len));
        try list.appendSlice(alloc, name);
    }
    try appendVectorExtension(out, alloc, ext.alpn, list.items);
}

/// The client has an empty connection ID, which it must still name
/// (RFC 9000 §7.3).
fn appendTransportParams(out: *Bytes, alloc: std.mem.Allocator) !void {
    var params = transport_params.TransportParams{
        .max_idle_timeout = 30,
        .initial_max_data = 65536,
        .initial_max_stream_data_bidi_local = 32768,
        .initial_max_streams_bidi = 4,
        .initial_source_connection_id = &.{},
    };
    const encoded = try params.encode(alloc);
    defer alloc.free(encoded);
    try appendExtension(out, alloc, ext.quic_transport_parameters, encoded);
}

/// One identity with a binder of zeros, which no server accepts.
fn appendPreSharedKey(out: *Bytes, alloc: std.mem.Allocator, identity: []const u8) !void {
    try appendExtension(out, alloc, ext.psk_key_exchange_modes, &.{ 0x01, 0x01 }); // psk_dhe_ke

    var identities: Bytes = .empty;
    defer identities.deinit(alloc);
    try appendVector(&identities, alloc, identity);
    try identities.appendSlice(alloc, &.{ 0, 0, 0, 0 }); // obfuscated_ticket_age

    const binder = [_]u8{ks.H.digest_length} ++ [_]u8{0} ** ks.H.digest_length;

    var offer: Bytes = .empty;
    defer offer.deinit(alloc);
    try appendVector(&offer, alloc, identities.items);
    try appendVector(&offer, alloc, &binder);
    try appendExtension(out, alloc, ext.pre_shared_key, offer.items);
}

fn appendU16(out: *Bytes, alloc: std.mem.Allocator, value: u16) !void {
    var bytes: [2]u8 = undefined;
    std.mem.writeInt(u16, &bytes, value, .big);
    try out.appendSlice(alloc, &bytes);
}

/// `data` after its length in two bytes.
fn appendVector(out: *Bytes, alloc: std.mem.Allocator, data: []const u8) !void {
    try appendU16(out, alloc, std.math.cast(u16, data.len) orelse return error.VectorTooLong);
    try out.appendSlice(alloc, data);
}

fn appendExtension(out: *Bytes, alloc: std.mem.Allocator, extension_type: u16, data: []const u8) !void {
    try appendU16(out, alloc, extension_type);
    try appendVector(out, alloc, data);
}

/// An extension that consists of one vector.
fn appendVectorExtension(out: *Bytes, alloc: std.mem.Allocator, extension_type: u16, data: []const u8) !void {
    var vector: Bytes = .empty;
    defer vector.deinit(alloc);
    try appendVector(&vector, alloc, data);
    try appendExtension(out, alloc, extension_type, vector.items);
}
