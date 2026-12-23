const std = @import("std");
const tls13 = @import("quic_tls13");
const ks = @import("quic_tls");
const test_certs = @import("helpers/test_ed25519_certs.zig");

const alloc = std.testing.allocator;
const Context = tls13.Context;
const Level = tls13.EncryptionLevel;

// RFC 8446 §7.5 defines the TLS exporter interface, while §4.6.3 and §7.2
// describe Key Update. Both are checked on a client and a server that completed
// a real handshake with each other: what one end derives, the other must too.
//
// QUIC itself never sends a TLS KeyUpdate (RFC 9001 §6); it refuses one in
// tests/test_handshake_order.zig, and its own key update is in
// tests/test_key_update_lifecycle.zig. This file covers the TLS package.

fn initContext(role: tls13.Role) !Context {
    // An empty extension body is valid: every parameter then has its default.
    return Context.init(.{
        .allocator = alloc,
        .role = role,
        // Only the scheme that fits the certificate: until TLS chooses the
        // scheme by the key type, a server needs a P-256 certificate if ECDSA
        // is offered too (SONNY-8386).
        .supported_signature_schemes = &.{.ed25519},
        // The client checks the certificate, which is self-signed.
        .trusted_ca_der = if (role == .Client) &.{test_certs.server_cert_der} else null,
        .server_name = if (role == .Client) "ed25519.example.com" else null,
        .server_cert_der = if (role == .Server) test_certs.server_cert_der else null,
        .server_key_der = if (role == .Server) test_certs.server_key_der else null,
        .quic_transport_parameters = &.{},
    }, .{});
}

/// Deliver what `from` has queued at `level` to `to`.
fn relay(from: *Context, to: *Context, level: Level) !void {
    const bytes = try from.pollCrypto(alloc, level);
    defer alloc.free(bytes);
    try std.testing.expect(bytes.len > 0);
    try to.processCrypto(level, bytes);
}

fn completeHandshake(client: *Context, server: *Context) !void {
    try client.startClientHandshake();
    try relay(client, server, .Initial);
    try relay(server, client, .Initial);
    try relay(server, client, .Handshake);
    try relay(client, server, .Handshake);
    try std.testing.expect(client.handshakeComplete());
    try std.testing.expect(server.handshakeComplete());
}

fn appSecret(ctx: *Context, dir: tls13.TrafficDirection) ks.Secret {
    return ctx.secrets.slot(.Application, dir).value;
}

fn expectSameSecret(a: ks.Secret, b: ks.Secret) !void {
    try std.testing.expectEqualSlices(u8, a.slice(), b.slice());
}

test "exporter gives both ends the same secret after the handshake" {
    var client = try initContext(.Client);
    defer client.deinit();
    var server = try initContext(.Server);
    defer server.deinit();

    var from_client: [32]u8 = undefined;
    try std.testing.expectError(tls13.HandshakeError.UnexpectedMessage, client.exportSecret("test label", &from_client));

    try completeHandshake(&client, &server);
    try client.exportSecret("test label", &from_client);
    var again: [32]u8 = undefined;
    try client.exportSecret("test label", &again);
    try std.testing.expectEqualSlices(u8, &from_client, &again);
    var from_server: [32]u8 = undefined;
    try server.exportSecret("test label", &from_server);
    try std.testing.expectEqualSlices(u8, &from_client, &from_server);

    var other_label: [32]u8 = undefined;
    try client.exportSecret("other label", &other_label);
    try std.testing.expect(!std.mem.eql(u8, &from_client, &other_label));
}

test "key update rotates send and recv secrets" {
    var client = try initContext(.Client);
    defer client.deinit();
    var server = try initContext(.Server);
    defer server.deinit();
    try completeHandshake(&client, &server);

    const send_before = appSecret(&client, .send);
    const recv_before = appSecret(&client, .recv);
    try expectSameSecret(send_before, appSecret(&server, .recv));
    try expectSameSecret(recv_before, appSecret(&server, .send));

    // The client updates its keys and asks the server to do the same.
    try client.sendKeyUpdate(true);
    try relay(&client, &server, .Application);
    try relay(&server, &client, .Application);

    const hash = client.secrets.slot(.Application, .send).hash;
    const send_after = appSecret(&client, .send);
    const recv_after = appSecret(&client, .recv);
    try expectSameSecret(ks.updateTrafficSecretHash(hash, &send_before), send_after);
    try expectSameSecret(ks.updateTrafficSecretHash(hash, &recv_before), recv_after);
    try std.testing.expect(!std.mem.eql(u8, send_before.slice(), send_after.slice()));
    try std.testing.expect(!std.mem.eql(u8, recv_before.slice(), recv_after.slice()));
    try expectSameSecret(send_after, appSecret(&server, .recv));
    try expectSameSecret(recv_after, appSecret(&server, .send));
    for ([_]*Context{ &client, &server }) |ctx| {
        try std.testing.expectEqual(@as(u32, 2), ctx.getKeyGeneration(.Application, .send));
        try std.testing.expectEqual(@as(u32, 2), ctx.getKeyGeneration(.Application, .recv));
    }
}
