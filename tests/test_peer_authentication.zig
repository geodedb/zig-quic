// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 CodePros
//
//! The peer's Finished proves only that the peer took part in this key
//! exchange. Its identity is proven by Certificate and CertificateVerify
//! (RFC 8446 §4.4). These tests run real endpoints over loopback UDP and
//! check that a handshake without that proof never completes.

const std = @import("std");
const testing = std.testing;
const support = @import("peer_auth_support.zig");
const handshake = @import("handshake_integration");
const test_certs = @import("test_certs");

const alpn = support.alpn;
const nowMs = support.nowMs;
const skipUnsupported = support.skipUnsupported;
const Identity = support.Identity;
const Pair = support.Pair;

test "client rejects a server flight without Certificate and CertificateVerify" {
    try skipUnsupported();
    var pair = Pair{
        .server_cfg = .{
            .alpn = &alpn,
            .inline_server_cert_der = test_certs.server_cert_der,
            .inline_server_priv_p256 = test_certs.server_key_der,
        },
        .client_cfg = .{ .alpn = &alpn, .inline_ca_chain_der = &.{test_certs.server_cert_der} },
    };
    try pair.start();
    defer pair.stop();

    var t = try support.Transcript.capture(&pair);
    defer t.deinit();
    const server_conn = pair.accepted.?;

    // An attacker that runs the key exchange itself knows the server handshake
    // secret, so it can compute a valid Finished over ClientHello, ServerHello
    // and EncryptedExtensions without holding any certificate.
    var forged: std.ArrayList(u8) = .empty;
    defer forged.deinit(testing.allocator);
    try forged.appendSlice(testing.allocator, try support.message(t.server_flight, 8));
    try support.appendFinished(&forged, server_conn, &.{ t.client_hello, t.server_hello });

    const conn = pair.conn;
    conn.peer_initial_scid = server_conn.our_scid;
    conn.peer_initial_scid_set = true;
    conn.expected_rx_dcid_len = null;
    handshake.setCurrentConnection(conn);
    defer handshake.clearCurrentConnection();
    _ = try conn.handleInitialCrypto(&pair.client.allocator, 0, t.server_hello);
    try testing.expectError(
        // The order guard refuses Finished before TLS sees it.
        error.UnexpectedMessage,
        conn.handleHandshakeCrypto(&pair.client.allocator, 0, forged.items),
    );
    try testing.expect(!conn.peer_finished_verified);
    try testing.expect(!conn.hasConfirmedAppTxKeys());
}

const MtlsResult = struct {
    client_error: ?anyerror,
    server_error: ?anyerror,
    server_accepted_peer: bool,
    server_closed: bool,
    client_confirmed: bool,
    client_closed: bool,
};

/// Run one handshake against a server that requires a client certificate.
fn runMtls(server: Identity, client_ca: []const u8, client: ?Identity) !MtlsResult {
    const client_anchors = [_][]const u8{client_ca};
    const server_anchors = [_][]const u8{server.ca};
    var pair = Pair{
        .server_cfg = .{
            .alpn = &alpn,
            .inline_server_cert_der = server.cert,
            .inline_server_priv_p256 = server.key,
            .require_client_cert = true,
            .inline_client_ca_der = &client_anchors,
        },
        .client_cfg = .{
            .alpn = &alpn,
            .inline_ca_chain_der = &server_anchors,
            .inline_client_cert_der = if (client) |c| c.cert else null,
            .inline_client_priv_key = if (client) |c| c.key else null,
        },
    };
    try pair.start();
    defer pair.stop();

    const deadline = nowMs() + support.exchange_timeout_ms;
    while (nowMs() < deadline) {
        try pair.poll();
        const s = pair.accepted orelse continue;
        if (pair.conn.handshake_done_seen or (s.closed and pair.conn.closed)) break;
    }
    const s = pair.accepted orelse return error.ServerDidNotAccept;
    return .{
        .client_error = pair.conn.last_handshake_error,
        .server_error = s.last_handshake_error,
        .server_accepted_peer = s.peer_finished_verified,
        .server_closed = s.closed,
        .client_confirmed = pair.conn.handshake_done_seen,
        .client_closed = pair.conn.closed,
    };
}

fn expectRefused(result: MtlsResult, reason: anyerror) !void {
    // The client's own handshake succeeded; the server ended the connection.
    try testing.expectEqual(@as(?anyerror, error.ConnectionClosedByPeer), result.client_error);
    try testing.expectEqual(@as(?anyerror, reason), result.server_error);
    try testing.expect(!result.server_accepted_peer);
    try testing.expect(!result.client_confirmed);
    try testing.expect(result.server_closed);
    // The client learns about the refusal instead of waiting for a timeout.
    try testing.expect(result.client_closed);
}

test "server requiring a client certificate refuses a client that sends none" {
    try skipUnsupported();
    const id = try Identity.create();
    defer id.deinit();
    // TLS refuses the empty Certificate itself, before Finished.
    try expectRefused(try runMtls(id, id.ca, null), error.ClientCertificateRequired);
}

test "server requiring a client certificate refuses one from another CA" {
    try skipUnsupported();
    const id = try Identity.create();
    defer id.deinit();
    const other = try Identity.create();
    defer other.deinit();
    try expectRefused(try runMtls(id, other.ca, id), error.CertificateValidationFailed);
}

test "server requiring a client certificate accepts a client that proves one" {
    try skipUnsupported();
    const id = try Identity.create();
    defer id.deinit();
    const result = try runMtls(id, id.ca, id);
    try testing.expectEqual(@as(?anyerror, null), result.client_error);
    try testing.expectEqual(@as(?anyerror, null), result.server_error);
    try testing.expect(result.server_accepted_peer);
    try testing.expect(result.client_confirmed);
    try testing.expect(!result.server_closed);
}

/// Run a handshake that `refuser` ends, and check the code it sends.
fn expectCloseCode(pair: *Pair, refuser: enum { client, server }, code: u64) !void {
    const ep = if (refuser == .client) &pair.client else &pair.server;
    ep.test_capture_enabled = true;
    const deadline = nowMs() + support.exchange_timeout_ms;
    const conn = while (nowMs() < deadline) {
        try pair.poll();
        const conn = if (refuser == .client) pair.conn else pair.accepted orelse continue;
        if (conn.closed) break conn;
    } else return error.NotClosed;
    try support.expectHandshakeClose(ep, conn, code);
}

test "the server names the TLS alert when it refuses a client certificate" {
    try skipUnsupported();
    const id = try Identity.create();
    defer id.deinit();
    const other = try Identity.create();
    defer other.deinit();
    const Case = struct { ca: []const u8, client: ?Identity, code: u64 };
    const cases = [_]Case{
        .{ .ca = id.ca, .client = null, .code = 0x0100 + 116 }, // certificate_required
        .{ .ca = other.ca, .client = id, .code = 0x0100 + 42 }, // bad_certificate
    };
    for (cases) |case| {
        const client_anchors = [_][]const u8{case.ca};
        const server_anchors = [_][]const u8{id.ca};
        var pair = Pair{
            .server_cfg = .{
                .alpn = &alpn,
                .inline_server_cert_der = id.cert,
                .inline_server_priv_p256 = id.key,
                .require_client_cert = true,
                .inline_client_ca_der = &client_anchors,
            },
            .client_cfg = .{
                .alpn = &alpn,
                .inline_ca_chain_der = &server_anchors,
                .inline_client_cert_der = if (case.client) |c| c.cert else null,
                .inline_client_priv_key = if (case.client) |c| c.key else null,
            },
        };
        try pair.start();
        defer pair.stop();
        try expectCloseCode(&pair, .server, case.code);
    }
}

/// Hold back the server's Handshake packets until the client has read
/// ServerHello, then send what `change` makes of them.
fn replaceServerFlight(pair: *Pair, fault: *support.SendFault, comptime change: fn ([]u8) anyerror![]u8) !void {
    fault.hold_handshake = true;
    const deadline = nowMs() + support.exchange_timeout_ms;
    while (nowMs() < deadline and pair.conn.hs_rx_keys == null) try pair.poll();
    const s = pair.accepted orelse return error.ServerDidNotAccept;
    const flight = try testing.allocator.dupe(u8, s.crypto_retx_handshake orelse return error.MissingServerFlight);
    defer testing.allocator.free(flight);
    const changed = try change(flight);
    fault.hold_handshake = false;
    testing.allocator.free(s.crypto_retx_handshake.?);
    s.crypto_retx_handshake = null;
    s.crypto_tx_off_handshake = 0;
    try s.sendHandshakeCrypto(changed);
}

/// EncryptedExtensions with max_udp_payload_size 100; at least 1200 is
/// required (RFC 9000 §18.2).
fn badTransportParameter(flight: []u8) anyerror![]u8 {
    const extensions = @constCast(try support.message(flight, 8));
    const at = std.mem.indexOf(u8, extensions, &.{ 0x03, 0x02, 0x44, 0xb0 }) orelse return error.ParameterNotFound;
    extensions[at + 2 ..][0..2].* = .{ 0x40, 100 };
    return extensions;
}

/// Finished as the first Handshake message.
fn unexpectedFinished(flight: []u8) anyerror![]u8 {
    return @constCast(try support.message(flight, support.msg.finished));
}

test "the client names the reason when it refuses the server's messages" {
    try skipUnsupported();
    inline for (.{
        .{ badTransportParameter, 0x08 }, // TRANSPORT_PARAMETER_ERROR
        .{ unexpectedFinished, 0x0100 + 10 }, // unexpected_message
    }) |case| {
        errdefer std.debug.print("expected code 0x{x}\n", .{case[1]});
        var pair = Pair{
            .server_cfg = .{
                .alpn = &alpn,
                .inline_server_cert_der = test_certs.server_cert_der,
                .inline_server_priv_p256 = test_certs.server_key_der,
            },
            .client_cfg = .{ .alpn = &alpn, .inline_ca_chain_der = &.{test_certs.server_cert_der} },
        };
        try pair.start();
        defer pair.stop();
        var fault: support.SendFault = undefined;
        fault.install(&pair.server, 0);
        defer fault.remove();
        try replaceServerFlight(&pair, &fault, case[0]);
        try expectCloseCode(&pair, .client, case[1]);
    }
}
