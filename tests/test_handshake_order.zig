// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 CodePros
//
//! CertificateVerify proves the certificate that came before it. A peer that
//! can send another Certificate afterwards takes over an identity it never
//! proved (RFC 8446 §4.4). These tests act as such a peer: they run a real
//! loopback handshake, replace one flight, and give it a valid Finished.

const std = @import("std");
const testing = std.testing;
const frame = @import("quic_frame");
const packet = @import("quic_packet");
const support = @import("peer_auth_support.zig");
const handshake = @import("handshake_integration");

const msg = support.msg;
const Identity = support.Identity;
const Pair = support.Pair;
const a = testing.allocator;

/// How the hostile client changes its flight.
const ClientAttack = enum {
    /// Certificate(A), CertificateVerify(A), Certificate(B), Finished
    second_certificate,
    /// Certificate(A), CertificateVerify(A), Finished, Certificate(B)
    certificate_after_finished,
    /// Certificate(A), Finished
    no_certificate_verify,
};

const ServerView = struct {
    completed: bool,
    closed: bool,
    failure: ?anyerror,
    /// The server's identity for its peer is the victim's certificate.
    took_victim: bool,
};

fn forgeClientFlight(attack: ClientAttack, conn: *support.api.Connection, t: *const support.Transcript, victim: []const u8) ![]u8 {
    const genuine = conn.pending_hs_messages orelse return error.NoClientFlight;
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(a);
    try out.appendSlice(a, try support.message(genuine, msg.certificate));
    if (attack != .no_certificate_verify) try out.appendSlice(a, try support.message(genuine, msg.certificate_verify));
    if (attack == .second_certificate) try support.appendCertificate(&out, victim);
    try support.appendFinished(&out, conn, &.{ t.client_hello, t.server_hello, t.server_flight });
    if (attack == .certificate_after_finished) try support.appendCertificate(&out, victim);
    return out.toOwnedSlice(a);
}

/// A client that owns `id` and its key attacks a server that requires a
/// client certificate. Everything goes over the wire.
fn attackServer(attack: ClientAttack, id: Identity, victim: []const u8) !ServerView {
    const anchors = [_][]const u8{id.ca};
    var pair = Pair{
        .server_cfg = .{
            .alpn = &support.alpn,
            .inline_server_cert_der = id.cert,
            .inline_server_priv_p256 = id.key,
            .require_client_cert = true,
            .inline_client_ca_der = &anchors,
        },
        .client_cfg = .{
            .alpn = &support.alpn,
            .inline_ca_chain_der = &anchors,
            .inline_client_cert_der = id.cert,
            .inline_client_priv_key = id.key,
        },
    };
    try pair.start();
    defer pair.stop();
    var gate: support.SendGate = undefined;
    try gate.install(pair.conn, .handshake, error.WouldBlock);
    defer gate.remove();

    var transcript = try support.Transcript.capture(&pair);
    defer transcript.deinit();
    const deadline = support.nowMs() + support.exchange_timeout_ms;
    while (support.nowMs() < deadline and pair.conn.pending_hs_messages == null) try pair.pollClient();

    const forged = try forgeClientFlight(attack, pair.conn, &transcript, victim);
    a.free(pair.conn.pending_hs_messages.?);
    pair.conn.pending_hs_messages = forged;
    gate.open = true;

    const s = pair.accepted.?;
    while (support.nowMs() < deadline and !s.peer_finished_verified and !s.closed) try pair.poll();
    const chain = s.tls_context.?.peer_cert_chain orelse &.{};
    return .{
        .completed = s.peer_finished_verified,
        .closed = s.closed,
        .failure = s.last_handshake_error,
        .took_victim = chain.len > 0 and std.mem.eql(u8, chain[0], victim),
    };
}

fn expectAttackRefused(attack: ClientAttack) !void {
    try support.skipUnsupported();
    const id = try Identity.create();
    defer id.deinit();
    const victim = try Identity.create();
    defer victim.deinit();
    const view = try attackServer(attack, id, victim.cert);
    errdefer std.debug.print("{s}: {any}\n", .{ @tagName(attack), view });
    try testing.expect(!view.took_victim);
    try testing.expect(!view.completed);
    try testing.expect(view.closed);
    try testing.expectEqual(@as(?anyerror, error.UnexpectedMessage), view.failure);
}

test "server refuses a second client Certificate after CertificateVerify" {
    try expectAttackRefused(.second_certificate);
}

test "server refuses a client Certificate after Finished" {
    try expectAttackRefused(.certificate_after_finished);
}

test "server refuses a client Certificate without CertificateVerify" {
    try expectAttackRefused(.no_certificate_verify);
}

test "client refuses a second server Certificate after CertificateVerify" {
    try support.skipUnsupported();
    const id = try Identity.create();
    defer id.deinit();
    const victim = try Identity.create();
    defer victim.deinit();
    const anchors = [_][]const u8{id.ca};
    var pair = Pair{
        .server_cfg = .{
            .alpn = &support.alpn,
            .inline_server_cert_der = id.cert,
            .inline_server_priv_p256 = id.key,
        },
        .client_cfg = .{ .alpn = &support.alpn, .inline_ca_chain_der = &anchors },
    };
    try pair.start();
    defer pair.stop();
    var t = try support.Transcript.capture(&pair);
    defer t.deinit();
    const server_conn = pair.accepted.?;

    const finished = try support.message(t.server_flight, msg.finished);
    var forged: std.ArrayList(u8) = .empty;
    defer forged.deinit(a);
    try forged.appendSlice(a, t.server_flight[0 .. t.server_flight.len - finished.len]);
    try support.appendCertificate(&forged, victim.cert);
    try support.appendFinished(&forged, server_conn, &.{ t.client_hello, t.server_hello });

    const conn = pair.conn;
    conn.peer_initial_scid = server_conn.our_scid;
    conn.peer_initial_scid_set = true;
    conn.expected_rx_dcid_len = null;
    handshake.setCurrentConnection(conn);
    defer handshake.clearCurrentConnection();
    _ = try conn.handleInitialCrypto(&pair.client.allocator, 0, t.server_hello);
    try testing.expectError(
        error.UnexpectedMessage,
        conn.handleHandshakeCrypto(&pair.client.allocator, 0, forged.items),
    );
    try testing.expect(!conn.peer_finished_verified);
}

/// Endpoints for a plain handshake, authenticated by the server only.
fn plainPair(id: *const Identity, anchors: []const []const u8) Pair {
    return .{
        .server_cfg = .{
            .alpn = &support.alpn,
            .inline_server_cert_der = id.cert,
            .inline_server_priv_p256 = id.key,
        },
        .client_cfg = .{ .alpn = &support.alpn, .inline_ca_chain_der = anchors },
    };
}

fn expectHandshakeCompletes(pair: *Pair) !void {
    const deadline = support.nowMs() + support.exchange_timeout_ms;
    while (support.nowMs() < deadline and !pair.conn.handshake_done_seen) try pair.poll();
    errdefer std.debug.print("client error {?}, server error {?}\n", .{
        pair.conn.last_handshake_error,
        if (pair.accepted) |s| s.last_handshake_error else null,
    });
    try testing.expect(pair.conn.handshake_done_seen);
    try testing.expect(pair.accepted.?.peer_finished_verified);
    try testing.expect(!pair.accepted.?.closed and !pair.conn.closed);
}

test "a retransmitted ClientHello does not disturb the handshake" {
    try support.skipUnsupported();
    const id = try Identity.create();
    defer id.deinit();
    const anchors = [_][]const u8{id.ca};
    var pair = plainPair(&id, &anchors);
    try pair.start();
    defer pair.stop();
    var t = try support.Transcript.capture(&pair);
    defer t.deinit();

    const end = pair.conn.crypto_tx_off_initial;
    pair.conn.crypto_tx_off_initial = pair.conn.crypto_retx_initial_off;
    // The client derives these keys only when the first answer arrives.
    pair.conn.initial_tx_keys = pair.accepted.?.initial_rx_keys;
    try pair.conn.sendInitialCrypto(t.client_hello);
    try testing.expectEqual(end, pair.conn.crypto_tx_off_initial);
    for (0..20) |_| try pair.pollServer();
    try testing.expectEqual(@as(?anyerror, null), pair.accepted.?.last_handshake_error);
    try testing.expectEqual(end, pair.accepted.?.crypto_rx_off_initial);
    try expectHandshakeCompletes(&pair);
}

test "a second ClientHello at a new offset does not break the genuine handshake" {
    try support.skipUnsupported();
    const id = try Identity.create();
    defer id.deinit();
    const anchors = [_][]const u8{id.ca};
    var pair = plainPair(&id, &anchors);
    try pair.start();
    defer pair.stop();
    var t = try support.Transcript.capture(&pair);
    defer t.deinit();

    const end = pair.conn.crypto_tx_off_initial;
    const s = pair.accepted.?;
    const largest_pn = s.pn_initial.max;
    // The client derives these keys only when the first answer arrives.
    pair.conn.initial_tx_keys = pair.accepted.?.initial_rx_keys;
    try pair.conn.sendInitialCrypto(t.client_hello);
    pair.conn.crypto_tx_off_initial = end;
    const deadline = support.nowMs() + support.exchange_timeout_ms;
    while (support.nowMs() < deadline and s.last_handshake_error == null) try pair.pollServer();
    try testing.expectEqual(@as(?anyerror, error.UnexpectedMessage), s.last_handshake_error);
    // The packet was dropped: nothing consumed, nothing to acknowledge.
    try testing.expectEqual(end, s.crypto_rx_off_initial);
    try testing.expectEqual(largest_pn, s.pn_initial.max);
    try expectHandshakeCompletes(&pair);
}

test "a ClientHello retransmitted after a failed first answer completes the handshake" {
    try support.skipUnsupported();
    const id = try Identity.create();
    defer id.deinit();
    const anchors = [_][]const u8{id.ca};
    var pair = plainPair(&id, &anchors);
    try pair.start();
    defer pair.stop();
    var fault: support.SendFault = undefined;
    fault.install(&pair.server, 2);
    defer fault.remove();
    try expectHandshakeCompletes(&pair);
    try testing.expectEqual(@as(usize, 2), fault.failed);
}

test "a forged Initial with CRYPTO after ServerHello does not break the genuine handshake" {
    try support.skipUnsupported();
    const id = try Identity.create();
    defer id.deinit();
    const anchors = [_][]const u8{id.ca};
    var pair = plainPair(&id, &anchors);
    try pair.start();
    defer pair.stop();
    // The client gets ServerHello, but no Handshake packet yet, as when an
    // attacker passes on that part of the first datagram only. It then has
    // Handshake keys and still accepts Initial packets.
    var fault: support.SendFault = undefined;
    fault.install(&pair.server, 0);
    fault.hold_handshake = true;
    defer fault.remove();
    const conn = pair.conn;
    const deadline = support.nowMs() + support.exchange_timeout_ms;
    while (support.nowMs() < deadline and conn.hs_rx_keys == null) try pair.poll();
    try testing.expect(conn.hs_rx_keys != null and !conn.initial_keys_dropped);
    const end = conn.crypto_rx_off_initial;

    // An observer can protect Initial packets: their keys come from the
    // connection ID on the wire (RFC 9001 §5.2). The message is a Finished.
    const s = pair.accepted.?;
    var payload: [128]u8 = undefined;
    var w: std.Io.Writer = .fixed(&payload);
    const finished = [_]u8{ msg.finished, 0, 0, 32 } ++ [_]u8{0} ** 32;
    _ = try (frame.Frame{ .crypto = .{ .offset = end, .data = &finished } }).write(&w);
    const forged = try packet.encodeInitialProtected(a, s.version, s.peer_initial_scid.bytes[0..s.peer_initial_scid.len], s.our_scid.bytes[0..s.our_scid.len], "", @intCast(s.pn_initial_tx + 1), 2, payload[0..w.end], s.initial_tx_keys.?);
    defer a.free(forged);
    try testing.expectEqual(forged.len, try s.send(forged));
    while (support.nowMs() < deadline and conn.last_handshake_error == null) try pair.pollClient();
    try testing.expectEqual(end, conn.crypto_rx_off_initial);

    try fault.releaseHandshake();
    try expectHandshakeCompletes(&pair);
}

test "a closed connection ignores the rest of a datagram" {
    try support.skipUnsupported();
    const id = try Identity.create();
    defer id.deinit();
    const anchors = [_][]const u8{id.ca};
    var pair = plainPair(&id, &anchors);
    try pair.start();
    defer pair.stop();
    var gate: support.SendGate = undefined;
    try gate.install(pair.conn, .handshake, error.WouldBlock);
    defer gate.remove();
    const conn = pair.conn;
    const deadline = support.nowMs() + support.exchange_timeout_ms;
    while (support.nowMs() < deadline and conn.pending_hs_messages == null) try pair.poll();
    const s = pair.accepted.?;

    // Certificate is refused, since the server asked for none. The genuine
    // Finished follows in a second packet.
    var refused: std.ArrayList(u8) = .empty;
    defer refused.deinit(a);
    try support.appendCrypto(&refused, 0, &.{ msg.certificate, 0, 0, 0 });
    var genuine: std.ArrayList(u8) = .empty;
    defer genuine.deinit(a);
    try support.appendCrypto(&genuine, 0, conn.pending_hs_messages.?);
    var datagram: std.ArrayList(u8) = .empty;
    defer datagram.deinit(a);
    const first = conn.pn_handshake_tx;
    try support.appendHandshakePacket(&datagram, conn, refused.items);
    try support.appendHandshakePacket(&datagram, conn, genuine.items);
    gate.open = true;
    try testing.expectEqual(datagram.items.len, try conn.send(datagram.items));

    const sent = s.pn_handshake_tx;
    while (support.nowMs() < deadline and !s.closed) try pair.pollServer();
    try testing.expect(s.closed);
    try testing.expectEqual(first, s.pn_handshake.max);
    try testing.expect(!s.peer_finished_verified);
    // CONNECTION_CLOSE is the last packet it sends.
    try testing.expectEqual(sent + 1, s.pn_handshake_tx);
}

/// A handshake message with a body of `len` zero bytes.
fn appendMessage(out: *std.ArrayList(u8), kind: u8, len: u8) !void {
    try out.appendSlice(a, &.{ kind, 0, 0, len });
    try out.appendNTimes(a, 0, len);
}

fn sendAppCrypto(conn: *support.api.Connection, offset: usize, data: []const u8) !void {
    var payload: std.ArrayList(u8) = .empty;
    defer payload.deinit(a);
    try support.appendCrypto(&payload, offset, data);
    support.sendAppFrames(conn, payload.items);
}

test "a client accepts session tickets in 1-RTT, split and reordered, and refuses KeyUpdate" {
    try support.skipUnsupported();
    const id = try Identity.create();
    defer id.deinit();
    const anchors = [_][]const u8{id.ca};
    var pair = plainPair(&id, &anchors);
    try pair.start();
    defer pair.stop();
    try expectHandshakeCompletes(&pair);
    const conn = pair.conn;
    const s = pair.accepted.?;
    pair.client.test_capture_enabled = true;

    const new_session_ticket = 4;
    const key_update = 24;
    var tickets: std.ArrayList(u8) = .empty;
    defer tickets.deinit(a);
    try appendMessage(&tickets, new_session_ticket, 50);
    try appendMessage(&tickets, new_session_ticket, 70);
    const all = tickets.items;
    // The cuts fall inside a header and inside a body.
    try sendAppCrypto(s, 56, all[56..]);
    try sendAppCrypto(s, 2, all[2..56]);
    const deadline = support.nowMs() + support.exchange_timeout_ms;
    while (support.nowMs() < deadline and !conn.closed and conn.crypto_buffer_app.count < 2) try pair.pollClient();
    try testing.expectEqual(@as(usize, 2), conn.crypto_buffer_app.count);
    try sendAppCrypto(s, 0, all[0..2]);
    while (support.nowMs() < deadline and !conn.closed and conn.crypto_rx_off_app < all.len) try pair.pollClient();
    try testing.expectEqual(@as(u64, all.len), conn.crypto_rx_off_app);
    try testing.expectEqual(@as(usize, 0), conn.crypto_buffer_app.count);
    try testing.expect(!conn.closed);

    // TLS KeyUpdate is forbidden in QUIC (RFC 9001 §6).
    var update: std.ArrayList(u8) = .empty;
    defer update.deinit(a);
    try appendMessage(&update, key_update, 1);
    try sendAppCrypto(s, all.len, update.items);
    while (support.nowMs() < deadline and !conn.closed) try pair.pollClient();
    try testing.expect(conn.closed);
    try testing.expectEqual(@as(?u64, 0x010a), try support.sentAppCloseCode(&pair.client, conn));
}
