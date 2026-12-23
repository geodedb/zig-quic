// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 CodePros
//
//! What the transport API tells an application about its peer: the
//! certificate only after the peer has proven it, and a refused handshake at
//! once. The endpoints are real and talk over loopback.

const std = @import("std");
const testing = std.testing;
const support = @import("peer_auth_support.zig");
const transport = @import("transport");

const Identity = support.Identity;
const Pair = support.Pair;
const Connection = support.api.Connection;

fn mutualPair(id: *const Identity, anchors: []const []const u8, insecure: bool) Pair {
    return .{
        .server_cfg = .{
            .alpn = &support.alpn,
            .inline_server_cert_der = id.cert,
            .inline_server_priv_p256 = id.key,
            .require_client_cert = true,
            .inline_client_ca_der = anchors,
            .allow_insecure = insecure,
        },
        .client_cfg = .{
            .alpn = &support.alpn,
            .inline_ca_chain_der = anchors,
            .inline_client_cert_der = id.cert,
            .inline_client_priv_key = id.key,
            .allow_insecure = insecure,
        },
    };
}

fn view(conn: *Connection) transport.QuicConnection {
    return .{ .allocator = testing.allocator, .quic_connection = conn, .inner = conn, .streams = .empty };
}

fn finish(pair: *Pair) !void {
    const deadline = support.nowMs() + support.exchange_timeout_ms;
    while (support.nowMs() < deadline and !pair.conn.handshake_done_seen) try pair.poll();
    try testing.expect(pair.conn.handshake_done_seen);
    try testing.expect(pair.accepted.?.peer_finished_verified);
}

test "the peer certificate is available from Finished on, for the life of the connection" {
    try support.skipUnsupported();
    const id = try Identity.create();
    defer id.deinit();
    const anchors = [_][]const u8{id.ca};
    var pair = mutualPair(&id, &anchors, false);
    try pair.start();
    defer pair.stop();
    const conn = pair.conn;
    var gate: support.SendGate = undefined;
    try gate.install(conn, .handshake, error.WouldBlock);
    defer gate.remove();
    const deadline = support.nowMs() + support.exchange_timeout_ms;
    while (support.nowMs() < deadline and conn.pending_hs_messages == null) try pair.poll();
    const flight = conn.pending_hs_messages orelse return error.NoClientFlight;
    defer testing.allocator.free(flight);
    conn.pending_hs_messages = null;
    gate.open = true;

    // Everything but Finished: TLS has verified the certificate by then.
    const finished = try support.message(flight, support.msg.finished);
    try conn.sendHandshakeCrypto(flight[0 .. flight.len - finished.len]);
    const s = pair.accepted orelse return error.ServerDidNotAccept;
    const tls = s.tls_context.?;
    while (support.nowMs() < deadline and tls.peer_cert_verify_sig == null) try pair.pollServer();
    try testing.expect(tls.peer_cert_verify_sig != null);
    var server_view = view(s);
    try testing.expect(server_view.getPeerCertificateDer() == null);

    try conn.sendHandshakeCrypto(finished);
    try finish(&pair);
    const cert = server_view.getPeerCertificateDer() orelse return error.NoPeerCertificate;
    try testing.expectEqualSlices(u8, id.cert, cert);
    var client_view = view(conn);
    try testing.expectEqualSlices(u8, id.cert, client_view.getPeerCertificateDer().?);

    // TLS may release its chain at any time; the caller's slice must not
    // depend on it.
    try testing.expect(cert.ptr != tls.peer_cert_chain.?[0].ptr);
    for (0..3) |_| try pair.poll();
    try testing.expectEqual(cert.ptr, server_view.getPeerCertificateDer().?.ptr);
    s.markClosed();
    try testing.expectEqualSlices(u8, id.cert, cert);
}

/// The flight of `sender` in one CRYPTO frame, and Certificate(`victim`) in a
/// second one, in one packet.
fn sendFlightAndCertificate(sender: *Connection, flight: []const u8, victim: []const u8) !void {
    const a = testing.allocator;
    var certificate: std.ArrayList(u8) = .empty;
    defer certificate.deinit(a);
    try support.appendCertificate(&certificate, victim);
    var payload: std.ArrayList(u8) = .empty;
    defer payload.deinit(a);
    try support.appendCrypto(&payload, 0, flight);
    try support.appendCrypto(&payload, flight.len, certificate.items);
    var datagram: std.ArrayList(u8) = .empty;
    defer datagram.deinit(a);
    try support.appendHandshakePacket(&datagram, sender, payload.items);
    try testing.expectEqual(datagram.items.len, try sender.send(datagram.items));
}

/// `target` keeps the identity it has proven and tells `peer` why it closes.
fn expectKeepsIdentity(pair: *Pair, target: *Connection, peer: *Connection, proven: []const u8) !void {
    const ep = if (target.role == .Server) &pair.server else &pair.client;
    ep.test_capture_enabled = true;
    const deadline = support.nowMs() + support.exchange_timeout_ms;
    while (support.nowMs() < deadline and !target.closed) try if (target.role == .Server) pair.pollServer() else pair.pollClient();
    try testing.expect(target.closed);
    try testing.expectEqual(@as(?anyerror, error.UnexpectedMessage), target.last_handshake_error);
    var target_view = view(target);
    try testing.expectEqualSlices(u8, proven, target_view.getPeerCertificateDer() orelse return error.NoPeerCertificate);
    try testing.expectEqual(@as(?u64, 0x010a), try support.sentAppCloseCode(ep, target));
    for (0..20) |_| try pair.poll();
    try testing.expect(peer.closed);
}

test "a client Certificate in its own frame after Finished does not change the proven identity" {
    try support.skipUnsupported();
    const id = try Identity.create();
    defer id.deinit();
    const victim = try Identity.create();
    defer victim.deinit();
    const anchors = [_][]const u8{id.ca};
    var pair = mutualPair(&id, &anchors, false);
    try pair.start();
    defer pair.stop();
    const conn = pair.conn;
    var gate: support.SendGate = undefined;
    try gate.install(conn, .handshake, error.WouldBlock);
    defer gate.remove();
    const deadline = support.nowMs() + support.exchange_timeout_ms;
    while (support.nowMs() < deadline and conn.pending_hs_messages == null) try pair.poll();
    const flight = conn.pending_hs_messages orelse return error.NoClientFlight;
    defer testing.allocator.free(flight);
    conn.pending_hs_messages = null;
    gate.open = true;

    try sendFlightAndCertificate(conn, flight, victim.cert);
    try expectKeepsIdentity(&pair, pair.accepted.?, conn, id.cert);
}

test "a server Certificate in its own frame after Finished does not change the proven identity" {
    try support.skipUnsupported();
    const id = try Identity.create();
    defer id.deinit();
    const victim = try Identity.create();
    defer victim.deinit();
    const anchors = [_][]const u8{id.ca};
    var pair = mutualPair(&id, &anchors, false);
    try pair.start();
    defer pair.stop();
    var fault: support.SendFault = undefined;
    fault.install(&pair.server, 0);
    defer fault.remove();
    fault.hold_handshake = true;
    const deadline = support.nowMs() + support.exchange_timeout_ms;
    while (support.nowMs() < deadline and pair.conn.hs_rx_keys == null) try pair.poll();
    const s = pair.accepted orelse return error.ServerDidNotAccept;
    fault.hold_handshake = false;

    try sendFlightAndCertificate(s, s.crypto_retx_handshake.?, victim.cert);
    try expectKeepsIdentity(&pair, pair.conn, s, id.cert);
}

test "test mode never reports a peer certificate" {
    try support.skipUnsupported();
    const id = try Identity.create();
    defer id.deinit();
    const anchors = [_][]const u8{id.ca};
    var pair = mutualPair(&id, &anchors, true);
    try pair.start();
    defer pair.stop();
    try finish(&pair);
    for ([_]*Connection{ pair.conn, pair.accepted.? }) |conn| {
        try testing.expect(conn.tls_context.?.peer_cert_chain != null);
        var v = view(conn);
        try testing.expect(v.getPeerCertificateDer() == null);
    }
}

test "waitForHandshake reports a closed connection without waiting" {
    try support.skipUnsupported();
    const id = try Identity.create();
    defer id.deinit();
    const endpoint = @import("quic_endpoint");
    const server_cfg: support.cfg.QuicConfig = .{
        .alpn = &.{"quic-zig/1"},
        .inline_server_cert_der = id.cert,
        .inline_server_priv_p256 = id.key,
    };
    var server = try endpoint.Endpoint.init(testing.allocator, "127.0.0.1:0", &server_cfg);
    defer server.deinit();
    var client = transport.QuicClient.init(testing.allocator);
    defer client.deinit();
    // The client trusts no CA, so it refuses the server's certificate.
    try client.connect("localhost", support.api.getPort(&server));
    const deadline = support.nowMs() + support.exchange_timeout_ms;
    while (support.nowMs() < deadline and !client.quic_connection.?.closed) {
        _ = try server.pollWithStats(1);
        try client.poll(1);
    }
    try testing.expect(client.quic_connection.?.closed);
    try testing.expectError(error.HandshakeFailed, client.waitForHandshake(3));
}

/// Has no memory for a copy of the ALPN until the handshake is complete, and
/// notes if one is made after that.
const NoAlpnCopy = struct {
    conn: *Connection,
    refused: usize = 0,
    late: usize = 0,

    // No other allocation has this length.
    const alpn = "a-protocol-of-its-own-length-41-bytes-xyz";

    fn allocator(self: *NoAlpnCopy) std.mem.Allocator {
        return .{ .ptr = self, .vtable = &.{ .alloc = alloc, .resize = resize, .remap = remap, .free = free } };
    }

    fn alloc(ctx: *anyopaque, len: usize, alignment: std.mem.Alignment, ra: usize) ?[*]u8 {
        const self: *NoAlpnCopy = @ptrCast(@alignCast(ctx));
        if (len == alpn.len and alignment == .@"1") {
            if (!support.api.handshakeComplete(self.conn)) {
                self.refused += 1;
                return null;
            }
            self.late += 1;
        }
        return testing.allocator.rawAlloc(len, alignment, ra);
    }

    fn resize(_: *anyopaque, memory: []u8, alignment: std.mem.Alignment, new_len: usize, ra: usize) bool {
        return testing.allocator.rawResize(memory, alignment, new_len, ra);
    }

    fn remap(_: *anyopaque, memory: []u8, alignment: std.mem.Alignment, new_len: usize, ra: usize) ?[*]u8 {
        return testing.allocator.rawRemap(memory, alignment, new_len, ra);
    }

    fn free(_: *anyopaque, memory: []u8, alignment: std.mem.Alignment, ra: usize) void {
        testing.allocator.rawFree(memory, alignment, ra);
    }
};

test "the negotiated protocol does not change once the handshake is complete" {
    try support.skipUnsupported();
    const id = try Identity.create();
    defer id.deinit();
    const anchors = [_][]const u8{id.ca};
    var pair = mutualPair(&id, &anchors, false);
    pair.server_cfg.alpn = &.{NoAlpnCopy.alpn};
    pair.client_cfg.alpn = &.{NoAlpnCopy.alpn};
    try pair.start();
    defer pair.stop();

    const original = pair.conn.allocator;
    var memory: NoAlpnCopy = .{ .conn = pair.conn };
    var allocator = memory.allocator();
    pair.conn.allocator = &allocator;
    defer pair.conn.allocator = original;

    try finish(&pair);
    try testing.expect(memory.refused > 0);
    try testing.expectEqual(@as(usize, 0), memory.late);
    try testing.expectEqualStrings(NoAlpnCopy.alpn, support.api.getNegotiatedAlpn(pair.conn).?);
}
