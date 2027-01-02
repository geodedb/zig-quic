// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 CodePros
//
//! An error from TLS is final: the connection cannot continue, so it ends at
//! once and tells its peer why in CONNECTION_CLOSE, never in a CRYPTO frame
//! (RFC 9001 §4.8). A packet that QUIC refuses before TLS sees it changes
//! nothing. Real endpoints on one side, hand-made packets on the other.

const std = @import("std");
const testing = std.testing;
const frame = @import("quic_frame");
const packet = @import("quic_packet");
const key_schedule = @import("quic_tls");
const tls13 = @import("quic_tls13");
const support = @import("peer_auth_support.zig");
const raw = @import("raw_initial_support.zig");
const handshake = @import("handshake_integration");

const a = testing.allocator;
const Endpoint = support.api.QuicEndpoint;
const Connection = support.api.Connection;
const Pair = support.Pair;
const Hello = raw.Hello;
const RawPeer = raw.RawPeer;
const Seen = raw.Seen;

const crypto_error = 0x0100;
const no_application_protocol = crypto_error + 120;
const unexpected_message = crypto_error + 10;
const internal_error = crypto_error + 80;
const transport_parameter_error = 0x08;
/// A refusal needs one round trip. Far below the first retransmission of a
/// refused message would be too strict for a loaded host; the handshake
/// timeout, which it must not wait for, is 30 s.
const prompt_ms: i64 = 10_000;

/// Certificates for one test, and configurations that use them.
const Certs = struct {
    id: support.Identity,
    anchors: [1][]const u8,

    fn create() !Certs {
        const id = try support.Identity.create();
        return .{ .id = id, .anchors = .{id.ca} };
    }

    fn deinit(self: Certs) void {
        self.id.deinit();
    }

    fn server(self: *const Certs) support.cfg.QuicConfig {
        return .{
            .alpn = &support.alpn,
            .inline_server_cert_der = self.id.cert,
            .inline_server_priv_p256 = self.id.key,
            // Hand-made clients answer no Retry.
            .enable_retry = false,
        };
    }

    fn client(self: *const Certs) support.cfg.QuicConfig {
        return .{ .alpn = &support.alpn, .inline_ca_chain_der = &self.anchors };
    }

    fn pair(self: *const Certs) Pair {
        return .{ .server_cfg = self.server(), .client_cfg = self.client() };
    }
};

/// The endpoint keeps nothing of a connection it refused.
fn expectDiscarded(ep: *Endpoint) !void {
    try testing.expectEqual(@as(u32, 0), ep.conns.count());
    try testing.expectEqual(@as(usize, 0), ep.accepted.items.len);
    try testing.expectEqual(@as(usize, 0), ep.retired.items.len);
}

/// Poll `ep` until `peer` has read a close, then let every timer fire: a
/// second close or a late CRYPTO frame would show up.
fn expectOneClose(ep: *Endpoint, peer: *RawPeer, code: u64) !Seen {
    var seen = Seen{};
    const deadline = support.nowMs() + prompt_ms;
    while (support.nowMs() < deadline and seen.closes == 0) {
        _ = try ep.pollWithStats(1);
        try peer.drain(&seen);
    }
    for (0..3) |_| {
        ep.forceExpireAllTimers();
        _ = try ep.pollWithStats(1);
        try peer.drain(&seen);
    }
    errdefer std.debug.print("seen: {any}\n", .{seen});
    try testing.expectEqual(@as(usize, 1), seen.closes);
    try testing.expectEqual(@as(?u64, code), seen.code);
    try testing.expectEqual(@as(usize, 0), seen.crypto_frames);
    return seen;
}

fn expectHandshake(certs: *const Certs, server: *Endpoint) !void {
    const config = certs.client();
    var client = try Endpoint.init(a, "127.0.0.1:0", &config);
    defer client.deinit();
    var buf: [32]u8 = undefined;
    const addr = try std.fmt.bufPrint(&buf, "127.0.0.1:{d}", .{support.api.getPort(server)});
    const conn = try support.api.connect(&client, addr, support.server_name);
    const deadline = support.nowMs() + support.exchange_timeout_ms;
    while (support.nowMs() < deadline and !conn.handshake_done_seen) {
        _ = try server.pollWithStats(1);
        _ = try client.pollWithStats(1);
    }
    try testing.expect(conn.handshake_done_seen);
}

test "a client without a common ALPN learns the reason at once" {
    try support.skipUnsupported();
    const certs = try Certs.create();
    defer certs.deinit();
    var pair = certs.pair();
    pair.client_cfg.alpn = &.{"other"};
    try pair.start();
    defer pair.stop();
    const start = support.nowMs();
    while (support.nowMs() < start + prompt_ms and !pair.conn.closed) try pair.poll();
    try testing.expect(pair.conn.closed);
    try testing.expectEqual(@as(?u64, no_application_protocol), pair.conn.peer_close_code);
    try testing.expectEqual(@as(?anyerror, error.ConnectionClosedByPeer), pair.conn.last_handshake_error);
    try testing.expectEqual(@as(?*Connection, null), pair.accepted);
    try expectDiscarded(&pair.server);
}

/// `hello` with max_udp_payload_size 100; at least 1200 is required
/// (RFC 9000 §18.2).
fn spoilTransportParameters(hello: *Hello) !void {
    const at = std.mem.indexOf(u8, hello.bytes, &.{ 0x03, 0x02, 0x44, 0xb0 }) orelse return error.ParameterNotFound;
    hello.bytes[at + 2 ..][0..2].* = .{ 0x40, 100 };
}

/// `hello` with an ALPN list the server knows nothing of.
fn spoilAlpn(hello: *Hello) !void {
    const at = try Hello.extension(hello.bytes, 0x0010);
    hello.bytes[at + 7] ^= 0x20;
}

/// `hello` with an initial_source_connection_id that differs from the one in
/// the packet header (RFC 9000 §7.3). TLS accepts it, QUIC does not.
fn spoilSourceConnectionId(hello: *Hello) !void {
    var parameter: [2 + 20]u8 = undefined;
    parameter[0..2].* = .{ 0x0f, @intCast(hello.scid_len) };
    @memcpy(parameter[2..][0..hello.scid_len], hello.scid[0..hello.scid_len]);
    const at = std.mem.indexOf(u8, hello.bytes, parameter[0 .. 2 + hello.scid_len]) orelse return error.ParameterNotFound;
    hello.bytes[at + 2] ^= 1;
}

const Refusal = struct { spoil: *const fn (*Hello) anyerror!void, code: u64 };
const refusals = [_]Refusal{
    .{ .spoil = spoilAlpn, .code = no_application_protocol },
    .{ .spoil = spoilTransportParameters, .code = transport_parameter_error },
    .{ .spoil = spoilSourceConnectionId, .code = transport_parameter_error },
};

test "a server that refuses a ClientHello sends one CONNECTION_CLOSE and discards the connection" {
    try support.skipUnsupported();
    const certs = try Certs.create();
    defer certs.deinit();
    for (refusals) |refusal| for ([_]bool{ false, true }) |deferred| {
        var config = certs.server();
        config.defer_accept_until_stream = deferred;
        // Loopback must obey the limit here (RFC 9000 §8.1).
        config.exempt_localhost = false;
        var server = try Endpoint.init(a, "127.0.0.1:0", &config);
        defer server.deinit();
        var hello = try Hello.create();
        defer hello.deinit();
        try refusal.spoil(&hello);
        var peer = try RawPeer.initClient(&server, &hello);
        defer peer.deinit();
        try peer.sendCrypto(0, hello.bytes);
        const seen = try expectOneClose(&server, &peer, refusal.code);
        try testing.expect(seen.bytes <= 3 * raw.min_datagram);
        try expectDiscarded(&server);
        try expectHandshake(&certs, &server);
    };
}

/// A server that has read the first half of `hello`.
const HalfOpen = struct {
    config: support.cfg.QuicConfig,
    server: Endpoint,
    hello: Hello,
    peer: RawPeer,
    conn: *Connection,
    cut: usize,

    fn start(self: *HalfOpen, certs: *const Certs, spoil: ?*const fn (*Hello) anyerror!void) !void {
        self.config = certs.server();
        self.config.exempt_localhost = false;
        self.server = try Endpoint.init(a, "127.0.0.1:0", &self.config);
        errdefer self.server.deinit();
        self.hello = try Hello.create();
        errdefer self.hello.deinit();
        if (spoil) |f| try f(&self.hello);
        self.peer = try RawPeer.initClient(&self.server, &self.hello);
        errdefer self.peer.deinit();
        self.cut = self.hello.bytes.len / 2;
        try self.peer.sendCrypto(0, self.hello.bytes[0..self.cut]);
        const deadline = support.nowMs() + support.exchange_timeout_ms;
        while (support.nowMs() < deadline) {
            _ = try self.server.pollWithStats(1);
            self.conn = self.server.popAccepted() orelse continue;
            try testing.expectEqual(self.cut, self.conn.crypto_rx_off_initial);
            var seen = Seen{};
            try self.peer.drain(&seen); // the acknowledgement
            return;
        }
        return error.ServerDidNotAccept;
    }

    fn stop(self: *HalfOpen) void {
        self.peer.deinit();
        self.hello.deinit();
        self.server.deinit();
    }

    fn sendRest(self: *HalfOpen) !void {
        try self.peer.sendCrypto(self.cut, self.hello.bytes[self.cut..]);
    }
};

test "a refused connection that the application holds stays valid" {
    try support.skipUnsupported();
    const certs = try Certs.create();
    defer certs.deinit();
    for (refusals) |refusal| {
        var half: HalfOpen = undefined;
        try half.start(&certs, refusal.spoil);
        defer half.stop();
        try half.sendRest();
        _ = try expectOneClose(&half.server, &half.peer, refusal.code);
        try testing.expect(half.conn.closed);
        try testing.expect(half.conn.last_handshake_error != null);
        try testing.expect(!half.conn.peer_finished_verified);
    }
}

/// The bytes that a server sends to refuse a ClientHello while the
/// amplification limit (RFC 9000 §8.1) lets it send `budget` more.
fn refusalWithin(certs: *const Certs, budget: usize) !usize {
    var half: HalfOpen = undefined;
    try half.start(certs, spoilAlpn);
    defer half.stop();
    try half.sendRest();
    const received = half.conn.bytes_rx_unvalidated + half.peer.last_len;
    half.conn.bytes_tx_unvalidated = 3 * received - budget;
    const deadline = support.nowMs() + support.exchange_timeout_ms;
    while (support.nowMs() < deadline and !half.conn.closed) _ = try half.server.pollWithStats(1);
    try testing.expect(half.conn.closed);
    try testing.expectEqual(received, half.conn.bytes_rx_unvalidated);
    var seen = Seen{};
    try half.peer.drain(&seen);
    try testing.expectEqual(seen.closes, seen.datagrams);
    return seen.bytes;
}

test "a refusal keeps to the amplification limit, to the byte" {
    try support.skipUnsupported();
    const certs = try Certs.create();
    defer certs.deinit();
    const size = try refusalWithin(&certs, raw.min_datagram);
    try testing.expect(size > 0);
    try testing.expectEqual(size, try refusalWithin(&certs, size));
    try testing.expectEqual(@as(usize, 0), try refusalWithin(&certs, size - 1));
    try testing.expectEqual(@as(usize, 0), try refusalWithin(&certs, 0));
}

/// TLS raised an alert, and no CRYPTO data at `level` carries it.
fn expectAlertWithheld(conn: *Connection, level: tls13.EncryptionLevel) !void {
    try testing.expectError(error.NothingToRead, conn.pollTlsCrypto(a, level));
    // Without an alert the check above would prove nothing.
    try testing.expect(conn.tls_context.?.sentAlert() != null);
    // In QUIC mode TLS queues none (tls v0.1.32).
    try testing.expectError(error.NothingToRead, conn.tls_context.?.pollCrypto(a, level));
}

test "an alert that TLS raises at the Initial level never becomes CRYPTO data" {
    try support.skipUnsupported();
    const certs = try Certs.create();
    defer certs.deinit();
    var half: HalfOpen = undefined;
    try half.start(&certs, spoilAlpn);
    defer half.stop();
    try half.sendRest();
    _ = try expectOneClose(&half.server, &half.peer, no_application_protocol);
    try expectAlertWithheld(half.conn, .Initial);
}

test "a refusal of reordered CRYPTO data ends the connection too" {
    try support.skipUnsupported();
    const certs = try Certs.create();
    defer certs.deinit();
    var half: HalfOpen = undefined;
    try half.start(&certs, spoilAlpn);
    defer half.stop();
    // The tail waits in the buffer until the middle arrives.
    const middle = half.cut + 40;
    try half.peer.sendCrypto(middle, half.hello.bytes[middle..]);
    _ = try half.server.pollWithStats(50);
    try testing.expect(!half.conn.closed);
    try half.peer.sendCrypto(half.cut, half.hello.bytes[half.cut..middle]);
    _ = try expectOneClose(&half.server, &half.peer, no_application_protocol);
    try testing.expect(half.conn.closed);
}

/// A secret of the wrong length: installing the keys fails.
fn wrongSecret() key_schedule.Secret {
    return key_schedule.Secret.fromSlice(.sha384, &(@as([48]u8, @splat(7))));
}

test "a server that cannot install the Handshake keys ends the connection" {
    try support.skipUnsupported();
    const certs = try Certs.create();
    defer certs.deinit();
    var half: HalfOpen = undefined;
    try half.start(&certs, null);
    defer half.stop();
    half.conn.hs_server = wrongSecret();
    try half.sendRest();
    _ = try expectOneClose(&half.server, &half.peer, internal_error);
    try testing.expect(half.conn.closed);
    try testing.expectEqual(@as(?anyerror, error.SecretHashMismatch), half.conn.last_handshake_error);
}

const Refused = enum { order, buffer, ack };

/// Fragments of this size, more than a connection stores.
const fragment_len = 1000;
const fragment_count = 65536 / fragment_len + 1;

/// Frames that QUIC refuses before TLS sees them. `next` is the offset of the
/// CRYPTO stream, and `i` counts the packets.
fn refusedFrames(out: *std.ArrayList(u8), kind: Refused, next: u64, i: usize) !void {
    switch (kind) {
        // Finished, which never belongs into an Initial packet.
        .order => try support.appendCrypto(out, next, &.{ support.msg.finished, 0, 0, 32 }),
        // The byte at `next` never comes, so they all wait.
        .buffer => try support.appendCrypto(out, next + 1 + i * fragment_len, &(@as([fragment_len]u8, @splat(0)))),
        .ack => {
            var buf: [32]u8 = undefined;
            var w: std.Io.Writer = .fixed(&buf);
            // Acknowledges packets that were never sent.
            _ = try (frame.Frame{ .ack = .{ .largest = 5000, .ack_delay = 0, .first_range = 0, .ranges = &.{} } }).write(&w);
            try out.appendSlice(a, buf[0..w.end]);
        },
    }
}

test "packets that QUIC refuses before TLS do not end a server connection" {
    try support.skipUnsupported();
    const certs = try Certs.create();
    defer certs.deinit();
    inline for (.{ .order, .buffer, .ack }) |kind| {
        var pair = certs.pair();
        try pair.start();
        defer pair.stop();
        // Wait for the server's flight: only ClientHello was read so far.
        var t = try support.Transcript.capture(&pair);
        defer t.deinit();
        const s = pair.accepted.?;
        const largest = s.pn_initial.max;
        try sendRefused(&pair, pair.conn, s, kind);
        for (0..20) |_| try pair.pollServer();
        errdefer std.debug.print("{s}: {?}\n", .{ @tagName(kind), s.last_handshake_error });
        try testing.expect(!s.closed);
        try testing.expect(s.tls_context.?.phase != .terminated);
        if (kind == .order) try testing.expectEqual(largest, s.pn_initial.max);
        if (kind == .buffer) try testing.expectEqual(@as(?anyerror, error.BufferFull), s.last_handshake_error);
        try finish(&pair);
    }
}

test "packets that QUIC refuses before TLS do not end a client connection" {
    try support.skipUnsupported();
    const certs = try Certs.create();
    defer certs.deinit();
    inline for (.{ .order, .buffer, .ack }) |kind| {
        var pair = certs.pair();
        try pair.start();
        defer pair.stop();
        // The client reads ServerHello and still accepts Initial packets.
        var fault: support.SendFault = undefined;
        fault.install(&pair.server, 0);
        fault.hold_handshake = true;
        defer fault.remove();
        const deadline = support.nowMs() + support.exchange_timeout_ms;
        while (support.nowMs() < deadline and pair.conn.hs_rx_keys == null) try pair.poll();
        try sendRefused(&pair, pair.accepted.?, pair.conn, kind);
        for (0..20) |_| try pair.pollClient();
        if (kind == .buffer) try testing.expectEqual(@as(?anyerror, error.BufferFull), pair.conn.last_handshake_error);
        try testing.expect(!pair.conn.closed);
        try testing.expect(pair.conn.tls_context.?.phase != .terminated);
        try fault.releaseHandshake();
        try finish(&pair);
    }
}

/// Send refused packets as `from`, whose Initial keys anyone can compute
/// (RFC 9001 §5.2).
fn sendRefused(pair: *Pair, from: *Connection, to: *Connection, kind: Refused) !void {
    const ep = if (from.role == .Client) &pair.client else &pair.server;
    const target = if (from.role == .Client) &pair.server else &pair.client;
    const next = to.crypto_rx_off_initial;
    for (0..if (kind == .buffer) fragment_count else 1) |i| {
        var frames: std.ArrayList(u8) = .empty;
        defer frames.deinit(a);
        try refusedFrames(&frames, kind, next, i);
        try frames.appendNTimes(a, 0, raw.min_datagram - frames.items.len);
        const dcid = to.our_scid.bytes[0..to.our_scid.len];
        const bytes = try packet.encodeInitialProtected(a, from.version, dcid, from.our_scid.bytes[0..from.our_scid.len], "", @intCast(40 + i), 2, frames.items, to.initial_rx_keys.?);
        defer a.free(bytes);
        try testing.expectEqual(bytes.len, try ep.transport.send(from.peer, bytes));
        // Keep the receiver's socket buffer from filling up.
        if (i % 8 == 7) _ = try target.pollWithStats(1);
    }
}

fn finish(pair: *Pair) !void {
    const deadline = support.nowMs() + support.exchange_timeout_ms;
    while (support.nowMs() < deadline and !pair.conn.handshake_done_seen) try pair.poll();
    errdefer std.debug.print("client {?}, server {?}\n", .{ pair.conn.last_handshake_error, pair.accepted.?.last_handshake_error });
    try testing.expect(pair.conn.handshake_done_seen);
}

/// A client that waits for ServerHello from a hand-made server.
const WaitingClient = struct {
    config: support.cfg.QuicConfig,
    client: Endpoint,
    peer: RawPeer,
    conn: *Connection,

    fn start(self: *WaitingClient, certs: *const Certs) !void {
        self.config = certs.client();
        self.peer = try RawPeer.initServer();
        errdefer self.peer.deinit();
        self.client = try Endpoint.init(a, "127.0.0.1:0", &self.config);
        errdefer self.client.deinit();
        var buf: [32]u8 = undefined;
        const addr = try std.fmt.bufPrint(&buf, "127.0.0.1:{d}", .{support.api.getPort(&self.peer.ep)});
        self.conn = try support.api.connect(&self.client, addr, support.server_name);
        try self.peer.acceptClient();
    }

    fn stop(self: *WaitingClient) void {
        self.client.deinit();
        self.peer.deinit();
    }
};

/// A ServerHello without extensions. TLS 1.3 requires some.
const bare_server_hello = [_]u8{ 2, 0, 0, 40, 3, 3 } ++ [_]u8{0x11} ** 32 ++ [_]u8{ 0, 0x13, 0x01, 0, 0, 0 };

test "a client that refuses ServerHello says why and ends its connect" {
    try support.skipUnsupported();
    const certs = try Certs.create();
    defer certs.deinit();
    var waiting: WaitingClient = undefined;
    try waiting.start(&certs);
    defer waiting.stop();
    try waiting.peer.sendCrypto(0, &bare_server_hello);
    const deadline = support.nowMs() + prompt_ms;
    while (support.nowMs() < deadline and !waiting.conn.closed) _ = try waiting.client.pollWithStats(1);
    try testing.expect(waiting.conn.closed);
    try testing.expect(support.api.isDrained(waiting.conn));
    const err = waiting.conn.last_handshake_error orelse return error.NoReason;
    const code = handshakeCode(err);
    const seen = try expectOneClose(&waiting.client, &waiting.peer, code);
    // RFC 9000 §14.1: a client pads every datagram with an Initial packet.
    try testing.expectEqual(raw.min_datagram, seen.smallest);
}

test "the padding of a client's refusal makes room for the token" {
    try support.skipUnsupported();
    const certs = try Certs.create();
    defer certs.deinit();
    for ([_]usize{ 63, 64, 300 }) |token_len| {
        var waiting: WaitingClient = undefined;
        try waiting.start(&certs);
        defer waiting.stop();
        try waiting.conn.initial_token.appendNTimes(waiting.client.allocator, 7, token_len);
        try waiting.peer.sendCrypto(0, &bare_server_hello);
        const deadline = support.nowMs() + prompt_ms;
        while (support.nowMs() < deadline and !waiting.conn.closed) _ = try waiting.client.pollWithStats(1);
        const code = handshakeCode(waiting.conn.last_handshake_error orelse return error.NoReason);
        const seen = try expectOneClose(&waiting.client, &waiting.peer, code);
        try testing.expectEqual(raw.min_datagram, seen.bytes);
    }
}

test "connect returns the error when TLS cannot start" {
    try support.skipUnsupported();
    const certs = try Certs.create();
    defer certs.deinit();
    var config = certs.client();
    config.inline_client_cert_der = certs.id.cert; // without its key
    var client = try Endpoint.init(a, "127.0.0.1:0", &config);
    defer client.deinit();
    try testing.expectError(error.MismatchedCertificateAndKey, support.api.connect(&client, "127.0.0.1:9", support.server_name));
    try testing.expectEqual(@as(u32, 0), client.conns.count());
}

fn handshakeCode(err: anyerror) u64 {
    const alert = @import("alert");
    return alert.toQuicCryptoError(alert.fromHandshakeError(err));
}

test "a client that cannot install the Handshake keys ends its connect" {
    try support.skipUnsupported();
    const certs = try Certs.create();
    defer certs.deinit();
    var pair = certs.pair();
    try pair.start();
    defer pair.stop();
    pair.conn.hs_client = wrongSecret();
    const deadline = support.nowMs() + prompt_ms;
    while (support.nowMs() < deadline and !pair.conn.closed) try pair.poll();
    try testing.expect(pair.conn.closed);
    try testing.expectEqual(@as(?anyerror, error.SecretHashMismatch), pair.conn.last_handshake_error);
}

/// Every Handshake packet that `ep` captured for `conn` from packet number
/// `first` on. Set `ep.test_capture_enabled` before the failure.
fn handshakeFrames(ep: *Endpoint, conn: *Connection, first: u64) !Seen {
    var seen = Seen{};
    while (ep.capturePop()) |sent| {
        defer a.free(sent.bytes);
        var rest: []const u8 = sent.bytes;
        while (rest.len > 0 and rest[0] & 0x80 != 0) {
            const len = if ((rest[0] >> 4) & 3 == 0)
                (try support.SendFault.firstPacket(rest)).len
            else
                try support.handshakePacketLen(rest);
            const one = rest[0..len];
            rest = rest[len..];
            if ((one[0] >> 4) & 3 != 2) continue;
            seen.datagrams += 1;
            const decoded = try support.openHandshakePacket(one, conn.hs_tx_keys orelse return error.MissingHandshakeKeys);
            defer a.free(decoded.payload);
            if (decoded.packet_number >= first) try raw.countFrames(decoded.payload, &seen);
        }
    }
    return seen;
}

/// One close in the packets sent since `first`, also after every timer fired.
fn expectOnlyClose(pair: *Pair, ep: *Endpoint, conn: *Connection, first: u64, code: u64) !void {
    const deadline = support.nowMs() + support.exchange_timeout_ms;
    while (support.nowMs() < deadline and !conn.closed) try pair.poll();
    try testing.expect(conn.closed);
    // The rule matters only while TLS has an alert to give away.
    try testing.expectEqual(.terminated, conn.tls_context.?.phase);
    for (0..3) |_| {
        ep.forceExpireAllTimers();
        try pair.poll();
    }
    const seen = try handshakeFrames(ep, conn, first);
    errdefer std.debug.print("seen: {any}\n", .{seen});
    try testing.expectEqual(@as(usize, 1), seen.closes);
    try testing.expectEqual(@as(?u64, code), seen.code);
    try testing.expectEqual(@as(usize, 0), seen.crypto_frames);
    try expectAlertWithheld(conn, .Handshake);
}

test "a server sends no CRYPTO frame after TLS refuses the client's flight" {
    try support.skipUnsupported();
    const certs = try Certs.create();
    defer certs.deinit();
    var pair = certs.pair();
    try pair.start();
    defer pair.stop();
    var gate: support.SendGate = undefined;
    try gate.install(pair.conn, .handshake, error.WouldBlock);
    defer gate.remove();
    const deadline = support.nowMs() + support.exchange_timeout_ms;
    while (support.nowMs() < deadline and pair.conn.pending_hs_messages == null) try pair.poll();
    pair.conn.pending_hs_messages.?[10] ^= 1; // verify_data of Finished
    const s = pair.accepted.?;
    pair.server.test_capture_enabled = true;
    const first = s.pn_handshake_tx;
    gate.open = true;
    try expectOnlyClose(&pair, &pair.server, s, first, crypto_error + 51); // decrypt_error
}

test "a client sends no CRYPTO frame after TLS refuses the server's flight" {
    try support.skipUnsupported();
    const certs = try Certs.create();
    defer certs.deinit();
    var pair = certs.pair();
    try pair.start();
    defer pair.stop();
    var fault: support.SendFault = undefined;
    fault.install(&pair.server, 0);
    defer fault.remove();
    fault.hold_handshake = true;
    const deadline = support.nowMs() + support.exchange_timeout_ms;
    while (support.nowMs() < deadline and pair.conn.hs_rx_keys == null) try pair.poll();
    const s = pair.accepted.?;
    fault.hold_handshake = false;
    const flight = s.crypto_retx_handshake.?;
    flight[flight.len - 1] ^= 1; // verify_data of Finished
    pair.client.test_capture_enabled = true;
    const first = pair.conn.pn_handshake_tx;
    s.crypto_tx_off_handshake = 0;
    const copy = try a.dupe(u8, flight);
    defer a.free(copy);
    a.free(s.crypto_retx_handshake.?);
    s.crypto_retx_handshake = null;
    try s.sendHandshakeCrypto(copy);
    try expectOnlyClose(&pair, &pair.client, pair.conn, first, crypto_error + 51);
}

/// Two TLS contexts as the endpoints create them, up to the client's flight.
const Session = struct {
    client: tls13.Context,
    server: tls13.Context,
    conn: *Connection,
    flight: []u8,

    const Options = struct { ask: bool = true, psk: bool = false };

    fn start(self: *Session, certs: *const Certs, half: *HalfOpen, options: Options) !void {
        self.conn = half.conn;
        const extension = try Hello.extension(half.hello.bytes, 0x0039);
        const len = std.mem.readInt(u16, half.hello.bytes[extension + 2 ..][0..2], .big);
        const client_tp = half.hello.bytes[extension + 4 ..][0..len];
        const server_tp = half.conn.local_transport_params_raw orelse return error.NoTransportParameters;
        self.server = try handshake.createTlsContext(a, .Server, &support.alpn, server_tp, certs.id.cert, certs.id.key, false, options.ask, null, null, null);
        errdefer self.server.deinit();
        self.client = try handshake.createTlsContext(a, .Client, &support.alpn, client_tp, null, null, false, false, null, null, &certs.anchors);
        errdefer self.client.deinit();
        self.client.config.server_name = support.server_name;
        self.client.callbacks = .{};
        if (options.psk) for ([_]*tls13.Context{ &self.client, &self.server }) |ctx| {
            ctx.config.external_psk = &(@as([32]u8, @splat(9)));
            ctx.config.external_psk_identity = "session";
        };
        try self.client.startClientHandshake();
        try self.move(&self.client, &self.server, .Initial);
        try self.move(&self.server, &self.client, .Initial);
        try self.move(&self.server, &self.client, .Handshake);
        self.flight = try self.client.pollCrypto(a, .Handshake);
    }

    fn move(self: *Session, from: *tls13.Context, to: *tls13.Context, level: tls13.EncryptionLevel) !void {
        const bytes = try from.pollCrypto(a, level);
        defer a.free(bytes);
        handshake.setCurrentConnection(self.conn);
        defer handshake.clearCurrentConnection();
        try to.processCrypto(level, bytes);
    }

    fn finish(self: *Session) !void {
        handshake.setCurrentConnection(self.conn);
        defer handshake.clearCurrentConnection();
        try self.server.processCrypto(.Handshake, self.flight);
    }

    fn stop(self: *Session) void {
        a.free(self.flight);
        self.client.deinit();
        self.server.deinit();
    }
};

test "a TLS session without a client certificate fails the check of a server that requires one" {
    try support.skipUnsupported();
    const certs = try Certs.create();
    defer certs.deinit();
    var half: HalfOpen = undefined;
    try half.start(&certs, null);
    defer half.stop();
    const conn = half.conn;
    var session: Session = undefined;
    try session.start(&certs, &half, .{ .psk = true });
    defer session.stop();
    try testing.expectEqual(.psk, session.server.peer_authentication);
    try testing.expectError(error.PeerNotAuthenticated, session.finish());
    try testing.expect(!conn.peer_finished_verified);
    try testing.expectEqual(@as(?[]u8, null), conn.peer_leaf_cert);
}

test "a server asks TLS to require the certificate as well" {
    try support.skipUnsupported();
    const certs = try Certs.create();
    defer certs.deinit();
    for ([_]bool{ false, true }) |required| {
        var ctx = try handshake.createTlsContext(a, .Server, &support.alpn, &.{}, certs.id.cert, certs.id.key, false, required, null, null, null);
        defer ctx.deinit();
        try testing.expectEqual(required, ctx.config.request_client_cert);
        try testing.expectEqual(required, ctx.config.require_client_cert);
    }
}

test "only a verified certificate authenticates the peer" {
    try support.skipUnsupported();
    const certs = try Certs.create();
    defer certs.deinit();
    var chain = [_][]const u8{certs.id.cert};
    var signature = [_]u8{1} ** 64;
    for ([_]Role{ .Client, .Server }) |role| {
        var ctx = try handshake.createTlsContext(a, role, &support.alpn, &.{}, if (role == .Server) certs.id.cert else null, if (role == .Server) certs.id.key else null, false, role == .Server, null, null, null);
        defer ctx.deinit();
        ctx.peer_cert_chain = @ptrCast(&chain);
        ctx.peer_cert_verify_sig = @ptrCast(&signature);
        // Borrowed for this test only.
        defer {
            ctx.peer_cert_chain = null;
            ctx.peer_cert_verify_sig = null;
        }
        for (std.enums.values(tls13.PeerAuthentication)) |state| {
            ctx.peer_authentication = state;
            const result = handshake.requireAuthenticatedPeer(&ctx);
            if (state == .certificate) try result else try testing.expectError(error.PeerNotAuthenticated, result);
        }
        // The result of TLS alone is not enough either.
        ctx.peer_authentication = .certificate;
        ctx.peer_cert_verify_sig = null;
        try testing.expectError(error.PeerNotAuthenticated, handshake.requireAuthenticatedPeer(&ctx));
    }
}

const Role = @FieldType(Connection, "role");

/// Stands in front of the endpoint's close notifier and records whether
/// Connection.mu was held when the connection closed.
const CloseWitness = struct {
    ctx: *anyopaque,
    notify: NotifyFn,
    calls: usize = 0,
    locked: bool = true,

    const NotifyFn = @typeInfo(@FieldType(Connection, "close_notify_fn")).optional.child;

    fn install(self: *CloseWitness, conn: *Connection) void {
        self.* = .{ .ctx = conn.close_notify_ctx.?, .notify = conn.close_notify_fn.? };
        conn.setCloseNotifier(self, closing);
    }

    fn remove(self: *CloseWitness, conn: *Connection) void {
        conn.setCloseNotifier(self.ctx, self.notify);
    }

    fn closing(context: *anyopaque, conn: *Connection) void {
        const self: *CloseWitness = @ptrCast(@alignCast(context));
        self.calls += 1;
        if (conn.mu.tryLock()) {
            conn.mu.unlock(std.Io.Threaded.global_single_threaded.io());
            self.locked = false;
        }
        self.notify(self.ctx, conn);
    }
};

test "a failed handshake closes the connection under its lock" {
    try support.skipUnsupported();
    const certs = try Certs.create();
    defer certs.deinit();
    var pair = certs.pair();
    try pair.start();
    defer pair.stop();
    var gate: support.SendGate = undefined;
    try gate.install(pair.conn, .handshake, error.WouldBlock);
    defer gate.remove();
    const deadline = support.nowMs() + support.exchange_timeout_ms;
    while (support.nowMs() < deadline and pair.conn.pending_hs_messages == null) try pair.poll();
    pair.conn.pending_hs_messages.?[10] ^= 1; // verify_data of Finished
    const s = pair.accepted.?;
    var witness: CloseWitness = undefined;
    witness.install(s);
    defer witness.remove(s);
    gate.open = true;
    while (support.nowMs() < deadline and !s.closed) try pair.poll();
    try testing.expect(s.closed);
    try testing.expect(witness.calls > 0);
    try testing.expect(witness.locked);
    try testing.expect(s.last_handshake_error != null);
}

test "a refusal counts once for the amplification limit" {
    try support.skipUnsupported();
    const certs = try Certs.create();
    defer certs.deinit();
    var half: HalfOpen = undefined;
    try half.start(&certs, spoilAlpn);
    defer half.stop();
    // The acknowledgement of the first half.
    const before = half.conn.bytes_tx_unvalidated;
    try testing.expect(before > 0);
    try half.sendRest();
    const seen = try expectOneClose(&half.server, &half.peer, no_application_protocol);
    try testing.expectEqual(before + seen.bytes, half.conn.bytes_tx_unvalidated);
}
