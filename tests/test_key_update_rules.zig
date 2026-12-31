// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 CodePros
//
//! Key update rules and AEAD usage limits (RFC 9001 §6 and §6.6).
//!
//! Two kinds of tests: endpoint pairs over loopback UDP, and a real client
//! endpoint that receives injected 1-RTT packets, which lets a test play a
//! peer that breaks the rules. `Endpoint.captures` shows what was sent.

const std = @import("std");
const testing = std.testing;
const support = @import("peer_auth_support.zig");
const seeded = @import("key_update_inject.zig");
const endpoint_mod = @import("quic_endpoint");
const frame = @import("quic_frame");
const packet = @import("quic_packet");
const key_update = @import("quic_key_update");
const key_schedule = @import("quic_tls");
const test_certs = @import("test_certs");

const api = support.api;
const Connection = api.Connection;

const key_update_error: u64 = 0x0e;
const aead_limit_reached: u64 = 0x0f;
const protocol_violation: u64 = 0x0a;
/// AES-GCM limits (RFC 9001 §6.6, Appendix B.1).
const default_confidentiality_limit: u64 = 1 << 23;
const default_integrity_limit: u64 = 1 << 52;

// ---------------------------------------------------------------------------
// Endpoint pairs over loopback UDP
// ---------------------------------------------------------------------------

const Override = struct { confidentiality: ?u64 = null, integrity: ?u64 = null };

fn pairWith(o: Override) support.Pair {
    return .{
        .server_cfg = .{
            .alpn = &support.alpn,
            .inline_server_cert_der = test_certs.server_cert_der,
            .inline_server_priv_p256 = test_certs.server_key_der,
            .aead_confidentiality_limit_override = o.confidentiality,
            .aead_integrity_limit_override = o.integrity,
        },
        .client_cfg = .{
            .alpn = &support.alpn,
            .allow_insecure = true,
            .aead_confidentiality_limit_override = o.confidentiality,
            .aead_integrity_limit_override = o.integrity,
        },
    };
}

/// Polls until the client has confirmed the handshake; returns the server's
/// connection.
fn awaitConfirmed(pair: *support.Pair) !*Connection {
    const deadline = support.nowMs() + support.exchange_timeout_ms;
    while (support.nowMs() < deadline) {
        try pair.poll();
        if (pair.conn.handshake_done_seen) return pair.accepted orelse continue;
    }
    return error.HandshakeTimeout;
}

test "RFC 9001 6.6: sending continues through repeated rotations at the confidentiality limit" {
    try support.skipUnsupported();
    const limit: u64 = 40;
    const rotations: u64 = 4;
    var pair = pairWith(.{ .confidentiality = limit });
    try pair.start();
    defer pair.stop();
    const server = try awaitConfirmed(&pair);
    const client = pair.conn;

    const sid = try api.openStream(client, true);
    const chunk = [_]u8{'k'} ** 100;
    var scratch: [4096]u8 = undefined;
    var sent: u64 = 0;
    var received: u64 = 0;
    var gen: u64 = client.tx_key_gen;
    var gen_start: u64 = 0;
    const deadline = support.nowMs() + 6 * support.exchange_timeout_ms;
    // The server only acknowledges: none of its packets is acknowledged, so
    // its key updates are all responses to the client's.
    while ((server.rx_key_gen < rotations or received < sent) and support.nowMs() < deadline) {
        // One STREAM packet in flight, so that each update is confirmed long
        // before the next one is due.
        if (received == sent) sent += try api.writeStream(client, sid, &chunk, false);
        if (client.tx_key_gen != gen) {
            // RFC 9001 §6.6: no key protects more packets than the limit.
            try testing.expectEqual(gen + 1, client.tx_key_gen);
            try testing.expect(client.tx_update_start_pn - gen_start <= limit);
            gen = client.tx_key_gen;
            gen_start = client.tx_update_start_pn;
        }
        try pair.poll();
        received += api.readStream(server, sid, &scratch) catch |err| switch (err) {
            error.WouldBlock, error.InvalidStream => 0,
            error.ConnectionClosed => return err,
        };
        try testing.expect(!client.closed and !server.closed);
        // The count restarts with each key.
        try testing.expect(client.aead_tx_encrypted_count <= limit);
        try testing.expect(server.aead_tx_encrypted_count <= limit);
    }
    try testing.expect(client.tx_key_gen >= rotations);
    try testing.expectEqual(sent, received);
    try testing.expect(server.rx_key_gen >= rotations);
    try testing.expectEqual(@as(u64, 0), server.aead_rx_invalid_count);
    try testing.expectEqual(@as(u64, 0), client.aead_rx_invalid_count);
}

fn expectLimits(o: Override) !void {
    var pair = pairWith(o);
    try pair.start();
    defer pair.stop();
    const server = try awaitConfirmed(&pair);
    for ([_]*Connection{ pair.conn, server }) |c| {
        try testing.expectEqual(o.confidentiality orelse default_confidentiality_limit, c.aead_confidentiality_limit);
        try testing.expectEqual(o.integrity orelse default_integrity_limit, c.aead_integrity_limit);
    }
}

test "RFC 9001 6.6: overriding one AEAD limit leaves the other at its default" {
    try support.skipUnsupported();
    try expectLimits(.{});
    try expectLimits(.{ .confidentiality = 5000 });
    try expectLimits(.{ .integrity = 7 });
}

test "RFC 9001 6.6: the integrity limit closes a connection during the handshake" {
    try support.skipUnsupported();
    var pair = pairWith(.{ .integrity = 1 });
    try pair.start();
    defer pair.stop();
    var t = try support.Transcript.capture(&pair);
    defer t.deinit();
    const server = pair.accepted.?;
    pair.server.test_capture_enabled = true;

    // A Handshake packet (RFC 9000 §17.2.4) whose payload is not protected
    // with the client's keys.
    var forged: [128]u8 = undefined;
    var w: std.Io.Writer = .fixed(&forged);
    try w.writeAll(&.{ 0xe1, 0, 0, 0, 1 });
    for ([_][]const u8{ server.our_scid.bytes[0..server.our_scid.len], pair.conn.our_scid.bytes[0..pair.conn.our_scid.len] }) |cid| {
        try w.writeByte(@intCast(cid.len));
        try w.writeAll(cid);
    }
    try w.writeByte(40);
    try w.splatByteAll(0x5a, 40);
    pair.server.testInject(server.peer, w.buffered());

    try testing.expectEqual(@as(u64, 1), server.aead_rx_invalid_count);
    try testing.expect(server.closed);
    try support.expectHandshakeClose(&pair.server, server, aead_limit_reached);
}

// ---------------------------------------------------------------------------
// A client endpoint and a peer played by the test
// ---------------------------------------------------------------------------

const ping = seeded.ping_payload;
/// Not ack-eliciting (RFC 9002 §2), so it is received but not acknowledged.
const padding = [_]u8{0} ** 20;

const Peer = struct {
    gpa: std.heap.DebugAllocator(.{}) = .init,
    ep: endpoint_mod.Endpoint = undefined,
    c: *Connection = undefined,
    /// The keys the test sends with, by generation.
    keys: [4]packet.AeadKeys = undefined,

    fn start(self: *Peer) !void {
        self.ep = try endpoint_mod.Endpoint.init(self.gpa.allocator(), "127.0.0.1:0", &.{ .alpn = &.{} });
        errdefer self.ep.deinit();
        self.c = try self.ep.connectClient("127.0.0.1:9");
        _ = try seeded.seedKeys(self.c);
        var secret = self.c.app_rx_secret.?;
        for (&self.keys) |*k| {
            const m = key_schedule.deriveKeyIvHpHash(.sha256, &secret, self.c.version_v2);
            // The header protection key is never updated (RFC 9001 §6.1).
            k.* = .{ .key = m.key, .iv = m.iv, .hp = self.c.app_rx_keys.?.hp };
            secret = try key_update.deriveNextTrafficSecret(.sha256, &secret);
        }
        self.ep.test_capture_enabled = true;
        self.ep.captureClear();
    }

    fn stop(self: *Peer) void {
        self.ep.deinit();
        _ = self.gpa.deinit();
    }

    fn deliver(self: *Peer, pn: u64, gen: usize, payload: []const u8, tag_mask: u8) !void {
        var buf: [256]u8 = undefined;
        const dcid = self.c.our_scid.bytes[0..self.c.our_scid.len];
        const n = try packet.encodeShortProtectedInto(&buf, dcid, pn, 2, payload, self.keys[gen], gen % 2 == 1);
        buf[n - 1] ^= tag_mask;
        self.ep.testInject(self.c.peer, buf[0..n]);
    }

    fn send(self: *Peer, pn: u64, gen: usize, payload: []const u8) !void {
        try self.deliver(pn, gen, payload, 0);
    }

    /// Sends a packet that fails authentication.
    fn sendForged(self: *Peer, pn: u64, gen: usize) !void {
        try self.deliver(pn, gen, &ping, 0x5a);
    }

    const Sent = struct { packets: usize = 0, close_code: ?u64 = null };

    /// The client's 1-RTT packets that `keys` open.
    fn sentWith(self: *Peer, keys: packet.AeadKeys) !Sent {
        var out = Sent{};
        var buf: [2048]u8 = undefined;
        for (self.ep.captures.items) |cap| {
            if (cap.bytes[0] & 0x80 != 0) continue;
            const view = packet.decodeShortProtectedInto(cap.bytes, self.c.shortHeaderDcid().len, keys, 0, &buf) catch continue;
            out.packets += 1;
            var off: usize = 0;
            while (off < view.payload.len) {
                const fr = try frame.decodeOne(view.payload[off..]);
                off += fr.n;
                if (fr.f == .connection_close) out.close_code = fr.f.connection_close.error_code;
            }
        }
        return out;
    }

    /// Makes the client initiate a key update by sending packets.
    fn clientInitiates(self: *Peer) !void {
        self.c.disable_auto_key_update = false;
        const before = self.c.tx_key_gen;
        var i: usize = 0;
        while (self.c.tx_key_gen == before and i < 2000) : (i += 1) self.c.onShortHeaderPacketSent(100, true);
        try testing.expectEqual(before + 1, self.c.tx_key_gen);
    }

    fn sendAck(self: *Peer, pn: u64, gen: usize, largest: u64) !void {
        var buf: [64]u8 = undefined;
        var w: std.Io.Writer = .fixed(&buf);
        _ = try (frame.Frame{ .ack = .{ .largest = largest, .ack_delay = 0, .first_range = 0 } }).write(&w);
        // Padding for the header protection sample (RFC 9001 §5.4.2).
        try w.splatByteAll(0, 20);
        try self.send(pn, gen, w.buffered());
    }
};

test "RFC 9001 6.6: a key whose successor cannot be confirmed is not used beyond the limit" {
    const limit: u64 = 20;
    var p = Peer{};
    try p.start();
    defer p.stop();
    const c = p.c;
    c.disable_auto_key_update = false;
    c.setAeadUsageLimits(limit, null);

    // The peer never acknowledges, so the first rotation stays unconfirmed
    // and RFC 9001 §6.1 forbids a second one.
    const gen0 = c.app_tx_keys.?;
    var i: usize = 0;
    while (c.tx_key_gen == 0 and i < 3 * limit) : (i += 1) c.sendPtoProbeApp();
    try testing.expectEqual(@as(u64, 1), c.tx_key_gen);
    const gen1 = c.app_tx_keys.?;
    i = 0;
    while (i < 3 * limit) : (i += 1) c.sendPtoProbeApp();

    try testing.expect(c.closed);
    try testing.expectEqual(@as(u64, 1), c.tx_key_gen);
    const first = try p.sentWith(gen0);
    const second = try p.sentWith(gen1);
    try testing.expect(first.packets > 0 and first.packets <= limit);
    try testing.expectEqual(@as(?u64, null), first.close_code);
    // The CONNECTION_CLOSE is the last packet that the key protects.
    try testing.expectEqual(@as(usize, limit), second.packets);
    try testing.expectEqual(@as(?u64, aead_limit_reached), second.close_code);
    // A writer learns that the connection is gone.
    try testing.expectError(error.ConnectionClosed, api.writeStream(c, 0, "x", false));
}

test "RFC 9001 6.6: the integrity limit counts failures across all keys" {
    var p = Peer{};
    try p.start();
    defer p.stop();
    const c = p.c;
    c.setAeadUsageLimits(null, 4);

    try p.sendForged(1, 0);
    try p.sendForged(2, 0);
    try p.send(3, 1, &ping);
    try testing.expectEqual(@as(u64, 1), c.rx_key_gen);
    try p.sendForged(4, 1);
    try testing.expectEqual(@as(u64, 3), c.aead_rx_invalid_count);
    try testing.expect(!c.closed);
    const keys = c.app_tx_keys.?;
    try p.sendForged(5, 1);

    try testing.expect(c.closed);
    try testing.expectEqual(@as(?u64, aead_limit_reached), (try p.sentWith(keys)).close_code);
    // No more packets are processed.
    try p.send(6, 1, &ping);
    try testing.expect(!seeded.received(c, 6));
}

test "RFC 9001 6.2: a second peer update before the first is acknowledged is a KEY_UPDATE_ERROR" {
    // The unconfirmed update is the first one, or follows a confirmed one.
    for ([_]usize{ 1, 2 }) |unconfirmed| {
        var p = Peer{};
        try p.start();
        defer p.stop();
        const c = p.c;
        for (1..unconfirmed) |gen| try p.send(gen, gen, &ping);

        // Not ack-eliciting: the client updates but sends no acknowledgment.
        try p.send(unconfirmed, unconfirmed, &padding);
        try testing.expectEqual(@as(u64, unconfirmed), c.rx_key_gen);
        const keys = c.app_tx_keys.?;
        try testing.expectEqual(@as(usize, 0), (try p.sentWith(keys)).packets);
        // A forged packet with the next key phase proves nothing about the peer.
        try p.sendForged(10, unconfirmed + 1);
        try testing.expect(!c.closed);

        try p.send(11, unconfirmed + 1, &ping);
        try testing.expect(c.closed);
        try testing.expectEqual(@as(u64, unconfirmed), c.rx_key_gen);
        try testing.expectEqual(@as(?u64, key_update_error), (try p.sentWith(keys)).close_code);
    }
}

test "RFC 9001 6.2, 6.5: acknowledged peer updates succeed and reordered packets still open" {
    var p = Peer{};
    try p.start();
    defer p.stop();
    const c = p.c;

    try p.send(1, 0, &ping);
    // Packet 2 (generation 0) and packet 4 (generation 1) arrive late.
    try p.send(3, 1, &ping);
    try p.send(2, 0, &ping);
    try testing.expectEqual(@as(u64, 1), c.rx_key_gen);
    try p.send(5, 2, &ping);
    try p.send(4, 1, &ping);
    try testing.expectEqual(@as(u64, 2), c.rx_key_gen);
    try p.send(6, 3, &ping);
    try testing.expectEqual(@as(u64, 3), c.rx_key_gen);

    // Each response used the peer's key generation.
    try testing.expectEqual(@as(u64, 3), c.tx_key_gen);
    try testing.expect(!c.closed);
    try testing.expectEqual(@as(u64, 0), c.aead_rx_invalid_count);
    for (1..7) |pn| try testing.expect(seeded.received(c, pn));
}

test "RFC 9001 6.2: a peer that only acknowledges may answer every update" {
    var p = Peer{};
    try p.start();
    defer p.stop();
    const c = p.c;

    // The peer's packets are never ack-eliciting, so none is acknowledged.
    // Its updates answer the client's and need no confirmation.
    for (1..4) |gen| {
        try p.clientInitiates();
        try p.sendAck(gen, gen, c.tx_update_start_pn - 1);
        try testing.expect(c.tx_update_in_progress);
        c.onShortHeaderPacketSent(100, true);
        try p.sendAck(gen + 10, gen, c.tx_update_start_pn);
        try testing.expect(!c.closed);
        try testing.expect(!c.tx_update_in_progress);
        try testing.expectEqual(@as(u64, gen), c.rx_key_gen);
    }
}

test "RFC 9001 6.1: an acknowledgment of a packet never sent does not confirm an update" {
    var p = Peer{};
    try p.start();
    defer p.stop();
    const c = p.c;

    try p.clientInitiates();
    const keys = c.app_tx_keys.?;
    try p.sendAck(1, 0, c.tx_update_start_pn + 100);
    try testing.expect(c.tx_update_in_progress);
    try testing.expect(c.closed);
    try testing.expectEqual(@as(?u64, protocol_violation), (try p.sentWith(keys)).close_code);
}
