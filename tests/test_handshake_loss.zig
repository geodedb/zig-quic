// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 CodePros
//
//! A lost datagram must not stall the handshake (RFC 9002 §6.2). The tests run
//! real endpoints over loopback behind a transport that loses chosen datagrams.

const std = @import("std");
const testing = std.testing;
const frame = @import("quic_frame");
const ks = @import("quic_tls");
const packet = @import("quic_packet");
const support = @import("peer_auth_support.zig");

const Endpoint = @FieldType(support.Pair, "server");
const Transport = @FieldType(Endpoint, "transport");
const Connection = support.api.Connection;
const SockAddr = @FieldType(Connection, "peer");
const a = testing.allocator;

/// A single loss costs one probe timeout. The rest is for a slow host.
const few_ptos = 5;
/// Each loss in a row doubles the timeout, so repeated loss takes longer.
const repeated_loss_ptos = 25;
const random_loss_percent = 20;

/// Wraps an endpoint's transport and loses some of the datagrams it sends.
const LossyLink = struct {
    ep: *Endpoint,
    inner: Transport,
    /// Lose this many datagrams, beginning with the one at `drop_index`.
    drop_count: usize = 1,
    drop_index: ?usize = null,
    /// Lose this many datagrams that begin with a 1-RTT packet.
    drop_short: usize = 0,
    /// Lose everything after the first datagram until the peer has sent
    /// `hold_until`, like a server that has used up its budget.
    hold: ?*const LossyLink = null,
    hold_until: usize = 0,
    random: ?std.Random = null,
    /// Lose the Handshake packets behind the first Initial packet instead.
    strip: bool = false,
    sent: usize = 0,
    bytes: usize = 0,
    /// One entry per datagram: the kinds of its packets, `!` when lost.
    trace: std.ArrayList(u8) = .empty,
    /// The first packet of each datagram that begins with an Initial packet.
    initials: std.ArrayList([]u8) = .empty,

    fn install(self: *LossyLink, ep: *Endpoint) void {
        self.ep = ep;
        self.inner = ep.transport;
        ep.transport.context = @ptrCast(self);
        ep.transport.sendFn = send;
        ep.transport.sendBatchFn = null;
        ep.transport.recvFn = recv;
        ep.transport.recvBatchFn = null;
        ep.transport.pollFn = poll;
        ep.transport.getLocalAddrFn = localAddr;
    }

    fn remove(self: *LossyLink) void {
        self.ep.transport = self.inner;
        self.trace.deinit(a);
        for (self.initials.items) |p| a.free(p);
        self.initials.deinit(a);
    }

    fn from(raw: *anyopaque) *LossyLink {
        return @ptrCast(@alignCast(raw));
    }

    fn loses(self: *LossyLink, data: []const u8) bool {
        if (self.random) |r| return r.uintLessThan(u8, 100) < random_loss_percent;
        if (data[0] & 0x80 == 0 and self.drop_short > 0) {
            self.drop_short -= 1;
            return true;
        }
        if (self.hold) |peer| return self.sent > 0 and peer.sent < self.hold_until;
        const first = self.drop_index orelse return false;
        return self.sent >= first and self.sent - first < self.drop_count;
    }

    fn send(raw: *anyopaque, peer: SockAddr, data: []const u8) anyerror!usize {
        const self = from(raw);
        const lost = self.loses(data);
        self.sent += 1;
        self.bytes += data.len;
        const kind: u8 = if (data[0] & 0x80 == 0) '1' else switch (@as(u2, @truncate(data[0] >> 4))) {
            0 => 'I',
            1 => '0',
            2 => 'H',
            3 => 'R',
        };
        try self.trace.print(a, " {c}{d}{s}", .{ kind, data.len, if (lost) "!" else "" });
        if (kind == 'I') {
            const copy = try a.dupe(u8, try support.SendFault.firstPacket(data));
            errdefer a.free(copy);
            try self.initials.append(a, copy);
        }
        if (lost) return data.len;
        if (self.strip and kind == 'I') {
            const first = try support.SendFault.firstPacket(data);
            if (first.len < data.len) {
                self.strip = false;
                _ = try self.inner.send(peer, first);
                return data.len;
            }
        }
        return self.inner.send(peer, data);
    }

    fn recv(raw: *anyopaque, buf: []u8) anyerror!RecvResult {
        return from(raw).inner.recv(buf);
    }

    fn poll(raw: *anyopaque, timeout_ms: i32) anyerror!void {
        return from(raw).inner.poll(timeout_ms);
    }

    fn localAddr(raw: *anyopaque) anyerror!SockAddr {
        return from(raw).inner.getLocalAddr();
    }

    const RecvResult = @typeInfo(@typeInfo(@typeInfo(@FieldType(Transport, "recvFn")).pointer.child).@"fn".return_type.?).error_union.payload;
};

const Setup = struct {
    server_id: *const support.Identity,
    client_id: ?*const support.Identity = null,
    exempt_localhost: bool = true,
    client_drop: ?usize = null,
    client_drop_count: usize = 1,
    server_drop: ?usize = null,
    server_drop_count: usize = 1,
    seed: ?u64 = null,
    retry: bool = true,
    strip: bool = false,
    client_alpn: []const []const u8 = &support.alpn,
};

const Run = struct {
    anchors: [1][]const u8 = undefined,
    pair: support.Pair = undefined,
    client_link: LossyLink = undefined,
    server_link: LossyLink = undefined,
    prng: std.Random.DefaultPrng = undefined,
    pto_ms: i64 = 0,

    fn start(self: *Run, s: Setup) !void {
        self.* = .{};
        self.anchors = .{s.server_id.ca};
        self.pair = .{
            .server_cfg = .{
                .alpn = &support.alpn,
                .inline_server_cert_der = s.server_id.cert,
                .inline_server_priv_p256 = s.server_id.key,
                .exempt_localhost = s.exempt_localhost,
                .enable_retry = s.retry,
            },
            .client_cfg = .{ .alpn = s.client_alpn, .exempt_localhost = s.exempt_localhost, .inline_ca_chain_der = &self.anchors },
        };
        if (s.client_id) |id| {
            self.pair.server_cfg.require_client_cert = true;
            self.pair.server_cfg.inline_client_ca_der = &self.anchors;
            self.pair.client_cfg.inline_client_cert_der = id.cert;
            self.pair.client_cfg.inline_client_priv_key = id.key;
        }
        self.pair.server = try Endpoint.init(a, "127.0.0.1:0", &self.pair.server_cfg);
        errdefer self.pair.server.deinit();
        self.pair.client = try Endpoint.init(a, "127.0.0.1:0", &self.pair.client_cfg);
        errdefer self.pair.client.deinit();
        self.client_link = .{ .ep = undefined, .inner = undefined, .drop_index = s.client_drop, .drop_count = s.client_drop_count };
        self.server_link = .{ .ep = undefined, .inner = undefined, .drop_index = s.server_drop, .drop_count = s.server_drop_count, .strip = s.strip };
        if (s.seed) |seed| {
            self.prng = .init(seed);
            self.client_link.random = self.prng.random();
            self.server_link.random = self.prng.random();
        }
        self.client_link.install(&self.pair.client);
        errdefer self.client_link.remove();
        self.server_link.install(&self.pair.server);
        errdefer self.server_link.remove();
        var buf: [32]u8 = undefined;
        const addr = try std.fmt.bufPrint(&buf, "127.0.0.1:{d}", .{support.api.getPort(&self.pair.server)});
        self.pair.conn = try support.api.connect(&self.pair.client, addr, support.server_name);
        self.pto_ms = @intCast(self.pair.conn.rec.rtt.computePtoNs() / std.time.ns_per_ms);
    }

    fn stop(self: *Run) void {
        self.client_link.remove();
        self.server_link.remove();
        self.pair.stop();
    }

    /// Show what was sent, for a run that failed.
    fn print(self: *const Run) void {
        std.debug.print("client sent:{s}\nserver sent:{s}\n", .{ self.client_link.trace.items, self.server_link.trace.items });
    }

    fn confirmed(self: *const Run) bool {
        const s = self.pair.accepted orelse return false;
        return s.peer_finished_verified and s.handshake_done_sent and self.pair.conn.handshake_done_seen;
    }

    /// The server's connection. The client has not read the server's flight.
    fn accept(self: *Run) !*Connection {
        const began = support.nowMs();
        while (true) {
            try self.pair.pollServer();
            if (self.pair.accepted) |s| if (s.crypto_tx_off_handshake > 0) return s;
            if (support.nowMs() - began > few_ptos * self.pto_ms) return error.ServerDidNotAccept;
            // Answers the Retry.
            if (self.pair.accepted == null) try self.pair.pollClient();
        }
    }

    /// Time until both sides confirmed the handshake.
    fn complete(self: *Run, ptos: i64) !i64 {
        const began = support.nowMs();
        while (!self.confirmed()) {
            if (support.nowMs() - began > ptos * self.pto_ms) return error.HandshakeStalled;
            try self.pair.poll();
        }
        return support.nowMs() - began;
    }
};

fn wide(n: usize) !support.Identity {
    var names: std.ArrayList(u8) = .empty;
    defer names.deinit(a);
    try names.appendSlice(a, "DNS:localhost");
    for (0..n) |i| try names.print(a, ",DNS:{d}.a-rather-long-host-name.example.com", .{i});
    return support.Identity.createNamed(names.items);
}

/// Run `base` once for every datagram of a loss-free handshake, and lose that
/// one. Both sides must confirm the handshake every time.
fn loseEachDatagram(base: Setup) !void {
    for ([_]bool{ true, false }) |from_client| {
        var i: usize = 0;
        while (true) : (i += 1) {
            var s = base;
            if (from_client) s.client_drop = i else s.server_drop = i;
            var r: Run = undefined;
            try r.start(s);
            defer r.stop();
            _ = r.complete(few_ptos) catch |err| {
                std.debug.print("lost {s} datagram {d}: {s}\n", .{ if (from_client) "client" else "server", i, @errorName(err) });
                r.print();
                return err;
            };
            // Confirmed without a loss: there is no datagram i.
            if ((if (from_client) &r.client_link else &r.server_link).sent <= i) break;
        }
        try testing.expect(i > 2);
    }
}

fn expectComplete(s: Setup, ptos: i64) !void {
    var r: Run = undefined;
    try r.start(s);
    defer r.stop();
    _ = r.complete(ptos) catch |err| {
        r.print();
        return err;
    };
}

/// The frames of an Initial packet that a probe can carry.
const Probe = struct { crypto: usize = 0, pings: usize = 0 };

fn readInitial(bytes: []const u8, original_dcid: []const u8, from: enum { client, server }) !Probe {
    const pair = ks.deriveClientServerInitial(ks.deriveInitialSecret(false, original_dcid));
    const k = ks.deriveKeyIvHp(if (from == .client) pair.client else pair.server);
    const decoded = try packet.decodeInitialProtected(a, bytes, .{ .key = k.key, .iv = k.iv, .hp = k.hp });
    defer a.free(decoded.payload);
    var out: Probe = .{};
    var off: usize = 0;
    while (off < decoded.payload.len) {
        if (decoded.payload[off] == 0) { // PADDING
            off += 1;
            continue;
        }
        const parsed = try frame.parse(decoded.payload[off..]);
        off += parsed.n;
        switch (parsed.frame) {
            .ping => out.pings += 1,
            .crypto => |c| out.crypto += c.data.len,
            else => {},
        }
    }
    return out;
}

test "any single lost datagram of a small mutual TLS handshake is recovered" {
    try support.skipUnsupported();
    const id = try support.Identity.create();
    defer id.deinit();
    for ([_]bool{ true, false }) |retry| {
        try loseEachDatagram(.{ .server_id = &id, .client_id = &id, .exempt_localhost = false, .retry = retry });
    }
}

test "any single lost datagram of a flight longer than one probe is recovered" {
    try support.skipUnsupported();
    const id = try wide(320); // about 12 Handshake packets
    defer id.deinit();
    try loseEachDatagram(.{ .server_id = &id });
}

test "any single lost datagram after a ClientHello longer than one packet is recovered" {
    try support.skipUnsupported();
    const id = try support.Identity.create();
    defer id.deinit();
    var protos: [40][]const u8 = @splat("an-application-protocol-name-of-some-length");
    protos[0] = "h3";
    for ([_]bool{ true, false }) |retry| {
        try loseEachDatagram(.{ .server_id = &id, .client_alpn = &protos, .retry = retry });
    }
}

test "the Handshake packets behind a delivered ServerHello are recovered" {
    try support.skipUnsupported();
    for ([_]usize{ 0, 60, 320 }) |names| {
        const id = try wide(names);
        defer id.deinit();
        try expectComplete(.{ .server_id = &id, .client_id = if (names == 0) &id else null, .strip = true }, few_ptos);
    }
}

test "a whole flight that was lost is resent in several packets" {
    try support.skipUnsupported();
    const id = try wide(320);
    defer id.deinit();
    // Without Retry: datagram 0 is the ACK, the next 13 carry the flight.
    try expectComplete(.{ .server_id = &id, .retry = false, .server_drop = 1, .server_drop_count = 13 }, few_ptos);
}

test "the handshake completes with 20 % random loss" {
    try support.skipUnsupported();
    const small = try support.Identity.create();
    defer small.deinit();
    const large = try wide(150);
    defer large.deinit();
    for (0..12) |seed| {
        const mutual = seed % 2 == 0;
        expectComplete(.{
            .server_id = if (mutual) &small else &large,
            .client_id = if (mutual) &small else null,
            .seed = seed,
        }, repeated_loss_ptos) catch |err| {
            std.debug.print("seed {d}\n", .{seed});
            return err;
        };
    }
}

test "HANDSHAKE_DONE that was sent and lost is sent again" {
    try support.skipUnsupported();
    const id = try support.Identity.create();
    defer id.deinit();
    for (1..5) |lost| {
        var r: Run = undefined;
        try r.start(.{ .server_id = &id });
        defer r.stop();
        r.server_link.drop_short = lost;
        _ = r.complete(repeated_loss_ptos) catch |err| {
            r.print();
            return err;
        };
        try testing.expectEqual(@as(usize, 0), r.server_link.drop_short);
    }
}

test "the client probes when only the server is waiting" {
    try support.skipUnsupported();
    const id = try support.Identity.create();
    defer id.deinit();
    var r: Run = undefined;
    try r.start(.{ .server_id = &id, .retry = false, .exempt_localhost = false });
    defer r.stop();
    // The server acknowledges the ClientHello. Everything else it sends is
    // lost until the client sends again (RFC 9002 §6.2.2.1).
    r.server_link.hold = &r.client_link;
    r.server_link.hold_until = r.client_link.sent + 1;
    _ = r.complete(2 * few_ptos) catch |err| {
        r.print();
        return err;
    };
    const probe = try readInitial(r.client_link.initials.items[r.server_link.hold_until - 1], r.pair.conn.peer_initial_dcid.bytes[0..r.pair.conn.peer_initial_dcid.len], .client);
    // The ClientHello was acknowledged, so only a PING is left to send.
    try testing.expectEqual(@as(usize, 0), probe.crypto);
    try testing.expectEqual(@as(usize, 1), probe.pings);
}

test "a probe timeout sends the ClientHello again and no separate PING" {
    try support.skipUnsupported();
    const id = try support.Identity.create();
    defer id.deinit();
    var r: Run = undefined;
    try r.start(.{ .server_id = &id, .client_drop = 0, .client_drop_count = std.math.maxInt(usize) });
    defer r.stop();
    const began = support.nowMs();
    while (r.client_link.sent < 2) {
        try testing.expect(support.nowMs() - began < few_ptos * r.pto_ms);
        try r.pair.poll();
    }
    // The second timeout is twice as long, so nothing else is due yet.
    const probed = support.nowMs();
    while (support.nowMs() - probed < @divTrunc(r.pto_ms, 4)) try r.pair.poll();
    try testing.expectEqual(@as(usize, 2), r.client_link.sent);
    const dcid = r.pair.conn.peer_initial_dcid.bytes[0..r.pair.conn.peer_initial_dcid.len];
    const first = try readInitial(r.client_link.initials.items[0], dcid, .client);
    const probe = try readInitial(r.client_link.initials.items[1], dcid, .client);
    try testing.expect(first.crypto > 0);
    try testing.expectEqual(first.crypto, probe.crypto);
    try testing.expectEqual(@as(usize, 0), probe.pings);
}

test "a probe obeys the anti-amplification limit" {
    try support.skipUnsupported();
    const id = try support.Identity.create();
    defer id.deinit();
    var r: Run = undefined;
    try r.start(.{ .server_id = &id, .retry = false, .exempt_localhost = false });
    defer r.stop();
    const s = try r.accept();
    try testing.expect(!s.address_validated);
    const io = std.Io.Threaded.global_single_threaded.io();
    const spent = 4 * s.bytes_rx_unvalidated;
    {
        s.endpoint_rx_serial_mu.lockUncancelable(io);
        defer s.endpoint_rx_serial_mu.unlock(io);
        const before = r.server_link.sent;
        const numbers = .{ s.pn_initial_tx, s.pn_handshake_tx };
        const counted = s.bytes_tx_unvalidated;
        s.bytes_tx_unvalidated = spent;
        try r.pair.server.sendPtoProbe(s, .PtoInitial);
        try r.pair.server.sendPtoProbe(s, .PtoHandshake);
        try testing.expectEqual(before, r.server_link.sent);
        try testing.expectEqual(numbers, .{ s.pn_initial_tx, s.pn_handshake_tx });
        s.bytes_tx_unvalidated = counted;
        try r.pair.server.sendPtoProbe(s, .PtoHandshake);
        try testing.expect(r.server_link.sent > before);
    }
    _ = try r.complete(few_ptos);
}

test "a TLS alert is never sent as CRYPTO data" {
    try support.skipUnsupported();
    const id = try support.Identity.create();
    defer id.deinit();
    // The first datagram is lost, so the server gets the ClientHello in two
    // parts and refuses it when it has both. The ACK of the first part is lost
    // too: the client sends that part again, to a server whose TLS has queued
    // an alert (RFC 9001 §4.8).
    const protos: [40][]const u8 = @splat("an-application-protocol-name-of-some-length");
    var r: Run = undefined;
    try r.start(.{ .server_id = &id, .retry = false, .client_alpn = &protos, .client_drop = 0, .server_drop = 0 });
    defer r.stop();
    // An impossible length of legacy_session_id, which follows the message
    // header, legacy_version and random (RFC 8446 §4.1.2).
    r.pair.conn.crypto_retx_initial.?[4 + 2 + 32] = 0xff;
    const dcid = try a.dupe(u8, r.pair.conn.peer_initial_dcid.bytes[0..r.pair.conn.peer_initial_dcid.len]);
    defer a.free(dcid);
    const began = support.nowMs();
    while (r.client_link.sent < 5) { // two timeouts with two parts each
        try testing.expect(support.nowMs() - began < 2 * few_ptos * r.pto_ms);
        try r.pair.poll();
    }
    const answered = support.nowMs();
    while (support.nowMs() - answered < @divTrunc(r.pto_ms, 4)) try r.pair.poll();
    try testing.expect(r.server_link.initials.items.len >= 2);
    for (r.server_link.initials.items) |bytes| {
        try testing.expectEqual(@as(usize, 0), (try readInitial(bytes, dcid, .server)).crypto);
    }
}
