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
/// One thread polls both endpoints, so a pause of it uses up the limit and can
/// make a handshake late. A recovery that is too slow is late every time.
const max_attempts = 3;
/// A handshake that is late may still complete, one that stalls does not.
const stalled_ms = 60_000;
/// These tests measure recovery and have their own limits. The endpoint's
/// limit would end an unlucky handshake that could still recover.
const no_deadline = 0;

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
    /// Lose this many Handshake packets that carry CRYPTO data.
    drop_flight: usize = 0,
    closer: ?*Closer = null,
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
        if (self.drop_flight > 0 and isFlight(data)) {
            self.drop_flight -= 1;
            return true;
        }
        if (self.hold) |peer| return self.sent > 0 and peer.sent < self.hold_until;
        const first = self.drop_index orelse return false;
        return self.sent >= first and self.sent - first < self.drop_count;
    }

    fn send(raw: *anyopaque, peer: SockAddr, data: []const u8) anyerror!usize {
        const self = from(raw);
        if (self.closer) |c| c.beforeSend(data);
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

/// Whether a client's datagram carries a part of its large flight. A Handshake
/// packet with an ACK has about 50 bytes.
fn isFlight(data: []const u8) bool {
    return data[0] & 0xf0 == 0xe0 and data.len > 200;
}

/// Closes the connection from another thread, as api.close allows, while the
/// polling thread sends the first of several lost parts of a flight again.
const Closer = struct {
    conn: *Connection,
    seen: usize = 0,
    after: usize = 0,
    closed: bool = false,
    result: anyerror!void = {},
    kept: bool = false,

    fn beforeSend(self: *Closer, data: []const u8) void {
        if (!isFlight(data)) return;
        if (self.closed) {
            self.after += 1;
            return;
        }
        self.seen += 1;
        if (self.seen == 1) return; // the flight itself
        const io = std.Io.Threaded.global_single_threaded.io();
        // A probe timeout holds Connection.mu, so a close waits for it. Only
        // the resend that an ACK causes runs without it.
        if (!self.conn.mu.tryLock()) return;
        self.conn.mu.unlock(io);
        self.closed = true;
        const before = self.conn.crypto_retx_handshake.?;
        const thread = std.Thread.spawn(.{}, close, .{self}) catch |err| {
            self.result = err;
            return;
        };
        thread.join();
        const now = self.conn.crypto_retx_handshake orelse return;
        self.kept = now.ptr == before.ptr and now.len == before.len;
    }

    fn close(self: *Closer) void {
        self.result = support.api.close(self.conn, 0, "");
    }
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
                .handshake_timeout_ms = no_deadline,
                .alpn = &support.alpn,
                .inline_server_cert_der = s.server_id.cert,
                .inline_server_priv_p256 = s.server_id.key,
                .exempt_localhost = s.exempt_localhost,
                .enable_retry = s.retry,
            },
            .client_cfg = .{ .handshake_timeout_ms = no_deadline, .alpn = s.client_alpn, .exempt_localhost = s.exempt_localhost, .inline_ca_chain_der = &self.anchors },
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

    /// Polls until both sides confirmed the handshake, which has to happen
    /// within `ptos` probe timeouts.
    fn complete(self: *Run, ptos: i64) !void {
        const began = support.nowMs();
        while (!self.confirmed()) {
            // Both sides get a turn after the time was read.
            const stalled = support.nowMs() - began > stalled_ms;
            try self.pair.poll();
            if (stalled and !self.confirmed()) return error.HandshakeStalled;
        }
        const took = support.nowMs() - began;
        if (took <= ptos * self.pto_ms) return;
        std.debug.print("late: {d} ms, limit {d} ms, lost client datagram {?d}, server datagram {?d}\n", .{ took, ptos * self.pto_ms, self.client_link.drop_index, self.server_link.drop_index });
        return error.HandshakeLate;
    }
};

/// Calls `attempt` again if its handshake completed late. Every other error,
/// a stall among them, fails the test at once.
fn inTime(comptime attempt: anytype, args: anytype) @TypeOf(@call(.auto, attempt, args)) {
    for (1..max_attempts) |_| {
        return @call(.auto, attempt, args) catch |err| switch (err) {
            error.HandshakeLate => continue,
            else => return err,
        };
    }
    return @call(.auto, attempt, args);
}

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
            const sent = inTime(expectComplete, .{ s, few_ptos }) catch |err| {
                std.debug.print("lost {s} datagram {d}: {s}\n", .{ if (from_client) "client" else "server", i, @errorName(err) });
                return err;
            };
            // Confirmed without a loss: there is no datagram i.
            if ((if (from_client) sent.client else sent.server) <= i) break;
        }
        try testing.expect(i > 2);
    }
}

/// Datagrams that each side sent, lost ones included.
const Sent = struct { client: usize, server: usize };

fn expectComplete(s: Setup, ptos: i64) !Sent {
    var r: Run = undefined;
    try r.start(s);
    defer r.stop();
    r.complete(ptos) catch |err| {
        r.print();
        return err;
    };
    return .{ .client = r.client_link.sent, .server = r.server_link.sent };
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
        const setup: Setup = .{ .server_id = &id, .client_id = if (names == 0) &id else null, .strip = true };
        _ = try inTime(expectComplete, .{ setup, few_ptos });
    }
}

test "a whole flight that was lost is resent in several packets" {
    try support.skipUnsupported();
    const id = try wide(320);
    defer id.deinit();
    // Without Retry: datagram 0 is the ACK, the next 13 carry the flight.
    const setup: Setup = .{ .server_id = &id, .retry = false, .server_drop = 1, .server_drop_count = 13 };
    _ = try inTime(expectComplete, .{ setup, few_ptos });
}

test "the handshake completes with 20 % random loss" {
    try support.skipUnsupported();
    const small = try support.Identity.create();
    defer small.deinit();
    const large = try wide(150);
    defer large.deinit();
    for (0..12) |seed| {
        const mutual = seed % 2 == 0;
        _ = expectComplete(.{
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
        r.complete(repeated_loss_ptos) catch |err| {
            r.print();
            return err;
        };
        try testing.expectEqual(@as(usize, 0), r.server_link.drop_short);
    }
}

test "the client probes when only the server is waiting" {
    try inTime(clientProbes, .{});
}

fn clientProbes() !void {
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
    r.complete(2 * few_ptos) catch |err| {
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
    try inTime(probeWithinBudget, .{});
}

fn probeWithinBudget() !void {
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
    try r.complete(few_ptos);
}

test "a TLS alert is never sent as CRYPTO data" {
    try support.skipUnsupported();
    const id = try support.Identity.create();
    defer id.deinit();
    // The first datagram is lost, so the server gets the ClientHello in two
    // parts and refuses it when it has both. The ACK of the first part and the
    // server's first CONNECTION_CLOSE are lost too: the client sends both parts
    // again after the refusal, and gets the alert only as a close (RFC 9001
    // §4.8).
    const protos: [40][]const u8 = @splat("an-application-protocol-name-of-some-length");
    var r: Run = undefined;
    try r.start(.{ .server_id = &id, .retry = false, .client_alpn = &protos, .client_drop = 0, .server_drop = 0, .server_drop_count = 2 });
    defer r.stop();
    // An impossible length of legacy_session_id, which follows the message
    // header, legacy_version and random (RFC 8446 §4.1.2).
    r.pair.conn.crypto_retx_initial.?[4 + 2 + 32] = 0xff;
    const dcid = try a.dupe(u8, r.pair.conn.peer_initial_dcid.bytes[0..r.pair.conn.peer_initial_dcid.len]);
    defer a.free(dcid);
    const began = support.nowMs();
    while (!r.pair.conn.closed) {
        try testing.expect(support.nowMs() - began < repeated_loss_ptos * r.pto_ms);
        try r.pair.poll();
    }
    // 0x0100 + decode_error, the alert that refuses this message.
    try testing.expectEqual(@as(?u64, 0x0132), r.pair.conn.peer_close_code);
    try testing.expect(r.server_link.initials.items.len > 2);
    for (r.server_link.initials.items) |bytes| {
        try testing.expectEqual(@as(usize, 0), (try readInitial(bytes, dcid, .server)).crypto);
    }
}

test "a close from another thread leaves the flight that an ACK is resending" {
    try support.skipUnsupported();
    const id = try wide(25); // a client's flight has to fit one 2 KiB packet
    defer id.deinit();
    var r: Run = undefined;
    try r.start(.{ .server_id = &id, .client_id = &id, .retry = false });
    defer r.stop();
    // Lose the flight and the first part that the probe timeout sends. The ACK
    // of the second part then shows a loss. At 1200 bytes that would be all of
    // it; at this size several parts are missing, and the resend is a loop.
    r.pair.conn.path_mtu = 500;
    r.client_link.drop_flight = 2;
    var closer: Closer = .{ .conn = r.pair.conn };
    r.client_link.closer = &closer;
    const began = support.nowMs();
    while (!closer.closed) {
        if (support.nowMs() - began > repeated_loss_ptos * r.pto_ms) {
            r.print();
            return error.NoResend;
        }
        try r.pair.poll();
    }
    try closer.result;
    if (!closer.kept) std.debug.print("freed during the resend; packets then built from it: {d}\n", .{closer.after});
    try testing.expect(closer.kept);
    // Nothing is sent after CONNECTION_CLOSE (RFC 9000 §10.2.1).
    try testing.expectEqual(@as(usize, 0), closer.after);
}

/// Polls the client until it has processed a Retry packet.
const RetryPoller = struct {
    run: *Run,
    deadline: i64,
    done: std.atomic.Value(bool) = .init(false),
    result: anyerror!void = {},

    fn poll(self: *RetryPoller) void {
        defer self.done.store(true, .release);
        while (self.run.pair.conn.retry_packets_observed == 0) {
            if (support.nowMs() > self.deadline) {
                self.result = error.NoRetry;
                return;
            }
            self.run.pair.pollClient() catch |err| {
                self.result = err;
                return;
            };
        }
    }
};

test "a Retry waits for the owner of the CRYPTO state without the endpoint lock" {
    try inTime(retryWaits, .{});
}

fn retryWaits() !void {
    try support.skipUnsupported();
    const id = try support.Identity.create();
    defer id.deinit();
    const io = std.Io.Threaded.global_single_threaded.io();
    var r: Run = undefined;
    try r.start(.{ .server_id = &id });
    defer r.stop();
    const c = r.pair.conn;
    const began = support.nowMs();
    while (r.server_link.sent == 0) {
        try testing.expect(support.nowMs() - began < few_ptos * r.pto_ms);
        try r.pair.pollServer();
    }

    var poller: RetryPoller = .{ .run = &r, .deadline = support.nowMs() + repeated_loss_ptos * r.pto_ms };
    {
        c.endpoint_rx_serial_mu.lockUncancelable(io);
        const thread = std.Thread.spawn(.{}, RetryPoller.poll, .{&poller}) catch |err| {
            c.endpoint_rx_serial_mu.unlock(io);
            return err;
        };
        defer thread.join();
        defer c.endpoint_rx_serial_mu.unlock(io);
        while (!poller.done.load(.acquire) and c.endpoint_rx_serial_mu.state.load(.acquire) != .contended) {
            try std.Io.sleep(io, .fromMilliseconds(1), .awake);
        }
        try testing.expect(!poller.done.load(.acquire));
        try testing.expectEqual(@as(usize, 0), c.initial_token.items.len);
        // The receive path takes Endpoint.mu while it holds the serial mutex.
        try testing.expect(r.pair.client.mu.tryLock());
        r.pair.client.mu.unlock(io);
    }
    try poller.result;
    try testing.expect(c.initial_token.items.len > 0);
    try r.complete(few_ptos);
}

/// Lets another thread run the endpoint's dirty pass as soon as `conn` is
/// marked dirty, before the caller of markPtoDirty continues.
const EagerPass = struct {
    ep: *Endpoint,
    inner_ctx: *anyopaque,
    inner_fn: *const fn (ctx: *anyopaque, conn: *Connection) void,
    ran: bool = false,
    result: anyerror!void = {},

    fn notify(raw: *anyopaque, conn: *Connection) void {
        const self: *EagerPass = @ptrCast(@alignCast(raw));
        self.inner_fn(self.inner_ctx, conn);
        if (self.ran) return;
        self.ran = true;
        const thread = std.Thread.spawn(.{}, pass, .{self}) catch |err| {
            self.result = err;
            return;
        };
        thread.join();
    }

    fn pass(self: *EagerPass) void {
        _ = self.ep.pollWithStats(0) catch |err| {
            self.result = err;
        };
    }
};

test "validating the client's address arms the probe timer" {
    try support.skipUnsupported();
    const id = try support.Identity.create();
    defer id.deinit();
    var r: Run = undefined;
    try r.start(.{ .server_id = &id, .retry = false, .exempt_localhost = false });
    defer r.stop();
    const s = try r.accept();
    try testing.expect(!s.address_validated);
    // The budget is spent, so no timer is armed.
    s.bytes_tx_unvalidated = 4 * s.bytes_rx_unvalidated;
    s.pto_handshake_active = false;
    _ = try r.pair.server.pollWithStats(0);
    try testing.expect(!s.pto_handshake_active);
    try testing.expect(!s.pto_dirty.load(.acquire));

    var eager: EagerPass = .{ .ep = &r.pair.server, .inner_ctx = s.pto_dirty_notify_ctx.?, .inner_fn = s.pto_dirty_notify_fn.? };
    s.setPtoDirtyNotifier(@ptrCast(&eager), EagerPass.notify);
    defer s.setPtoDirtyNotifier(eager.inner_ctx, eager.inner_fn);
    // The client's probe: a Handshake packet with nothing but a PING.
    const ping = try packet.encodeHandshakeProtected(
        a,
        s.version,
        s.our_scid.bytes[0..s.our_scid.len],
        s.peer_initial_scid.bytes[0..s.peer_initial_scid.len],
        0,
        2,
        &.{ 1, 0, 0, 0 },
        s.hs_rx_keys.?,
    );
    defer a.free(ping);
    r.pair.server.testInject(s.peer, ping);
    try testing.expect(s.address_validated);
    try testing.expect(eager.ran);
    try eager.result;
    _ = try r.pair.server.pollWithStats(0);
    try testing.expect(s.pto_handshake_active);
}

test "a Handshake probe is a PING when all CRYPTO data is acknowledged" {
    try support.skipUnsupported();
    const id = try support.Identity.create();
    defer id.deinit();
    const io = std.Io.Threaded.global_single_threaded.io();
    var r: Run = undefined;
    try r.start(.{ .server_id = &id, .client_id = &id });
    defer r.stop();
    // Without HANDSHAKE_DONE the client keeps its Handshake keys and flight.
    r.server_link.drop_short = std.math.maxInt(usize);
    const c = r.pair.conn;
    const tracker = &c.crypto_recovery.handshake;
    const began = support.nowMs();
    while (tracker.acked.items.len == 0 or tracker.sent.items.len > 0) {
        try testing.expect(support.nowMs() - began < few_ptos * r.pto_ms);
        try r.pair.poll();
    }
    try testing.expectEqual(c.crypto_tx_off_handshake, tracker.acked.items[0].end);

    const expected = try packet.encodeHandshakeProtected(
        a,
        c.version,
        c.peer_initial_scid.bytes[0..c.peer_initial_scid.len],
        c.our_scid.bytes[0..c.our_scid.len],
        @intCast(c.pn_handshake_tx),
        2,
        &.{ 1, 0, 0, 0 },
        c.hs_tx_keys.?,
    );
    defer a.free(expected);
    r.pair.client.test_capture_enabled = true;
    {
        c.endpoint_rx_serial_mu.lockUncancelable(io);
        defer c.endpoint_rx_serial_mu.unlock(io);
        try r.pair.client.sendPtoProbe(c, .PtoHandshake);
    }
    const probe = r.pair.client.capturePop() orelse return error.NoProbe;
    defer a.free(probe.bytes);
    try testing.expectEqualSlices(u8, expected, probe.bytes);
    try testing.expectEqual(@as(usize, 0), r.pair.client.captureLen());
}
