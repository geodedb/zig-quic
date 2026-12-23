// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 CodePros
//
//! A failure on our own side, or reordering on the way, must not end a good
//! handshake, and must not leave one waiting forever. The tests run real
//! endpoints over loopback and refuse or reorder single packets.

const std = @import("std");
const testing = std.testing;
const frame = @import("quic_frame");
const support = @import("peer_auth_support.zig");

const Identity = support.Identity;
const Pair = support.Pair;
const Connection = support.api.Connection;
const a = testing.allocator;

const Fixture = struct {
    id: Identity,
    anchors: [1][]const u8 = undefined,
    pair: Pair = undefined,

    /// Endpoints that authenticate each other with `id`.
    fn start(self: *Fixture, id: Identity) !void {
        self.id = id;
        self.anchors = .{id.ca};
        self.pair = .{
            .server_cfg = .{
                .alpn = &support.alpn,
                .inline_server_cert_der = id.cert,
                .inline_server_priv_p256 = id.key,
                .require_client_cert = true,
                .inline_client_ca_der = &self.anchors,
            },
            .client_cfg = .{
                .alpn = &support.alpn,
                .inline_ca_chain_der = &self.anchors,
                .inline_client_cert_der = id.cert,
                .inline_client_priv_key = id.key,
            },
        };
        try self.pair.start();
    }

    fn stop(self: *Fixture) void {
        self.pair.stop();
        self.id.deinit();
    }

    /// Poll the server alone until it has a connection.
    fn accept(self: *Fixture) !*Connection {
        const deadline = support.nowMs() + support.exchange_timeout_ms;
        while (support.nowMs() < deadline) {
            try self.pair.pollServer();
            if (self.pair.accepted) |s| return s;
            try self.pair.pollClient();
        }
        return error.ServerDidNotAccept;
    }

    fn expectCompletes(self: *Fixture) !void {
        const conn = self.pair.conn;
        const s = self.pair.accepted.?;
        const deadline = support.nowMs() + support.exchange_timeout_ms;
        while (support.nowMs() < deadline and !(conn.handshake_done_seen and s.handshake_done_sent)) try self.pair.poll();
        errdefer std.debug.print("client error {?}, server error {?}\n", .{ conn.last_handshake_error, s.last_handshake_error });
        try testing.expect(conn.handshake_done_seen);
        try testing.expect(s.peer_finished_verified and s.handshake_done_sent);
        try testing.expect(!conn.closed and !s.closed);
    }
};

test "a server that cannot send HANDSHAKE_DONE keeps the connection and sends it later" {
    try support.skipUnsupported();
    var f: Fixture = undefined;
    try f.start(try Identity.create());
    defer f.stop();
    const s = try f.accept();
    var gate: support.SendGate = undefined;
    try gate.install(s, .short_header, error.WouldBlock);
    defer gate.remove();

    const deadline = support.nowMs() + support.exchange_timeout_ms;
    while (support.nowMs() < deadline and gate.refused == 0) try f.pair.poll();
    try testing.expect(gate.refused > 0);
    try testing.expect(!s.closed);
    try testing.expect(s.peer_finished_verified);
    try testing.expect(!s.handshake_done_sent);
    // TLS has consumed the client's flight, so it must not see it again.
    try testing.expectEqual(f.pair.conn.crypto_tx_off_handshake, s.crypto_rx_off_handshake);
    try testing.expect(!f.pair.conn.handshake_done_seen);
    try testing.expect(s.pending_new_cid.count() > 0);

    gate.open = true;
    try f.expectCompletes();
    // The connection IDs that went with the refused packet arrive too.
    try expectKnowsConnectionIds(f.pair.conn, s);
    try testing.expect(!s.pending_hs_send.load(.acquire));
    try testing.expect(s.hs_rx_keys == null and s.hs_tx_keys == null);
}

/// `peer` knows every connection ID that `s` issued for it, except those that
/// still wait for a packet: HANDSHAKE_DONE carries at most four.
fn expectKnowsConnectionIds(peer: *const Connection, s: *const Connection) !void {
    var issued: usize = 0;
    for (s.local_cids, 0..) |local, i| {
        if (!local.in_use or local.sequence == 0 or s.pending_new_cid.isSet(i)) continue;
        issued += 1;
        const known = for (peer.peer_cids) |cid| {
            if (cid.in_use and cid.sequence == local.sequence) break true;
        } else false;
        errdefer std.debug.print("connection ID {d} unknown\n", .{local.sequence});
        try testing.expect(known);
    }
    try testing.expect(issued > 0);
}

test "a server without a free packet buffer keeps the connection and sends HANDSHAKE_DONE later" {
    try support.skipUnsupported();
    var f: Fixture = undefined;
    try f.start(try Identity.create());
    defer f.stop();
    const s = try f.accept();
    s.packet_pool.in_use = @splat(true);

    const deadline = support.nowMs() + support.exchange_timeout_ms;
    while (support.nowMs() < deadline and !s.peer_finished_verified and !s.closed) try f.pair.poll();
    for (0..20) |_| try f.pair.poll();
    try testing.expect(s.peer_finished_verified and !s.handshake_done_sent);
    errdefer std.debug.print("server error {?}\n", .{s.last_handshake_error});
    try testing.expect(!s.closed);

    s.packet_pool.in_use = @splat(false);
    try f.expectCompletes();
    try expectKnowsConnectionIds(f.pair.conn, s);
}

test "a client Finished that the network refuses is sent again" {
    try support.skipUnsupported();
    var f: Fixture = undefined;
    try f.start(try Identity.create());
    defer f.stop();
    _ = try f.accept();
    var gate: support.SendGate = undefined;
    try gate.install(f.pair.conn, .handshake, error.NetworkUnreachable);
    defer gate.remove();

    const deadline = support.nowMs() + support.exchange_timeout_ms;
    while (support.nowMs() < deadline and gate.refused < 3) try f.pair.poll();
    try testing.expect(gate.refused >= 3);
    try testing.expect(!f.pair.conn.closed);
    gate.open = true;
    try f.expectCompletes();
}

test "a client flight that can never be sent closes the connection on both sides" {
    try support.skipUnsupported();
    // A certificate too large for the one packet that carries the flight.
    var names: std.ArrayList(u8) = .empty;
    defer names.deinit(a);
    try names.appendSlice(a, "DNS:localhost");
    for (0..60) |i| try names.print(a, ",DNS:{d}.a-rather-long-host-name.example.com", .{i});
    var f: Fixture = undefined;
    try f.start(try Identity.createNamed(names.items));
    defer f.stop();
    const s = try f.accept();
    f.pair.client.test_capture_enabled = true;

    const deadline = support.nowMs() + support.exchange_timeout_ms;
    while (support.nowMs() < deadline and !(f.pair.conn.closed and s.closed)) try f.pair.poll();
    try testing.expect(f.pair.conn.closed);
    try testing.expect(f.pair.conn.last_handshake_error != null);
    try testing.expect(s.closed);
    try testing.expect(!s.peer_finished_verified);
    try support.expectHandshakeClose(&f.pair.client, f.pair.conn, 0x01);
}

/// Hold back the client's flight and take it from the connection.
fn takeClientFlight(f: *Fixture, gate: *support.SendGate) ![]u8 {
    const conn = f.pair.conn;
    try gate.install(conn, .handshake, error.WouldBlock);
    const deadline = support.nowMs() + support.exchange_timeout_ms;
    while (support.nowMs() < deadline and conn.pending_hs_messages == null) try f.pair.poll();
    const flight = conn.pending_hs_messages orelse return error.NoClientFlight;
    conn.pending_hs_messages = null;
    gate.open = true;
    return flight;
}

/// Send `data` at `offset` of the client's Handshake CRYPTO stream.
fn sendFragment(conn: *Connection, offset: u64, data: []const u8) !void {
    if (conn.crypto_retx_handshake) |old| conn.allocator.free(old);
    conn.crypto_retx_handshake = null;
    conn.crypto_tx_off_handshake = offset;
    try conn.sendHandshakeCrypto(data);
}

test "a flight that arrives in many fragments, last one first, completes" {
    try support.skipUnsupported();
    var f: Fixture = undefined;
    try f.start(try Identity.create());
    defer f.stop();
    const s = try f.accept();
    var gate: support.SendGate = undefined;
    const flight = try takeClientFlight(&f, &gate);
    defer a.free(flight);
    defer gate.remove();

    const size = 20;
    var offset = (flight.len - 1) / size * size;
    while (offset > 0) : (offset -= size) {
        try sendFragment(f.pair.conn, offset, flight[offset..@min(offset + size, flight.len)]);
    }
    const waiting = (flight.len - 1) / size;
    try testing.expect(waiting > 8);
    const deadline = support.nowMs() + support.exchange_timeout_ms;
    while (support.nowMs() < deadline and !s.closed and s.crypto_buffer_handshake.count < waiting) try f.pair.pollServer();
    try testing.expect(!s.closed);
    try testing.expectEqual(waiting, s.crypto_buffer_handshake.count);

    try sendFragment(f.pair.conn, 0, flight[0..size]);
    try f.expectCompletes();
}

test "Handshake CRYPTO data beyond the buffer limit closes with CRYPTO_BUFFER_EXCEEDED" {
    try support.skipUnsupported();
    var f: Fixture = undefined;
    try f.start(try Identity.create());
    defer f.stop();
    const s = try f.accept();
    var gate: support.SendGate = undefined;
    const flight = try takeClientFlight(&f, &gate);
    defer a.free(flight);
    defer gate.remove();
    f.pair.server.test_capture_enabled = true;

    const chunk = [_]u8{0} ** 1000;
    var offset: u64 = 1;
    while (!s.closed and offset < 80 * chunk.len) : (offset += chunk.len) {
        try sendFragment(f.pair.conn, offset, &chunk);
        try f.pair.pollServer();
        if (offset < 60 * chunk.len) try testing.expect(!s.closed);
    }
    try testing.expect(s.closed);
    try testing.expectEqual(@as(?anyerror, error.BufferFull), s.last_handshake_error);
    try support.expectHandshakeClose(&f.pair.server, s, 0x0d);
}

/// Refuses allocations of exactly `len` bytes while armed.
const RefuseSize = struct {
    inner: std.mem.Allocator,
    len: usize,
    armed: bool = true,
    refused: usize = 0,

    fn allocator(self: *RefuseSize) std.mem.Allocator {
        return .{ .ptr = self, .vtable = &.{ .alloc = alloc, .resize = resize, .remap = remap, .free = free } };
    }

    fn alloc(raw: *anyopaque, len: usize, alignment: std.mem.Alignment, ra: usize) ?[*]u8 {
        const self: *RefuseSize = @ptrCast(@alignCast(raw));
        if (self.armed and len == self.len) {
            self.refused += 1;
            return null;
        }
        return self.inner.rawAlloc(len, alignment, ra);
    }

    fn resize(raw: *anyopaque, memory: []u8, alignment: std.mem.Alignment, new_len: usize, ra: usize) bool {
        const self: *RefuseSize = @ptrCast(@alignCast(raw));
        return self.inner.rawResize(memory, alignment, new_len, ra);
    }

    fn remap(raw: *anyopaque, memory: []u8, alignment: std.mem.Alignment, new_len: usize, ra: usize) ?[*]u8 {
        const self: *RefuseSize = @ptrCast(@alignCast(raw));
        return self.inner.rawRemap(memory, alignment, new_len, ra);
    }

    fn free(raw: *anyopaque, memory: []u8, alignment: std.mem.Alignment, ra: usize) void {
        const self: *RefuseSize = @ptrCast(@alignCast(raw));
        self.inner.rawFree(memory, alignment, ra);
    }
};

test "a fragment that cannot be stored is not acknowledged and can be sent again" {
    try support.skipUnsupported();
    var f: Fixture = undefined;
    try f.start(try Identity.create());
    defer f.stop();
    const s = try f.accept();
    var gate: support.SendGate = undefined;
    const flight = try takeClientFlight(&f, &gate);
    defer a.free(flight);
    defer gate.remove();

    // A size that nothing else on the receive path allocates.
    var refuse: RefuseSize = .{ .inner = f.pair.server.allocator, .len = 211 };
    f.pair.server.allocator = refuse.allocator();
    defer f.pair.server.allocator = refuse.inner;
    const pn = f.pair.conn.pn_handshake_tx;
    const start = flight.len - refuse.len;
    try sendFragment(f.pair.conn, start, flight[start..]);
    const deadline = support.nowMs() + support.exchange_timeout_ms;
    while (support.nowMs() < deadline and refuse.refused == 0) try f.pair.pollServer();
    try testing.expect(refuse.refused > 0);
    try testing.expect(!s.closed);
    try testing.expectEqual(@as(usize, 0), s.crypto_buffer_handshake.count);
    try testing.expect(!s.pn_handshake.have_any or s.pn_handshake.max < pn);

    refuse.armed = false;
    try sendFragment(f.pair.conn, start, flight[start..]);
    try sendFragment(f.pair.conn, 0, flight[0..start]);
    try f.expectCompletes();
}

test "a closed connection sends no Handshake probe" {
    try support.skipUnsupported();
    var f: Fixture = undefined;
    try f.start(try Identity.create());
    defer f.stop();
    const s = try f.accept();
    const deadline = support.nowMs() + support.exchange_timeout_ms;
    while (support.nowMs() < deadline and !s.pto_handshake_active) try f.pair.pollServer();
    try testing.expect(s.pto_handshake_active);

    const next = s.pn_handshake_tx;
    s.markClosed();
    f.pair.server.forceExpireAllTimers();
    for (0..5) |_| try f.pair.pollServer();
    try testing.expectEqual(next, s.pn_handshake_tx);
}

/// Keeps a copy of the last 1-RTT datagram a connection sends.
const Tap = struct {
    inner_ctx: *anyopaque,
    inner_fn: *const fn (ctx: *anyopaque, c: *Connection, data: []const u8) anyerror!usize,
    buf: [2048]u8 = undefined,
    len: usize = 0,

    fn send(raw: *anyopaque, c: *Connection, data: []const u8) anyerror!usize {
        const self: *Tap = @ptrCast(@alignCast(raw));
        if (data[0] & 0x80 == 0) {
            @memcpy(self.buf[0..data.len], data);
            self.len = data.len;
        }
        return self.inner_fn(self.inner_ctx, c, data);
    }
};

test "a 1-RTT packet that arrives before Finished is dropped and accepted later" {
    try support.skipUnsupported();
    var f: Fixture = undefined;
    try f.start(try Identity.create());
    defer f.stop();
    const s = try f.accept();
    const conn = f.pair.conn;
    var gate: support.SendGate = undefined;
    const flight = try takeClientFlight(&f, &gate);
    defer a.free(flight);
    defer gate.remove();
    var tap: Tap = .{ .inner_ctx = conn.sender_ctx.?, .inner_fn = conn.sender_fn.? };
    conn.setSender(@ptrCast(&tap), Tap.send);
    defer conn.setSender(tap.inner_ctx, tap.inner_fn);

    // The flight is late; the client's first request overtakes it.
    const sid = try conn.openStream(true);
    try testing.expectEqual(@as(usize, 4), try conn.writeStream(sid, "DATA", false));
    try testing.expect(tap.len > 0);
    const early = try a.dupe(u8, tap.buf[0..tap.len]);
    defer a.free(early);
    // Loopback delivery is synchronous: these polls read all of it.
    var processed: usize = 0;
    for (0..20) |_| processed += (try f.pair.server.pollWithStats(1)).packets_processed;
    try testing.expect(processed > 0);
    try testing.expect(!s.peer_finished_verified);
    try testing.expect(!s.pn_app.have_any and !support.api.hasIncomingStreams(s));

    try sendFragment(conn, 0, flight);
    const deadline = support.nowMs() + support.exchange_timeout_ms;
    while (support.nowMs() < deadline and !s.peer_finished_verified) try f.pair.pollServer();
    try testing.expect(s.peer_finished_verified);
    try testing.expect(!support.api.hasIncomingStreams(s));
    try testing.expectEqual(early.len, try conn.send(early));
    while (support.nowMs() < deadline and !support.api.hasIncomingStreams(s)) try f.pair.pollServer();
    var data: [8]u8 = undefined;
    const n = try support.api.readStream(s, try support.api.acceptStream(s), &data);
    try testing.expectEqualStrings("DATA", data[0..n]);
}

test "1-RTT CRYPTO data beyond the buffer limit closes with CRYPTO_BUFFER_EXCEEDED" {
    try support.skipUnsupported();
    var f: Fixture = undefined;
    try f.start(try Identity.create());
    defer f.stop();
    const s = try f.accept();
    try f.expectCompletes();
    f.pair.server.test_capture_enabled = true;

    const chunk = [_]u8{0} ** 1000;
    var offset: u64 = 1;
    while (!s.closed and offset < 80 * chunk.len) : (offset += chunk.len) {
        var buf: [1100]u8 = undefined;
        var w: std.Io.Writer = .fixed(&buf);
        _ = try (frame.Frame{ .crypto = .{ .offset = offset, .data = &chunk } }).write(&w);
        support.sendAppFrames(f.pair.conn, buf[0..w.end]);
        try f.pair.pollServer();
        if (offset < 60 * chunk.len) try testing.expect(!s.closed);
    }
    try testing.expect(s.closed);
    try testing.expectEqual(@as(?anyerror, error.BufferFull), s.last_handshake_error);

    try testing.expectEqual(@as(?u64, 0x0d), try support.sentAppCloseCode(&f.pair.server, s));
}
