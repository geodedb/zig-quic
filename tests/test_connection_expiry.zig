// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 CodePros
//
//! Half-open and idle connections must end, and closed ones must be freed.
//! The tests run real endpoints over loopback.

const std = @import("std");
const testing = std.testing;
const support = @import("peer_auth_support.zig");
const test_certs = @import("test_certs");
const hooks = @import("quic_endpoint").testing_hooks;
const packet = @import("quic_packet");
const ks = @import("quic_tls");
const TransportParams = @import("quic_transport_params").TransportParams;
const transport = @import("transport");

const api = support.api;
const nowMs = support.nowMs;
const Connection = api.Connection;
const Endpoint = @FieldType(support.Pair, "server");

fn serverConfig() support.cfg.QuicConfig {
    return .{
        .alpn = &support.alpn,
        .inline_server_cert_der = test_certs.server_cert_der,
        .inline_server_priv_p256 = test_certs.server_key_der,
        .enable_retry = false,
    };
}

fn clientConfig() support.cfg.QuicConfig {
    // Identity is not the subject; tests/test_peer_authentication.zig covers it.
    return .{ .alpn = &support.alpn, .allow_insecure = true };
}

fn finishHandshake(pair: *support.Pair) !void {
    const deadline = nowMs() + support.exchange_timeout_ms;
    while (nowMs() < deadline) {
        try pair.poll();
        if (pair.accepted != null and pair.conn.handshake_done_seen) return;
    }
    return error.HandshakeTimeout;
}

/// Run the endpoint's sweep as if `ms` had passed, then let poll take the
/// closed connections out of the tables.
fn sweepAfter(ep: *Endpoint, ms: i64) !void {
    hooks.sweepConnections(ep, (nowMs() + ms) * std.time.ns_per_ms);
    _ = try ep.pollWithStats(0);
}

/// Replace the measured RTT, which reaches seconds on a busy host and then
/// extends the idle timeout (three PTOs). Any later ACK measures it again.
fn pinRtt(conn: *Connection, rtt_ms: u64) void {
    const io = std.Io.Threaded.global_single_threaded.io();
    conn.mu.lockUncancelable(io);
    defer conn.mu.unlock(io);
    conn.rec.rtt.smoothed_rtt_ns = rtt_ms * std.time.ns_per_ms;
    conn.rec.rtt.rttvar_ns = 0;
}

/// Like `sweepAfter`, but counted from the creation of `conn`: on a busy host
/// it can be seconds old before the test goes on.
fn sweepAtAge(ep: *Endpoint, conn: *const Connection, ms: i64) !void {
    hooks.sweepConnections(ep, conn.idle.created_ns + ms * std.time.ns_per_ms);
    _ = try ep.pollWithStats(0);
}

/// The only connection of `ep`.
fn onlyConn(ep: *Endpoint) *Connection {
    var it = ep.conns.valueIterator();
    return it.next().?.*;
}

/// Neither the endpoint's tables nor its timers refer to a connection.
fn expectEmpty(ep: *Endpoint) !void {
    try testing.expectEqual(@as(usize, 0), ep.conns.count());
    try testing.expectEqual(@as(usize, 0), ep.accepted.items.len);
    try testing.expectEqual(@as(usize, 0), ep.retired.items.len);
    try testing.expectEqual(@as(usize, 0), ep.unowned_retired);
    for ([_]*std.atomic.Value(u32){ &ep.open_count, &ep.half_open_count, &ep.unvalidated_count }) |count| {
        try testing.expectEqual(@as(u32, 0), count.load(.acquire));
    }
    for (ep.timers.items) |t| try testing.expect(t.conn == null);
    for (ep.short_header_route_cache) |slot| try testing.expect(slot.conn == null);
    for ([_]usize{ ep.pto_dirty_set.count(), ep.closed_conn_set.count(), ep.pending_hs_send_set.count() }) |n|
        try testing.expectEqual(@as(usize, 0), n);
}

fn connectTo(client: *Endpoint, server: *Endpoint) !*Connection {
    var buf: [32]u8 = undefined;
    const addr = try std.fmt.bufPrint(&buf, "127.0.0.1:{d}", .{api.getPort(server)});
    return api.connect(client, addr, support.server_name);
}

/// Poll the server until it has `count` connections (two table entries each).
fn awaitConns(server: *Endpoint, count: usize) !void {
    const deadline = nowMs() + support.exchange_timeout_ms;
    while (server.conns.count() < 2 * count) {
        if (nowMs() > deadline) return error.NoServerConnection;
        _ = try server.pollWithStats(1);
    }
}

fn dropCaptures(ep: *Endpoint) usize {
    var n: usize = 0;
    while (ep.capturePop()) |sent| : (n += 1) testing.allocator.free(sent.bytes);
    return n;
}

test "a server stops sending to a client that left without a close" {
    try support.skipUnsupported();
    const idle_ms = 500;
    var pair = support.Pair{ .server_cfg = serverConfig(), .client_cfg = clientConfig() };
    pair.server_cfg.max_idle_timeout_ms = idle_ms;
    try pair.start();
    defer pair.server.deinit();
    {
        defer pair.client.deinit();
        try finishHandshake(&pair);
    }
    const server = pair.accepted.?;
    pair.server.test_capture_enabled = true;
    support.sendAppFrames(server, &.{0x01}); // PING: something to probe for

    // It probes until the idle timeout, 500 ms or three PTOs, whichever is
    // longer: on a busy host the measured PTO is about a second.
    const left = nowMs();
    var sent_before: usize = 0;
    while (!server.closed) {
        if (nowMs() - left > support.exchange_timeout_ms) {
            std.debug.print("still open after {d} ms, {d} packets sent\n", .{ nowMs() - left, sent_before });
            return error.StillOpen;
        }
        _ = try pair.server.pollWithStats(20);
        sent_before += dropCaptures(&pair.server);
    }
    try testing.expect(sent_before > 0);
    pair.server.forceExpireAllTimers();
    for (0..20) |_| _ = try pair.server.pollWithStats(20);
    try testing.expectEqual(@as(usize, 0), dropCaptures(&pair.server));
}

const both = [_]bool{ false, true };

test "a client that stops after its first Initial is closed and freed at the deadline" {
    try support.skipUnsupported();
    for (both) |deferred| for (both) |retry| for ([_]u32{ 0, 60_000 }) |reap_ms| {
        errdefer std.debug.print("deferred accept {}, Retry {}, dead_conn_reap_ms {d}\n", .{ deferred, retry, reap_ms });
        var cfg = serverConfig();
        cfg.defer_accept_until_stream = deferred;
        cfg.enable_retry = retry;
        cfg.dead_conn_reap_ms = reap_ms;
        cfg.max_idle_timeout_ms = 300_000; // so that only the handshake limit applies
        var server = try Endpoint.init(testing.allocator, "127.0.0.1:0", &cfg);
        defer server.deinit();
        {
            const client_cfg = clientConfig();
            var client = try Endpoint.init(testing.allocator, "127.0.0.1:0", &client_cfg);
            defer client.deinit();
            _ = try connectTo(&client, &server);
            if (retry) try answerRetry(&client, &server) else try awaitConns(&server, 1);
        }
        try testing.expectEqual(@as(u32, 1), server.half_open_count.load(.acquire));
        const conn = onlyConn(&server);
        try sweepAtAge(&server, conn, 29_000);
        try testing.expect(!conn.closed);
        try sweepAtAge(&server, conn, 31_000);
        // At once: it holds no data that the application could still read.
        _ = try server.pollWithStats(0);
        try expectEmpty(&server);
    };
}

/// Let `client` send its Initial again with the token of the server's Retry.
fn answerRetry(client: *Endpoint, server: *Endpoint) !void {
    const deadline = nowMs() + support.exchange_timeout_ms;
    while (true) {
        _ = try server.pollWithStats(1);
        if (server.conns.count() != 0) break;
        if (nowMs() > deadline) return error.NoServerConnection;
        _ = try client.pollWithStats(1);
    }
    try testing.expect(onlyConn(client).initial_token.items.len > 0);
}

/// The time after which `ep` closes `conn`, which hears nothing, to 1 s.
fn closesAfter(ep: *Endpoint, conn: *Connection, rtt_ms: u64) !?i64 {
    var ms: i64 = 0;
    while (ms <= 200_000) : (ms += 1000) {
        pinRtt(conn, rtt_ms);
        try sweepAfter(ep, ms);
        if (conn.closed) return ms;
    }
    return null;
}

test "both roles apply the smaller non-zero idle timeout and at least three PTOs" {
    try support.skipUnsupported();
    const Case = struct { server: u32, client: u32, expect: ?i64, rtt_ms: u64 = 1 };
    const default = (support.cfg.QuicConfig{ .alpn = &support.alpn }).max_idle_timeout_ms;
    for ([_]Case{
        .{ .server = default, .client = default, .expect = 30_000 },
        .{ .server = 60_000, .client = 20_000, .expect = 20_000 },
        .{ .server = 20_000, .client = 60_000, .expect = 20_000 },
        .{ .server = 0, .client = 20_000, .expect = 20_000 },
        .{ .server = 20_000, .client = 0, .expect = 20_000 },
        .{ .server = 0, .client = 0, .expect = null },
        .{ .server = 10_000, .client = 10_000, .expect = 24_000, .rtt_ms = 8_000 },
        // The peer decides when it sends an ACK, and so what RTT is measured.
        .{ .server = 20_000, .client = 20_000, .expect = 30_000, .rtt_ms = 600_000 },
        .{ .server = 60_000, .client = 60_000, .expect = 60_000, .rtt_ms = 600_000 },
    }) |case| {
        var pair = support.Pair{ .server_cfg = serverConfig(), .client_cfg = clientConfig() };
        pair.server_cfg.max_idle_timeout_ms = case.server;
        pair.client_cfg.max_idle_timeout_ms = case.client;
        try pair.start();
        defer pair.stop();
        try finishHandshake(&pair);
        for ([_]*Endpoint{ &pair.server, &pair.client }, [_]*Connection{ pair.accepted.?, pair.conn }) |ep, conn| {
            const got = try closesAfter(ep, conn, case.rtt_ms);
            errdefer std.debug.print("server {d} client {d}: closed after {?d} ms\n", .{ case.server, case.client, got });
            const expect = case.expect orelse {
                try testing.expect(got == null);
                continue;
            };
            // The sweep that finds it is the first one after the timeout. The
            // handshake took some time too, on a slow host.
            try testing.expect(got != null and got.? <= expect + 1000 and got.? >= expect - 5000);
        }
    }
}

test "a huge idle timeout of the peer neither extends nor shortens our own" {
    try support.skipUnsupported();
    const largest = (1 << 62) - 1; // of a variable-length integer
    // In nanoseconds, 2^58 ms is a multiple of 2^64: without a check for
    // overflow this would be 20 s.
    const wraps = (1 << 58) + 20_000;
    for ([_]u32{ 30_000, 0 }) |local_ms| for ([_]u64{ largest, wraps }) |peer_ms| {
        errdefer std.debug.print("server {d}, client {d}\n", .{ local_ms, peer_ms });
        var pair = support.Pair{ .server_cfg = serverConfig(), .client_cfg = clientConfig() };
        pair.server_cfg.max_idle_timeout_ms = local_ms;
        try pair.start();
        defer pair.stop();
        try finishHandshake(&pair);
        const server = pair.accepted.?;

        // As if the client had sent it: the configuration has only 32 bits.
        var arena = std.heap.ArenaAllocator.init(testing.allocator);
        defer arena.deinit();
        var params = try TransportParams.decode(arena.allocator(), pair.conn.local_transport_params_raw.?);
        params.max_idle_timeout = peer_ms;
        server.transport_params_applied = false;
        try server.applyPeerTransportParameters(try params.encode(arena.allocator()));
        try testing.expectEqual(peer_ms, server.idle.peer_timeout_ms.load(.acquire));

        const got = try closesAfter(&pair.server, server, 1);
        if (local_ms == 0) {
            // Only the peer has one, so the connection may stay.
            try testing.expect(got == null);
        } else try testing.expect(got != null and got.? <= local_ms + 1000 and got.? >= local_ms - 5000);
    };
}

test "a new packet in any number space restarts the idle timer, a replayed one does not" {
    try support.skipUnsupported();
    var pair = support.Pair{ .server_cfg = serverConfig(), .client_cfg = clientConfig() };
    try pair.start();
    defer pair.stop();
    const conn = pair.conn;
    inline for (.{ Connection.trackRecvPnInitial, Connection.trackRecvPnHandshake, Connection.trackRecvPnApp }) |track| {
        conn.idle.start_ns.store(1, .monotonic);
        track(conn, 1000);
        try testing.expect(conn.idle.start_ns.load(.monotonic) > 1);
        conn.idle.start_ns.store(1, .monotonic);
        track(conn, 1000); // replayed
        track(conn, 10); // too old to tell
        try testing.expectEqual(@as(i64, 1), conn.idle.start_ns.load(.monotonic));
        track(conn, 999); // reordered
        try testing.expect(conn.idle.start_ns.load(.monotonic) > 1);
    }
}

test "only the first ack-eliciting packet after a receive restarts the idle timer" {
    try support.skipUnsupported();
    var pair = support.Pair{ .server_cfg = serverConfig(), .client_cfg = clientConfig() };
    try pair.start();
    defer pair.stop();
    try finishHandshake(&pair);
    const conn = pair.accepted.?;
    // Nothing reaches the server from here on: it is not polled.
    conn.idle.onReceive(1);
    support.sendAppFrames(conn, &.{0x01});
    const start = conn.idle.start_ns.load(.monotonic);
    try testing.expect(start > 1);
    // A probe or an application that keeps writing to a peer that is gone.
    support.sendAppFrames(conn, &.{0x01});
    try testing.expectEqual(start, conn.idle.start_ns.load(.monotonic));
}

test "traffic keeps a connection beyond the idle timeout" {
    try support.skipUnsupported();
    var pair = support.Pair{ .server_cfg = serverConfig(), .client_cfg = clientConfig() };
    pair.server_cfg.max_idle_timeout_ms = 300_000;
    pair.client_cfg.max_idle_timeout_ms = 300_000;
    try pair.start();
    defer pair.stop();
    try finishHandshake(&pair);
    const conns = [_]*Connection{ pair.conn, pair.accepted.? };
    for (0..3) |_| {
        // 200 s pass, then one packet in each direction, then 200 s again.
        for (conns) |c| {
            _ = c.idle.start_ns.fetchSub(200 * std.time.ns_per_s, .monotonic);
            c.idle.last_rx_ns.store(0, .monotonic);
        }
        support.sendAppFrames(pair.conn, &.{0x01}); // PING, which is acknowledged
        const deadline = nowMs() + support.exchange_timeout_ms;
        for (conns) |c| while (c.idle.last_rx_ns.load(.monotonic) == 0) {
            if (nowMs() > deadline) return error.NothingReceived;
            try pair.poll();
        };
        try sweepAfter(&pair.client, 200_000);
        try sweepAfter(&pair.server, 200_000);
        for (conns) |c| try testing.expect(!c.closed);
    }
}

test "the half-open limit leaves established connections alone" {
    try support.skipUnsupported();
    var pair = support.Pair{ .server_cfg = serverConfig(), .client_cfg = clientConfig() };
    pair.server_cfg.max_half_open_connections = 2;
    pair.server_cfg.handshake_timeout_ms = 10_000; // less than the idle timeout
    try pair.start();
    defer pair.stop();
    try finishHandshake(&pair);
    const established = pair.accepted.?;
    try testing.expectEqual(@as(u32, 0), pair.server.half_open_count.load(.acquire));

    var others: [4]Endpoint = undefined;
    var started: usize = 0;
    defer for (others[0..started]) |*ep| ep.deinit();
    const other_cfg = clientConfig();
    for (&others) |*ep| {
        ep.* = try Endpoint.init(testing.allocator, "127.0.0.1:0", &other_cfg);
        started += 1;
        _ = try connectTo(ep, &pair.server);
    }
    try awaitConns(&pair.server, 3);
    for (0..50) |_| _ = try pair.server.pollWithStats(1);
    try testing.expectEqual(@as(u32, 2), pair.server.half_open_count.load(.acquire));
    try testing.expectEqual(@as(usize, 6), pair.server.conns.count());

    // The deadline makes room again; the established connection stays.
    try sweepAfter(&pair.server, 11_000);
    try sweepAfter(&pair.server, 20_000);
    try testing.expectEqual(@as(u32, 0), pair.server.half_open_count.load(.acquire));
    try testing.expect(!established.closed);
    _ = try connectTo(&others[0], &pair.server);
    try awaitConns(&pair.server, 2);
}

test "only a verified Finished closes older connections from the same address" {
    try support.skipUnsupported();
    var pair = support.Pair{ .server_cfg = serverConfig(), .client_cfg = clientConfig() };
    pair.server_cfg.dead_conn_reap_ms = 60_000;
    try pair.start();
    defer pair.stop();
    try finishHandshake(&pair);
    const old = pair.accepted.?;
    try sweepAfter(&pair.server, 0);

    // The same socket, so the same source address, which a third party could
    // spoof. The server answers, but nobody completes the handshake.
    const second = try connectTo(&pair.client, &pair.server);
    try awaitConns(&pair.server, 2);
    const new = pair.server.popAccepted() orelse return error.NoServerConnection;
    const deadline = nowMs() + support.exchange_timeout_ms;
    // The ClientHello can take more than one datagram.
    while (new.hs_tx_keys == null and nowMs() < deadline) _ = try pair.server.pollWithStats(1);
    try testing.expect(new.hs_tx_keys != null and !new.peer_finished_verified);
    try sweepAfter(&pair.server, 0);
    try testing.expect(!old.closed and !new.closed);

    // Nor do 1-RTT keys prove who the peer is. TLS installs them between the
    // check of the Finished MAC and the check of the peer's certificate, too
    // short a time to stop in from here, so borrow a set.
    new.app_rx_keys = old.app_rx_keys;
    try sweepAfter(&pair.server, 0);
    new.app_rx_keys = null;
    try testing.expect(!old.closed and !new.closed);

    while (!(second.handshake_done_seen and new.peer_finished_verified) and nowMs() < deadline) try pair.poll();
    try testing.expect(new.peer_finished_verified);
    // As if both handshakes had completed since the last sweep: only the
    // older connection may go, whichever of the two the sweep takes first.
    old.stale_swept = false;
    try sweepAfter(&pair.server, 0);
    try testing.expect(old.closed and !new.closed);
}

test "dead_conn_reap_ms still closes a silent peer with a CONNECTION_CLOSE" {
    try support.skipUnsupported();
    var pair = support.Pair{ .server_cfg = serverConfig(), .client_cfg = clientConfig() };
    pair.server_cfg.max_idle_timeout_ms = 300_000;
    pair.server_cfg.dead_conn_reap_ms = 10_000;
    pair.client_cfg.max_idle_timeout_ms = 300_000;
    try pair.start();
    defer pair.stop();
    try finishHandshake(&pair);
    const server = pair.accepted.?;
    try sweepAfter(&pair.server, 5_000);
    try testing.expect(!server.closed);
    pair.server.test_capture_enabled = true;
    hooks.sweepConnections(&pair.server, (nowMs() + 11_000) * std.time.ns_per_ms);
    try testing.expect(server.closed);
    try testing.expectEqual(@as(?u64, 0), try support.sentAppCloseCode(&pair.server, server));
    try testing.expectEqual(@as(?api.CloseReason, .peer_silent), api.closeReason(server));
}

/// An Initial packet that opens a connection and then breaks it.
fn malformedInitial(n: u64) ![]u8 {
    return initialWith(n, &.{ 0x06, 0, 8, 0x01, 0, 0, 4, 3, 3, 0, 0 }); // CRYPTO: a ClientHello of 4 bytes
}

/// An Initial packet with `frames` and padding, for connection ID `n`.
fn initialWith(n: u64, frames: []const u8) ![]u8 {
    var dcid: [8]u8 = undefined;
    std.mem.writeInt(u64, &dcid, n, .big);
    const keys = ks.deriveKeyIvHp(ks.deriveClientServerInitial(ks.deriveInitialSecret(false, &dcid)).client);
    var payload: [1200]u8 = @splat(0);
    @memcpy(payload[0..frames.len], frames);
    return packet.encodeInitialProtected(testing.allocator, packet.QUIC_V1, &dcid, &.{ 1, 2, 3, 4 }, &.{}, 0, 2, &payload, .{ .key = keys.key, .iv = keys.iv, .hp = keys.hp });
}

test "a CONNECTION_CLOSE in an Initial packet is ignored, and the deadline frees the connection" {
    try support.skipUnsupported();
    var cfg = serverConfig();
    cfg.defer_accept_until_stream = true;
    cfg.max_idle_timeout_ms = 300_000;
    var server = try Endpoint.init(testing.allocator, "127.0.0.1:0", &cfg);
    defer server.deinit();
    const peer = @FieldType(Connection, "peer").ipv4(127, 0, 0, 1, 9);
    // Error 0, frame type 0, no reason (RFC 9000 §19.19).
    const initial = try initialWith(1, &.{ 0x1c, 0, 0, 0 });
    defer testing.allocator.free(initial);
    server.testInject(peer, initial);
    try testing.expectEqual(@as(usize, 2), server.conns.count());
    const conn = onlyConn(&server);
    try sweepAtAge(&server, conn, 29_000);
    try testing.expect(!conn.closed);
    try sweepAtAge(&server, conn, 31_000);
    _ = try server.pollWithStats(0);
    try expectEmpty(&server);
}

test "closed connections count towards max_connections until they are freed" {
    try support.skipUnsupported();
    var cfg = serverConfig();
    cfg.max_connections = 4;
    var server = try Endpoint.init(testing.allocator, "127.0.0.1:0", &cfg);
    defer server.deinit();
    const peer = @FieldType(Connection, "peer").ipv4(127, 0, 0, 1, 9);
    for (0..100) |i| {
        const initial = try malformedInitial(i);
        defer testing.allocator.free(initial);
        server.testInject(peer, initial);
        // As if the handshake had completed: it waits in the accept queue.
        var it = server.conns.valueIterator();
        while (it.next()) |c| c.*.peer_finished_verified = true;
        _ = try server.pollWithStats(0);
        try testing.expect(server.conns.count() / 2 + server.retired.items.len <= 4);
    }
    try testing.expectEqual(@as(usize, 4), server.retired.items.len);
    try sweepAfter(&server, 60_000);
    try expectEmpty(&server);
}

test "freeing many connections searches the route cache once per batch" {
    try support.skipUnsupported();
    var cfg = serverConfig();
    cfg.defer_accept_until_stream = true;
    var server = try Endpoint.init(testing.allocator, "127.0.0.1:0", &cfg);
    defer server.deinit();
    const peer = @FieldType(Connection, "peer").ipv4(127, 0, 0, 1, 9);
    for (both) |routed| {
        for (0..100) |i| {
            const initial = try malformedInitial(i);
            defer testing.allocator.free(initial);
            server.testInject(peer, initial);
        }
        // As if 1-RTT packets had arrived, which use the cache.
        var it = server.conns.valueIterator();
        while (it.next()) |c| c.*.in_route_cache.store(routed, .release);
        const before = server.route_cache_searches;
        // One poll frees 64 at most, so that others get the lock in between.
        for ([_]usize{ 36, 0 }) |left| {
            _ = try server.pollWithStats(0);
            try testing.expectEqual(left, server.retired.items.len);
        }
        try testing.expectEqual(@as(usize, if (routed) 2 else 0), server.route_cache_searches - before);
        try expectEmpty(&server);
    }
}

/// Deadlines of test timers count from here: none expires during a test. The
/// endpoint's timers follow the wall clock, not `nowMs`.
fn farDeadline(ms: i64) i64 {
    const now = std.Io.Clock.real.now(std.Io.Threaded.global_single_threaded.io());
    return @as(i64, @intCast(@divFloor(now.nanoseconds, std.time.ns_per_ms))) + 3_600_000 + ms;
}

/// `count` connections of `ep`, which has none yet, in its table.
fn makeConns(ep: *Endpoint, out: []*Connection) !void {
    const peer = @FieldType(Connection, "peer").ipv4(127, 0, 0, 1, 9);
    for (0..out.len) |i| {
        const initial = try malformedInitial(i);
        defer testing.allocator.free(initial);
        ep.testInject(peer, initial);
    }
    var n: usize = 0;
    var it = ep.conns.valueIterator();
    while (it.next()) |c| {
        if (std.mem.indexOfScalar(*Connection, out[0..n], c.*) != null) continue;
        out[n] = c.*;
        n += 1;
    }
    try testing.expectEqual(out.len, n);
    try testing.expectEqual(@as(usize, 0), ep.timers.items.len);
}

fn destroyAll(ep: *Endpoint, batch: []const *Connection) void {
    const io = std.Io.Threaded.global_single_threaded.io();
    ep.mu.lockUncancelable(io);
    defer ep.mu.unlock(io);
    ep.destroyConnections(batch);
}

/// The timers are a heap, `timer_index` knows the place of each, and all of
/// them belong to one of `live`.
fn expectTimersOf(ep: *Endpoint, live: []const *Connection) !void {
    const timers = ep.timers.items;
    try testing.expectEqual(timers.len, ep.timer_index.count());
    for (timers, 0..) |t, i| {
        try testing.expect(std.mem.indexOfScalar(*Connection, live, t.conn.?) != null);
        try testing.expectEqual(@as(?usize, i), ep.timer_index.get(t.id));
        if (i > 0) try testing.expect(timers[(i - 1) / 2].deadline_ms <= t.deadline_ms);
    }
}

test "no timer of a removed connection stays, wherever it is in the heap" {
    try support.skipUnsupported();
    var cfg = serverConfig();
    for (both) |by_poll| {
        var server = try Endpoint.init(testing.allocator, "127.0.0.1:0", &cfg);
        defer server.deinit();
        var conns: [2]*Connection = undefined;
        try makeConns(&server, &conns);
        const kept, const gone = conns;
        // Taking out 11 puts the last timer in its place, from where it moves
        // up over 10: in front of the place that was looked at.
        for ([_]i64{ 1, 10, 2, 11, 12, 3 }, 0..) |ms, i| {
            const conn = if (ms == 11 or ms == 3) gone else kept;
            try hooks.pushTimer(&server, .{ .deadline_ms = farDeadline(ms * 1000), .id = 1000 + i, .conn = conn });
            try testing.expectEqual(@as(?usize, i), server.timer_index.get(1000 + i));
        }
        if (by_poll) {
            // Only `gone` is closed, and it stays in the accept queue.
            kept.closed = false;
            gone.peer_finished_verified = true;
            _ = try server.pollWithStats(0);
            try testing.expectEqualSlices(*Connection, &.{gone}, server.retired.items);
        } else destroyAll(&server, &.{gone});
        try expectTimersOf(&server, &.{kept});
        try testing.expectEqual(@as(usize, 4), server.timers.items.len);
        if (!by_poll) destroyAll(&server, &.{kept});
    }
}

test "freeing batches of connections removes exactly their timers" {
    try support.skipUnsupported();
    var cfg = serverConfig();
    var prng = std.Random.DefaultPrng.init(9);
    const random = prng.random();
    for (0..20) |_| {
        var server = try Endpoint.init(testing.allocator, "127.0.0.1:0", &cfg);
        defer server.deinit();
        var conns: [30]*Connection = undefined;
        try makeConns(&server, &conns);
        var timers_of = [_]usize{0} ** conns.len;
        for (0..300) |i| {
            const owner = random.uintLessThan(usize, conns.len);
            const paced = random.boolean();
            const payload: ?[]u8 = if (paced) try testing.allocator.alloc(u8, 8) else null;
            errdefer if (payload) |p| testing.allocator.free(p);
            try hooks.pushTimer(&server, .{
                .deadline_ms = farDeadline(random.uintLessThan(u32, 1_000_000)),
                .id = 1000 + i,
                .conn = conns[owner],
                .paced = paced,
                .payload = payload,
            });
            timers_of[owner] += 1;
        }
        var left: usize = 300;
        var live: usize = conns.len;
        while (live > 0) {
            const n = random.intRangeAtMost(usize, 1, @min(live, 10));
            for (timers_of[live - n .. live]) |count| left -= count;
            destroyAll(&server, conns[live - n .. live]);
            live -= n;
            try testing.expectEqual(left, server.timers.items.len);
            try expectTimersOf(&server, conns[0..live]);
        }
    }
}

test "running out of memory while closed connections are removed loses none" {
    try support.skipUnsupported();
    var cfg = serverConfig();
    cfg.defer_accept_until_stream = true;
    const peer = @FieldType(Connection, "peer").ipv4(127, 0, 0, 1, 9);
    var failures: usize = 0;
    for (0..40) |nth| {
        errdefer std.debug.print("allocation {d} failed\n", .{nth});
        var failing = testing.FailingAllocator.init(testing.allocator, .{});
        var server = try Endpoint.init(failing.allocator(), "127.0.0.1:0", &cfg);
        defer server.deinit();
        for (0..3) |i| {
            const initial = try malformedInitial(i);
            defer testing.allocator.free(initial);
            server.testInject(peer, initial);
        }
        try testing.expectEqual(@as(u32, 3), server.half_open_count.load(.acquire));
        failing.fail_index = failing.alloc_index + nth;
        _ = server.pollWithStats(0) catch |err| try testing.expectEqual(error.OutOfMemory, err);
        failures += @intFromBool(failing.has_induced_failure);
        failing.fail_index = std.math.maxInt(usize);
        // The sweep finds what the failed poll left in the table.
        for (0..2) |_| try sweepAfter(&server, 0);
        try expectEmpty(&server);
    }
    try testing.expect(failures > 0);
}

test "10,000 failed connections leave no memory behind" {
    try support.skipUnsupported();
    const cycles = 2500; // for each of the four combinations
    const peer = @FieldType(Connection, "peer").ipv4(127, 0, 0, 1, 9);
    for (both) |deferred| for (both) |accept| {
        var counting = testing.FailingAllocator.init(testing.allocator, .{});
        var cfg = serverConfig();
        cfg.defer_accept_until_stream = deferred;
        var server = try Endpoint.init(counting.allocator(), "127.0.0.1:0", &cfg);
        defer server.deinit();
        var early: usize = 0;
        for (0..cycles) |i| {
            const initial = try malformedInitial(i);
            defer testing.allocator.free(initial);
            server.testInject(peer, initial);
            // Without a stream, a deferring server has nothing to accept.
            const accepted = if (accept) server.popAccepted() else null;
            try testing.expectEqual(accept and !deferred, accepted != null);
            _ = try server.pollWithStats(0);
            if (accepted) |conn| {
                try testing.expect(conn.closed);
                api.destroy(&server, conn);
            }
            if (i % 50 != 49) continue;
            try sweepAfter(&server, 60_000);
            const live = counting.allocated_bytes - counting.freed_bytes;
            if (early == 0) early = live;
            try testing.expect(live <= 2 * early);
        }
        try sweepAfter(&server, 60_000);
        try expectEmpty(&server);
    };
}

/// How an established connection ends.
const End = enum { closed_by_client, idle };

fn openStreamAndWait(pair: *support.Pair) !void {
    const id = try api.openStream(pair.conn, true);
    try testing.expectEqual(@as(usize, 2), try api.writeStream(pair.conn, id, "hi", true));
    const deadline = nowMs() + support.exchange_timeout_ms;
    while (pair.server.accepted.items.len == 0) {
        if (nowMs() > deadline) return error.NotAccepted;
        _ = try pair.client.pollWithStats(1);
        _ = try pair.server.pollWithStats(1);
    }
}

test "an established connection is freed whether or not the application accepted it" {
    try support.skipUnsupported();
    for (both) |deferred| for (both) |accept| for ([_]End{ .closed_by_client, .idle }) |end| {
        var pair = support.Pair{ .server_cfg = serverConfig(), .client_cfg = clientConfig() };
        pair.server_cfg.defer_accept_until_stream = deferred;
        try pair.start();
        defer pair.server.deinit();
        const conn = conn: {
            defer pair.client.deinit();
            const deadline = nowMs() + support.exchange_timeout_ms;
            while (!pair.conn.handshake_done_seen) {
                if (nowMs() > deadline) return error.HandshakeTimeout;
                _ = try pair.server.pollWithStats(1);
                _ = try pair.client.pollWithStats(1);
            }
            if (deferred) try openStreamAndWait(&pair);
            const got = if (accept) pair.server.popAccepted() orelse return error.NotAccepted else null;
            if (end == .closed_by_client) {
                try api.close(pair.conn, 0, "");
                while (pair.server.conns.count() > 0) {
                    if (nowMs() > deadline) return error.NotClosed;
                    _ = try pair.server.pollWithStats(1);
                }
            }
            break :conn got;
        };
        if (end == .idle) {
            var it = pair.server.conns.valueIterator();
            while (it.next()) |c| pinRtt(c.*, 1);
            try sweepAfter(&pair.server, 40_000);
        }
        try testing.expectEqual(@as(usize, 0), pair.server.conns.count());
        try testing.expectEqual(@as(usize, 1), pair.server.retired.items.len);
        // It takes no place from new clients, although it still has its memory.
        try testing.expectEqual(@as(u32, 0), pair.server.open_count.load(.acquire));
        try testing.expectEqual(@as(u32, 0), pair.server.unvalidated_count.load(.acquire));
        // A connection that is not accepted yet can still be, for a while.
        try testing.expectEqual(@as(usize, if (accept) 0 else 1), pair.server.accepted.items.len);
        try sweepAfter(&pair.server, 100_000);
        if (conn) |c| {
            // The application's pointer stays valid until it gives it back.
            try testing.expect(api.isDrained(c));
            try testing.expectEqual(@as(usize, 1), pair.server.retired.items.len);
            api.destroy(&pair.server, c);
        }
        try expectEmpty(&pair.server);
    };
}

test "a connection in the accept queue ends by the idle timeout, not before" {
    try support.skipUnsupported();
    for (both) |accept| {
        var pair = support.Pair{ .server_cfg = serverConfig(), .client_cfg = clientConfig() };
        pair.server_cfg.max_idle_timeout_ms = 300_000;
        pair.client_cfg.max_idle_timeout_ms = 300_000;
        try pair.start();
        defer pair.stop();
        const deadline = nowMs() + support.exchange_timeout_ms;
        while (!pair.conn.handshake_done_seen) {
            if (nowMs() > deadline) return error.HandshakeTimeout;
            _ = try pair.server.pollWithStats(1); // and no accept
            _ = try pair.client.pollWithStats(1);
        }
        const stream = try api.openStream(pair.conn, true);
        try testing.expectEqual(@as(usize, 2), try api.writeStream(pair.conn, stream, "hi", true));
        const waiting = onlyConn(&pair.server);
        while (!api.hasIncomingStreams(waiting)) {
            if (nowMs() > deadline) return error.NoStream;
            _ = try pair.server.pollWithStats(1);
        }
        try api.close(pair.conn, 0, "");
        while (pair.server.retired.items.len == 0) {
            if (nowMs() > deadline) return error.NotClosed;
            _ = try pair.server.pollWithStats(1);
        }
        // The client is gone, but the application was only busy.
        try sweepAfter(&pair.server, 200_000);
        try testing.expectEqual(@as(usize, 1), pair.server.accepted.items.len);
        if (accept) {
            const conn = pair.server.popAccepted().?;
            var buf: [8]u8 = undefined;
            try testing.expectEqual(@as(usize, 2), try api.readStream(conn, try api.acceptStream(conn), &buf));
            api.destroy(&pair.server, conn);
        } else try sweepAfter(&pair.server, 301_000);
        try expectEmpty(&pair.server);
    }
}

test "without an idle timeout a closed connection still leaves the accept queue" {
    try support.skipUnsupported();
    var cfg = serverConfig();
    cfg.max_idle_timeout_ms = 0;
    var server = try Endpoint.init(testing.allocator, "127.0.0.1:0", &cfg);
    defer server.deinit();
    var conns: [1]*Connection = undefined;
    try makeConns(&server, &conns);
    conns[0].peer_finished_verified = true; // as if the handshake had completed
    _ = try server.pollWithStats(0);
    try testing.expectEqual(@as(u64, 0), conns[0].idle.peer_timeout_ms.load(.monotonic));
    try sweepAtAge(&server, conns[0], 25_000);
    try testing.expectEqual(@as(usize, 1), server.accepted.items.len);
    try sweepAtAge(&server, conns[0], 60_000);
    try expectEmpty(&server);
}

test "a client whose server is gone stops probing and reports a handshake timeout" {
    try support.skipUnsupported();
    const server_cfg = serverConfig();
    var server = try Endpoint.init(testing.allocator, "127.0.0.1:0", &server_cfg);
    defer server.deinit(); // it is never polled
    var client_cfg = clientConfig();
    client_cfg.max_idle_timeout_ms = 300_000;
    var client = try Endpoint.init(testing.allocator, "127.0.0.1:0", &client_cfg);
    defer client.deinit();
    const conn = try connectTo(&client, &server);
    try sweepAtAge(&client, conn, 29_000);
    try testing.expect(!conn.closed);
    try sweepAtAge(&client, conn, 31_000);
    try testing.expect(conn.closed);
    try testing.expectEqual(@as(?anyerror, error.HandshakeTimeout), conn.last_handshake_error);
    try testing.expectEqual(@as(?api.CloseReason, .handshake_timeout), api.closeReason(conn));
    client.test_capture_enabled = true;
    client.forceExpireAllTimers();
    for (0..20) |_| _ = try client.pollWithStats(5);
    try testing.expectEqual(@as(usize, 0), dropCaptures(&client));
    api.destroy(&client, conn);
    try expectEmpty(&client);
}

test "QuicClient names the handshake limit when it ends a longer wait" {
    try support.skipUnsupported();
    const server_cfg = serverConfig();
    var server = try Endpoint.init(testing.allocator, "127.0.0.1:0", &server_cfg);
    defer server.deinit(); // it is never polled
    var client = transport.QuicClient.init(testing.allocator);
    defer client.deinit();
    client.handshake_timeout_ms = 2_000;
    client.idle_timeout_ms = 45_000;
    client.keep_alive_interval_ms = 20_000;
    try client.connectInsecure("127.0.0.1", api.getPort(&server), true);
    const start = nowMs();
    // The caller's own time first, then the limit.
    try testing.expectError(error.HandshakeError, client.waitForHandshake(0));
    try testing.expectError(error.HandshakeTimeout, client.waitForHandshake(60));
    try testing.expect(nowMs() - start < 40_000);
    const cfg = client.endpoint.?.cfg;
    try testing.expectEqual(@as(u32, 45_000), cfg.max_idle_timeout_ms);
    try testing.expectEqual(@as(u32, 20_000), cfg.keep_alive_interval_ms);
}

test "a keep-alive holds a quiet connection open, but not one whose peer is gone" {
    try support.skipUnsupported();
    var pair = support.Pair{ .server_cfg = serverConfig(), .client_cfg = clientConfig() };
    pair.server_cfg.keep_alive_interval_ms = 60_000; // more than half the timeout
    try pair.start();
    defer pair.server.deinit();
    const server = server: {
        defer pair.client.deinit();
        try finishHandshake(&pair);
        const server = pair.accepted.?;
        const settle = nowMs() + 300;
        while (nowMs() < settle) try pair.poll();
        try testing.expect(!server.idle.sent_since_rx.load(.acquire));
        const heard = server.idle.last_rx_ns.load(.acquire);

        hooks.sweepConnections(&pair.server, (nowMs() + 16_000) * std.time.ns_per_ms);
        try testing.expect(server.idle.sent_since_rx.load(.acquire));
        const deadline = nowMs() + support.exchange_timeout_ms;
        while (server.idle.last_rx_ns.load(.acquire) == heard) {
            if (nowMs() > deadline) return error.NoAnswer;
            try pair.poll();
        }
        break :server server;
    };
    // The client is gone. One more PING, and then the timeout.
    pair.server.test_capture_enabled = true;
    const now = nowMs();
    for ([_]i64{ 16_000, 18_000, 24_000 }) |ms| {
        hooks.sweepConnections(&pair.server, (now + ms) * std.time.ns_per_ms);
        try testing.expect(!server.closed);
    }
    try testing.expectEqual(@as(usize, 1), dropCaptures(&pair.server));
    pinRtt(server, 1);
    hooks.sweepConnections(&pair.server, (now + 35_000) * std.time.ns_per_ms);
    try testing.expect(server.closed);
    try testing.expectEqual(@as(usize, 0), dropCaptures(&pair.server));
}

/// Every way to send on `conn` fails, and nothing leaves the endpoint.
fn expectRefusesWrites(ep: *Endpoint, conn: *Connection, stream: u64) !void {
    _ = try ep.pollWithStats(0);
    _ = dropCaptures(ep);
    ep.test_capture_enabled = true;
    try testing.expectError(error.ConnectionClosed, api.writeStream(conn, stream, "late", false));
    try testing.expectError(error.ConnectionClosed, api.openStream(conn, true));
    try testing.expectError(error.ConnectionClosed, api.openStream(conn, false));
    try testing.expectError(error.ConnectionClosed, api.resetStream(conn, stream, 1));
    try testing.expectError(error.ConnectionClosed, api.closeStream(conn, stream, 0));
    try testing.expectError(error.ConnectionClosed, api.sendDatagram(conn, "late"));
    try api.close(conn, 0, ""); // not an error, but nothing to do
    try testing.expectEqual(@as(usize, 0), dropCaptures(ep));
}

test "an expired connection refuses writes and says why it ended" {
    try support.skipUnsupported();
    var pair = support.Pair{ .server_cfg = serverConfig(), .client_cfg = clientConfig() };
    try pair.start();
    defer pair.stop();
    try finishHandshake(&pair);
    const stream = try api.openStream(pair.conn, true);
    try testing.expectEqual(@as(?api.CloseReason, null), api.closeReason(pair.conn));
    pinRtt(pair.conn, 1);
    try sweepAfter(&pair.client, 40_000);
    try testing.expectEqual(@as(?api.CloseReason, .idle_timeout), api.closeReason(pair.conn));
    try expectRefusesWrites(&pair.client, pair.conn, stream);
    var buf: [8]u8 = undefined;
    try testing.expectError(error.ConnectionClosed, api.readStream(pair.conn, stream, &buf));
    try testing.expectError(error.ConnectionClosed, api.acceptStream(pair.conn));
    try testing.expectError(error.ConnectionClosed, api.recvDatagram(pair.conn, &buf));
}

test "a connection that the peer closed still gives out what it received" {
    try support.skipUnsupported();
    var pair = support.Pair{ .server_cfg = serverConfig(), .client_cfg = clientConfig() };
    try pair.start();
    defer pair.stop();
    try finishHandshake(&pair);
    const stream = try api.openStream(pair.conn, true);
    try testing.expectEqual(@as(usize, 2), try api.writeStream(pair.conn, stream, "hi", false));
    const server = pair.accepted.?;
    const deadline = nowMs() + support.exchange_timeout_ms;
    while (!api.hasIncomingStreams(server)) {
        if (nowMs() > deadline) return error.NoStream;
        try pair.poll();
    }
    try api.close(pair.conn, 0, "");
    try testing.expectEqual(@as(?api.CloseReason, .closed_locally), api.closeReason(pair.conn));
    while (!api.isDrained(server)) {
        if (nowMs() > deadline) return error.NotClosed;
        _ = try pair.server.pollWithStats(1);
    }
    try testing.expectEqual(@as(?api.CloseReason, .closed_by_peer), api.closeReason(server));
    try testing.expectEqual(stream, try api.acceptStream(server));
    // Reading frees credit, which only an open connection announces.
    const rx = server.streams_rx.getPtr(stream).?;
    rx.initial_window_size = 64;
    rx.last_sent_max_stream_data = 0;
    pair.server.test_capture_enabled = true;
    var buf: [8]u8 = undefined;
    try testing.expectEqual(@as(usize, 2), try api.readStream(server, stream, &buf));
    try testing.expectEqual(@as(usize, 0), dropCaptures(&pair.server));
    try testing.expectError(error.ConnectionClosed, api.readStream(server, stream, &buf));
    try expectRefusesWrites(&pair.server, server, stream);

    // Another worker took a packet before the close and has not delivered its
    // frames yet: the reader must not take the error for the end.
    try testing.expect(server.acquireEndpointRxRef());
    try testing.expectError(error.WouldBlock, api.readStream(server, stream, &buf));
    try testing.expectError(error.WouldBlock, api.acceptStream(server));
    try testing.expectError(error.WouldBlock, api.recvDatagram(server, &buf));
    try server.pushStreamFrame(stream, 2, "late", false);
    try server.pushStreamFrame(stream + 4, 0, "new", false);
    try server.pushDatagram("dgram");
    server.releaseEndpointRxRef();
    try testing.expectEqual(@as(usize, 4), try api.readStream(server, stream, &buf));
    // New data queues a stream again.
    try testing.expectEqual(stream, try api.acceptStream(server));
    try testing.expectEqual(stream + 4, try api.acceptStream(server));
    try testing.expectEqual(@as(usize, 5), try api.recvDatagram(server, &buf));
    try testing.expectError(error.ConnectionClosed, api.readStream(server, stream, &buf));
    try testing.expectError(error.ConnectionClosed, api.acceptStream(server));
    try testing.expectError(error.ConnectionClosed, api.recvDatagram(server, &buf));
    try testing.expectEqual(@as(usize, 0), dropCaptures(&pair.server));
}

test "a long poll wakes up to expire connections" {
    try support.skipUnsupported();
    var pair = support.Pair{ .server_cfg = serverConfig(), .client_cfg = clientConfig() };
    pair.server_cfg.max_idle_timeout_ms = 5000;
    try pair.start();
    defer pair.stop();
    try finishHandshake(&pair);
    // With nothing unacknowledged, no timer of the connection ends the poll.
    const settle = nowMs() + 1000;
    while (nowMs() < settle or pair.server.timers.items.len > 0) {
        if (nowMs() > settle + support.exchange_timeout_ms) return error.NotSettled;
        try pair.poll();
    }
    const start = nowMs();
    for (0..20) |_| {
        if (pair.accepted.?.closed) break;
        _ = try pair.server.pollWithStats(60_000);
    }
    try testing.expect(pair.accepted.?.closed);
    try testing.expect(nowMs() - start < 50_000);
}

test "expired timers search the connection table once" {
    try support.skipUnsupported();
    var cfg = serverConfig();
    var server = try Endpoint.init(testing.allocator, "127.0.0.1:0", &cfg);
    defer server.deinit();
    var conns: [40]*Connection = undefined;
    try makeConns(&server, &conns);
    for (conns) |c| {
        c.closed = false;
        c.pto_app_active = true;
    }
    // 64 timers are handled in one go. The connection of the last one is only
    // in `retired`, and those of the others have one timer or two.
    const retired = conns[conns.len - 1];
    var expected: usize = 0;
    for (0..64) |i| {
        const c = if (i == 63) retired else conns[i % (conns.len - 1)];
        try hooks.pushTimer(&server, .{ .deadline_ms = 1, .id = 1000 + i, .kind = .PtoApp, .conn = c });
        c.pto_app_id = 1000 + i;
    }
    const io = std.Io.Threaded.global_single_threaded.io();
    {
        server.mu.lockUncancelable(io);
        defer server.mu.unlock(io);
        var keys: std.ArrayList(@FieldType(@FieldType(Endpoint, "conns").KV, "key")) = .empty;
        defer keys.deinit(testing.allocator);
        var it = server.conns.iterator();
        while (it.next()) |entry| if (entry.value_ptr.* == retired) try keys.append(testing.allocator, entry.key_ptr.*);
        for (keys.items) |key| _ = server.conns.remove(key);
        try server.retired.append(testing.allocator, retired);
    }
    const before = server.timer_conn_searches;
    server.forceExpireAllTimers();
    try testing.expectEqual(before + 1, server.timer_conn_searches);
    // Each connection got the timer that it waited for.
    for (conns) |c| expected += @intFromBool(c.pto_app_count > 0);
    try testing.expectEqual(conns.len, expected);

    // Without expired timers there is no search.
    server.forceExpireAllTimers();
    try testing.expectEqual(before + 1, server.timer_conn_searches);
}

const Timer = @typeInfo(@TypeOf(hooks.pushTimer)).@"fn".params[1].type.?;

test "a timer whose connection is gone does nothing" {
    try support.skipUnsupported();
    var cfg = serverConfig();
    var server = try Endpoint.init(testing.allocator, "127.0.0.1:0", &cfg);
    defer server.deinit();
    var conns: [2]*Connection = undefined;
    try makeConns(&server, &conns);
    // Any access to it ends the test.
    const gone: *Connection = @ptrFromInt(@alignOf(Connection) * 64);
    server.test_capture_enabled = true;
    defer _ = dropCaptures(&server);
    var id: u64 = 1000;
    for (std.enums.values(@FieldType(Timer, "kind"))) |kind| {
        for ([_]bool{ false, true }) |paced| {
            if (paced and kind != .Generic) continue;
            const payload = if (paced) try testing.allocator.dupe(u8, "late") else null;
            try hooks.pushTimer(&server, .{ .deadline_ms = 1, .id = id, .kind = kind, .conn = gone, .paced = paced, .payload = payload });
            id += 1;
        }
    }
    server.forceExpireAllTimers();
    try testing.expectEqual(@as(usize, 0), server.timers.items.len);
    try testing.expectEqual(@as(usize, 0), dropCaptures(&server));
}
