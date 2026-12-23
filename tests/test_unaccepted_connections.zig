// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 CodePros
//
//! With defer_accept_until_stream the application first sees a connection when
//! the peer opens a stream. One that ends before that belongs to nobody but
//! the endpoint, which must free it. One that the application holds, or can
//! still accept, stays.

const std = @import("std");
const testing = std.testing;
const support = @import("peer_auth_support.zig");
const packet = @import("quic_packet");
const raw = @import("raw_initial_support.zig");

const a = testing.allocator;
const Endpoint = support.api.QuicEndpoint;
const Connection = support.api.Connection;

/// Ways to end a connection before its first stream.
const Ending = enum {
    bad_finished,
    missing_certificate,
    ack_of_unsent_packet,
    close_in_handshake,
    close_before_stream,

    /// The frames of the Handshake packet that a client sends for it.
    fn handshakeFrames(self: Ending) ?[]const u8 {
        return switch (self) {
            .bad_finished => &(.{ 0x06, 0, 36, 20, 0, 0, 32 } ++ .{0} ** 32),
            .ack_of_unsent_packet => &.{ 0x02, 0x43, 0xe8, 0, 0, 0 }, // packet 1000
            .close_in_handshake => &.{ 0x1c, 0, 0, 0 },
            .missing_certificate, .close_before_stream => null,
        };
    }
};

const Setup = struct {
    id: support.Identity,
    anchors: [1][]const u8,
    server_config: support.cfg.QuicConfig,
    client_config: support.cfg.QuicConfig,

    fn init(self: *Setup, require_client_cert: bool) !void {
        self.id = try support.Identity.create();
        self.anchors = .{self.id.ca};
        self.server_config = .{
            .alpn = &support.alpn,
            .inline_server_cert_der = self.id.cert,
            .inline_server_priv_p256 = self.id.key,
            .defer_accept_until_stream = true,
            .require_client_cert = require_client_cert,
            .inline_client_ca_der = &self.anchors,
        };
        self.client_config = .{ .alpn = &support.alpn, .inline_ca_chain_der = &self.anchors };
    }

    fn deinit(self: *Setup) void {
        self.id.deinit();
    }
};

fn connect(client: *Endpoint, server: *Endpoint) !*Connection {
    var buf: [32]u8 = undefined;
    const addr = try std.fmt.bufPrint(&buf, "127.0.0.1:{d}", .{support.api.getPort(server)});
    return support.api.connect(client, addr, support.server_name);
}

/// Only stops a hang. A poll that signs a certificate can take over ten
/// seconds in a Debug build on a busy host.
const ending_timeout_ms: i64 = 120_000;

fn pollBoth(client: *Endpoint, server: *Endpoint) !void {
    _ = try server.pollWithStats(1);
    _ = try client.pollWithStats(1);
}

fn printConnection(name: []const u8, c: *const Connection) void {
    std.debug.print("  {s} {*}: closed {}, error {?}, Handshake keys {}, Finished {}, confirmed {}, CRYPTO read {d}/{d}, packets sent {d}/{d}\n", .{
        name,                      c,
        c.closed,                  c.last_handshake_error,
        c.hs_rx_keys != null,      c.peer_finished_verified,
        c.handshake_done_seen,     c.crypto_rx_off_initial,
        c.crypto_rx_off_handshake, c.pn_initial_tx,
        c.pn_handshake_tx,
    });
}

/// One connection of a new client that ends in the way of `ending`.
fn endOne(setup: *const Setup, server: *Endpoint, ending: Ending) !void {
    var client = try Endpoint.init(a, "127.0.0.1:0", &setup.client_config);
    defer client.deinit();
    var fault: support.SendFault = undefined;
    fault.install(&client, 0);
    defer fault.remove();
    // The client's own flight must not come first.
    fault.hold_handshake = ending.handshakeFrames() != null;
    const conn = try connect(&client, server);

    const deadline = support.nowMs() + ending_timeout_ms;
    var seen = false;
    var sent = false;
    var polls: usize = 0;
    while (support.nowMs() < deadline) {
        try pollBoth(&client, server);
        polls += 1;
        seen = seen or server.conns.count() > 0;
        if (seen and server.conns.count() == 0) return;
        if (sent) continue;
        if (ending.handshakeFrames()) |frames| {
            if (conn.hs_tx_keys == null or conn.hs_rx_keys == null) continue;
            var pkt: std.ArrayList(u8) = .empty;
            defer pkt.deinit(a);
            try support.appendHandshakePacket(&pkt, conn, frames);
            try testing.expectEqual(pkt.items.len, try fault.inner.send(conn.peer, pkt.items));
            sent = true;
        } else if (ending == .close_before_stream and conn.handshake_done_seen) {
            support.sendAppFrames(conn, &.{ 0x1c, 0, 0, 0 });
            sent = true;
        }
    }
    std.debug.print("{t}: seen {}, sent {}, {d} polls\n", .{ ending, seen, sent, polls });
    printConnection("client", conn);
    var it = server.conns.iterator();
    while (it.next()) |entry| printConnection("server", entry.value_ptr.*);
    return error.ConnectionDidNotEnd;
}

const warm_up_rounds = 4;
const measured_rounds = 12;

/// Room in the endpoint's timer list for more timers than one connection
/// sets. The list keeps its largest capacity, and how many timers are
/// pending at once depends on how fast the host is: without this room the
/// list could grow, once, in a measured round.
const reserved_timers = 32;

fn expectFreed(ending: Ending) !void {
    try support.skipUnsupported();
    var setup: Setup = undefined;
    try setup.init(ending == .missing_certificate);
    defer setup.deinit();
    var counter = testing.FailingAllocator.init(a, .{});
    var server = try Endpoint.init(counter.allocator(), "127.0.0.1:0", &setup.server_config);
    defer server.deinit();
    try server.timers.ensureTotalCapacity(server.allocator, reserved_timers);
    try server.timer_index.ensureTotalCapacity(reserved_timers);
    var before: usize = 0;
    for (0..warm_up_rounds + measured_rounds) |round| {
        if (round == warm_up_rounds) before = counter.allocated_bytes - counter.freed_bytes;
        try endOne(&setup, &server, ending);
        try testing.expectEqual(@as(?*Connection, null), server.popAccepted());
        try testing.expectEqual(@as(usize, 0), server.retired.items.len);
    }
    try testing.expect(counter.allocated_bytes - counter.freed_bytes <= before);
}

test "a connection with a bad Finished is freed" {
    try expectFreed(.bad_finished);
}

test "a connection without the required client certificate is freed" {
    try expectFreed(.missing_certificate);
}

test "a connection that acknowledges an unsent packet is freed" {
    try expectFreed(.ack_of_unsent_packet);
}

test "a connection that the peer closes in the handshake is freed" {
    try expectFreed(.close_in_handshake);
}

test "a connection that the peer closes before its first stream is freed" {
    try expectFreed(.close_before_stream);
}

test "first Initial packets without a ClientHello leave no closed connection" {
    try support.skipUnsupported();
    var setup: Setup = undefined;
    try setup.init(false);
    defer setup.deinit();
    setup.server_config.enable_retry = false; // the hand-made client answers none
    setup.server_config.max_connections = 2;
    var hello = try raw.Hello.create();
    defer hello.deinit();
    for ([_]bool{ true, false }) |deferred| {
        setup.server_config.defer_accept_until_stream = deferred;
        var server = try Endpoint.init(a, "127.0.0.1:0", &setup.server_config);
        defer server.deinit();
        var peer = try raw.RawPeer.initClient(&server, &hello);
        defer peer.deinit();
        for (0..10) |_| {
            try peer.newConnectionId();
            try peer.sendFrames(&.{0x21}); // no such frame type
            var processed: usize = 0;
            const deadline = support.nowMs() + support.exchange_timeout_ms;
            while (support.nowMs() < deadline and processed == 0) processed = (try server.pollWithStats(1)).packets_processed;
            try testing.expectEqual(@as(usize, 1), processed);
            // The timers of a poll run after its packets, or in the next one.
            _ = try server.pollWithStats(1);
            try testing.expectEqual(@as(usize, 0), server.retired.items.len);
        }
        for (server.accepted.items) |conn| try testing.expect(!conn.closed);
    }
}

/// Complete a handshake, send one byte on a stream, and close.
fn streamThenClose(setup: *const Setup, server: *Endpoint, accept_first: bool) !*Connection {
    var client = try Endpoint.init(a, "127.0.0.1:0", &setup.client_config);
    defer client.deinit();
    const conn = try connect(&client, server);
    const deadline = support.nowMs() + support.exchange_timeout_ms;
    while (support.nowMs() < deadline and !conn.handshake_done_seen) try pollBoth(&client, server);
    const stream = try support.api.openStream(conn, true);
    try testing.expectEqual(@as(usize, 1), try support.api.writeStream(conn, stream, "x", false));
    while (support.nowMs() < deadline and server.accepted.items.len == 0) try pollBoth(&client, server);
    var accepted: ?*Connection = if (accept_first) server.popAccepted() orelse return error.NotAccepted else null;
    support.sendAppFrames(conn, &.{ 0x1c, 0, 0, 0 });
    while (support.nowMs() < deadline and server.conns.count() > 0) try pollBoth(&client, server);
    // Cleaning up must not happen later either.
    for (0..5) |_| try pollBoth(&client, server);
    if (accepted == null) accepted = server.popAccepted();
    return accepted orelse error.NotAccepted;
}

test "a closed connection that the application holds, or can still accept, stays valid" {
    try support.skipUnsupported();
    var setup: Setup = undefined;
    try setup.init(false);
    defer setup.deinit();
    for ([_]bool{ true, false }) |accept_first| {
        var server = try Endpoint.init(a, "127.0.0.1:0", &setup.server_config);
        defer server.deinit();
        const conn = try streamThenClose(&setup, &server, accept_first);
        try testing.expect(conn.closed);
        try testing.expect(conn.peer_finished_verified);
        const stream = try support.api.acceptStream(conn);
        var buf: [4]u8 = undefined;
        try testing.expectEqual(@as(usize, 1), try support.api.readStream(conn, stream, &buf));
        try testing.expectEqualStrings("x", buf[0..1]);
        support.api.destroy(&server, conn);
        try testing.expectEqual(@as(usize, 0), server.retired.items.len);
    }
}

// Several poll workers. The endpoint frees connections itself, so a worker
// must hold an RX reference from the lookup until it is done with one.

fn io() std.Io {
    return std.Io.Threaded.global_single_threaded.io();
}

/// How long a wrong order of events gets to show up.
const observe_ms: i64 = 300;

fn waitFor(context: anytype, comptime done: fn (@TypeOf(context)) bool) bool {
    const deadline = support.nowMs() + support.exchange_timeout_ms;
    while (support.nowMs() < deadline) {
        if (done(context)) return true;
        std.Io.sleep(io(), .fromMilliseconds(1), .awake) catch return false;
    }
    return false;
}

/// A 0-RTT packet, which the endpoint skips, and a short header packet for the
/// same connection ID. Neither needs valid packet protection.
fn appendCoalesced(out: *std.ArrayList(u8), dcid: []const u8) !void {
    try out.appendSlice(a, &.{ 0xd0, 0, 0, 0, 1, @intCast(dcid.len) });
    try out.appendSlice(a, dcid);
    try out.appendSlice(a, &([_]u8{ 0, 20 } ++ .{0} ** 20)); // no SCID, length 20
    try out.append(a, 0x40);
    try out.appendSlice(a, dcid);
    try out.appendNTimes(a, 0, 30);
}

/// One thread that delivers a datagram, one that polls, and their order.
const Workers = struct {
    ep: *Endpoint,
    conn: *Connection,
    datagram: []const u8,
    finished: std.atomic.Value(u32) = .init(0),
    delivered_at: std.atomic.Value(u32) = .init(0),
    polled_at: std.atomic.Value(u32) = .init(0),

    fn deliver(self: *Workers) void {
        self.ep.testInject(self.conn.peer, self.datagram);
        self.delivered_at.store(self.finished.fetchAdd(1, .acq_rel) + 1, .release);
    }

    fn poll(self: *Workers) void {
        _ = self.ep.pollWithStats(0) catch |err| std.debug.panic("poll: {}", .{err});
        self.polled_at.store(self.finished.fetchAdd(1, .acq_rel) + 1, .release);
    }

    fn pinned(self: *Workers) bool {
        return self.conn.hasEndpointRxRefs();
    }
};

test "a connection stays valid while another worker processes a coalesced packet for it" {
    try support.skipUnsupported();
    var setup: Setup = undefined;
    try setup.init(false);
    defer setup.deinit();
    var server = try Endpoint.init(a, "127.0.0.1:0", &setup.server_config);
    defer server.deinit();
    var client = try Endpoint.init(a, "127.0.0.1:0", &setup.client_config);
    defer client.deinit();
    _ = try connect(&client, &server);
    const deadline = support.nowMs() + support.exchange_timeout_ms;
    while (support.nowMs() < deadline and server.conns.count() == 0) try pollBoth(&client, &server);
    var it = server.conns.valueIterator();
    const conn = (it.next() orelse return error.NoConnection).*;

    var datagram: std.ArrayList(u8) = .empty;
    defer datagram.deinit(a);
    try appendCoalesced(&datagram, conn.our_scid.bytes[0..conn.our_scid.len]);
    var workers = Workers{ .ep = &server, .conn = conn, .datagram = datagram.items };
    // The receiver waits for this mutex once it has found the connection.
    conn.endpoint_rx_serial_mu.lockUncancelable(io());
    const receiver = std.Thread.spawn(.{}, Workers.deliver, .{&workers}) catch |err| {
        conn.endpoint_rx_serial_mu.unlock(io());
        return err;
    };
    if (!waitFor(&workers, Workers.pinned)) {
        conn.endpoint_rx_serial_mu.unlock(io());
        receiver.join();
        return error.ConnectionUsedWithoutReference;
    }
    conn.lockForEndpoint();
    conn.markClosed();
    conn.mu.unlock(io());
    const poller = std.Thread.spawn(.{}, Workers.poll, .{&workers}) catch |err| {
        conn.endpoint_rx_serial_mu.unlock(io());
        receiver.join();
        return err;
    };
    try std.Io.sleep(io(), .fromMilliseconds(observe_ms), .awake);
    // The mutex is part of the connection: if it is gone, so is the way back.
    if (workers.polled_at.load(.acquire) != 0) std.debug.panic("the connection was freed while a worker used it", .{});
    conn.endpoint_rx_serial_mu.unlock(io());
    receiver.join();
    poller.join();
    try testing.expect(workers.delivered_at.load(.acquire) != 0);
    // The poll ends only after the reference is gone, and has then freed it.
    try testing.expectEqual(@as(usize, 0), server.retired.items.len);
    try testing.expectEqual(@as(u32, 0), server.conns.count());
}

test "a connection stays valid while a worker processes Version Negotiation for it" {
    try support.skipUnsupported();
    var setup: Setup = undefined;
    try setup.init(false);
    defer setup.deinit();
    setup.client_config.compatible_vn = true;
    var server = try Endpoint.init(a, "127.0.0.1:0", &setup.server_config);
    defer server.deinit();
    var client = try Endpoint.init(a, "127.0.0.1:0", &setup.client_config);
    defer client.deinit();
    const conn = try connect(&client, &server);

    const scid = conn.our_scid.bytes[0..conn.our_scid.len];
    const datagram = try packet.encodeVersionNegotiation(a, scid, &.{}, &.{packet.QUIC_V2});
    defer a.free(datagram);
    var workers = Workers{ .ep = &client, .conn = conn, .datagram = datagram };
    conn.endpoint_rx_serial_mu.lockUncancelable(io());
    const receiver = std.Thread.spawn(.{}, Workers.deliver, .{&workers}) catch |err| {
        conn.endpoint_rx_serial_mu.unlock(io());
        return err;
    };
    const pinned = waitFor(&workers, Workers.pinned);
    conn.endpoint_rx_serial_mu.unlock(io());
    receiver.join();
    if (!pinned) return error.ConnectionUsedWithoutReference;
    try testing.expectEqual(packet.QUIC_V2, conn.version);
    try testing.expect(!conn.hasEndpointRxRefs());
}

/// Poll workers for one endpoint, until told to stop.
const Pool = struct {
    ep: *Endpoint,
    stop: std.atomic.Value(bool) = .init(false),
    threads: [4]std.Thread = undefined,
    started: usize = 0,

    fn start(self: *Pool) !void {
        errdefer self.finish();
        for (&self.threads) |*thread| {
            thread.* = try std.Thread.spawn(.{}, run, .{self});
            self.started += 1;
        }
    }

    fn run(self: *Pool) void {
        while (!self.stop.load(.acquire)) {
            _ = self.ep.pollWithStats(1) catch |err| std.debug.panic("poll: {}", .{err});
        }
    }

    fn finish(self: *Pool) void {
        self.stop.store(true, .release);
        for (self.threads[0..self.started]) |thread| thread.join();
        self.started = 0;
    }

    fn isEmpty(self: *Pool) bool {
        self.ep.mu.lockUncancelable(io());
        defer self.ep.mu.unlock(io());
        return self.ep.conns.count() == 0 and self.ep.retired.items.len == 0;
    }
};

const stress_connections = 16;
/// Coalesced datagrams on each side of the packet that ends the connection.
const stress_datagrams = 32;

test "several workers free failed connections while coalesced packets arrive for them" {
    try support.skipUnsupported();
    var setup: Setup = undefined;
    try setup.init(false);
    defer setup.deinit();
    var server = try Endpoint.init(a, "127.0.0.1:0", &setup.server_config);
    defer server.deinit();
    var pool = Pool{ .ep = &server };
    try pool.start();
    defer pool.finish();
    for (0..stress_connections) |_| {
        var client = try Endpoint.init(a, "127.0.0.1:0", &setup.client_config);
        defer client.deinit();
        var fault: support.SendFault = undefined;
        fault.install(&client, 0);
        defer fault.remove();
        fault.hold_handshake = true;
        const conn = try connect(&client, &server);
        const deadline = support.nowMs() + support.exchange_timeout_ms;
        while (support.nowMs() < deadline and conn.hs_rx_keys == null) _ = try client.pollWithStats(1);
        try testing.expect(conn.hs_rx_keys != null);

        var coalesced: std.ArrayList(u8) = .empty;
        defer coalesced.deinit(a);
        try appendCoalesced(&coalesced, conn.peer_initial_scid.bytes[0..conn.peer_initial_scid.len]);
        var last: std.ArrayList(u8) = .empty;
        defer last.deinit(a);
        try support.appendHandshakePacket(&last, conn, Ending.bad_finished.handshakeFrames().?);
        for (0..2 * stress_datagrams + 1) |i| {
            const bytes = if (i == stress_datagrams) last.items else coalesced.items;
            _ = try fault.inner.send(conn.peer, bytes);
        }
    }
    try testing.expect(waitFor(&pool, Pool.isEmpty));
}
