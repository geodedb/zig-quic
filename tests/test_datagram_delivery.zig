// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 CodePros
//
//! What happens to a received DATAGRAM (RFC 9221): the application gets it
//! once, the sender gets an ACK, and no DATAGRAM goes back unless the
//! application sends one. Real endpoints over loopback UDP.

const std = @import("std");
const testing = std.testing;
const support = @import("peer_auth_support.zig");
const limits = @import("peer_limits_support.zig");
const h3s = @import("h3_server");

const api = support.api;
const Connection = api.Connection;
const Pair = support.Pair;
const nowMs = support.nowMs;
const io = std.Io.Threaded.global_single_threaded.io();

/// Both endpoints are polled this often after the datagram was sent. One poll
/// is enough for a datagram to go one way.
const polls = 300;
const payload = "a single datagram";

/// The datagrams that the application of `conn` can read now.
fn takeAll(conn: *Connection) !usize {
    var buf: [64]u8 = undefined;
    var count: usize = 0;
    while (api.recvDatagram(conn, &buf)) |n| {
        try testing.expectEqualStrings(payload, buf[0..n]);
        count += 1;
    } else |err| if (err != error.WouldBlock) return err;
    return count;
}

/// Finish the handshake and wait until neither side waits for an ACK.
fn connect(pair: *Pair) !*Connection {
    try limits.finishHandshake(pair);
    const server = pair.accepted.?;
    const deadline = nowMs() + support.exchange_timeout_ms;
    while (nowMs() < deadline) {
        try pair.poll();
        if (pair.conn.rec.bytesInFlightSnapshot() == 0 and server.rec.bytesInFlightSnapshot() == 0) return server;
    }
    return error.NotQuiet;
}

fn nextPacketNumber(conn: *Connection) u64 {
    conn.mu.lockUncancelable(io);
    defer conn.mu.unlock(io);
    return conn.pn_app_tx;
}

/// Whether the peer acknowledged packet `pn` and all others.
fn isAcknowledged(conn: *Connection, pn: u64) bool {
    conn.mu.lockUncancelable(io);
    defer conn.mu.unlock(io);
    const largest = conn.rec.spaces[2].largest_acked orelse return false;
    return largest >= pn and conn.rec.bytesInFlightSnapshot() == 0;
}

fn expectDeliveredOnce(from_client: bool) !void {
    try support.skipUnsupported();
    var pair = limits.newPair(true, true);
    try pair.start();
    defer pair.stop();
    const server = try connect(&pair);
    const sender, const receiver = if (from_client) .{ pair.conn, server } else .{ server, pair.conn };

    const pn = nextPacketNumber(sender);
    try testing.expectEqual(payload.len, try api.sendDatagram(sender, payload));
    var received: usize = 0;
    var returned: usize = 0;
    var acknowledged = false;
    const deadline = nowMs() + support.exchange_timeout_ms;
    var n: usize = 0;
    while (n < polls or (nowMs() < deadline and (received == 0 or !acknowledged))) : (n += 1) {
        try pair.poll();
        received += try takeAll(receiver);
        returned += try takeAll(sender);
        acknowledged = acknowledged or isAcknowledged(sender, pn);
    }
    errdefer std.debug.print("{d} polls: the peer received {d}, the sender {d}, acknowledged {}\n", .{ n, received, returned, acknowledged });
    try testing.expectEqual(@as(usize, 1), received);
    try testing.expectEqual(@as(usize, 0), returned);
    try testing.expect(acknowledged);
}

test "a datagram from the client reaches the server's application once" {
    try expectDeliveredOnce(true);
}

test "a datagram from the server reaches the client's application once" {
    try expectDeliveredOnce(false);
}

const ServerRun = struct {
    ep: *api.QuicEndpoint,
    conn: *Connection,
    result: anyerror!void = {},
    done: std.atomic.Value(bool) = .init(false),

    /// Longer than the client waits for its response.
    const time_limit_ms = support.exchange_timeout_ms + 5_000;

    /// serveConnection returns after a fixed number of polls, which a slow
    /// client can outlast, so it is called again until the client is gone. No
    /// request is lost or answered twice: it is one write of a few bytes, so
    /// one call reads all of it and answers it before it returns, and data
    /// that was read is not read again.
    fn serve(self: *ServerRun) void {
        defer self.done.store(true, .release);
        var server = h3s.H3Server.init(std.heap.page_allocator);
        const deadline = nowMs() + time_limit_ms;
        while (!self.isClosed() and nowMs() < deadline) {
            server.serveConnection(self.ep, self.conn) catch |err| {
                self.result = err;
                return;
            };
        }
    }

    fn isClosed(self: *ServerRun) bool {
        self.conn.mu.lockUncancelable(io);
        defer self.conn.mu.unlock(io);
        return self.conn.closed;
    }
};

test "the H3 server keeps no datagrams, sends none, and answers requests" {
    try support.skipUnsupported();
    // GET / with the QPACK static table: prefix, :method GET, :path /,
    // :scheme https and a literal :authority.
    const request = [_]u8{ 0x01, 0x10, 0x00, 0x00, 0xc0 | 17, 0xc0 | 1, 0xc0 | 23, 0x50, 0x09 } ++ "localhost".*;
    // The document root has no such file here: HEADERS with :status 404 and
    // content-length "0" with its name from the static table.
    const response = [_]u8{ 0x01, 0x06, 0x00, 0x00, 0xc0 | 27, 0x50 | 4, 0x01, '0' };
    var pair = limits.newPair(true, true);
    try pair.start();
    defer pair.stop();
    const server = try connect(&pair);
    const conn = pair.conn;

    var run = ServerRun{ .ep = &pair.server, .conn = server };
    const thread = try std.Thread.spawn(.{}, ServerRun.serve, .{&run});
    var joined = false;
    defer if (!joined) {
        // The server returns when its client is gone.
        api.closeConnection(conn, 0) catch |err| std.debug.print("close: {s}\n", .{@errorName(err)});
        thread.join();
    };

    const pn = nextPacketNumber(conn);
    _ = try api.sendDatagram(conn, payload);
    var id: ?u64 = null;
    var buf: [64]u8 = undefined;
    var got: usize = 0;
    var returned: usize = 0;
    const deadline = nowMs() + support.exchange_timeout_ms;
    var n: usize = 0;
    while (n < polls or (nowMs() < deadline and got < response.len)) : (n += 1) {
        try pair.pollClient();
        returned += try takeAll(conn);
        // The request follows when the server has got the datagram.
        if (id == null and isAcknowledged(conn, pn)) {
            id = try conn.openStream(true);
            try testing.expectEqual(request.len, try conn.writeStream(id.?, &request, true));
        }
        if (id) |sid| got += conn.readStream(sid, buf[got..]) catch |err| switch (err) {
            error.WouldBlock, error.InvalidStream => 0,
            error.ConnectionClosed => return err,
        };
        if (run.done.load(.acquire)) {
            try run.result;
            return error.ServerEnded;
        }
    }
    errdefer std.debug.print("{d} polls: {d} datagrams came back, {d} bytes of the response\n", .{ n, returned, got });
    try testing.expect(got >= response.len);
    try testing.expectEqualSlices(u8, &response, buf[0..response.len]);
    try testing.expectEqual(@as(usize, 0), returned);

    try api.closeConnection(conn, 0);
    thread.join();
    joined = true;
    try run.result;
    try testing.expectEqual(@as(usize, 0), server.dgram_inbox.items.len);
}
