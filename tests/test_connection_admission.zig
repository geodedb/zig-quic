// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 CodePros
//
//! A server creates a connection only for an Initial packet that authenticates
//! (RFC 9000 §7, RFC 9001 §5.2). The tests hand datagrams to real endpoints.

const std = @import("std");
const testing = std.testing;
const frame = @import("quic_frame");
const packet = @import("quic_packet");
const support = @import("peer_auth_support.zig");

const Endpoint = @FieldType(support.Pair, "server");
const Connection = support.api.Connection;
const SockAddr = @FieldType(Connection, "peer");
const a = testing.allocator;

const min_datagram = 1200;
const ping = [_]u8{@intFromEnum(frame.FrameType.PING)};

/// Accept at the first Initial packet, or at the first stream (as Geode does).
const accept_modes = [_]bool{ false, true };

const Initial = struct {
    dcid: []const u8 = &.{ 1, 2, 3, 4, 5, 6, 7, 8 },
    scid: []const u8 = &.{ 9, 9, 9, 9 },
    token: []const u8 = &.{},
    pn: u32 = 0,
    frames: []const u8 = &ping,
    /// Size of the packet, reached with PADDING frames.
    size: usize = min_datagram,

    /// Append the packet, protected with the keys that its header implies.
    fn append(self: Initial, out: *std.ArrayList(u8)) !void {
        var payload: std.ArrayList(u8) = .empty;
        defer payload.deinit(a);
        try payload.appendSlice(a, self.frames);
        const keys = packet.initialAeadKeys(false, false, self.dcid).tx;
        while (true) {
            const bytes = try packet.encodeInitialProtected(a, packet.QUIC_V1, self.dcid, self.scid, self.token, self.pn, 4, payload.items, keys);
            defer a.free(bytes);
            if (bytes.len >= self.size) return out.appendSlice(a, bytes);
            try payload.appendNTimes(a, 0, self.size - bytes.len);
        }
    }

    fn datagram(self: Initial) ![]u8 {
        var out: std.ArrayList(u8) = .empty;
        errdefer out.deinit(a);
        try self.append(&out);
        return out.toOwnedSlice(a);
    }
};

/// A server alone. Its answers go to addresses where nobody listens.
const Server = struct {
    ep: Endpoint,

    fn start(self: *Server, config: support.cfg.QuicConfig) !void {
        var c = config;
        c.alpn = &support.alpn;
        c.exempt_localhost = false;
        // The server role; no test here reads the certificate.
        c.inline_server_cert_der = &.{0};
        self.ep = try Endpoint.init(a, "127.0.0.1:0", &c);
        self.ep.test_capture_enabled = true;
    }

    fn stop(self: *Server) void {
        self.ep.deinit();
    }

    fn inject(self: *Server, port: u16, bytes: []const u8) void {
        self.ep.testInject(SockAddr.ipv4(127, 0, 0, 1, port), bytes);
    }

    fn injectInitial(self: *Server, port: u16, initial: Initial) !void {
        const bytes = try initial.datagram();
        defer a.free(bytes);
        self.inject(port, bytes);
    }

    fn expectConnections(self: *Server, n: usize) !void {
        try testing.expectEqual(n, try countConnections(&self.ep));
        try testing.expectEqual(if (self.ep.cfg.defer_accept_until_stream) 0 else n, self.ep.accepted.items.len);
    }

    fn connection(self: *Server) !*Connection {
        var it = self.ep.conns.valueIterator();
        return (it.next() orelse return error.NoConnection).*;
    }

    /// The Retry packet that the server sent, and nothing else.
    fn takeRetry(self: *Server) !Retry {
        try testing.expectEqual(@as(usize, 1), self.ep.captureLen());
        const sent = self.ep.capturePop().?;
        errdefer a.free(sent.bytes);
        try testing.expectEqual(@as(u8, 0xf0), sent.bytes[0] & 0xf0);
        var r: std.Io.Reader = .fixed(sent.bytes);
        r.toss(5);
        r.toss(try r.takeByte());
        const scid = try r.take(try r.takeByte());
        return .{ .bytes = sent.bytes, .scid = scid, .token = sent.bytes[r.seek .. sent.bytes.len - 16] };
    }

    const Retry = struct { bytes: []u8, scid: []const u8, token: []const u8 };
};

/// A connection has an entry for each of its connection IDs.
fn countConnections(ep: *Endpoint) !usize {
    var unique = std.AutoHashMap(*Connection, void).init(a);
    defer unique.deinit();
    var it = ep.conns.valueIterator();
    while (it.next()) |c| try unique.put(c.*, {});
    return unique.count();
}

test "an Initial packet that does not authenticate creates no connection" {
    for (accept_modes) |defer_accept| {
        var s: Server = undefined;
        try s.start(.{ .alpn = &.{}, .enable_retry = false, .defer_accept_until_stream = defer_accept });
        defer s.stop();
        const bytes = try (Initial{}).datagram();
        defer a.free(bytes);
        // The version, both connection IDs, the payload and the tag.
        for ([_]usize{ 7, 16, 40, bytes.len - 1 }, 0..) |at, i| {
            errdefer std.debug.print("changed byte {d}, deferred accept {}\n", .{ at, defer_accept });
            bytes[at] ^= 1;
            defer bytes[at] ^= 1;
            s.inject(@intCast(5000 + i), bytes);
            try s.expectConnections(0);
        }
        try testing.expectEqual(@as(usize, 0), s.ep.captureLen());
        s.inject(6000, bytes);
        try s.expectConnections(1);
    }
}

test "an Initial packet for a connection ID of less than 8 bytes creates no connection" {
    const dcid = [_]u8{ 1, 2, 3, 4, 5, 6, 7, 8 };
    for ([_]bool{ false, true }) |enable_retry| for (accept_modes) |defer_accept| {
        var s: Server = undefined;
        try s.start(.{ .alpn = &.{}, .enable_retry = enable_retry, .defer_accept_until_stream = defer_accept });
        defer s.stop();
        for (0..dcid.len) |len| try s.injectInitial(@intCast(5000 + len), .{ .dcid = dcid[0..len] });
        try s.expectConnections(0);
        try testing.expectEqual(@as(usize, 0), s.ep.captureLen());
    };
}

test "a datagram creates at most one connection" {
    for (accept_modes) |defer_accept| {
        var s: Server = undefined;
        try s.start(.{ .alpn = &.{}, .enable_retry = false, .defer_accept_until_stream = defer_accept });
        defer s.stop();
        var datagram: std.ArrayList(u8) = .empty;
        defer datagram.deinit(a);
        for (0..100) |i| {
            var dcid: [8]u8 = undefined;
            std.mem.writeInt(u64, &dcid, i, .big);
            try (Initial{ .dcid = &dcid, .size = 0 }).append(&datagram);
        }
        s.inject(5000, datagram.items);
        try s.expectConnections(1);
        // The packets behind a first one that does not authenticate.
        datagram.items[20] ^= 1;
        s.inject(5001, datagram.items);
        try s.expectConnections(1);
    }
}

test "a packet behind a damaged one for the same connection ID is still admitted" {
    var s: Server = undefined;
    try s.start(.{ .alpn = &.{}, .enable_retry = false });
    defer s.stop();
    var datagram: std.ArrayList(u8) = .empty;
    defer datagram.deinit(a);
    try (Initial{ .size = 100 }).append(&datagram);
    datagram.items[99] ^= 1;
    try (Initial{ .pn = 1, .size = 1100 }).append(&datagram);
    s.inject(5000, datagram.items);
    try s.expectConnections(1);
    const c = try s.connection();
    try testing.expectEqual(@as(u64, 1), c.pn_initial.max);
    // All of the datagram counts as received (RFC 9000 §8.1).
    try testing.expectEqual(datagram.items.len, c.bytes_rx_unvalidated);
}

test "the first packet leaves the state that every later one leaves" {
    for (accept_modes) |defer_accept| {
        var s: Server = undefined;
        try s.start(.{ .alpn = &.{}, .enable_retry = false, .defer_accept_until_stream = defer_accept });
        defer s.stop();
        for ([_]u32{ 7, 9 }, 1..) |pn, n| {
            const bytes = try (Initial{ .pn = pn }).datagram();
            defer a.free(bytes);
            s.inject(5000, bytes);
            try s.expectConnections(1);
            const c = try s.connection();
            try testing.expectEqual(@as(u64, pn), c.pn_initial.max);
            try testing.expectEqual(n, c.pn_initial.win.count());
            try testing.expectEqual(@as(u64, n * bytes.len), c.bytes_rx_unvalidated);
            // One ACK for each datagram.
            try testing.expectEqual(n, s.ep.captureLen());
            try testing.expectEqual(@as(u64, n), c.pn_initial_tx);
        }
    }
}

test "a token has no effect until its packet authenticates" {
    var s: Server = undefined;
    try s.start(.{ .alpn = &.{}, .enable_retry = true });
    defer s.stop();
    try s.injectInitial(5000, .{});
    try s.expectConnections(0);
    const retry = try s.takeRetry();
    defer a.free(retry.bytes);
    const bytes = try (Initial{ .dcid = retry.scid, .token = retry.token, .pn = 1 }).datagram();
    defer a.free(bytes);
    bytes[bytes.len - 1] ^= 1;
    s.inject(5000, bytes);
    try s.expectConnections(0);
    try testing.expectEqual(@as(usize, 0), s.ep.captureLen());
    bytes[bytes.len - 1] ^= 1;
    s.inject(5000, bytes);
    try s.expectConnections(1);
    const c = try s.connection();
    try testing.expect(c.address_validated and c.retry_sent);
    // The server's connection ID is the one it chose for the Retry, and the
    // Initial packet that drew the Retry named another one.
    try testing.expectEqualSlices(u8, retry.scid, c.our_scid.bytes[0..c.our_scid.len]);
    try testing.expectEqualSlices(u8, (Initial{}).dcid, c.original_dcid.bytes[0..c.original_dcid.len]);
}

fn completeHandshake(pair: *support.Pair) !void {
    const deadline = support.nowMs() + support.exchange_timeout_ms;
    while (support.nowMs() < deadline) {
        try pair.poll();
        if (pair.conn.handshake_done_seen) return;
    }
    return error.HandshakeStalled;
}

test "a handshake completes with and without Retry in both accept modes" {
    try support.skipUnsupported();
    const id = try support.Identity.create();
    defer id.deinit();
    const anchors = [_][]const u8{id.ca};
    for ([_]bool{ false, true }) |enable_retry| for (accept_modes) |defer_accept| {
        errdefer std.debug.print("Retry {}, deferred accept {}\n", .{ enable_retry, defer_accept });
        var pair = support.Pair{
            .server_cfg = .{
                .alpn = &support.alpn,
                .inline_server_cert_der = id.cert,
                .inline_server_priv_p256 = id.key,
                .exempt_localhost = false,
                .enable_retry = enable_retry,
                .defer_accept_until_stream = defer_accept,
            },
            .client_cfg = .{ .alpn = &support.alpn, .inline_ca_chain_der = &anchors },
        };
        try pair.start();
        defer pair.stop();
        const chosen = pair.conn.peer_initial_dcid;
        try completeHandshake(&pair);
        try testing.expectEqual(enable_retry, pair.conn.retry_received);
        try testing.expectEqual(defer_accept, pair.accepted == null);
        try testing.expectEqual(@as(usize, 1), try countConnections(&pair.server));
        const cid = pair.conn.peer_initial_scid;
        try testing.expect(cid.len == 8 and !std.mem.eql(u8, cid.bytes[0..8], chosen.bytes[0..chosen.len]));
    };
}

test "a client takes the server's connection ID from an authenticated packet" {
    try support.skipUnsupported();
    const id = try support.Identity.create();
    defer id.deinit();
    const anchors = [_][]const u8{id.ca};
    var pair = support.Pair{
        .server_cfg = .{ .alpn = &support.alpn, .inline_server_cert_der = id.cert, .inline_server_priv_p256 = id.key, .enable_retry = false },
        .client_cfg = .{ .alpn = &support.alpn, .inline_ca_chain_der = &anchors },
    };
    try pair.start();
    defer pair.stop();
    const c = pair.conn;
    // Protected with keys that are not the server's.
    const bytes = try (Initial{ .dcid = c.our_scid.bytes[0..c.our_scid.len], .scid = &.{ 6, 6, 6, 6, 6, 6, 6, 6 } }).datagram();
    defer a.free(bytes);
    pair.client.testInject(c.peer, bytes);
    try testing.expect(!c.peer_initial_scid_set);
    try completeHandshake(&pair);
    const s = pair.accepted.?;
    try testing.expectEqualSlices(u8, s.our_scid.bytes[0..s.our_scid.len], c.peer_initial_scid.bytes[0..c.peer_initial_scid.len]);
}
