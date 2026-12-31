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
        if (c.inline_server_cert_der == null) c.inline_server_cert_der = &.{0};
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

    /// The server sent only a CONNECTION_CLOSE with INVALID_TOKEN, to a client
    /// that used `dcid`.
    fn expectInvalidToken(self: *Server, dcid: []const u8) !void {
        try testing.expectEqual(@as(usize, 1), self.ep.captureLen());
        const sent = self.ep.capturePop().?;
        defer a.free(sent.bytes);
        const decoded = try packet.decodeInitialProtected(a, sent.bytes, packet.initialAeadKeys(false, false, dcid).rx);
        defer a.free(decoded.payload);
        const parsed = try frame.parse(decoded.payload);
        try testing.expectEqual(@as(u64, 0x0b), parsed.frame.connection_close.error_code);
    }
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

test "clients beyond the limit for unvalidated addresses are admitted after a Retry" {
    for (accept_modes) |defer_accept| {
        errdefer std.debug.print("deferred accept {}\n", .{defer_accept});
        var s: Server = undefined;
        const max_connections = 8;
        try s.start(.{ .alpn = &.{}, .enable_retry = false, .defer_accept_until_stream = defer_accept, .max_connections = max_connections });
        defer s.stop();
        const limit = max_connections / 2;
        for (0..limit) |i| try s.injectInitial(@intCast(5000 + i), .{});
        try s.expectConnections(limit);
        s.ep.captureClear();

        try s.injectInitial(6000, .{});
        try s.expectConnections(limit);
        const retry = try s.takeRetry();
        defer a.free(retry.bytes);
        // The connections that exist are still served.
        try s.injectInitial(5000, .{ .pn = 1 });
        try testing.expectEqual(@as(usize, 1), s.ep.captureLen());
        s.ep.captureClear();

        // The token shows that the client receives at its address.
        try s.injectInitial(6000, .{ .dcid = retry.scid, .token = retry.token, .pn = 1 });
        try s.expectConnections(limit + 1);
        s.ep.captureClear();
        try s.injectInitial(6001, .{});
        try s.expectConnections(limit + 1);
        a.free((try s.takeRetry()).bytes);

        // A place is free again when a connection is freed.
        const io = std.Io.Threaded.global_single_threaded.io();
        var it = s.ep.conns.valueIterator();
        const unvalidated = while (it.next()) |c| {
            if (!c.*.address_validated) break c.*;
        } else return error.NoConnection;
        s.ep.mu.lockUncancelable(io);
        support.api.destroy(&s.ep, unvalidated);
        s.ep.mu.unlock(io);
        try s.expectConnections(limit);
        try s.injectInitial(6002, .{});
        try s.expectConnections(limit + 1);
    }
}

test "Retry starts before unvalidated clients use up the half-open connections" {
    for (accept_modes) |defer_accept| {
        errdefer std.debug.print("deferred accept {}\n", .{defer_accept});
        // The smallest limit has no room to share: every client gets a Retry.
        for ([_]usize{ 1, 4 }) |half_open| {
            var s: Server = undefined;
            try s.start(.{ .alpn = &.{}, .enable_retry = false, .defer_accept_until_stream = defer_accept, .max_half_open_connections = half_open });
            defer s.stop();
            for (0..20) |i| try s.injectInitial(@intCast(5000 + i), .{});
            try s.expectConnections(half_open / 2);
            try testing.expectEqual(@as(u32, @intCast(half_open / 2)), s.ep.unvalidated_count.load(.acquire));
            s.ep.captureClear();

            // A client that answers the Retry still finds room.
            try s.injectInitial(6000, .{});
            const retry = try s.takeRetry();
            defer a.free(retry.bytes);
            try s.injectInitial(6000, .{ .dcid = retry.scid, .token = retry.token, .pn = 1 });
            try s.expectConnections(half_open / 2 + 1);

            // Both counts return to 0 when the handshake limit ends them.
            const hooks = @import("quic_endpoint").testing_hooks;
            hooks.sweepConnections(&s.ep, (support.nowMs() + 31_000) * std.time.ns_per_ms);
            _ = try s.ep.pollWithStats(0);
            try s.expectConnections(0);
            try testing.expectEqual(@as(usize, 0), s.ep.retired.items.len);
            try testing.expectEqual(@as(u32, 0), s.ep.unvalidated_count.load(.acquire));
            try testing.expectEqual(@as(u32, 0), s.ep.half_open_count.load(.acquire));
        }
    }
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

test "a client completes its handshake while unvalidated connections fill their limit" {
    try support.skipUnsupported();
    const id = try support.Identity.create();
    defer id.deinit();
    const anchors = [_][]const u8{id.ca};
    for (accept_modes) |defer_accept| {
        errdefer std.debug.print("deferred accept {}\n", .{defer_accept});
        var pair = support.Pair{
            .server_cfg = .{
                .alpn = &support.alpn,
                .inline_server_cert_der = id.cert,
                .inline_server_priv_p256 = id.key,
                .exempt_localhost = false,
                .enable_retry = false,
                .defer_accept_until_stream = defer_accept,
                .max_connections = 2,
            },
            .client_cfg = .{ .alpn = &support.alpn, .inline_ca_chain_der = &anchors },
        };
        try pair.start();
        defer pair.stop();
        const bytes = try (Initial{}).datagram();
        defer a.free(bytes);
        // Not from the client's address: its first packet is not read yet.
        pair.server.testInject(SockAddr.ipv4(127, 0, 0, 2, 9), bytes);
        try testing.expectEqual(@as(usize, 1), try countConnections(&pair.server));
        try completeHandshake(&pair);
        try testing.expect(pair.conn.retry_received);
        try testing.expectEqual(@as(usize, 2), try countConnections(&pair.server));
    }
}

test "a validated address gives its place back" {
    try support.skipUnsupported();
    const id = try support.Identity.create();
    defer id.deinit();
    const anchors = [_][]const u8{id.ca};
    var pair = support.Pair{
        .server_cfg = .{ .alpn = &support.alpn, .inline_server_cert_der = id.cert, .inline_server_priv_p256 = id.key, .exempt_localhost = false, .enable_retry = false, .max_connections = 2 },
        .client_cfg = .{ .alpn = &support.alpn, .inline_ca_chain_der = &anchors },
    };
    try pair.start();
    defer pair.stop();
    try completeHandshake(&pair);
    try testing.expect(!pair.conn.retry_received);
    const bytes = try (Initial{}).datagram();
    defer a.free(bytes);
    pair.server.testInject(SockAddr.ipv4(127, 0, 0, 2, 9), bytes);
    try testing.expectEqual(@as(usize, 2), try countConnections(&pair.server));
}

/// A ClientHello of a real client, with an X25519MLKEM768 key share
/// (codepoint 0x11ec, 1216 bytes) in front of its own.
const LargeHello = struct {
    bytes: std.ArrayList(u8),
    scid: @FieldType(Connection, "our_scid"),

    fn create() !LargeHello {
        const config: support.cfg.QuicConfig = .{ .alpn = &support.alpn };
        var sink = try Endpoint.init(a, "127.0.0.1:0", &config);
        defer sink.deinit();
        var client = try Endpoint.init(a, "127.0.0.1:0", &config);
        defer client.deinit();
        var buf: [32]u8 = undefined;
        const addr = try std.fmt.bufPrint(&buf, "127.0.0.1:{d}", .{support.api.getPort(&sink)});
        const c = try support.api.connect(&client, addr, support.server_name);
        var bytes: std.ArrayList(u8) = .empty;
        errdefer bytes.deinit(a);
        try bytes.appendSlice(a, c.crypto_retx_initial orelse return error.MissingClientHello);

        const groups = try findExtension(bytes.items, 10);
        try insert(&bytes, groups + 6, &.{ 0x11, 0xec }, &.{ groups + 2, groups + 4 });
        const shares = try findExtension(bytes.items, 51);
        var share: [4 + 1216]u8 = @splat(0x5a);
        share[0..4].* = .{ 0x11, 0xec, 0x04, 0xc0 };
        try insert(&bytes, shares + 6, &share, &.{ shares + 2, shares + 4 });
        return .{ .bytes = bytes, .scid = c.our_scid };
    }

    /// Insert `data` and add its length to the 16-bit fields at `lengths`, to
    /// that of the extensions and to that of the message.
    fn insert(hello: *std.ArrayList(u8), at: usize, data: []const u8, lengths: []const usize) !void {
        for (lengths) |field| grow(u16, hello.items[field..][0..2], data.len);
        grow(u16, hello.items[(try extensionsStart(hello.items)) - 2 ..][0..2], data.len);
        grow(u24, hello.items[1..4], data.len);
        try hello.insertSlice(a, at, data);
    }

    fn grow(comptime T: type, field: *[@divExact(@bitSizeOf(T), 8)]u8, n: usize) void {
        std.mem.writeInt(T, field, std.mem.readInt(T, field, .big) + @as(T, @intCast(n)), .big);
    }

    fn extensionsStart(hello: []const u8) !usize {
        var r: std.Io.Reader = .fixed(hello);
        r.toss(4 + 2 + 32);
        r.toss(try r.takeByte()); // legacy_session_id
        r.toss(try r.takeInt(u16, .big)); // cipher_suites
        r.toss(try r.takeByte()); // legacy_compression_methods
        return r.seek + 2;
    }

    fn findExtension(hello: []const u8, kind: u16) !usize {
        var at = try extensionsStart(hello);
        while (at + 4 <= hello.len) {
            if (std.mem.readInt(u16, hello[at..][0..2], .big) == kind) return at;
            at += 4 + std.mem.readInt(u16, hello[at + 2 ..][0..2], .big);
        }
        return error.ExtensionNotFound;
    }
};

fn injectCrypto(s: *Server, scid: []const u8, pn: u32, offset: u64, data: []const u8) !void {
    var frames: std.ArrayList(u8) = .empty;
    defer frames.deinit(a);
    try support.appendCrypto(&frames, offset, data);
    try s.injectInitial(5000, .{ .scid = scid, .pn = pn, .frames = frames.items });
}

test "a ClientHello with a post-quantum key share arrives in any order" {
    try support.skipUnsupported();
    const id = try support.Identity.create();
    defer id.deinit();
    var hello = try LargeHello.create();
    defer hello.bytes.deinit(a);
    var s: Server = undefined;
    try s.start(.{ .alpn = &.{}, .enable_retry = false, .inline_server_cert_der = id.cert, .inline_server_priv_p256 = id.key });
    defer s.stop();
    const data = hello.bytes.items;
    try testing.expect(data.len > 1400);
    const chunk = 500;
    const chunks = std.math.divCeil(usize, data.len, chunk) catch unreachable;
    for (0..chunks) |i| {
        const at = (chunks - 1 - i) * chunk;
        try injectCrypto(&s, hello.scid.bytes[0..hello.scid.len], @intCast(i), at, data[at..@min(at + chunk, data.len)]);
        try s.expectConnections(1);
    }
    const c = try s.connection();
    try testing.expectEqual(data.len, c.crypto_rx_off_initial);
    try testing.expect(c.hs_tx_keys != null);
}

test "Initial CRYPTO data ends at a limit" {
    const limit = 16 * 1024;
    var s: Server = undefined;
    try s.start(.{ .alpn = &.{}, .enable_retry = false });
    defer s.stop();
    const chunk: [1024]u8 = @splat(0);
    // Everything but the first byte.
    var pn: u32 = 0;
    while (pn < limit / chunk.len) : (pn += 1) {
        const skip: usize = if (pn == 0) 1 else 0;
        try injectCrypto(&s, &.{9}, pn, pn * chunk.len + skip, chunk[skip..]);
    }
    const c = try s.connection();
    try testing.expectEqual(@as(usize, limit - 1), c.crypto_buffer_initial.bytes);
    // One byte more: the packet is dropped, and not acknowledged.
    for ([_]u64{ limit, limit - chunk.len + 1, std.math.maxInt(u62) - chunk.len }) |offset| {
        try injectCrypto(&s, &.{9}, pn, offset, &chunk);
        try testing.expectEqual(@as(usize, limit - 1), c.crypto_buffer_initial.bytes);
        try testing.expectEqual(@as(u64, pn - 1), c.pn_initial.max);
        try testing.expect(!c.closed);
    }
}

test "accepted connections are handed out in the order of their arrival" {
    var s: Server = undefined;
    try s.start(.{ .alpn = &.{}, .enable_retry = false });
    defer s.stop();
    const count = 6;
    for (0..count) |i| try s.injectInitial(@intCast(5000 + i), .{});
    var expected: [count]*Connection = undefined;
    @memcpy(&expected, s.ep.accepted.items);
    for (expected, 0..) |c, i| try testing.expect(SockAddr.eq(&c.peer, &SockAddr.ipv4(127, 0, 0, 1, @intCast(5000 + i))));
    // One goes away while it waits.
    const io = std.Io.Threaded.global_single_threaded.io();
    s.ep.mu.lockUncancelable(io);
    support.api.destroy(&s.ep, expected[1]);
    s.ep.mu.unlock(io);
    try testing.expectEqual(expected[0], s.ep.popAccepted().?);
    try testing.expectEqual(expected[2], s.ep.waitForAccepted(0).?);
    for (expected[3..]) |c| try testing.expectEqual(c, s.ep.popAccepted().?);
    try testing.expectEqual(@as(?*Connection, null), s.ep.popAccepted());
}

test "a packet that does not authenticate leaves no connection ID for the ClientHello behind it" {
    try support.skipUnsupported();
    const id = try support.Identity.create();
    defer id.deinit();
    const anchors = [_][]const u8{id.ca};
    for (accept_modes) |defer_accept| {
        errdefer std.debug.print("deferred accept {}\n", .{defer_accept});
        var pair = support.Pair{
            .server_cfg = .{
                .alpn = &support.alpn,
                .inline_server_cert_der = id.cert,
                .inline_server_priv_p256 = id.key,
                .exempt_localhost = false,
                .enable_retry = false,
                .defer_accept_until_stream = defer_accept,
            },
            .client_cfg = .{ .alpn = &support.alpn, .inline_ca_chain_der = &anchors },
        };
        try pair.start();
        defer pair.stop();
        // The client's address and destination connection ID, another source
        // connection ID. The ClientHello waits in the server's socket.
        const c = pair.conn;
        const bytes = try (Initial{
            .dcid = c.peer_initial_dcid.bytes[0..c.peer_initial_dcid.len],
            .scid = &.{ 6, 6, 6, 6, 6, 6, 6, 6 },
        }).datagram();
        defer a.free(bytes);
        bytes[bytes.len - 1] ^= 1;
        pair.server.testInject(SockAddr.ipv4(127, 0, 0, 1, support.api.getPort(&pair.client)), bytes);
        try testing.expectEqual(@as(usize, 0), pair.server.conns.count());
        try testing.expectEqual(@as(usize, 0), pair.server.accepted.items.len);

        try completeHandshake(&pair);
        var it = pair.server.conns.valueIterator();
        const s = it.next().?.*;
        try testing.expectEqual(@as(usize, 1), try countConnections(&pair.server));
        try testing.expectEqualSlices(u8, c.our_scid.bytes[0..c.our_scid.len], s.peer_initial_scid.bytes[0..s.peer_initial_scid.len]);
    }
}

test "a Retry token is valid only for its port and connection ID" {
    var s: Server = undefined;
    try s.start(.{ .alpn = &.{}, .enable_retry = true });
    defer s.stop();
    try s.injectInitial(5000, .{});
    const retry = try s.takeRetry();
    defer a.free(retry.bytes);
    const other_id = [_]u8{ 7, 7, 7, 7, 7, 7, 7, 7 };

    // The client accepts no second Retry, so the answer elsewhere is a close.
    try s.injectInitial(5001, .{ .dcid = retry.scid, .token = retry.token });
    try s.expectInvalidToken(retry.scid);
    try s.injectInitial(5000, .{ .dcid = &other_id, .token = retry.token });
    try s.expectInvalidToken(&other_id);
    try s.expectConnections(0);

    // The client may send several packets with it, also in one datagram.
    try s.injectInitial(5000, .{ .dcid = retry.scid, .token = retry.token, .pn = 1 });
    try s.expectConnections(1);
    var datagram: std.ArrayList(u8) = .empty;
    defer datagram.deinit(a);
    for (2..4) |pn| try (Initial{ .dcid = retry.scid, .token = retry.token, .pn = @intCast(pn), .size = 600 }).append(&datagram);
    s.inject(5000, datagram.items);
    try s.expectConnections(1);
    try testing.expectEqual(@as(u64, 3), (try s.connection()).pn_initial.max);

    // No second connection with another ID.
    s.ep.captureClear();
    try s.injectInitial(5000, .{ .dcid = &other_id, .token = retry.token });
    try s.expectInvalidToken(&other_id);
    try s.expectConnections(1);
}

test "a Retry token does not validate the address for another connection" {
    var s: Server = undefined;
    // One unvalidated connection is the limit, so the second draws a Retry.
    try s.start(.{ .alpn = &.{}, .enable_retry = false, .max_connections = 2 });
    defer s.stop();
    try s.injectInitial(5000, .{});
    try s.expectConnections(1);
    s.ep.captureClear();
    try s.injectInitial(5000, .{ .dcid = &.{ 7, 7, 7, 7, 7, 7, 7, 7 } });
    const retry = try s.takeRetry();
    defer a.free(retry.bytes);
    try s.injectInitial(5000, .{ .token = retry.token, .pn = 1 });
    const c = try s.connection();
    try testing.expectEqual(@as(u64, 1), c.pn_initial.max);
    try testing.expect(!c.address_validated);
}

/// Memory that a connection holds for CRYPTO data in Initial packets, without
/// what the allocator adds.
fn initialBufferSize(c: *const Connection) usize {
    const b = &c.crypto_buffer_initial;
    return b.bytes + (b.fragments.capacity + b.contiguous.capacity) * @sizeOf(@TypeOf(b.fragments.items[0]));
}

test "Initial CRYPTO data in small or overlapping pieces ends at a limit" {
    const max_fragments = 256;
    const max_bytes = 16 * 1024;
    const Case = struct { len: usize, step: usize, per_packet: usize, fits: usize };
    for ([_]Case{
        // Single bytes with gaps between them.
        .{ .len = 1, .step = 2, .per_packet = 64, .fits = max_fragments },
        // Each piece repeats all but one byte of the one before it.
        .{ .len = 1024, .step = 1, .per_packet = 1, .fits = max_bytes / 1024 },
    }) |case| {
        errdefer std.debug.print("pieces of {d}\n", .{case.len});
        var s: Server = undefined;
        try s.start(.{ .alpn = &.{}, .enable_retry = false });
        defer s.stop();
        const data: [1024]u8 = @splat(0);
        const packets = case.fits / case.per_packet;
        for (0..packets + 2) |pn| {
            var frames: std.ArrayList(u8) = .empty;
            defer frames.deinit(a);
            for (0..case.per_packet) |i| {
                try support.appendCrypto(&frames, 1 + (pn * case.per_packet + i) * case.step, data[0..case.len]);
            }
            try s.injectInitial(5000, .{ .pn = @intCast(pn), .frames = frames.items });
        }
        const c = try s.connection();
        try testing.expectEqual(case.fits, c.crypto_buffer_initial.count);
        // The packets beyond the limit are not acknowledged.
        try testing.expectEqual(@as(u64, packets - 1), c.pn_initial.max);
        try testing.expect(initialBufferSize(c) <= 36 * 1024);
        try testing.expect(!c.closed);
    }
}

test "a ClientHello in many small pieces stays far below the limit" {
    try support.skipUnsupported();
    const id = try support.Identity.create();
    defer id.deinit();
    var hello = try LargeHello.create();
    defer hello.bytes.deinit(a);
    var s: Server = undefined;
    try s.start(.{ .alpn = &.{}, .enable_retry = false, .inline_server_cert_der = id.cert, .inline_server_priv_p256 = id.key });
    defer s.stop();
    const data = hello.bytes.items;
    const piece = 40;
    const pieces = std.math.divCeil(usize, data.len, piece) catch unreachable;
    const datagrams = 4;
    var most: usize = 0;
    // The last datagram has the start, and each has every fourth piece.
    for (0..datagrams) |d| {
        var frames: std.ArrayList(u8) = .empty;
        defer frames.deinit(a);
        var i = pieces;
        while (i > 0) {
            i -= 1;
            if (i % datagrams != datagrams - 1 - d) continue;
            try support.appendCrypto(&frames, i * piece, data[i * piece .. @min((i + 1) * piece, data.len)]);
        }
        try s.injectInitial(5000, .{ .scid = hello.scid.bytes[0..hello.scid.len], .pn = @intCast(d), .frames = frames.items });
        most = @max(most, (try s.connection()).crypto_buffer_initial.count);
    }
    const c = try s.connection();
    try testing.expectEqual(data.len, c.crypto_rx_off_initial);
    try testing.expect(c.hs_tx_keys != null);
    try testing.expect(most > 20 and most < 256 / 4);
}

/// Do a Retry from `port` and answer it. Returns how many connections that adds.
fn answerRetry(s: *Server, port: u16) !usize {
    const before = try countConnections(&s.ep);
    try s.injectInitial(port, .{});
    const retry = try s.takeRetry();
    defer a.free(retry.bytes);
    try s.injectInitial(port, .{ .dcid = retry.scid, .token = retry.token, .pn = 1 });
    s.ep.captureClear();
    return try countConnections(&s.ep) - before;
}

test "max_connections counts open connections, with or without Retry" {
    for ([_]bool{ false, true }) |enable_retry| for (accept_modes) |defer_accept| {
        errdefer std.debug.print("Retry {}, deferred accept {}\n", .{ enable_retry, defer_accept });
        var s: Server = undefined;
        const max_connections = 8;
        try s.start(.{ .alpn = &.{}, .enable_retry = enable_retry, .defer_accept_until_stream = defer_accept, .max_connections = max_connections });
        defer s.stop();
        const unvalidated: usize = if (enable_retry) 0 else max_connections / 2;
        for (0..unvalidated) |i| try s.injectInitial(@intCast(5000 + i), .{});
        s.ep.captureClear();
        for (unvalidated..max_connections) |i| try testing.expectEqual(@as(usize, 1), try answerRetry(&s, @intCast(5000 + i)));
        try testing.expectEqual(@as(usize, 0), try answerRetry(&s, 6000));

        // A closed connection leaves its place at once, and only once.
        // One with a validated address, so that new clients still get a Retry.
        var it = s.ep.conns.valueIterator();
        const c = while (it.next()) |c| {
            if (c.*.address_validated) break c.*;
        } else return error.NoConnection;
        c.markClosed();
        c.markClosed();
        try testing.expectEqual(@as(usize, 1), try answerRetry(&s, 6001));
        try testing.expectEqual(@as(usize, 0), try answerRetry(&s, 6002));
        const io = std.Io.Threaded.global_single_threaded.io();
        s.ep.mu.lockUncancelable(io);
        support.api.destroy(&s.ep, c);
        s.ep.mu.unlock(io);
        try testing.expectEqual(@as(usize, 0), try answerRetry(&s, 6003));
    };
}

test "a Retry token for an IPv6 address is not valid for an IPv4 address" {
    var s: Server = undefined;
    try s.start(.{ .alpn = &.{}, .enable_retry = true });
    defer s.stop();
    // Address, port and connection ID have 26 bytes: 16, 2 and 8, or 4, 2 and
    // 20. The IPv4 client has the same bytes at the same places.
    const ip = [_]u8{ 127, 0, 0, 1, 0x13, 0x88 } ++ [_]u8{0x33} ** 10;
    const port = [2]u8{ 0x14, 0x51 };
    var v6: SockAddr = .{};
    v6.storage = std.mem.zeroes(@TypeOf(v6.storage));
    const sin6: *std.posix.sockaddr.in6 = @ptrCast(&v6.storage);
    sin6.* = .{ .port = @bitCast(port), .flowinfo = 0, .addr = ip, .scope_id = 0 };
    v6.len = @sizeOf(std.posix.sockaddr.in6);

    const first = try (Initial{}).datagram();
    defer a.free(first);
    s.ep.testInject(v6, first);
    const retry = try s.takeRetry();
    defer a.free(retry.bytes);
    const dcid = ip[6..].* ++ port ++ retry.scid[0..8].*;
    try s.injectInitial(0x1388, .{ .dcid = &dcid, .token = retry.token });
    try s.expectConnections(0);
    const answer = try (Initial{ .dcid = retry.scid, .token = retry.token }).datagram();
    defer a.free(answer);
    s.ep.testInject(v6, answer);
    try s.expectConnections(1);
}

test "a PATH_RESPONSE gives the place of an unvalidated connection back" {
    var s: Server = undefined;
    try s.start(.{ .alpn = &.{}, .enable_retry = false });
    defer s.stop();
    try s.injectInitial(5000, .{});
    try testing.expectEqual(@as(u32, 1), s.ep.unvalidated_count.load(.acquire));
    const c = try s.connection();
    c.sendPathChallenge();
    // Only the data of a challenge that was sent is an answer.
    try testing.expect(!c.onPathResponse(@splat(0)));
    try testing.expectEqual(@as(u32, 1), s.ep.unvalidated_count.load(.acquire));
    try testing.expect(c.onPathResponse(c.path_challenge_data));
    try testing.expect(c.address_validated);
    try testing.expectEqual(@as(u32, 0), s.ep.unvalidated_count.load(.acquire));
}

test "client connections of an endpoint do not count for max_connections" {
    const config: support.cfg.QuicConfig = .{ .alpn = &support.alpn };
    var sink = try Endpoint.init(a, "127.0.0.1:0", &config);
    defer sink.deinit();
    var s: Server = undefined;
    try s.start(.{ .alpn = &.{}, .enable_retry = false, .max_connections = 1 });
    defer s.stop();
    var buf: [32]u8 = undefined;
    const addr = try std.fmt.bufPrint(&buf, "127.0.0.1:{d}", .{support.api.getPort(&sink)});
    _ = try support.api.connect(&s.ep, addr, support.server_name);
    try testing.expectEqual(@as(u32, 0), s.ep.open_count.load(.acquire));
    const before = try countConnections(&s.ep);
    try s.injectInitial(5000, .{});
    try testing.expectEqual(before + 1, try countConnections(&s.ep));
}

/// Long header packets for no connection, `per_packet` bytes each.
const Stray = struct {
    first_byte: u8,
    per_packet: usize,
    dcid: []const u8 = &.{},
    /// Follows the packets, in the same datagram.
    tail: []const u8 = &.{},

    /// Fill `size` bytes. The last packet takes what remains.
    fn fill(self: Stray, out: *std.ArrayList(u8), size: usize) !void {
        const initial = self.first_byte & 0x30 == 0;
        while (out.items.len < size) {
            const left = size - out.items.len;
            const end = out.items.len + if (left < 2 * self.per_packet) left else self.per_packet;
            try out.appendSlice(a, &.{ self.first_byte, 0, 0, 0, 1, @intCast(self.dcid.len) });
            try out.appendSlice(a, self.dcid);
            try out.append(a, 0); // no source connection ID
            if (initial) try out.append(a, 0); // no token
            const rest = end - out.items.len - 2;
            try out.appendSlice(a, &.{ 0x40 | @as(u8, @intCast(rest >> 8)), @truncate(rest) });
            try out.appendNTimes(a, 0x55, rest);
        }
        try out.appendSlice(a, self.tail);
    }
};

/// Hands one batch of copies of `datagram` to an endpoint's poll, and counts
/// how often poll asks for datagrams.
const OneBatch = struct {
    const Transport = @FieldType(Endpoint, "transport");
    const Slots = @typeInfo(@typeInfo(@typeInfo(@FieldType(Transport, "recvBatchFn")).optional.child).pointer.child).@"fn".params[1].type.?;

    var datagram: []const u8 = &.{};
    var calls: std.atomic.Value(u32) = .init(0);

    fn recv(_: *anyopaque, slots: Slots) anyerror!usize {
        if (calls.fetchAdd(1, .acq_rel) > 0) return 0;
        for (slots) |*slot| {
            @memcpy(slot.buf[0..datagram.len], datagram);
            slot.n = datagram.len;
            slot.peer = SockAddr.ipv4(127, 0, 0, 1, 5000);
            slot.ecn = null;
        }
        return slots.len;
    }
};

const Receiver = struct {
    ep: *Endpoint,
    bytes: []const u8,
    /// Take the datagram from the transport, as a poll worker does.
    polled: bool,
    done: std.atomic.Value(bool) = .init(false),

    fn run(self: *Receiver) void {
        if (self.polled) {
            _ = self.ep.pollWithStats(0) catch |err| std.debug.print("poll: {s}\n", .{@errorName(err)});
        } else self.ep.testInject(SockAddr.ipv4(127, 0, 0, 1, 5000), self.bytes);
        self.done.store(true, .release);
    }

    fn finished(self: *const Receiver) bool {
        return if (self.polled) OneBatch.calls.load(.acquire) > 1 else self.done.load(.acquire);
    }
};

test "a server drops long header packets for no connection before it takes the endpoint lock" {
    const io = std.Io.Threaded.global_single_threaded.io();
    const initial = 0xc0;
    const handshake = 0xe0;
    const retry = 0xf0;
    // The rest of the datagram is dropped too.
    const short_header = [_]u8{0x40} ++ [_]u8{0x55} ** 40;
    for ([_]Stray{
        .{ .first_byte = initial, .per_packet = 10 },
        .{ .first_byte = initial, .per_packet = min_datagram },
        .{ .first_byte = initial, .per_packet = 10, .tail = &short_header },
        .{ .first_byte = handshake, .per_packet = 9 },
        .{ .first_byte = handshake, .per_packet = min_datagram },
        .{ .first_byte = retry, .per_packet = min_datagram },
    }) |case| for ([_]bool{ false, true }) |polled| {
        errdefer std.debug.print("{any}, polled {}\n", .{ case, polled });
        var s: Server = undefined;
        try s.start(.{ .alpn = &.{}, .enable_retry = false });
        defer s.stop();
        // One of them has the address that the packets come from.
        for (0..8) |i| try s.injectInitial(@intCast(5000 + i), .{});
        try s.expectConnections(8);
        s.ep.captureClear();

        var datagram: std.ArrayList(u8) = .empty;
        defer datagram.deinit(a);
        try case.fill(&datagram, min_datagram);
        OneBatch.datagram = datagram.items;
        OneBatch.calls.store(0, .release);
        s.ep.transport.recvBatchFn = OneBatch.recv;
        var receiver: Receiver = .{ .ep = &s.ep, .bytes = datagram.items, .polled = polled };
        {
            // Whoever wants to look at the connection table has to wait.
            s.ep.mu.lockUncancelable(io);
            const thread = std.Thread.spawn(.{}, Receiver.run, .{&receiver}) catch |err| {
                s.ep.mu.unlock(io);
                return err;
            };
            defer thread.join();
            defer s.ep.mu.unlock(io);
            while (!receiver.finished() and s.ep.mu.state.load(.acquire) != .contended) {
                try std.Io.sleep(io, .fromMilliseconds(1), .awake);
            }
            try testing.expect(receiver.finished());
        }
        try s.expectConnections(8);
        try testing.expectEqual(@as(usize, 0), s.ep.captureLen());
    };
}

fn discard(_: *anyopaque, _: SockAddr, data: []const u8) anyerror!usize {
    return data.len;
}

test "a client whose own connection ID is empty completes the handshake" {
    try support.skipUnsupported();
    const id = try support.Identity.create();
    defer id.deinit();
    const anchors = [_][]const u8{id.ca};
    var pair = support.Pair{
        // The Retry makes the client build its ClientHello again.
        .server_cfg = .{ .alpn = &support.alpn, .inline_server_cert_der = id.cert, .inline_server_priv_p256 = id.key, .enable_retry = true },
        .client_cfg = .{ .alpn = &support.alpn, .inline_ca_chain_der = &anchors },
    };
    pair.server = try Endpoint.init(a, "127.0.0.1:0", &pair.server_cfg);
    defer pair.server.deinit();
    pair.client = try Endpoint.init(a, "127.0.0.1:0", &pair.client_cfg);
    defer pair.client.deinit();
    const send = pair.client.transport.sendFn;
    pair.client.transport.sendFn = discard;
    var buf: [32]u8 = undefined;
    pair.conn = try support.api.connect(&pair.client, try std.fmt.bufPrint(&buf, "127.0.0.1:{d}", .{support.api.getPort(&pair.server)}), support.server_name);
    pair.client.transport.sendFn = send;

    // connect always chooses 8 bytes. Nothing has reached the server yet.
    const c = pair.conn;
    a.free(c.local_transport_params_raw.?);
    c.local_transport_params_raw = null;
    try @import("quic_endpoint").testing_hooks.replaceInitialCid(&pair.client, c, "");
    pair.client.forceExpireAllTimers();

    try completeHandshake(&pair);
    try testing.expect(c.retry_received);
    try testing.expectEqual(@as(u8, 0), pair.accepted.?.peer_initial_scid.len);
}

test "closed connections that the application still holds draw no Retry on new clients" {
    const hooks = @import("quic_endpoint").testing_hooks;
    // One poll frees 64 closed connections. With twice as many, the
    // application can still take some from the accept queue after the close.
    const limit = 128;
    for ([_]bool{ false, true }) |closed_first| {
        errdefer std.debug.print("closed before accept {}\n", .{closed_first});
        var s: Server = undefined;
        try s.start(.{ .alpn = &.{}, .enable_retry = false, .max_connections = 2 * limit });
        defer s.stop();
        for (0..limit) |i| try s.injectInitial(@intCast(5000 + i), .{});
        try s.expectConnections(limit);

        const past_deadline = (support.nowMs() + 31_000) * std.time.ns_per_ms;
        var held: usize = 0;
        if (closed_first) {
            hooks.sweepConnections(&s.ep, past_deadline);
            _ = try s.ep.pollWithStats(0);
        }
        while (s.ep.popAccepted()) |c| : (held += 1) try testing.expectEqual(closed_first, c.closed);
        if (!closed_first) {
            hooks.sweepConnections(&s.ep, past_deadline);
            _ = try s.ep.pollWithStats(0);
        }
        try testing.expect(held > 0);
        try testing.expectEqual(held, s.ep.retired.items.len);
        try s.expectConnections(0);
        try testing.expectEqual(@as(u32, 0), s.ep.unvalidated_count.load(.acquire));

        s.ep.captureClear();
        try s.injectInitial(6000, .{});
        try s.expectConnections(1);
    }
}

/// A Retry packet for the connection ID `dcid` that nobody asked for.
fn injectRetry(ep: *Endpoint, peer: SockAddr, dcid: []const u8) !void {
    const retry = try packet.encodeRetry(a, packet.QUIC_V1, dcid, &(.{0x52} ** 8), &(.{0x53} ** 8), "token");
    defer a.free(retry);
    ep.testInject(peer, retry);
}

test "an endpoint with a server certificate follows a Retry for a connection that it opened" {
    try support.skipUnsupported();
    const id = try support.Identity.create();
    defer id.deinit();
    const anchors = [_][]const u8{id.ca};
    // Both have a certificate. `client` accepts connections and opens one.
    var pair = support.Pair{
        .server_cfg = .{ .alpn = &support.alpn, .inline_server_cert_der = id.cert, .inline_server_priv_p256 = id.key, .enable_retry = true },
        .client_cfg = .{ .alpn = &support.alpn, .inline_server_cert_der = id.cert, .inline_server_priv_p256 = id.key, .inline_ca_chain_der = &anchors, .enable_retry = false },
    };
    try pair.start();
    defer pair.stop();
    const both = &pair.client;
    try testing.expectEqual(.Server, both.role);

    // Nothing goes to the ports that stand for its clients.
    both.test_capture_enabled = true;
    for (0..8) |i| {
        const bytes = try (Initial{}).datagram();
        defer a.free(bytes);
        both.testInject(SockAddr.ipv4(127, 0, 0, 1, @intCast(5000 + i)), bytes);
    }
    const accepted = both.popAccepted() orelse return error.NotAccepted;
    try testing.expectEqual(.Server, accepted.role);
    try testing.expectEqual(@as(usize, 9), try countConnections(both));

    // Of nobody, from the address of either connection, and of the accepted
    // one, which has to ignore it.
    for ([_]*Connection{ accepted, pair.conn }) |c| try injectRetry(both, c.peer, &(.{0x77} ** 8));
    try injectRetry(both, accepted.peer, accepted.our_scid.bytes[0..accepted.our_scid.len]);
    for ([_]*Connection{ accepted, pair.conn }) |c| {
        try testing.expectEqual(@as(u32, 0), c.retry_packets_observed);
        try testing.expect(!c.retry_received);
    }

    // The genuine one.
    both.captureClear();
    both.test_capture_enabled = false;
    try completeHandshake(&pair);
    try testing.expect(pair.conn.retry_received);
    try testing.expect(!accepted.retry_received);
}

test "a Retry for a connection ID that is not in the table reaches no connection" {
    try support.skipUnsupported();
    const cfg = support.cfg.QuicConfig{ .alpn = &support.alpn };
    var ep = try Endpoint.init(a, "127.0.0.1:0", &cfg);
    defer ep.deinit();
    ep.test_capture_enabled = true;
    defer ep.captureClear();
    const c = try ep.connectClient("127.0.0.1:9");
    const id = c.our_scid.bytes[0..c.our_scid.len];
    try injectRetry(&ep, c.peer, &(.{0x77} ** 8));
    try testing.expectEqual(@as(u32, 0), c.retry_packets_observed);
    try injectRetry(&ep, c.peer, id);
    try testing.expectEqual(@as(u32, 1), c.retry_packets_observed);

    // Only a search through the table could find the connection now, by the
    // entry for the server's connection ID.
    var entries = ep.conns.iterator();
    const key = while (entries.next()) |entry| {
        if (entry.key_ptr.dcid_hash == std.hash.Wyhash.hash(0, id)) break entry.key_ptr.*;
    } else return error.NoEntry;
    try testing.expect(ep.conns.remove(key));
    try injectRetry(&ep, c.peer, id);
    try testing.expectEqual(@as(u32, 1), c.retry_packets_observed);
}

test "a Handshake packet without a connection ID reaches only a connection that chose none" {
    try support.skipUnsupported();
    const cfg = support.cfg.QuicConfig{ .alpn = &support.alpn };
    var ep = try Endpoint.init(a, "127.0.0.1:0", &cfg);
    defer ep.deinit();
    ep.test_capture_enabled = true;
    defer ep.captureClear();
    const c = try ep.connectClient("127.0.0.1:9");
    c.hs_rx_keys = .{ .key = .{1} ** 16, .iv = .{2} ** 12, .hp = .{3} ** 16 };
    // Version 1, both connection IDs empty, 40 bytes that do not authenticate.
    const bytes = [_]u8{ 0xe0, 0, 0, 0, 1, 0, 0, 40 } ++ [_]u8{0x5a} ** 40;
    ep.testInject(c.peer, &bytes);
    try testing.expectEqual(@as(u64, 0), c.aead_rx_invalid_count);

    try @import("quic_endpoint").testing_hooks.replaceInitialCid(&ep, c, "");
    ep.testInject(c.peer, &bytes);
    try testing.expectEqual(@as(u64, 1), c.aead_rx_invalid_count);
}

test "a first packet with a frame that is not allowed creates no connection" {
    const pad = [_]u8{0} ** 8;
    const bad = [_][]const u8{
        &([_]u8{0x01} ++ pad ++ .{0x08}), // STREAM without its fields
        &([_]u8{0x01} ++ pad ++ .{ 0x10, 0x01 }), // MAX_DATA
        &([_]u8{0x01} ++ pad ++ .{0x1e}), // HANDSHAKE_DONE
        &([_]u8{0x01} ++ pad ++ .{ 0x1d, 0x00, 0x00 }), // the application's CONNECTION_CLOSE
        &([_]u8{0x01} ++ pad ++ .{ 0x40, 0x7f }), // unknown type
        // An ACK: the server has sent nothing yet.
        &([_]u8{0x01} ++ pad ++ .{ 0x02, 0x00, 0x00, 0x00, 0x00 }),
    };
    for (accept_modes) |defer_accept| {
        var s: Server = undefined;
        try s.start(.{ .alpn = &.{}, .enable_retry = false, .defer_accept_until_stream = defer_accept });
        defer s.stop();
        for (bad, 0..) |frames, i| {
            errdefer std.debug.print("case {d}, deferred accept {}\n", .{ i, defer_accept });
            try s.injectInitial(@intCast(5000 + i), .{ .frames = frames });
            try s.expectConnections(0);
            try testing.expectEqual(@as(u32, 0), s.ep.unvalidated_count.load(.acquire));
            try testing.expectEqual(@as(u32, 0), s.ep.open_count.load(.acquire));
            try testing.expectEqual(@as(usize, 0), s.ep.captureLen());
        }
        // The address and connection ID are not spoilt for a good packet.
        try s.injectInitial(5000, .{});
        try s.expectConnections(1);
    }
}

test "clients that vanish leave room for a new client without Retry" {
    const flood = 512; // max_unvalidated_connections
    const hooks = @import("quic_endpoint").testing_hooks;
    for (accept_modes) |defer_accept| {
        errdefer std.debug.print("deferred accept {}\n", .{defer_accept});
        var s: Server = undefined;
        try s.start(.{ .alpn = &.{}, .enable_retry = false, .defer_accept_until_stream = defer_accept });
        defer s.stop();
        for (0..flood) |i| {
            var dcid: [8]u8 = undefined;
            std.mem.writeInt(u64, &dcid, i, .big);
            try s.injectInitial(@intCast(5000 + i), .{ .dcid = &dcid });
        }
        try s.expectConnections(flood);
        try testing.expectEqual(@as(u32, flood), s.ep.unvalidated_count.load(.acquire));
        s.ep.captureClear();
        try s.injectInitial(6000, .{});
        a.free((try s.takeRetry()).bytes);
        try s.expectConnections(flood);

        // Past the handshake limit. One poll frees 64 at most.
        hooks.sweepConnections(&s.ep, (support.nowMs() + 31_000) * std.time.ns_per_ms);
        for (0..2 * flood / 64) |_| _ = try s.ep.pollWithStats(0);
        try s.expectConnections(0);
        try testing.expectEqual(@as(usize, 0), s.ep.retired.items.len);
        try testing.expectEqual(@as(usize, 0), s.ep.unowned_retired);
        for ([_]*std.atomic.Value(u32){ &s.ep.unvalidated_count, &s.ep.open_count, &s.ep.half_open_count }) |count| {
            try testing.expectEqual(@as(u32, 0), count.load(.acquire));
        }

        s.ep.captureClear();
        try s.injectInitial(6001, .{});
        try s.expectConnections(1);
        try testing.expect(!(try s.connection()).address_validated);
    }
}

/// Sends Initial packets from ever new addresses, like a poll worker that
/// takes them from the socket, until `stop` is set.
const Flood = struct {
    ep: *Endpoint,
    /// Distinguishes the connection IDs and addresses of the senders.
    number: u8,
    stop: *const std.atomic.Value(bool),
    failure: ?anyerror = null,

    fn run(self: *Flood) void {
        self.send() catch |err| {
            self.failure = err;
        };
    }

    fn send(self: *Flood) !void {
        const io = std.Io.Threaded.global_single_threaded.io();
        var n: u32 = 0;
        while (!self.stop.load(.acquire)) : (n += 1) {
            var dcid: [8]u8 = @splat(self.number);
            std.mem.writeInt(u32, dcid[4..], n, .big);
            const bytes = try (Initial{ .dcid = &dcid }).datagram();
            defer a.free(bytes);
            self.ep.testInject(SockAddr.ipv4(127, 0, 1, self.number, @intCast(5000 + n % 50_000)), bytes);
            try std.Io.sleep(io, .fromMilliseconds(1), .awake);
        }
    }
};

const Worker = struct {
    ep: *Endpoint,
    stop: *const std.atomic.Value(bool),
    failure: ?anyerror = null,

    fn run(self: *Worker) void {
        while (!self.stop.load(.acquire)) {
            _ = self.ep.pollWithStats(1) catch |err| {
                self.failure = err;
                return;
            };
        }
    }
};

test "clients connect while others flood several workers" {
    try support.skipUnsupported();
    const id = try support.Identity.create();
    defer id.deinit();
    const anchors = [_][]const u8{id.ca};
    const io = std.Io.Threaded.global_single_threaded.io();
    const max_connections = 32;
    const handshake_ms = 5000;
    // Until connections expire and one sweep per second has freed them.
    const patience_ms = 10 * handshake_ms;
    for (accept_modes) |defer_accept| {
        errdefer std.debug.print("deferred accept {}\n", .{defer_accept});
        const server_cfg: support.cfg.QuicConfig = .{
            .alpn = &support.alpn,
            .inline_server_cert_der = id.cert,
            .inline_server_priv_p256 = id.key,
            .exempt_localhost = false,
            .enable_retry = false,
            .defer_accept_until_stream = defer_accept,
            .max_connections = max_connections,
            .handshake_timeout_ms = handshake_ms,
        };
        var server = try Endpoint.init(a, "127.0.0.1:0", &server_cfg);
        defer server.deinit();
        const client_cfg: support.cfg.QuicConfig = .{ .alpn = &support.alpn, .inline_ca_chain_der = &anchors };
        var client = try Endpoint.init(a, "127.0.0.1:0", &client_cfg);
        defer client.deinit();
        var addr_buf: [32]u8 = undefined;
        const server_addr = try std.fmt.bufPrint(&addr_buf, "127.0.0.1:{d}", .{support.api.getPort(&server)});

        var stop_workers: std.atomic.Value(bool) = .init(false);
        var stop_flood: std.atomic.Value(bool) = .init(false);
        var workers: [4]Worker = @splat(.{ .ep = &server, .stop = &stop_workers });
        var floods: [2]Flood = undefined;
        for (&floods, 1..) |*flood, n| flood.* = .{ .ep = &server, .number = @intCast(n), .stop = &stop_flood };
        var threads: [workers.len + floods.len]std.Thread = undefined;
        var started: usize = 0;
        {
            defer {
                stop_flood.store(true, .release);
                stop_workers.store(true, .release);
                for (threads[0..started]) |thread| thread.join();
            }
            for (&workers) |*worker| {
                threads[started] = try std.Thread.spawn(.{}, Worker.run, .{worker});
                started += 1;
            }
            for (&floods) |*flood| {
                threads[started] = try std.Thread.spawn(.{}, Flood.run, .{flood});
                started += 1;
            }

            const deadline = support.nowMs() + patience_ms;
            while (server.unvalidated_count.load(.acquire) < max_connections / 2) {
                if (support.nowMs() > deadline) return error.FloodStalled;
                try std.Io.sleep(io, .fromMilliseconds(1), .awake);
            }
            var first: std.ArrayList(@FieldType(@FieldType(Endpoint, "conns").KV, "key")) = .empty;
            defer first.deinit(a);
            {
                server.mu.lockUncancelable(io);
                defer server.mu.unlock(io);
                var keys = server.conns.keyIterator();
                while (keys.next()) |key| try first.append(a, key.*);
            }
            // One client meets the first of the flood, the other what took
            // their places.
            for (0..2) |round| {
                errdefer std.debug.print("client {d}\n", .{round});
                const conn = try support.api.connect(&client, server_addr, support.server_name);
                while (!conn.handshake_done_seen) {
                    if (support.nowMs() > deadline) return error.HandshakeStalled;
                    _ = try client.pollWithStats(1);
                    try expectBounded(&server, max_connections);
                }
                // Later a sweep may free places before the client's first packet.
                if (round == 0) try testing.expect(conn.retry_received);
                while (round == 0) {
                    if (support.nowMs() > deadline) return error.FloodNotFreed;
                    server.mu.lockUncancelable(io);
                    const left = for (first.items) |key| {
                        if (server.conns.get(key)) |c| if (!c.address_validated) break true;
                    } else false;
                    server.mu.unlock(io);
                    if (!left and server.unvalidated_count.load(.acquire) == max_connections / 2) break;
                    try expectBounded(&server, max_connections);
                    _ = try client.pollWithStats(1);
                }
            }

            stop_flood.store(true, .release);
            while (server.unvalidated_count.load(.acquire) > 0 or server.half_open_count.load(.acquire) > 0) {
                if (support.nowMs() > deadline) return error.FloodNotFreed;
                _ = try client.pollWithStats(1);
            }
        }
        for (workers) |worker| if (worker.failure) |err| return err;
        for (floods) |flood| if (flood.failure) |err| return err;
        try testing.expectEqual(@as(u32, 2), server.open_count.load(.acquire));
        for (0..4) |_| _ = try server.pollWithStats(0);
        try testing.expectEqual(@as(usize, 0), server.unowned_retired);
        try testing.expectEqual(@as(usize, 2), try countConnections(&server));
    }
}

/// The connections that hold memory: open ones, and those not freed yet.
fn expectBounded(ep: *Endpoint, max_connections: usize) !void {
    const io = std.Io.Threaded.global_single_threaded.io();
    ep.mu.lockUncancelable(io);
    defer ep.mu.unlock(io);
    try testing.expect(try countConnections(ep) <= max_connections);
    try testing.expect(ep.unowned_retired <= max_connections);
    try testing.expect(ep.unvalidated_count.load(.acquire) <= max_connections / 2);
}

/// A thread that waits for a connection to accept.
const Acceptor = struct {
    ep: *Endpoint,
    conn: ?*Connection = null,
    waited_ms: i64 = 0,

    const timeout_ms = 20_000;

    fn run(self: *Acceptor) void {
        const start = support.nowMs();
        self.conn = self.ep.waitForAccepted(timeout_ms);
        self.waited_ms = support.nowMs() - start;
    }
};

test "a new connection wakes a thread that waits for it" {
    for ([_]usize{ 1, 2 }) |count| {
        errdefer std.debug.print("{d} threads\n", .{count});
        var s: Server = undefined;
        try s.start(.{ .alpn = &.{}, .enable_retry = false });
        defer s.stop();
        var acceptors: [2]Acceptor = @splat(.{ .ep = &s.ep });
        var threads: [acceptors.len]std.Thread = undefined;
        var started: usize = 0;
        {
            defer for (threads[0..started]) |thread| thread.join();
            for (acceptors[0..count]) |*acceptor| {
                threads[started] = try std.Thread.spawn(.{}, Acceptor.run, .{acceptor});
                started += 1;
            }
            // Let them fall asleep.
            try std.Io.sleep(std.Io.Threaded.global_single_threaded.io(), .fromMilliseconds(200), .awake);
            for (0..count) |i| try s.injectInitial(@intCast(7000 + i), .{});
        }
        for (acceptors[0..count]) |acceptor| {
            try testing.expect(acceptor.conn != null);
            try testing.expect(acceptor.waited_ms < Acceptor.timeout_ms / 2);
        }
        if (count == 2) try testing.expect(acceptors[0].conn != acceptors[1].conn);
        try testing.expectEqual(@as(usize, 0), s.ep.accepted.items.len);
    }
}
