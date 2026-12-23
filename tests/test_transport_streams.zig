// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 CodePros
//
//! The stream helpers of `transport.zig` over real endpoints on loopback UDP:
//! they move every byte once although data arrives in pieces or flow control
//! blocks, they say how far they got when they give up, and closing a stream
//! or a connection tells the peer.

const std = @import("std");
const testing = std.testing;
const transport = @import("transport");
const support = @import("peer_auth_support.zig");
const frame = @import("quic_frame");
const packet = @import("quic_packet");
const logger = @import("quic_logger");

const api = support.api;
const nowMs = support.nowMs;
const alloc = testing.allocator;

/// Only a hang reaches this: the host may be very busy.
const patience_ms: u32 = 300_000;
/// For the tests in which a helper has to give up.
const short_ms: u32 = 20;
/// Client stream 0, the first one that a test opens.
const small_window: usize = 4096;

fn failAfter(deadline: i64) !void {
    if (nowMs() > deadline) return error.TestTimeout;
}

fn expiry() i64 {
    return nowMs() + patience_ms;
}

/// Content that shows a lost, repeated or moved byte.
fn pattern(comptime len: usize) [len]u8 {
    var out: [len]u8 = undefined;
    for (&out, 0..) |*b, i| b.* = @truncate(i *% 31 +% (i >> 8));
    return out;
}

/// A server and a client whose handshake is confirmed on both sides.
const Net = struct {
    tmp: testing.TmpDir = undefined,
    cert: []u8 = undefined,
    key: []u8 = undefined,
    server: transport.QuicTransport = undefined,
    client: transport.QuicClient = undefined,
    client_open: bool = false,
    conn: *transport.QuicConnection = undefined,

    fn start(self: *Net) !void {
        try support.skipUnsupported();
        self.* = .{};
        self.tmp = testing.tmpDir(.{});
        errdefer self.tmp.cleanup();
        self.cert = try std.fmt.allocPrint(alloc, ".zig-cache/tmp/{s}/cert.pem", .{self.tmp.sub_path});
        errdefer alloc.free(self.cert);
        self.key = try std.fmt.allocPrint(alloc, ".zig-cache/tmp/{s}/key.pem", .{self.tmp.sub_path});
        errdefer alloc.free(self.key);
        // listen() does not release its configuration yet (Q3-04), so only
        // what is allocated after it is checked for leaks.
        self.server = try .init(std.heap.page_allocator, .{
            .address = "127.0.0.1",
            .port = 0,
            .cert_path = self.cert,
            .key_path = self.key,
            .auto_generate_certs = true,
            .allow_insecure = true,
        });
        errdefer self.server.deinit();
        try self.server.listen();
        self.server.allocator = alloc;
        self.client = .init(alloc);
        errdefer self.client.deinit();
        try self.client.connectInsecure("127.0.0.1", api.getPort(self.server.endpoint.?), true);
        self.client_open = true;
        try self.confirm();
    }

    fn confirm(self: *Net) !void {
        const deadline = expiry();
        var accepted: ?*transport.QuicConnection = null;
        while (true) {
            try self.poll();
            if (accepted == null) accepted = self.server.tryAccept();
            const conn = accepted orelse {
                try failAfter(deadline);
                continue;
            };
            if (conn.isHandshakeConfirmed() and self.client.quic_connection.?.handshake_done_seen) {
                self.conn = conn;
                return;
            }
            try failAfter(deadline);
        }
    }

    fn poll(self: *Net) !void {
        try self.server.poll(1);
        if (self.client_open) try self.client.poll(1);
    }

    fn closeClient(self: *Net) void {
        if (self.client_open) self.client.deinit();
        self.client_open = false;
    }

    fn stop(self: *Net) void {
        self.closeClient();
        self.server.deinit();
        alloc.free(self.cert);
        alloc.free(self.key);
        self.tmp.cleanup();
    }

    const Streams = struct { client: *transport.QuicClientStream, server: *transport.QuicStream };

    fn accept(self: *Net, id: u64) !*transport.QuicStream {
        const deadline = expiry();
        while (true) {
            const s = self.conn.acceptStream() catch |err| {
                if (err != error.WouldBlock) return err;
                try self.poll();
                try failAfter(deadline);
                continue;
            };
            try testing.expectEqual(id, s.quic_stream_id.?);
            return s;
        }
    }

    /// Wait until the server has `count` bytes of stream `id`, read or not.
    fn waitArrived(self: *Net, id: u64, count: u64) !void {
        const conn = self.conn.inner;
        const io = std.Io.Threaded.global_single_threaded.io();
        const deadline = expiry();
        while (true) {
            conn.mu.lockUncancelable(io);
            const have = if (conn.streams_rx.getPtr(id)) |rx| rx.recv_off else 0;
            conn.mu.unlock(io);
            if (have >= count) return;
            try self.poll();
            try failAfter(deadline);
        }
    }

    /// Send `parts` on a new client stream, each in a packet of its own.
    fn sendParts(self: *Net, parts: []const []const u8) !*transport.QuicClientStream {
        const c = try self.client.openStream(true);
        c.io_timeout_ms = patience_ms;
        for (parts) |part| try self.sendPart(c, part);
        return c;
    }

    fn sendPart(self: *Net, c: *transport.QuicClientStream, part: []const u8) !void {
        const id = c.quic_stream_id.?;
        const conn = self.client.quic_connection.?;
        const before = if (id == 0) conn.stream_send_off else conn.stream_txs.getPtr(id).?.off;
        try c.writeAll(part);
        try self.waitArrived(id, before + part.len);
    }

    /// A bidirectional stream on which the client has sent `first`.
    fn open(self: *Net, first: []const u8) !Streams {
        const c = try self.client.openStream(true);
        try testing.expectEqual(first.len, try c.write(first));
        const s = try self.accept(c.quic_stream_id.?);
        c.io_timeout_ms = patience_ms;
        s.io_timeout_ms = patience_ms;
        return .{ .client = c, .server = s };
    }
};

/// Let `conn` send at most `limit` bytes on stream `id` until the peer reads
/// and gives more credit.
fn limitStream(conn: *api.Connection, id: u64, limit: u64) void {
    const io = std.Io.Threaded.global_single_threaded.io();
    conn.mu.lockUncancelable(io);
    defer conn.mu.unlock(io);
    if (id == 0) conn.peer_max_stream_data = limit;
    if (conn.stream_txs.getPtr(id)) |tx| tx.peer_max_stream_data = limit;
}

/// The other end of an exchange, on its own thread, which also drives its
/// endpoint. It sends `send`, then reads until `recv` is full, then keeps the
/// endpoint alive until `stop`, so that lost packets are repeated.
fn Remote(comptime Owner: type, comptime Stream: type) type {
    return struct {
        const Self = @This();
        owner: *Owner,
        stream: *Stream,
        send: []const u8 = &.{},
        recv: []u8 = &.{},
        fin: bool = false,
        received: std.atomic.Value(usize) = .init(0),
        stopping: std.atomic.Value(bool) = .init(false),
        result: anyerror!void = {},
        thread: std.Thread = undefined,

        fn start(self: *Self) !void {
            self.thread = try std.Thread.spawn(.{}, main, .{self});
        }

        fn stop(self: *Self) !void {
            self.stopping.store(true, .release);
            self.thread.join();
            return self.result;
        }

        fn main(self: *Self) void {
            self.result = self.exchange();
        }

        fn exchange(self: *Self) anyerror!void {
            const deadline = expiry();
            // Give the helper under test a chance to find nothing first.
            for (0..3) |_| try self.owner.poll(1);
            var sent: usize = 0;
            while (sent < self.send.len) {
                sent += try self.stream.write(self.send[sent..]);
                try self.owner.poll(1);
                try failAfter(deadline);
            }
            if (self.fin) try self.stream.finish();
            var got: usize = 0;
            while (got < self.recv.len) {
                try self.owner.poll(1);
                try failAfter(deadline);
                const n = self.stream.read(self.recv[got..]) catch |err| switch (err) {
                    error.WouldBlock => continue,
                    else => return err,
                };
                if (n == 0) return error.UnexpectedEnd;
                got += n;
                self.received.store(got, .release);
            }
            while (!self.stopping.load(.acquire)) try self.owner.poll(1);
        }

        fn waitReceived(self: *Self, own: anytype, count: usize) !void {
            const deadline = expiry();
            while (self.received.load(.acquire) < count) {
                try own.poll(1);
                try failAfter(deadline);
            }
        }
    };
}
const RemoteClient = Remote(transport.QuicClient, transport.QuicClientStream);
const RemoteServer = Remote(transport.QuicTransport, transport.QuicStream);

test "server readAll and readLine wait for data that arrives in pieces" {
    var net: Net = undefined;
    try net.start();
    defer net.stop();
    const s = try net.open("01234");
    var remote = RemoteClient{ .owner = &net.client, .stream = s.client, .send = "56789first li" };
    try remote.start();
    var buf: [10]u8 = undefined;
    const got = s.server.readAll(&buf);
    try remote.stop();
    try testing.expectEqual(@as(usize, 10), try got);
    try testing.expectEqualStrings("0123456789", &buf);

    remote = .{ .owner = &net.client, .stream = s.client, .send = "ne\nrest" };
    try remote.start();
    const line = s.server.readLine(64);
    try remote.stop();
    defer if (line) |l| alloc.free(l) else |_| {};
    try testing.expectEqualStrings("first line\n", try line);
}

test "client readAll and readLine wait for data that arrives in pieces" {
    var net: Net = undefined;
    try net.start();
    defer net.stop();
    const s = try net.open("x");
    try testing.expectEqual(@as(usize, 5), try s.server.write("01234"));
    var remote = RemoteServer{ .owner = &net.server, .stream = s.server, .send = "56789first li" };
    try remote.start();
    var buf: [10]u8 = undefined;
    const got = s.client.readAll(&buf);
    try remote.stop();
    try testing.expectEqual(@as(usize, 10), try got);
    try testing.expectEqualStrings("0123456789", &buf);

    remote = .{ .owner = &net.server, .stream = s.server, .send = "ne\nrest" };
    try remote.start();
    const line = s.client.readLine(64);
    try remote.stop();
    defer if (line) |l| alloc.free(l) else |_| {};
    try testing.expectEqualStrings("first line\n", try line);
}

test "client writeAll completes across a small stream window" {
    var net: Net = undefined;
    try net.start();
    defer net.stop();
    const data = pattern(100_000);
    const s = try net.open(data[0..1]);
    limitStream(net.client.quic_connection.?, s.client.quic_stream_id.?, small_window);
    const received = try alloc.alloc(u8, data.len);
    defer alloc.free(received);
    var remote = RemoteServer{ .owner = &net.server, .stream = s.server, .recv = received };
    try remote.start();
    const written = s.client.writeAll(data[1..]);
    const complete = if (written) |_| remote.waitReceived(&net.client, data.len) else |err| err;
    const peer = remote.stop();
    try written;
    try complete;
    try peer;
    try testing.expectEqual(data.len - 1, s.client.transferred);
    try testing.expectEqualSlices(u8, &data, received);
}

test "server writeAll completes across a small stream window" {
    var net: Net = undefined;
    try net.start();
    defer net.stop();
    const data = pattern(100_000);
    const s = try net.open("x");
    limitStream(net.conn.inner, s.server.quic_stream_id.?, small_window);
    const received = try alloc.alloc(u8, data.len);
    defer alloc.free(received);
    var remote = RemoteClient{ .owner = &net.client, .stream = s.client, .recv = received };
    try remote.start();
    // No other thread polls the server: writeAll has to.
    const written = s.server.writeAll(&data);
    const complete = if (written) |_| remote.waitReceived(&net.server, data.len) else |err| err;
    const peer = remote.stop();
    try written;
    try complete;
    try peer;
    try testing.expectEqual(data.len, s.server.transferred);
    try testing.expectEqualSlices(u8, &data, received);
}

test "writeAll says how much it sent when it gives up, and can go on from there" {
    var net: Net = undefined;
    try net.start();
    defer net.stop();
    const data = pattern(3 * small_window);
    const s = try net.open(data[0..1]);
    limitStream(net.client.quic_connection.?, s.client.quic_stream_id.?, small_window);
    s.client.io_timeout_ms = short_ms;
    try testing.expectError(error.Timeout, s.client.writeAll(data[1..]));
    const sent = s.client.transferred;
    try testing.expectEqual(small_window - 1, sent);

    var received: [data.len]u8 = undefined;
    var remote = RemoteServer{ .owner = &net.server, .stream = s.server, .recv = &received };
    try remote.start();
    s.client.io_timeout_ms = patience_ms;
    const written = s.client.writeAll(data[1 + sent ..]);
    const complete = if (written) |_| remote.waitReceived(&net.client, data.len) else |err| err;
    const peer = remote.stop();
    try written;
    try complete;
    try peer;
    try testing.expectEqualSlices(u8, &data, &received);
}

/// `reader` has `first` to read. Give up waiting for more, then go on.
fn expectResumedRead(net: *Net, reader: anytype, writer: anytype) !void {
    var buf: [10]u8 = undefined;
    reader.io_timeout_ms = short_ms;
    try testing.expectError(error.Timeout, reader.readAll(&buf));
    try testing.expectEqual(@as(usize, 5), reader.transferred);
    try testing.expectEqual(@as(usize, 8), try writer.write("56789lin"));
    for (0..20) |_| try net.poll();
    reader.io_timeout_ms = patience_ms;
    try testing.expectEqual(@as(usize, 5), try reader.readAll(buf[5..]));
    try testing.expectEqualStrings("0123456789", &buf);

    // A line that is not complete stays with the stream.
    reader.io_timeout_ms = short_ms;
    try testing.expectError(error.Timeout, reader.readLine(64));
    try testing.expectEqual(@as(usize, 3), reader.transferred);
    try testing.expectEqual(@as(usize, 7), try writer.write("e\nabcde"));
    for (0..20) |_| try net.poll();
    reader.io_timeout_ms = patience_ms;
    const line = try reader.readLine(64);
    defer alloc.free(line);
    try testing.expectEqualStrings("line\n", line);

    // Other reads see its bytes too.
    reader.io_timeout_ms = short_ms;
    try testing.expectError(error.Timeout, reader.readLine(64));
    try testing.expectEqual(@as(usize, 3), try reader.read(buf[0..3]));
    try testing.expectEqualStrings("abc", buf[0..3]);
    // A smaller limit than the bytes that are kept.
    const part = try reader.readLine(1);
    defer alloc.free(part);
    try testing.expectEqualStrings("d", part);
    try testing.expectEqual(@as(usize, 1), try reader.readAll(buf[0..1]));
    try testing.expectEqualStrings("e", buf[0..1]);
}

test "server reads keep what arrived when they give up" {
    var net: Net = undefined;
    try net.start();
    defer net.stop();
    const s = try net.open("01234");
    try expectResumedRead(&net, s.server, s.client);
}

test "client reads keep what arrived when they give up" {
    var net: Net = undefined;
    try net.start();
    defer net.stop();
    const s = try net.open("x");
    try testing.expectEqual(@as(usize, 5), try s.server.write("01234"));
    for (0..20) |_| try net.poll();
    try expectResumedRead(&net, s.client, s.server);
}

/// Poll until `reader` returns something else than WouldBlock.
fn nextLine(net: *Net, reader: anytype) ![]u8 {
    const deadline = expiry();
    while (true) {
        return reader.readLine(64) catch |err| {
            if (err != error.WouldBlock) return err;
            try net.poll();
            try failAfter(deadline);
            continue;
        };
    }
}

test "close sends FIN and readLine reports the end of the stream" {
    var net: Net = undefined;
    try net.start();
    defer net.stop();
    const s = try net.open("ping\n");
    s.client.close();
    const ping = try nextLine(&net, s.server);
    defer alloc.free(ping);
    try testing.expectEqualStrings("ping\n", ping);
    try testing.expectError(error.EndOfStream, nextLine(&net, s.server));

    const back = try net.open("x");
    try testing.expectEqual(@as(usize, 8), try back.server.write("pong\ncut"));
    back.server.close();
    const pong = try nextLine(&net, back.client);
    defer alloc.free(pong);
    try testing.expectEqualStrings("pong\n", pong);
    try testing.expectError(error.UnexpectedEndOfStream, nextLine(&net, back.client));
    // The incomplete last line is still there, and then the end.
    var rest: [8]u8 = undefined;
    try testing.expectEqual(@as(usize, 3), try back.client.readAll(&rest));
    try testing.expectEqualStrings("cut", rest[0..3]);
    try testing.expectError(error.EndOfStream, back.client.readLine(64));
}

test "finish sends FIN when flow control allows no more data" {
    var net: Net = undefined;
    try net.start();
    defer net.stop();
    const s = try net.open("x");
    limitStream(net.client.quic_connection.?, s.client.quic_stream_id.?, 1);
    try s.client.finish();
    var buf: [4]u8 = undefined;
    try testing.expectEqual(@as(usize, 1), try s.server.readAll(&buf));
}

test "closing a stream that only the peer writes is quiet" {
    var net: Net = undefined;
    try net.start();
    defer net.stop();
    const c = try net.client.openStream(false);
    try testing.expectEqual(@as(usize, 1), try c.write("x"));
    const deadline = expiry();
    while (!net.conn.hasIncomingStreams()) {
        try net.poll();
        try failAfter(deadline);
    }
    const s = try net.conn.acceptStream();
    s.close();
    try testing.expectError(transport.QuicError.StreamFailed, s.write("x"));
    try testing.expect(!net.conn.isDrained());
}

test "client deinit tells the server" {
    var net: Net = undefined;
    try net.start();
    defer net.stop();
    const s = try net.open("last words");
    net.closeClient();
    const deadline = expiry();
    while (!net.conn.isDrained()) {
        try net.poll();
        try failAfter(deadline);
    }
    // What arrived before the close can be read, and then no helper waits.
    var buf: [32]u8 = undefined;
    try testing.expectError(error.ConnectionClosed, s.server.readAll(&buf));
    try testing.expectEqualStrings("last words", buf[0..s.server.transferred]);
    try testing.expectError(error.ConnectionClosed, s.server.read(&buf));
    try testing.expectError(error.ConnectionClosed, s.server.readLine(8));
    try testing.expectError(error.ConnectionClosed, s.server.writeAll("x"));
}

test "a stream used after its connection closed returns an error" {
    var net: Net = undefined;
    try net.start();
    defer net.stop();
    const s = try net.open("x");
    const conn = net.conn;
    conn.close();
    conn.close();
    var buf: [1]u8 = undefined;
    try testing.expectError(transport.QuicError.StreamFailed, s.server.read(&buf));
    try testing.expectError(transport.QuicError.StreamFailed, s.server.writeAll("x"));
    try testing.expectError(transport.QuicError.StreamFailed, s.server.finish());
    s.server.close();
    try testing.expectError(transport.QuicError.StreamFailed, conn.acceptStream());
    conn.destroyStream(s.server);
    // The pointer is only compared: the connection does not own it any more.
    conn.destroyStream(s.server);

    s.client.close();
    s.client.close();
    try testing.expectError(transport.QuicError.StreamFailed, s.client.write("x"));
    try testing.expectError(transport.QuicError.StreamFailed, s.client.readLine(8));
    s.client.deinit();
    // The client frees the streams that are left.
    _ = net.client.openStream(true) catch |err| switch (err) {
        error.OutOfStreams => {},
        else => return err,
    };
}

test "destroyConnection needs no memory" {
    var net: Net = undefined;
    try net.start();
    defer net.stop();
    const inner = net.conn.inner;
    var failing = testing.FailingAllocator.init(alloc, .{ .fail_index = 0 });
    net.server.allocator = failing.allocator();
    net.server.destroyConnection(net.conn);
    // The pointer is only compared: the transport does not own it any more.
    net.server.destroyConnection(net.conn);
    net.server.allocator = alloc;
    try testing.expectEqual(@as(usize, 1), net.server.pending_destroy.items.len);
    net.server.drainPendingDestroy();
    const ep = net.server.endpoint.?;
    var it = ep.conns.valueIterator();
    while (it.next()) |c| try testing.expect(c.* != inner);
    for (ep.retired.items) |c| try testing.expect(c != inner);
}

test "setServerName keeps the old name when memory runs out" {
    var failing = testing.FailingAllocator.init(alloc, .{});
    var a = failing.allocator();
    var conn: api.Connection = undefined;
    conn.init(&a, .Client, -1, @FieldType(api.Connection, "peer").ipv4(127, 0, 0, 1, 4433));
    defer conn.deinit();
    try conn.setServerName("first.example");
    failing.fail_index = failing.alloc_index;
    try testing.expectError(error.OutOfMemory, conn.setServerName("second.example"));
    try testing.expectEqualStrings("first.example", conn.server_name.?);
    failing.fail_index = std.math.maxInt(usize);
    try conn.setServerName("third.example");
    try testing.expectEqualStrings("third.example", conn.server_name.?);
}

/// Endpoints that verify a certificate made for the test. Nothing is sent
/// but the client's first packet.
const Handshake = struct {
    id: support.Identity = undefined,
    anchors: [1][]const u8 = undefined,
    pair: support.Pair = undefined,

    fn start(self: *Handshake) !void {
        try support.skipUnsupported();
        self.id = try support.Identity.create();
        errdefer self.id.deinit();
        self.anchors = .{self.id.ca};
        self.pair = .{
            .server_cfg = .{
                .alpn = &support.alpn,
                .inline_server_cert_der = self.id.cert,
                .inline_server_priv_p256 = self.id.key,
                .enable_retry = false,
            },
            .client_cfg = .{ .alpn = &support.alpn, .inline_ca_chain_der = &self.anchors },
        };
        try self.pair.start();
    }

    fn stop(self: *Handshake) void {
        self.pair.stop();
        self.id.deinit();
    }
};

/// Check that the last Initial packet from `conn` is a CONNECTION_CLOSE that
/// says APPLICATION_ERROR and nothing else (RFC 9000 §10.2.3).
fn expectInitialClose(ep: anytype, conn: *api.Connection) !void {
    const key_schedule = @import("quic_tls");
    const pair = key_schedule.deriveClientServerInitial(key_schedule.deriveInitialSecret(false, conn.peer_initial_dcid.bytes[0..conn.peer_initial_dcid.len]));
    const k = key_schedule.deriveKeyIvHp(if (conn.role == .Client) pair.client else pair.server);
    var payload: [1200]u8 = @splat(0);
    var w: std.Io.Writer = .fixed(&payload);
    _ = try (frame.Frame{ .connection_close = .{ .error_code = 0x0c } }).write(&w);
    const dcid = if (conn.role == .Client) conn.peer_initial_dcid else conn.peer_initial_scid;
    var found = false;
    while (ep.capturePop()) |sent| {
        defer alloc.free(sent.bytes);
        if (sent.bytes[0] & 0xf0 != 0xc0) continue;
        // The padding depends on the datagram size: try each length.
        const overhead = 1 + 4 + 1 + dcid.len + 1 + conn.our_scid.len + 1 + 2 + 2 + 16;
        if (sent.bytes.len <= overhead) continue;
        const expected = try packet.encodeInitialProtected(
            alloc,
            conn.version,
            dcid.bytes[0..dcid.len],
            conn.our_scid.bytes[0..conn.our_scid.len],
            &.{},
            @intCast(conn.pn_initial_tx - 1),
            2,
            payload[0..@min(payload.len, sent.bytes.len - overhead)],
            .{ .key = k.key, .iv = k.iv, .hp = k.hp },
        );
        defer alloc.free(expected);
        if (std.mem.eql(u8, expected, sent.bytes)) {
            found = true;
            // RFC 9000 §14.1
            if (conn.role == .Client) try testing.expect(sent.bytes.len >= 1200);
        }
    }
    try testing.expect(found);
}

test "a client that closes at once says so in an Initial packet" {
    var handshake = Handshake{};
    try handshake.start();
    defer handshake.stop();
    const pair = &handshake.pair;
    pair.client.test_capture_enabled = true;
    try api.close(pair.conn, 7, "secret reason");
    try testing.expect(pair.conn.closed);
    try expectInitialClose(&pair.client, pair.conn);
}

/// Poll until the server has Handshake keys; the client has read nothing.
fn halfHandshake(pair: *support.Pair) !*api.Connection {
    const deadline = expiry();
    try pair.pollClient();
    while (true) {
        try pair.pollServer();
        if (pair.accepted) |s| if (s.hs_tx_keys != null) return s;
        try failAfter(deadline);
    }
}

fn expectClientCloses(pair: *support.Pair) !void {
    const deadline = expiry();
    while (!pair.conn.closed) {
        try pair.pollClient();
        try failAfter(deadline);
    }
    // It closed because it was told to, not because it refused the server.
    try testing.expectEqual(@as(?anyerror, null), pair.conn.last_handshake_error);
}

test "a server that closes during the handshake says so in both kinds of packet" {
    var handshake = Handshake{};
    try handshake.start();
    defer handshake.stop();
    const pair = &handshake.pair;
    const s = try halfHandshake(pair);
    try testing.expect(!s.hasConfirmedAppTxKeys());
    pair.server.test_capture_enabled = true;
    try api.closeConnection(s, 7);
    try testing.expect(s.closed);
    try expectInitialClose(&pair.server, s);
    try expectClientCloses(pair);
}

test "a server closes in a Handshake packet that carries APPLICATION_ERROR" {
    var handshake = Handshake{};
    try handshake.start();
    defer handshake.stop();
    const pair = &handshake.pair;
    const s = try halfHandshake(pair);
    pair.server.test_capture_enabled = true;
    try api.close(s, 7, "secret reason");
    try support.expectHandshakeClose(&pair.server, s, 0x0c);
}

test "a close during packet processing is sent when the processing ends" {
    var handshake = Handshake{};
    try handshake.start();
    defer handshake.stop();
    const pair = &handshake.pair;
    const s = try halfHandshake(pair);
    const io = std.Io.Threaded.global_single_threaded.io();
    s.endpoint_rx_serial_mu.lockUncancelable(io);
    const pn = s.pn_handshake_tx;
    // As from a callback: waiting for the lock would never end.
    const result = api.close(s, 0, "");
    const waited = s.pn_handshake_tx;
    s.unlockRxSerial();
    try result;
    try testing.expect(s.closed);
    try testing.expectEqual(pn, waited);
    try testing.expectEqual(pn + 1, s.pn_handshake_tx);
    try expectClientCloses(pair);
}

test "a client closes in a Handshake packet too until the handshake is confirmed" {
    var handshake = Handshake{};
    try handshake.start();
    defer handshake.stop();
    const pair = &handshake.pair;
    const deadline = expiry();
    _ = try halfHandshake(pair);
    while (!pair.conn.hasConfirmedAppTxKeys()) {
        try pair.pollClient();
        if (pair.conn.last_handshake_error) |err| return err;
        try failAfter(deadline);
    }
    try testing.expect(!pair.conn.handshake_done_seen);
    pair.client.test_capture_enabled = true;
    try api.close(pair.conn, 0, "");
    try support.expectHandshakeClose(&pair.client, pair.conn, 0x0c);
}

test "closing a closed connection sends nothing" {
    var handshake = Handshake{};
    try handshake.start();
    defer handshake.stop();
    const pair = &handshake.pair;
    try api.close(pair.conn, 0, "");
    const pn = pair.conn.pn_initial_tx;
    try api.close(pair.conn, 0, "");
    try testing.expectEqual(pn, pair.conn.pn_initial_tx);
}

/// Wait until neither side of `conn` keeps state for the stream.
fn waitRetired(net: *Net, conn: *api.Connection, id: u64) !void {
    const io = std.Io.Threaded.global_single_threaded.io();
    const deadline = expiry();
    while (true) {
        conn.mu.lockUncancelable(io);
        const retired = conn.isStreamRetired(id);
        conn.mu.unlock(io);
        if (retired) return;
        try net.poll();
        try failAfter(deadline);
    }
}

/// The peer sends "one\ntw" on the stream of `reader` and then resets it.
fn expectReset(net: *Net, reader: anytype, writer: anytype, writer_conn: *api.Connection) !void {
    const line = blk: {
        reader.io_timeout_ms = patience_ms;
        break :blk try nextLine(net, reader);
    };
    defer alloc.free(line);
    try testing.expectEqualStrings("one\n", line);
    reader.io_timeout_ms = short_ms;
    try testing.expectError(error.Timeout, nextLine(net, reader));

    try api.resetStream(writer_conn, writer.quic_stream_id.?, 9);
    const deadline = expiry();
    while (true) {
        if (reader.readLine(64)) |cut| {
            alloc.free(cut);
            return error.CutLineReturned;
        } else |err| if (err != error.Timeout) {
            try testing.expectEqual(@as(anyerror, error.StreamReset), err);
            break;
        }
        try net.poll();
        try failAfter(deadline);
    }
    // The incomplete line arrived before the reset. It is not a whole stream.
    var buf: [16]u8 = undefined;
    try testing.expectError(error.StreamReset, reader.readAll(&buf));
    try testing.expectEqualStrings("tw", buf[0..reader.transferred]);
    try testing.expectError(error.StreamReset, reader.read(&buf));
    try testing.expectError(error.StreamReset, reader.readAll(&buf));
    try testing.expectError(error.StreamReset, reader.readLine(8));
}

test "a server stream that the client reset does not read as complete" {
    var net: Net = undefined;
    try net.start();
    defer net.stop();
    const s = try net.open("one\ntw");
    try expectReset(&net, s.server, s.client, net.client.quic_connection.?);
}

test "a client stream that the server reset does not read as complete" {
    var net: Net = undefined;
    try net.start();
    defer net.stop();
    const s = try net.open("x");
    try testing.expectEqual(@as(usize, 6), try s.server.write("one\ntw"));
    try expectReset(&net, s.client, s.server, net.conn.inner);
}

test "a reset is reported after the state of the stream was released" {
    var net: Net = undefined;
    try net.start();
    defer net.stop();
    var buf: [16]u8 = undefined;
    const client_conn = net.client.quic_connection.?;

    const a = try net.open("x");
    try a.client.finish();
    try testing.expectEqual(@as(usize, 4), try a.server.write("resp"));
    try api.resetStream(net.conn.inner, a.server.quic_stream_id.?, 9);
    const a_id = a.client.quic_stream_id.?;
    try waitRetired(&net, client_conn, a_id);
    try testing.expectError(error.StreamReset, a.client.readAll(&buf));
    try testing.expectError(error.StreamReset, a.client.readLine(8));

    const b = try net.open("requ");
    try b.server.finish();
    try api.resetStream(client_conn, b.client.quic_stream_id.?, 9);
    const b_id = b.server.quic_stream_id.?;
    try waitRetired(&net, net.conn.inner, b_id);
    try testing.expectError(error.StreamReset, b.server.readAll(&buf));

    // Without the wrapper. readStream still reports the end.
    try testing.expectError(error.StreamReset, api.readStreamResult(client_conn, a_id, &buf));
    try testing.expectError(error.StreamReset, api.readStreamResult(net.conn.inner, b_id, &buf));
    try testing.expectEqual(@as(usize, 0), try api.readStream(client_conn, a_id, &buf));
}

test "readStreamResult reports a normal end" {
    var net: Net = undefined;
    try net.start();
    defer net.stop();
    const s = try net.open("abcd");
    const conn = net.conn.inner;
    const id = s.server.quic_stream_id.?;
    var buf: [2]u8 = undefined;
    const first = try api.readStreamResult(conn, id, &buf);
    try testing.expectEqual(@as(usize, 2), first.len);
    try testing.expect(!first.fin);
    try s.server.finish();
    try s.client.finish();
    const deadline = expiry();
    while (!api.isStreamFinished(conn, id)) {
        try net.poll();
        try failAfter(deadline);
    }
    const last = try api.readStreamResult(conn, id, &buf);
    try testing.expectEqualStrings("cd", buf[0..last.len]);
    try testing.expect(last.fin);
    try waitRetired(&net, conn, id);
    const end = try api.readStreamResult(conn, id, &buf);
    try testing.expectEqual(@as(usize, 0), end.len);
    try testing.expect(end.fin);
}

const Side = enum { client, server };

/// Three windows of data, of which the peer grants one.
fn startCutWrite(net: *Net, side: Side, data: []const u8) !Net.Streams {
    const s = try net.open("x");
    switch (side) {
        .client => {
            var x: [1]u8 = undefined;
            try testing.expectEqual(@as(usize, 1), try s.server.readAll(&x));
            limitStream(net.client.quic_connection.?, s.client.quic_stream_id.?, small_window);
            s.client.io_timeout_ms = short_ms;
            try testing.expectError(error.Timeout, s.client.writeAll(data));
            s.client.io_timeout_ms = patience_ms;
        },
        .server => {
            limitStream(net.conn.inner, s.server.quic_stream_id.?, small_window);
            s.server.io_timeout_ms = short_ms;
            try testing.expectError(error.Timeout, s.server.writeAll(data));
            s.server.io_timeout_ms = patience_ms;
        },
    }
    return s;
}

test "closing after a failed writeAll does not make the data look complete" {
    var net: Net = undefined;
    try net.start();
    defer net.stop();
    const data = pattern(3 * small_window);
    var buf: [data.len]u8 = undefined;
    for (0..2) |round| {
        const c = try startCutWrite(&net, .client, &data);
        if (round == 0) c.client.close() else c.client.deinit();
        try testing.expectError(error.StreamReset, readPolling(&net, c.server, &buf));
        const s = try startCutWrite(&net, .server, &data);
        s.server.close();
        try testing.expectError(error.StreamReset, readPolling(&net, s.client, &buf));
    }
}

/// readAll while the other side is polled too.
fn readPolling(net: *Net, reader: anytype, buf: []u8) !usize {
    const deadline = expiry();
    reader.io_timeout_ms = short_ms;
    var total: usize = 0;
    while (true) {
        if (reader.readAll(buf[total..])) |n| return total + n else |err| {
            total += reader.transferred;
            if (err != error.Timeout) return err;
        }
        try net.poll();
        try failAfter(deadline);
    }
}

test "a write that is resumed after a timeout ends with FIN" {
    var net: Net = undefined;
    try net.start();
    defer net.stop();
    const data = pattern(3 * small_window);
    // One byte more than the data, so that only the end completes the read.
    var buf: [data.len + 1]u8 = undefined;
    inline for (.{ Side.client, Side.server }) |side| {
        const s = try startCutWrite(&net, side, &data);
        const writer = if (side == .client) s.client else s.server;
        const reader = if (side == .client) s.server else s.client;
        var sent = writer.transferred;
        var got: usize = 0;
        writer.io_timeout_ms = short_ms;
        reader.io_timeout_ms = short_ms;
        const deadline = expiry();
        while (sent < data.len) {
            if (writer.writeAll(data[sent..])) |_| {} else |err| {
                if (err != error.Timeout) return err;
            }
            sent += writer.transferred;
            if (reader.readAll(buf[got..])) |_| return error.EndedEarly else |err| {
                if (err != error.Timeout) return err;
            }
            got += reader.transferred;
            try failAfter(deadline);
        }
        writer.close();
        got += try readPolling(&net, reader, buf[got..]);
        try testing.expectEqualSlices(u8, &data, buf[0..got]);
    }
}

/// A socket that refuses the next packets of one connection.
const FullSocket = struct {
    conn: *api.Connection,
    ctx: *anyopaque,
    inner: *const fn (ctx: *anyopaque, c: *api.Connection, data: []const u8) anyerror!usize,
    refusals: usize,

    fn install(self: *FullSocket, conn: *api.Connection, refusals: usize) void {
        self.* = .{ .conn = conn, .ctx = conn.sender_ctx.?, .inner = conn.sender_fn.?, .refusals = refusals };
        conn.setSender(@ptrCast(self), send);
    }

    fn remove(self: *FullSocket) void {
        self.conn.setSender(self.ctx, self.inner);
    }

    fn send(raw: *anyopaque, c: *api.Connection, data: []const u8) anyerror!usize {
        const self: *FullSocket = @ptrCast(@alignCast(raw));
        if (self.refusals == 0) return self.inner(self.ctx, c, data);
        self.refusals -= 1;
        return error.WouldBlock;
    }
};

test "a full socket delays the end of a stream but does not lose it" {
    var net: Net = undefined;
    try net.start();
    defer net.stop();
    const conn = net.client.quic_connection.?;
    var socket: FullSocket = undefined;
    var buf: [8]u8 = undefined;

    const a = try net.open("fin");
    socket.install(conn, 3);
    const finished = a.client.finish();
    socket.remove();
    try finished;
    try testing.expectEqual(@as(usize, 3), try readPolling(&net, a.server, &buf));

    const b = try net.open("fin");
    socket.install(conn, 1);
    b.client.close();
    socket.remove();
    try testing.expectEqual(@as(usize, 3), try readPolling(&net, b.server, &buf));

    const data = pattern(3 * small_window);
    const c = try startCutWrite(&net, .client, &data);
    socket.install(conn, 1);
    c.client.close();
    socket.remove();
    var cut: [data.len]u8 = undefined;
    try testing.expectError(error.StreamReset, readPolling(&net, c.server, &cut));
}

test "a full socket does not swallow the close of a connection" {
    var net: Net = undefined;
    try net.start();
    defer net.stop();
    var socket: FullSocket = undefined;
    const inner = net.conn.inner;
    socket.install(inner, 1);
    net.conn.close();
    socket.remove();
    try testing.expect(api.isDrained(inner));
    const deadline = expiry();
    while (!api.isDrained(net.client.quic_connection.?)) {
        try net.poll();
        try failAfter(deadline);
    }
}

test "server threads share one connection when no thread polls" {
    const Worker = struct {
        stream: *transport.QuicStream,
        data: []const u8,
        result: anyerror!void = {},
        thread: std.Thread = undefined,

        fn main(self: *@This()) void {
            self.result = self.stream.writeAll(self.data);
        }
    };
    var net: Net = undefined;
    try net.start();
    defer net.stop();
    const data = pattern(50_000);
    var workers: [4]Worker = undefined;
    var readers: [4]*transport.QuicClientStream = undefined;
    for (&workers, &readers) |*w, *r| {
        const s = try net.open("x");
        limitStream(net.conn.inner, s.server.quic_stream_id.?, small_window);
        w.* = .{ .stream = s.server, .data = &data };
        r.* = s.client;
    }
    var started: usize = 0;
    var failure: ?anyerror = null;
    for (&workers) |*w| {
        w.thread = std.Thread.spawn(.{}, Worker.main, .{w}) catch |err| {
            failure = err;
            break;
        };
        started += 1;
    }
    var received: [data.len]u8 = undefined;
    if (failure == null) for (readers) |r| {
        const n = r.readAll(&received) catch |err| {
            failure = err;
            break;
        };
        if (!std.mem.eql(u8, &data, received[0..n])) failure = error.WrongData;
    };
    if (failure != null) net.closeClient();
    for (workers[0..started]) |*w| w.thread.join();
    if (failure) |err| return err;
    for (workers) |w| try w.result;
}

test "a request in two or three packets is accepted once" {
    var net: Net = undefined;
    try net.start();
    defer net.stop();
    for ([_][]const []const u8{ &.{ "re", "quest" }, &.{ "r", "equ", "est" } }) |parts| {
        // All of it arrived before the stream is accepted.
        const early = try net.sendParts(parts);
        const a = try net.accept(early.quic_stream_id.?);
        try testing.expect(!net.conn.hasIncomingStreams());
        try testing.expectError(error.WouldBlock, net.conn.acceptStream());

        // Only the first packet did.
        const late = try net.sendParts(parts[0..1]);
        const b = try net.accept(late.quic_stream_id.?);
        for (parts[1..]) |part| {
            try net.sendPart(late, part);
            try testing.expect(!net.conn.hasIncomingStreams());
            try testing.expectError(error.WouldBlock, net.conn.acceptStream());
        }
        var buf: [7]u8 = undefined;
        inline for (.{ a, b }) |s| {
            try testing.expectEqual(buf.len, try s.readAll(&buf));
            try testing.expectEqualStrings("request", &buf);
        }
    }
}

test "more data does not start a second handler that ends the answer of the first" {
    var net: Net = undefined;
    try net.start();
    defer net.stop();
    const c = try net.sendParts(&.{"req"});
    const first = try net.accept(c.quic_stream_id.?);
    try first.writeAll("first half, ");
    try net.sendPart(c, "uest");
    // What a server loop does with each stream that it accepts.
    while (net.conn.acceptStream()) |again| again.close() else |err| {
        try testing.expectEqual(@as(anyerror, error.WouldBlock), err);
    }
    try first.writeAll("second half");
    first.close();
    var buf: [64]u8 = undefined;
    const n = try readPolling(&net, c, &buf);
    try testing.expectEqualStrings("first half, second half", buf[0..n]);
}

test "a closed stream is not accepted again when more data arrives" {
    var net: Net = undefined;
    try net.start();
    defer net.stop();
    for ([_]bool{ false, true }) |destroy| {
        const c = try net.sendParts(&.{"req"});
        const s = try net.accept(c.quic_stream_id.?);
        s.close();
        if (destroy) net.conn.destroyStream(s);
        try net.sendPart(c, "uest");
        try testing.expect(!net.conn.hasIncomingStreams());
        try testing.expectError(error.WouldBlock, net.conn.acceptStream());
        // The next stream is not affected.
        const next = try net.sendParts(&.{"x"});
        _ = try net.accept(next.quic_stream_id.?);
    }
}

/// A thread that accepts streams until it is stopped.
const Acceptor = struct {
    conn: *transport.QuicConnection,
    stopping: *std.atomic.Value(bool),
    ids: [stream_count * 3]u64 = undefined,
    count: usize = 0,
    result: anyerror!void = {},
    thread: std.Thread = undefined,

    const stream_count = 48;

    fn main(self: *Acceptor) void {
        self.result = self.run();
    }

    fn run(self: *Acceptor) anyerror!void {
        while (true) {
            // Before the attempt, so that nothing is left when it ends.
            const last = self.stopping.load(.acquire);
            const s = self.conn.acceptStream() catch |err| {
                if (err != error.WouldBlock) return err;
                if (last) return;
                std.Thread.yield() catch {};
                continue;
            };
            if (self.count == self.ids.len) return error.TooManyStreams;
            self.ids[self.count] = s.quic_stream_id.?;
            self.count += 1;
            // Half of them, so that the list of streams changes both ways.
            if (self.count % 2 == 0) self.conn.destroyStream(s);
        }
    }
};

fn sendToAcceptors(net: *Net) !void {
    var streams: [Acceptor.stream_count]*transport.QuicClientStream = undefined;
    for (&streams) |*c| c.* = try net.sendParts(&.{ "r", "equ" });
    for (streams) |c| try net.sendPart(c, "est");
}

test "threads that accept get each stream once" {
    var net: Net = undefined;
    try net.start();
    defer net.stop();
    var stopping = std.atomic.Value(bool).init(false);
    var acceptors: [4]Acceptor = undefined;
    for (&acceptors) |*a| a.* = .{ .conn = net.conn, .stopping = &stopping };
    var started: usize = 0;
    const sent = blk: {
        defer {
            stopping.store(true, .release);
            for (acceptors[0..started]) |*a| a.thread.join();
        }
        for (&acceptors) |*a| {
            a.thread = std.Thread.spawn(.{}, Acceptor.main, .{a}) catch |err| break :blk err;
            started += 1;
        }
        break :blk sendToAcceptors(&net);
    };
    try sent;
    var seen: [Acceptor.stream_count]u32 = @splat(0);
    for (&acceptors) |*a| {
        try a.result;
        for (a.ids[0..a.count]) |id| seen[@intCast(id >> 2)] += 1;
    }
    for (seen) |times| try testing.expectEqual(@as(u32, 1), times);
}

test "a stream helper says when the end of a stream is not known any more" {
    var net: Net = undefined;
    try net.start();
    defer net.stop();
    const s = try net.open("abc");
    var buf: [8]u8 = undefined;
    try testing.expectEqual(@as(usize, 3), try s.server.readAll(buf[0..3]));
    try s.server.finish();
    try s.client.finish();
    const conn = net.conn.inner;
    const id = s.server.quic_stream_id.?;
    try waitRetired(&net, conn, id);
    {
        // As after more ends and resets than are remembered.
        const io = std.Io.Threaded.global_single_threaded.io();
        conn.mu.lockUncancelable(io);
        defer conn.mu.unlock(io);
        conn.stream_ends.finished.ids.clearRetainingCapacity();
        conn.stream_ends.forgotten[@intCast(id & 0x3)] = (id >> 2) + 1;
    }
    try testing.expectError(error.StreamEndUnknown, s.server.readAll(&buf));
    try testing.expectError(error.StreamEndUnknown, s.server.readLine(8));
}

/// Allow the client only `limit` bidirectional streams at once.
fn limitStreamCount(net: *Net, limit: u64) void {
    const io = std.Io.Threaded.global_single_threaded.io();
    const server = net.conn.inner;
    server.mu.lockUncancelable(io);
    server.local_max_streams_bidi = limit;
    server.last_sent_max_streams_bidi = limit;
    server.mu.unlock(io);
    const client = net.client.quic_connection.?;
    client.mu.lockUncancelable(io);
    client.peer_max_streams_bidi = limit;
    client.mu.unlock(io);
}

/// openStream, waiting for credit from the server.
fn openWithCredit(net: *Net) !*transport.QuicClientStream {
    const deadline = nowMs() + stuck_ms;
    while (true) {
        return net.client.openStream(true) catch |err| {
            if (err != error.OutOfStreams) return err;
            if (nowMs() > deadline) return error.NoStreamCredit;
            try net.poll();
            continue;
        };
    }
}

/// How long credit may take on a busy host before the connection is stuck.
const stuck_ms = patience_ms;

test "a server that refuses requests early can go on beyond the stream limit" {
    const Early = enum { close, close_destroy, finish_destroy };
    const stream_limit = 16;
    var net: Net = undefined;
    try net.start();
    defer net.stop();
    limitStreamCount(&net, stream_limit);
    for (0..6 * stream_limit) |n| {
        const early: Early = @enumFromInt(n % 3);
        const late_body = (n / 3) % 2 == 0;
        const c = try openWithCredit(&net);
        defer c.deinit();
        c.io_timeout_ms = patience_ms;
        try net.sendPart(c, if (late_body) "head" else "headbody");
        const s = try net.accept(c.quic_stream_id.?);
        var head: [4]u8 = undefined;
        try testing.expectEqual(head.len, try s.readAll(&head));
        try s.writeAll("refused");
        switch (early) {
            .close => s.close(),
            .close_destroy => {
                s.close();
                net.conn.destroyStream(s);
            },
            .finish_destroy => {
                try s.finish();
                net.conn.destroyStream(s);
            },
        }
        // The server does not read any more; the client goes on regardless.
        if (late_body) try c.writeAll("body");
        try c.finish();
        var answer: [16]u8 = undefined;
        const got = try readPolling(&net, c, &answer);
        try testing.expectEqualStrings("refused", answer[0..got]);
    }
}

test "close sends everything that was written and drops the rest of the request" {
    var net: Net = undefined;
    try net.start();
    defer net.stop();
    const data = pattern(100_000);
    const received = try alloc.alloc(u8, data.len + 1);
    defer alloc.free(received);
    const s = try net.open("unread");
    try s.server.writeAll(&data);
    const id = s.server.quic_stream_id.?;
    s.server.close();
    try s.client.writeAll("more that nobody reads");
    const n = try readPolling(&net, s.client, received);
    try testing.expectEqualSlices(u8, &data, received[0..n]);
    // The peer has not finished, so the server still keeps the stream.
    try testing.expect(!net.conn.inner.isStreamRetired(id));
    try s.client.finish();
    try waitRetired(&net, net.conn.inner, id);
}

test "a client that closes a stream drops the answer" {
    var net: Net = undefined;
    try net.start();
    defer net.stop();
    const s = try net.open("request");
    const id = s.client.quic_stream_id.?;
    s.client.close();
    try s.server.writeAll("answer");
    var buf: [16]u8 = undefined;
    const n = try readPolling(&net, s.server, &buf);
    try testing.expectEqualStrings("request", buf[0..n]);
    s.server.close();
    try waitRetired(&net, net.client.quic_connection.?, id);
    try waitRetired(&net, net.conn.inner, id);
}

test "ending only the sending side keeps the answer" {
    const End = enum { finish, close_stream, write_fin };
    var net: Net = undefined;
    try net.start();
    defer net.stop();
    const data = pattern(20_000);
    var received: [data.len + 1]u8 = undefined;
    for (std.enums.values(End)) |end| {
        const s = try net.open("request");
        const conn = net.client.quic_connection.?;
        const id = s.client.quic_stream_id.?;
        switch (end) {
            .finish => try s.client.finish(),
            .close_stream => try api.closeStream(conn, id, 0),
            .write_fin => _ = try api.writeStream(conn, id, "", true),
        }
        try s.server.writeAll(&data);
        s.server.close();
        const n = try readPolling(&net, s.client, &received);
        try testing.expectEqualSlices(u8, &data, received[0..n]);
    }
}

/// A thread that takes one turn in a PollSync and notes when it got it.
const Turn = struct {
    sync: *transport.PollSync,
    kind: enum { io, poll },
    /// Counts all turns of the test.
    clock: *std.atomic.Value(u32),
    /// When this one began, from 1; 0 while it waits.
    began: std.atomic.Value(u32) = .init(0),
    release: std.atomic.Value(bool) = .init(false),
    thread: ?std.Thread = null,

    fn main(self: *Turn) void {
        switch (self.kind) {
            .io => self.sync.enterIo(),
            .poll => self.sync.enterPoll(),
        }
        self.began.store(self.clock.fetchAdd(1, .acq_rel) + 1, .release);
        while (!self.release.load(.acquire)) std.Thread.yield() catch {};
        switch (self.kind) {
            .io => self.sync.leaveIo(),
            .poll => self.sync.leavePoll(),
        }
    }

    /// Start it and return once it has its turn or waits for it.
    fn start(self: *Turn) !void {
        const before = self.waiting();
        self.thread = try std.Thread.spawn(.{}, main, .{self});
        const deadline = expiry();
        while (self.began.load(.acquire) == 0 and self.waiting() == before) {
            try failAfter(deadline);
            std.Thread.yield() catch {};
        }
    }

    fn waiting(self: *Turn) u32 {
        const io = std.testing.io;
        self.sync.mu.lockUncancelable(io);
        defer self.sync.mu.unlock(io);
        return self.sync.waiting_ios + self.sync.waiting_polls;
    }

    fn waitBegan(self: *Turn) !u32 {
        const deadline = expiry();
        while (self.began.load(.acquire) == 0) {
            try failAfter(deadline);
            std.Thread.yield() catch {};
        }
        return self.began.load(.acquire);
    }

    fn end(self: *Turn) void {
        self.release.store(true, .release);
        if (self.thread) |t| t.join();
        self.thread = null;
    }

    /// Also after a failure: the threads use the memory of the test.
    fn endAll(turns: []const *Turn) void {
        for (turns) |t| t.release.store(true, .release);
        for (turns) |t| t.end();
    }
};

test "PollSync: a waiting call goes before new polls, and those before newer calls" {
    var sync = transport.PollSync{};
    var clock = std.atomic.Value(u32).init(0);
    var first = Turn{ .sync = &sync, .kind = .poll, .clock = &clock };
    var beside = first;
    var call_a = Turn{ .sync = &sync, .kind = .io, .clock = &clock };
    var call_b = call_a;
    var late_call = call_a;
    var new_polls = [_]Turn{ first, first, first };
    defer Turn.endAll(&.{ &first, &beside, &call_a, &call_b, &late_call, &new_polls[0], &new_polls[1], &new_polls[2] });

    try first.start();
    // Nobody waits yet, so polls may overlap.
    try beside.start();
    try testing.expectEqual(@as(u32, 2), beside.began.load(.acquire));
    try call_a.start();
    try call_b.start();
    for (&new_polls) |*p| try p.start();
    for (&new_polls) |*p| try testing.expectEqual(@as(u32, 0), p.began.load(.acquire));
    first.end();
    try testing.expectEqual(@as(u32, 0), call_a.began.load(.acquire));
    beside.end();
    // Turns 3 and 4: both calls, together.
    try testing.expectEqual(@as(u32, 7), try call_a.waitBegan() + try call_b.waitBegan());

    // The polls are next, not a call that comes now.
    try late_call.start();
    try testing.expectEqual(@as(u32, 0), late_call.began.load(.acquire));
    call_a.end();
    call_b.end();
    for (&new_polls) |*p| try testing.expect(try p.waitBegan() <= 7);
    for (&new_polls) |*p| p.end();
    try testing.expectEqual(@as(u32, 8), try late_call.waitBegan());
    late_call.end();
    try testing.expect(!sync.poll_requested);
}

test "PollSync: a poll inside a poll goes on although a call waits" {
    var sync = transport.PollSync{};
    var clock = std.atomic.Value(u32).init(0);
    var call = Turn{ .sync = &sync, .kind = .io, .clock = &clock };
    defer call.end();
    const waited = blk: {
        sync.enterPoll();
        defer sync.leavePoll();
        try call.start();
        sync.enterPoll();
        sync.leavePoll();
        // Only the outer poll makes room.
        break :blk call.began.load(.acquire) == 0 and call.waiting() == 1;
    };
    try testing.expect(waited);
    _ = try call.waitBegan();
}

/// Threads that poll or call without a pause until the other side had
/// `wanted` turns.
const Crowd = struct {
    sync: transport.PollSync = .{},
    polls: std.atomic.Value(u32) = .init(0),
    calls: std.atomic.Value(u32) = .init(0),
    stopping: std.atomic.Value(bool) = .init(false),

    fn poller(self: *Crowd) void {
        while (!self.stopping.load(.acquire)) {
            self.sync.enterPoll();
            const mine = self.polls.fetchAdd(1, .acq_rel) + 1;
            // Stay until the next poll has begun, so that polls overlap for
            // as long as they are let in.
            for (0..1000) |_| {
                if (self.polls.load(.acquire) > mine or self.stopping.load(.acquire)) break;
                std.Thread.yield() catch {};
            }
            self.sync.leavePoll();
        }
    }

    fn caller(self: *Crowd) void {
        while (!self.stopping.load(.acquire)) {
            self.sync.enterIo();
            const mine = self.calls.fetchAdd(1, .acq_rel) + 1;
            for (0..1000) |_| {
                if (self.calls.load(.acquire) > mine or self.stopping.load(.acquire)) break;
                std.Thread.yield() catch {};
            }
            self.sync.leaveIo();
        }
    }
};

test "PollSync: crowds of polls and calls do not starve each other" {
    const wanted = 50;
    var crowd = Crowd{};
    var threads: [8]std.Thread = undefined;
    var started: usize = 0;
    defer {
        crowd.stopping.store(true, .release);
        for (threads[0..started]) |t| t.join();
    }
    for (&threads, 0..) |*t, i| {
        t.* = if (i % 2 == 0)
            try std.Thread.spawn(.{}, Crowd.poller, .{&crowd})
        else
            try std.Thread.spawn(.{}, Crowd.caller, .{&crowd});
        started += 1;
    }
    const deadline = expiry();
    while (crowd.polls.load(.acquire) < wanted or crowd.calls.load(.acquire) < wanted) {
        try failAfter(deadline);
        std.Thread.yield() catch {};
    }
}

test "stream calls get their turn beside four threads that poll" {
    const Poller = struct {
        fn main(server: *transport.QuicTransport, stopping: *std.atomic.Value(bool)) void {
            while (!stopping.load(.acquire)) server.poll(10) catch return;
        }
    };
    var net: Net = undefined;
    try net.start();
    defer net.stop();
    var stopping = std.atomic.Value(bool).init(false);
    var threads: [4]std.Thread = undefined;
    var started: usize = 0;
    defer {
        stopping.store(true, .release);
        for (threads[0..started]) |t| t.join();
    }
    for (&threads) |*t| {
        t.* = try std.Thread.spawn(.{}, Poller.main, .{ &net.server, &stopping });
        started += 1;
    }
    const deadline = expiry();
    for (0..10) |_| {
        const c = try net.client.openStream(true);
        defer c.deinit();
        c.io_timeout_ms = patience_ms;
        try c.writeAll("request");
        try c.finish();
        const s = while (true) {
            break net.conn.acceptStream() catch |err| {
                if (err != error.WouldBlock) return err;
                try net.client.poll(1);
                try failAfter(deadline);
                continue;
            };
        };
        s.io_timeout_ms = patience_ms;
        var buf: [8]u8 = undefined;
        try testing.expectEqual(@as(usize, 7), try s.readAll(&buf));
        try s.writeAll("answer");
        s.close();
        net.conn.destroyStream(s);
        try testing.expectEqual(@as(usize, 6), try c.readAll(&buf));
    }
}

/// Uses the server from a callback of its own endpoint.
const Reentrant = struct {
    net: *Net,
    stream: *transport.QuicStream,
    calls: usize = 0,
    errors: [6]?anyerror = @splat(null),

    fn callback(raw: *anyopaque, _: *api.Connection) void {
        const self: *Reentrant = @ptrCast(@alignCast(raw));
        self.calls += 1;
        var buf: [8]u8 = undefined;
        self.errors = .{
            if (self.stream.read(&buf)) |_| null else |err| err,
            if (self.stream.write("x")) |_| null else |err| err,
            if (self.stream.writeAll("x")) |_| null else |err| err,
            if (self.stream.finish()) |_| null else |err| err,
            if (self.net.conn.acceptStream()) |_| null else |err| err,
            if (self.net.conn.openStream(true)) |_| null else |err| err,
        };
        // These cannot return an error. They must change nothing.
        self.stream.close();
        self.net.conn.destroyStream(self.stream);
        self.net.conn.close();
        self.net.server.destroyConnection(self.net.conn);
    }
};

test "a server call inside an endpoint callback is refused instead of hanging" {
    var net: Net = undefined;
    try net.start();
    defer net.stop();
    const s = try net.open("a");
    var reentrant = Reentrant{ .net = &net, .stream = s.server };
    var logged: usize = 0;
    {
        logger.expected_errors = &logged;
        defer logger.expected_errors = null;
        net.conn.inner.setRxReadyNotifier(&reentrant, Reentrant.callback);
        try net.sendPart(s.client, "b");
        net.conn.inner.clearRxReadyNotifier();
    }
    try testing.expect(reentrant.calls > 0);
    try testing.expectEqual(4 * reentrant.calls, logged);
    for (reentrant.errors) |err| try testing.expectEqual(@as(?anyerror, error.CalledFromPoll), err);

    // Outside of the callback everything still works.
    var buf: [2]u8 = undefined;
    try testing.expectEqual(buf.len, try s.server.readAll(&buf));
    try testing.expectEqualStrings("ab", &buf);
    try s.server.writeAll("answer");
    s.server.close();
    net.conn.destroyStream(s.server);
    var answer: [16]u8 = undefined;
    const n = try readPolling(&net, s.client, &answer);
    try testing.expectEqualStrings("answer", answer[0..n]);
}

/// Whether a callback that runs now could take the mutex, as `tryAccept` does.
fn pendingDestroyIsFree(server: *transport.QuicTransport) bool {
    if (!server.pending_destroy_mutex.tryLock()) return false;
    server.pending_destroy_mutex.unlock(testing.io);
    return true;
}

test "destroying connections does not lock out tryAccept while it waits for its turn" {
    var net: Net = undefined;
    try net.start();
    defer net.stop();
    net.server.destroyConnection(net.conn);

    const sync = &net.server.poll_sync;
    var clock = std.atomic.Value(u32).init(0);
    var running = Turn{ .sync = sync, .kind = .poll, .clock = &clock };
    var call = Turn{ .sync = sync, .kind = .io, .clock = &clock };
    var drain: ?std.Thread = null;
    defer if (drain) |t| t.join();
    defer Turn.endAll(&.{ &running, &call });
    try running.start();
    try call.start();
    drain = try std.Thread.spawn(.{}, transport.QuicTransport.drainPendingDestroy, .{&net.server});
    // The drain waits behind the call, and the call for the running poll.
    const deadline = expiry();
    while (call.waiting() != 2) {
        try failAfter(deadline);
        std.Thread.yield() catch {};
    }
    try testing.expect(pendingDestroyIsFree(&net.server));
}

test "destroying a connection does not lock out tryAccept while it waits for a callback" {
    var net: Net = undefined;
    try net.start();
    defer net.stop();
    const inner = net.conn.inner;
    net.server.destroyConnection(net.conn);

    // As a thread that runs a callback of this connection.
    try testing.expect(inner.acquireEndpointRxRef());
    const drain = std.Thread.spawn(.{}, transport.QuicTransport.drainPendingDestroy, .{&net.server}) catch |err| {
        inner.releaseEndpointRxRef();
        return err;
    };
    defer drain.join();
    defer inner.releaseEndpointRxRef();
    const deadline = expiry();
    while (!inner.endpoint_destroying.load(.acquire)) {
        try failAfter(deadline);
        std.Thread.yield() catch {};
    }
    try testing.expect(pendingDestroyIsFree(&net.server));
}
