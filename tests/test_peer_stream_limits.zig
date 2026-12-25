// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 CodePros
//
//! A stream opened before the handshake can lie beyond the stream limit that
//! the peer then sets. It is held: a peer that receives any frame naming it
//! closes with STREAM_LIMIT_ERROR (RFC 9000 §4.6). These tests decrypt what
//! the client sent and check that nothing names a held stream, that the stream
//! works once MAX_STREAMS allows it, and that credit wakes the application.

const std = @import("std");
const testing = std.testing;
const support = @import("peer_auth_support.zig");
const limits = @import("peer_limits_support.zig");
const frame = @import("quic_frame");
const h3s = @import("h3_server");

const api = support.api;
const Connection = api.Connection;
const Pair = support.Pair;
const nowMs = support.nowMs;
const skipUnsupported = support.skipUnsupported;
const sendFrames = limits.sendFrames;
const Sent = limits.Sent;

/// Client streams that the limits of `Held` do not allow.
const held_bidi: u64 = 8;
const held_uni: u64 = 6;

/// A client that opened three bidirectional and two unidirectional streams
/// before the handshake, with a server that allows two and one.
const Held = struct {
    pair: Pair,
    sent: std.ArrayList(Sent) = .empty,

    fn start(self: *Held, max_data: ?u64) !void {
        self.* = .{ .pair = limits.newPair(false, false) };
        try self.pair.start();
        errdefer self.pair.stop();
        self.pair.client.test_capture_enabled = true;
        for (0..3) |i| try testing.expectEqual(4 * i, try self.pair.conn.openStream(true));
        for (0..2) |i| try testing.expectEqual(4 * i + 2, try self.pair.conn.openStream(false));
        var params = limits.unequal;
        params.initial_max_data = max_data;
        params.initial_max_streams_bidi = 2;
        params.initial_max_streams_uni = 1;
        try limits.finishWithStreamLimits(&self.pair, params);
    }

    fn stop(self: *Held) void {
        self.sent.deinit(testing.allocator);
        self.pair.stop();
    }

    fn collect(self: *Held) !void {
        try limits.takeSent(&self.pair.client, self.pair.conn, &self.sent);
    }

    fn expectNothingNamesHeld(self: *Held) !void {
        for (0..20) |_| try self.pair.poll();
        try self.collect();
        try limits.expectUnnamed(self.sent.items, &.{ held_bidi, held_uni });
        try testing.expect(!self.pair.conn.closed and !self.pair.accepted.?.closed);
    }

    /// The server allows one more stream of each type.
    fn allow(self: *Held) !void {
        const server = self.pair.accepted.?;
        server.local_max_streams_bidi = 3;
        server.local_max_streams_uni = 2;
        try sendFrames(server, &.{
            .{ .max_streams_bidi = .{ .max = 3 } },
            .{ .max_streams_uni = .{ .max = 2 } },
        });
        const deadline = nowMs() + support.exchange_timeout_ms;
        while (nowMs() < deadline and self.pair.conn.peer_max_streams_uni < 2) try self.pair.poll();
        try testing.expectEqual(@as(u64, 3), self.pair.conn.peer_max_streams_bidi);
    }

    /// Poll until the client sent a frame of `kind` for stream `id`.
    fn awaitSent(self: *Held, kind: std.meta.Tag(frame.Frame), id: u64) !Sent {
        const deadline = nowMs() + support.exchange_timeout_ms;
        while (nowMs() < deadline) {
            try self.collect();
            if (limits.findSent(self.sent.items, kind, id)) |item| return item;
            try self.pair.poll();
        }
        std.debug.print("no {s} for stream {d}\n", .{ @tagName(kind), id });
        return error.FrameNotSent;
    }
};

fn awaitData(pair: *Pair, conn: *Connection, id: u64, buf: []u8) !usize {
    const deadline = nowMs() + support.exchange_timeout_ms;
    while (nowMs() < deadline) {
        try pair.poll();
        return conn.readStream(id, buf) catch |err| switch (err) {
            error.WouldBlock, error.InvalidStream => continue,
            error.ConnectionClosed => return err,
        };
    }
    return error.DataTimeout;
}

test "resetStream sends nothing for a held stream and leaves it usable" {
    try skipUnsupported();
    var held: Held = undefined;
    try held.start(1 << 20);
    defer held.stop();
    const conn = held.pair.conn;
    for ([_]u64{ held_bidi, held_uni }) |id| {
        const next_pn = conn.pn_app_tx;
        try testing.expectError(error.FlowControlBlocked, conn.resetStream(id, 7));
        // The same answer as from the other two calls that end a stream.
        try testing.expectError(error.FlowControlBlocked, conn.closeStream(id, 0));
        try testing.expectError(error.FlowControlBlocked, conn.writeStream(id, "x", true));
        try testing.expectEqual(next_pn, conn.pn_app_tx);
    }
    try held.expectNothingNamesHeld();

    try held.allow();
    var buf: [8]u8 = undefined;
    for ([_]u64{ held_bidi, held_uni }) |id| {
        try testing.expectEqual(@as(usize, 1), try conn.writeStream(id, "x", false));
        try testing.expectEqual(@as(usize, 1), try awaitData(&held.pair, held.pair.accepted.?, id, &buf));
        try conn.resetStream(id, 7);
        _ = try held.awaitSent(.reset_stream, id);
    }
    for (0..20) |_| try held.pair.poll();
    try testing.expect(!conn.closed and !held.pair.accepted.?.closed);
}

test "MAX_STREAM_DATA for a held stream waits until the stream is allowed" {
    try skipUnsupported();
    var held: Held = undefined;
    try held.start(1 << 20);
    defer held.stop();
    const conn = held.pair.conn;
    const server = held.pair.accepted.?;
    // Reading makes the client update its flow control.
    var buf: [8]u8 = undefined;
    try testing.expectEqual(@as(usize, 1), try conn.writeStream(0, "x", false));
    try testing.expectEqual(@as(usize, 1), try awaitData(&held.pair, server, 0, &buf));
    try testing.expectEqual(@as(usize, 2), try server.writeStream(0, "ok", false));
    try testing.expectEqual(@as(usize, 2), try awaitData(&held.pair, conn, 0, &buf));
    try held.expectNothingNamesHeld();
    const rx = conn.streams_rx.getPtr(held_bidi).?;
    try testing.expectEqual(@as(u64, 0), rx.last_sent_max_stream_data);
    // The check above saw the update for an allowed stream.
    _ = try held.awaitSent(.max_stream_data, 4);

    try held.allow();
    const update = try held.awaitSent(.max_stream_data, held_bidi);
    try testing.expectEqual(rx.local_max_stream_data, update.value);
    try testing.expectEqual(rx.local_max_stream_data, rx.last_sent_max_stream_data);
    try limits.expectUnnamed(held.sent.items, &.{held_uni});
    for (0..20) |_| try held.pair.poll();
    try testing.expect(!server.closed);
}

test "every one of many held streams gets its MAX_STREAM_DATA" {
    try skipUnsupported();
    const count = 400;
    var pair = limits.newPair(false, false);
    try pair.start();
    defer pair.stop();
    for (0..count) |_| _ = try pair.conn.openStream(true);
    var params = limits.unequal;
    params.initial_max_streams_bidi = 1;
    try limits.finishWithStreamLimits(&pair, params);
    pair.client.test_capture_enabled = true;
    const server = pair.accepted.?;
    server.local_max_streams_bidi = count;
    try sendFrames(server, &.{.{ .max_streams_bidi = .{ .max = count } }});
    var sent: std.ArrayList(Sent) = .empty;
    defer sent.deinit(testing.allocator);
    const deadline = nowMs() + support.exchange_timeout_ms;
    while (nowMs() < deadline and pair.conn.peer_max_streams_bidi < count) try pair.poll();
    for (0..20) |_| try pair.poll();
    try limits.takeSent(&pair.client, pair.conn, &sent);
    for (1..count) |i| {
        errdefer std.debug.print("stream {d}\n", .{4 * i});
        try testing.expect(limits.findSent(sent.items, .max_stream_data, 4 * i) != null);
    }
    try testing.expect(!server.closed);
}

test "frames from the peer do not make the client name a held stream" {
    try skipUnsupported();
    // The stream does not exist for the peer: STREAM_STATE_ERROR (RFC 9000
    // §19.5, §19.8, §19.13), and no RESET_STREAM or MAX_STREAM_DATA as answer.
    for ([_]frame.Frame{
        .{ .stream_data_blocked = .{ .stream_id = held_bidi, .limit = 0 } },
        .{ .stream = .{ .stream_id = held_bidi, .offset = 0, .fin = false, .data = "hi" } },
        .{ .stop_sending = .{ .stream_id = held_bidi, .error_code = 1 } },
    }) |f| {
        errdefer std.debug.print("frame: {s}\n", .{@tagName(f)});
        var held: Held = undefined;
        try held.start(1 << 20);
        defer held.stop();
        const conn = held.pair.conn;
        try sendFrames(held.pair.accepted.?, &.{f});
        const deadline = nowMs() + support.exchange_timeout_ms;
        while (nowMs() < deadline and !conn.closed) {
            try held.pair.poll();
            // Keep the CONNECTION_CLOSE packet for sentAppCloseCode.
            if (!conn.closed) try held.collect();
        }
        try limits.expectUnnamed(held.sent.items, &.{ held_bidi, held_uni });
        try testing.expect(conn.closed);
        try testing.expectEqual(@as(?u64, 0x05), try support.sentAppCloseCode(&held.pair.client, conn));
    }
}

test "due receive credit does not name a held stream" {
    try skipUnsupported();
    var held: Held = undefined;
    try held.start(1 << 20);
    defer held.stop();
    const conn = held.pair.conn;
    {
        const io = std.Io.Threaded.global_single_threaded.io();
        var frames: [64]u8 = undefined;
        var w: std.Io.Writer = .fixed(&frames);
        conn.mu.lockUncancelable(io);
        defer conn.mu.unlock(io);
        conn.streams_rx.getPtr(held_bidi).?.local_max_stream_data = 1 << 30;
        conn.markStreamFlowControlDirty(held_bidi);
        // This is what rides on an ACK.
        try testing.expectEqual(@as(u32, 0), conn.appendDirtyMaxStreamDataFrames(&w, 64));
        try testing.expectEqualSlices(u8, "", w.buffered());
        conn.advertiseInitialFlowControl();
    }
    try held.expectNothingNamesHeld();
}

/// Poll until `conn` reports writable streams, then take them all.
fn awaitWritable(pair: *Pair, conn: *Connection, out: *[8]u64) ![]u64 {
    const deadline = nowMs() + support.exchange_timeout_ms;
    while (nowMs() < deadline and !api.pollReady(conn).has_writable_streams) try pair.poll();
    var n: usize = 0;
    while (api.popWritableStream(conn)) |id| : (n += 1) out[n] = id;
    std.mem.sort(u64, out[0..n], {}, std.sort.asc(u64));
    return out[0..n];
}

/// Give `conn` credit with `f` and wait until it arrived.
fn grant(pair: *Pair, conn: *Connection, f: frame.Frame) !void {
    if (f == .max_data) limits.enforceConnectionLimit(pair.accepted.?, f.max_data.max);
    try sendFrames(pair.accepted.?, &.{f});
    const before = conn.pn_app.max;
    const deadline = nowMs() + support.exchange_timeout_ms;
    while (nowMs() < deadline and conn.pn_app.max == before) try pair.poll();
    for (0..5) |_| try pair.poll();
}

test "MAX_DATA and MAX_STREAM_DATA wake the streams they unblock" {
    try skipUnsupported();
    var pair = limits.newPair(false, false);
    try pair.start();
    defer pair.stop();
    try limits.finishHandshake(&pair);
    const conn = pair.conn;
    const server = pair.accepted.?;
    for (0..20) |_| try pair.poll();
    limits.enforceConnectionLimit(server, 100);
    var params = limits.unequal;
    params.initial_max_data = 100;
    params.initial_max_stream_data_bidi_remote = 150;
    try limits.applyAsPeer(conn, params, "");
    const first = try conn.openStream(true);
    const second = try conn.openStream(true);
    const idle = try conn.openStream(true);
    // The server's own limits, or it answers STREAM_DATA_BLOCKED with more.
    for ([_]u64{ first, second, idle }, [_]u64{ 150, 160, 150 }) |id, limit| try limits.enforceStreamLimit(server, id, limit);
    const data = [_]u8{0x61} ** 1000;

    // `first` was cut short, `second` was refused; both wait for MAX_DATA.
    try testing.expectEqual(@as(usize, 100), try conn.writeStream(first, &data, false));
    try testing.expectError(error.FlowControlBlocked, conn.writeStream(second, &data, false));
    try testing.expectError(error.FlowControlBlocked, conn.writeStream(second, &data, false));
    try testing.expect(!api.hasWritableStreams(conn));
    // Stream credit does not help while the connection has none.
    try grant(&pair, conn, .{ .max_stream_data = .{ .stream_id = second, .max = 160 } });
    try testing.expect(!api.hasWritableStreams(conn));
    var ids: [8]u64 = undefined;
    try grant(&pair, conn, .{ .max_data = .{ .max = 5000 } });
    try testing.expectEqualSlices(u64, &.{ first, second }, try awaitWritable(&pair, conn, &ids));

    // Now each stream reaches its own limit; `first` is stream 0.
    try testing.expectEqual(@as(usize, 50), try conn.writeStream(first, &data, false));
    try testing.expectError(error.FlowControlBlocked, conn.writeStream(first, &data, false));
    try testing.expectEqual(@as(usize, 160), try conn.writeStream(second, &data, false));
    try grant(&pair, conn, .{ .max_data = .{ .max = 6000 } });
    try testing.expect(!api.hasWritableStreams(conn));
    try limits.enforceStreamLimit(server, first, 300);
    try grant(&pair, conn, .{ .max_stream_data = .{ .stream_id = first, .max = 300 } });
    try testing.expectEqualSlices(u64, &.{first}, try awaitWritable(&pair, conn, &ids));
    try testing.expectEqual(@as(usize, 150), try conn.writeStream(first, &data, false));

    // A stream that ended while it waited is not reported.
    try conn.resetStream(second, 1);
    try grant(&pair, conn, .{ .max_stream_data = .{ .stream_id = second, .max = 300 } });
    try grant(&pair, conn, .{ .max_data = .{ .max = 7000 } });
    try testing.expect(!api.hasWritableStreams(conn));
    try testing.expectEqual(@as(usize, 150), try conn.writeStream(idle, &data, false));

    // Nor does a retired one stay in either list.
    const waiting = try conn.openStream(false);
    const reported = try conn.openStream(false);
    for ([_]u64{ waiting, reported }) |id| {
        try limits.enforceStreamLimit(server, id, 100_000);
        conn.stream_txs.getPtr(id).?.peer_max_stream_data = 10;
        try testing.expectEqual(@as(usize, 10), try conn.writeStream(id, &data, false));
    }
    try grant(&pair, conn, .{ .max_stream_data = .{ .stream_id = reported, .max = 20 } });
    try testing.expect(api.hasWritableStreams(conn));
    for ([_]u64{ waiting, reported }) |id| {
        try conn.resetStream(id, 1);
        try testing.expect(conn.isStreamRetired(id));
        try testing.expect(std.mem.indexOfScalar(u64, conn.blocked_streams.items, id) == null);
    }
    try testing.expect(!api.hasWritableStreams(conn));
}

test "MAX_STREAMS wakes streams held since the handshake" {
    try skipUnsupported();
    // The application does not have to try: opening the streams was enough.
    {
        var held: Held = undefined;
        try held.start(1 << 20);
        defer held.stop();
        const conn = held.pair.conn;
        for (0..20) |_| try held.pair.poll();
        try testing.expect(!api.hasWritableStreams(conn));
        try held.allow();
        var ids: [8]u64 = undefined;
        try testing.expectEqualSlices(u64, &.{ held_uni, held_bidi }, try awaitWritable(&held.pair, conn, &ids));
        for ([_]u64{ held_bidi, held_uni }) |id| {
            try testing.expectEqual(@as(usize, 1), try conn.writeStream(id, "x", false));
        }
    }
    // Without data credit a write still has to wait, but a FIN does not.
    {
        var held: Held = undefined;
        try held.start(null);
        defer held.stop();
        const conn = held.pair.conn;
        conn.peer_max_data = 0;
        try testing.expectError(error.FlowControlBlocked, conn.closeStream(held_uni, 0));
        try held.allow();
        var ids: [8]u64 = undefined;
        try testing.expectEqualSlices(u64, &.{held_uni}, try awaitWritable(&held.pair, conn, &ids));
        try conn.closeStream(held_uni, 0);
        try grant(&held.pair, conn, .{ .max_data = .{ .max = 1 << 30 } });
        try testing.expectEqualSlices(u64, &.{held_bidi}, try awaitWritable(&held.pair, conn, &ids));
    }
}

const ServerRun = struct {
    ep: *api.QuicEndpoint,
    conn: *Connection,
    result: anyerror!void = {},
    done: std.atomic.Value(bool) = .init(false),

    fn serve(self: *ServerRun) void {
        var server = h3s.H3Server.init(std.heap.page_allocator);
        // Nothing can be found here.
        server.document_root = "/dev/null";
        self.result = server.serveConnection(self.ep, self.conn);
        self.done.store(true, .release);
    }
};

/// Read client stream `id` until `want` bytes arrived. A second thread polls
/// the server endpoint.
fn readFromServer(run: *ServerRun, pair: *Pair, id: u64, buf: []u8, want: usize) !usize {
    var n: usize = 0;
    const deadline = nowMs() + support.exchange_timeout_ms;
    while (n < want and nowMs() < deadline) {
        try pair.pollClient();
        n += pair.conn.readStream(id, buf[n..]) catch |err| switch (err) {
            error.WouldBlock, error.InvalidStream => 0,
            error.ConnectionClosed => return err,
        };
        if (run.done.load(.acquire)) {
            try run.result;
            return error.ServerEnded;
        }
    }
    return n;
}

test "the H3 server answers a client that gives it no credit for its own streams" {
    try skipUnsupported();
    // GET / with the QPACK static table: prefix, :method GET, :scheme https,
    // :path /.
    const request = [_]u8{ 0x01, 0x05, 0x00, 0x00, 0xc0 | 17, 0xc0 | 23, 0xc0 | 1 };
    for ([_]bool{ false, true }) |streams_allowed| {
        errdefer std.debug.print("uni streams allowed: {}\n", .{streams_allowed});
        var pair = limits.newPair(false, false);
        try pair.start();
        defer pair.stop();
        try limits.finishHandshake(&pair);
        for (0..20) |_| try pair.poll();
        const conn = pair.conn;
        var params = limits.unequal;
        // Either no stream may be opened, or no data sent on one.
        params.initial_max_streams_uni = if (streams_allowed) 3 else null;
        params.initial_max_stream_data_uni = if (streams_allowed) null else limits.uni;
        try limits.applyAsPeer(pair.accepted.?, params, "");

        var run = ServerRun{ .ep = &pair.server, .conn = pair.accepted.? };
        const thread = try std.Thread.spawn(.{}, ServerRun.serve, .{&run});
        defer {
            // The server returns when its client is gone.
            api.closeConnection(conn, 0) catch |err| std.debug.print("close: {s}\n", .{@errorName(err)});
            thread.join();
        }
        const id = try conn.openStream(true);
        try testing.expectEqual(request.len, try conn.writeStream(id, &request, true));
        var buf: [64]u8 = undefined;
        // HEADERS with :status 404 and content-length 0.
        const answer = [_]u8{ 0x01, 0x06, 0x00, 0x00, 0xc0 | 27, 0x54, 0x01, '0' };
        const n = try readFromServer(&run, &pair, id, &buf, answer.len);
        try testing.expectEqualSlices(u8, &answer, buf[0..n]);

        // Credit arrives: the control stream with SETTINGS, then QPACK.
        if (streams_allowed) {
            for ([_]u64{ 3, 7, 11 }) |sid| {
                try sendFrames(conn, &.{.{ .max_stream_data = .{ .stream_id = sid, .max = 100 } }});
            }
        } else try sendFrames(conn, &.{.{ .max_streams_uni = .{ .max = 3 } }});
        for ([_]u64{ 3, 7, 11 }, [_][]const u8{ &.{ 0, 4, 0 }, &.{2}, &.{3} }) |sid, want| {
            const got = try readFromServer(&run, &pair, sid, &buf, want.len);
            try testing.expectEqualSlices(u8, want, buf[0..got]);
        }
    }
}
