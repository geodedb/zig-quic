// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 CodePros
//
//! Connection-level receive credit (RFC 9000 §4.1) follows the bytes that the
//! application consumed or the connection discarded, not the bytes received
//! or asked for. These tests drive real endpoints: a peer cannot make us
//! buffer more than the configured window, and no transfer stalls because
//! credit was lost, withheld or never returned.

const std = @import("std");
const testing = std.testing;
const support = @import("peer_auth_support.zig");
const limits = @import("peer_limits_support.zig");
const frame = @import("quic_frame");
const packet = @import("quic_packet");

const api = support.api;
const Connection = api.Connection;
const Pair = support.Pair;
const nowMs = support.nowMs;
const skipUnsupported = support.skipUnsupported;

const flow_control_error: u64 = 0x03;
const final_size_error: u64 = 0x06;
/// Bound for transfers that lose packets: probe timeouts back off, and busy
/// hosts inflate the RTT they derive from. A stall never finishes.
const transfer_timeout_ms: i64 = 240_000;

fn newPair(max_data: u64, max_stream_data: u64) Pair {
    var pair = limits.newPair(false, false);
    inline for (.{ &pair.server_cfg, &pair.client_cfg }) |c| {
        c.max_data = max_data;
        c.max_stream_data = max_stream_data;
    }
    return pair;
}

/// Deliver `frames` from `from` to `to` in one packet.
fn deliver(pair: *Pair, from: *Connection, to: *Connection, frames: []const frame.Frame) !void {
    const before = to.pn_app.max;
    try limits.sendFrames(from, frames);
    const deadline = nowMs() + support.exchange_timeout_ms;
    while (to.pn_app.max == before and !to.closed) {
        if (nowMs() >= deadline) return error.PacketNotDelivered;
        try pair.poll();
    }
    for (0..5) |_| try pair.poll();
}

fn stream(id: u64, offset: u64, data: []const u8) frame.Frame {
    return .{ .stream = .{ .stream_id = id, .offset = offset, .fin = false, .data = data } };
}

fn resetFrame(id: u64, final_size: u64) frame.Frame {
    return .{ .reset_stream = .{ .stream_id = id, .error_code = 1, .final_size = final_size } };
}

/// Wait until `c` received `total` bytes of stream data.
fn awaitReceived(pair: *Pair, c: *Connection, total: u64) !void {
    const deadline = nowMs() + support.exchange_timeout_ms;
    while (c.conn_recv_highest_total < total) {
        if (nowMs() >= deadline) return error.DataNotReceived;
        try pair.poll();
    }
}

fn writeAll(pair: *Pair, c: *Connection, id: u64, len: usize) !void {
    const data = [_]u8{0x61} ** 1000;
    var off: usize = 0;
    const deadline = nowMs() + support.exchange_timeout_ms;
    while (off < len) {
        if (nowMs() >= deadline) return error.WriteTimeout;
        off += c.writeStream(id, data[0..@min(data.len, len - off)], false) catch |err| switch (err) {
            error.FlowControlBlocked => 0,
            else => return err,
        };
        try pair.poll();
    }
}

/// teardownStream wants Connection.mu held.
fn teardown(c: *Connection, id: u64) void {
    c.lockForEndpoint();
    defer c.mu.unlock(std.Io.Threaded.global_single_threaded.io());
    c.teardownStream(id);
}

/// Make `c` ignore STOP_SENDING for `id`, like a peer that goes on sending.
/// Its own bookkeeping does not know of the frames that a test makes up.
fn ignoreStop(c: *Connection, id: u64) void {
    if (id == 0) c.stream_send_state = .DataSent else c.stream_txs.getPtr(id).?.state = .DataSent;
}

fn dropPacket(_: *anyopaque, _: *Connection, data: []const u8) anyerror!usize {
    return data.len;
}

/// Tear `id` down without the peer hearing of it, now or later.
fn teardownUnheard(c: *Connection, id: u64) void {
    const ctx = c.sender_ctx.?;
    const send_fn = c.sender_fn.?;
    c.setSender(ctx, dropPacket);
    defer c.setSender(ctx, send_fn);
    teardown(c, id);
    c.deinitControlTracking();
}

/// Sees the MAX_DATA frames a connection sends and loses some of them.
const Tap = struct {
    inner_ctx: *anyopaque,
    inner_fn: *const fn (ctx: *anyopaque, c: *Connection, data: []const u8) anyerror!usize,
    /// Lose this many packets with MAX_DATA, then every `lose_every`th.
    lose_first: usize = 0,
    lose_every: usize = 0,
    seen: usize = 0,
    lost: usize = 0,
    /// Packets whose frames do not parse.
    malformed: usize = 0,

    fn install(self: *Tap, c: *Connection) void {
        self.inner_ctx = c.sender_ctx.?;
        self.inner_fn = c.sender_fn.?;
        c.setSender(@ptrCast(self), send);
    }

    fn carriesMaxData(self: *Tap, c: *Connection, data: []const u8) bool {
        const keys = c.app_tx_keys orelse return false;
        const dec = packet.decodeShortProtected(testing.allocator, data, c.shortHeaderDcid().len, keys, c.pn_app_tx) catch return false;
        defer testing.allocator.free(dec.payload);
        var off: usize = 0;
        while (off < dec.payload.len) {
            const got = frame.decodeOne(dec.payload[off..]) catch {
                self.malformed += 1;
                return false;
            };
            off += got.n;
            if (got.f == .max_data) return true;
        }
        return false;
    }

    fn send(raw: *anyopaque, c: *Connection, data: []const u8) anyerror!usize {
        const self: *Tap = @ptrCast(@alignCast(raw));
        if (self.carriesMaxData(c, data)) {
            self.seen += 1;
            if (self.seen <= self.lose_first or (self.lose_every > 0 and self.seen % self.lose_every == 0)) {
                self.lost += 1;
                return data.len;
            }
        }
        return self.inner_fn(self.inner_ctx, c, data);
    }
};

test "unread data and DATA_BLOCKED do not raise the limit" {
    try skipUnsupported();
    const window = 4096;
    var pair = newPair(window, 1 << 16);
    try pair.start();
    defer pair.stop();
    try limits.finishHandshake(&pair);
    const server = pair.accepted.?;
    const id = try pair.conn.openStream(true);
    try writeAll(&pair, pair.conn, id, window);
    try awaitReceived(&pair, server, window);
    try testing.expectError(error.FlowControlBlocked, pair.conn.writeStream(id, "x", false));

    for ([_]u64{ window, window - 1, 0 }) |claimed| {
        try deliver(&pair, pair.conn, server, &.{.{ .data_blocked = .{ .limit = claimed } }});
        try testing.expectEqual(@as(u64, window), server.local_max_data);
        try testing.expectEqual(@as(u64, window), pair.conn.peer_max_data);
    }
    pair.server.test_capture_enabled = true;
    try deliver(&pair, pair.conn, server, &.{stream(id, window, "x")});
    try testing.expect(server.closed);
    try testing.expectEqual(@as(?u64, flow_control_error), try support.sentAppCloseCode(&pair.server, server));
}

test "reading grants credit, also through readAnyStream" {
    try skipUnsupported();
    const window = 4096;
    for ([_]bool{ false, true }) |any| {
        errdefer std.debug.print("readAnyStream: {}\n", .{any});
        var pair = newPair(window, 1 << 16);
        try pair.start();
        defer pair.stop();
        try limits.finishHandshake(&pair);
        const server = pair.accepted.?;
        const id = try pair.conn.openStream(true);
        for (1..4) |round| {
            try writeAll(&pair, pair.conn, id, window);
            try awaitReceived(&pair, server, round * window);
            var buf: [window]u8 = undefined;
            var got: usize = 0;
            while (got < window) {
                got += if (any) (try server.readAnyStream(&buf)).n else try server.readStream(id, &buf);
            }
            try testing.expectEqual(round * window, server.conn_consumed_total);
            const deadline = nowMs() + support.exchange_timeout_ms;
            while (nowMs() < deadline and pair.conn.peer_max_data < (round + 1) * window) try pair.poll();
            try testing.expectEqual((round + 1) * window, pair.conn.peer_max_data);
        }
    }
}

test "retransmitted and overlapping data counts once" {
    try skipUnsupported();
    var pair = newPair(4096, 4096);
    try pair.start();
    defer pair.stop();
    try limits.finishHandshake(&pair);
    const server = pair.accepted.?;
    const id = try pair.conn.openStream(true);
    const steps = [_]struct { offset: u64, len: usize, total: u64 }{
        .{ .offset = 0, .len = 10, .total = 10 },
        .{ .offset = 0, .len = 10, .total = 10 },
        .{ .offset = 5, .len = 10, .total = 15 },
        // A gap counts at once, and filling it adds nothing.
        .{ .offset = 30, .len = 10, .total = 40 },
        .{ .offset = 15, .len = 15, .total = 40 },
        .{ .offset = 0, .len = 40, .total = 40 },
    };
    const data = [_]u8{0x61} ** 40;
    for (steps) |s| {
        try deliver(&pair, pair.conn, server, &.{stream(id, s.offset, data[0..s.len])});
        try testing.expectEqual(s.total, server.conn_recv_highest_total);
        try testing.expectEqual(@as(u64, 0), server.conn_consumed_total);
    }
    var buf: [64]u8 = undefined;
    try testing.expectEqual(@as(usize, 40), try server.readStream(id, &buf));
    try deliver(&pair, pair.conn, server, &.{stream(id, 0, &data)});
    try testing.expectEqual(@as(u64, 40), server.conn_consumed_total);
}

/// Bytes 0-10 and 20-30 of a stream, so that 10-20 is missing.
fn sendWithGap(pair: *Pair, id: u64) !void {
    try deliver(pair, pair.conn, pair.accepted.?, &.{ stream(id, 0, "0123456789"), stream(id, 20, "0123456789") });
    try testing.expectEqual(@as(u64, 30), pair.accepted.?.conn_recv_highest_total);
    try testing.expectEqual(@as(u64, 0), pair.accepted.?.conn_consumed_total);
}

test "RESET_STREAM returns what it discards, and reading the rest" {
    try skipUnsupported();
    var pair = newPair(4096, 4096);
    try pair.start();
    defer pair.stop();
    try limits.finishHandshake(&pair);
    const server = pair.accepted.?;
    const id = try pair.conn.openStream(true);
    try sendWithGap(&pair, id);
    // Ten bytes stay readable; the other forty of the final size do not.
    try deliver(&pair, pair.conn, server, &.{resetFrame(id, 50)});
    try testing.expectEqual(@as(u64, 50), server.conn_recv_highest_total);
    try testing.expectEqual(@as(u64, 40), server.conn_consumed_total);
    try testing.expectEqual(@as(usize, 0), server.streams_rx.getPtr(id).?.bufs.items.len);
    // Late data and a repeated reset change nothing.
    try deliver(&pair, pair.conn, server, &.{ stream(id, 10, "0123456789"), resetFrame(id, 50) });
    try testing.expectEqual(@as(u64, 40), server.conn_consumed_total);
    var buf: [64]u8 = undefined;
    try testing.expectEqual(@as(usize, 10), try server.readStream(id, &buf));
    try testing.expectEqual(@as(u64, 50), server.conn_consumed_total);
    // Releasing the stream finds nothing left to return.
    _ = try server.writeStream(id, "x", false);
    try server.resetStream(id, 1);
    try testing.expect(server.isStreamRetired(id));
    try deliver(&pair, pair.conn, server, &.{ stream(id, 10, "0123456789"), resetFrame(id, 50) });
    try testing.expectEqual(@as(u64, 50), server.conn_recv_highest_total);
    try testing.expectEqual(@as(u64, 50), server.conn_consumed_total);

    // The peer learns of credit from a reset at once: nobody may read again.
    try deliver(&pair, pair.conn, server, &.{resetFrame(try pair.conn.openStream(true), 4000)});
    try testing.expectEqual(@as(u64, 4050 + 4096), pair.conn.peer_max_data);
}

test "aborting a stream returns its unread data once" {
    try skipUnsupported();
    // The peer reset the stream; then our send side ends too and the state,
    // with ten bytes nobody read, is released.
    for ([_]bool{ false, true }) |by_peer| {
        errdefer std.debug.print("STOP_SENDING: {}\n", .{by_peer});
        var pair = newPair(4096, 4096);
        try pair.start();
        defer pair.stop();
        try limits.finishHandshake(&pair);
        const server = pair.accepted.?;
        const id = try pair.conn.openStream(true);
        try sendWithGap(&pair, id);
        _ = try server.writeStream(id, "x", false);
        try deliver(&pair, pair.conn, server, &.{resetFrame(id, 30)});
        try testing.expectEqual(@as(u64, 20), server.conn_consumed_total);
        const stop = frame.Frame{ .stop_sending = .{ .stream_id = id, .error_code = 1 } };
        if (by_peer) try deliver(&pair, pair.conn, server, &.{stop}) else try server.resetStream(id, 1);
        try testing.expect(server.isStreamRetired(id));
        try testing.expectEqual(@as(u64, 30), server.conn_consumed_total);
        try deliver(&pair, pair.conn, server, &.{ stop, resetFrame(id, 30) });
        try testing.expectEqual(@as(u64, 30), server.conn_consumed_total);
        try testing.expectEqual(@as(u64, 30), server.conn_recv_highest_total);
    }
}

test "data for a stream torn down early is counted and returned" {
    try skipUnsupported();
    var pair = newPair(4096, 4096);
    try pair.start();
    defer pair.stop();
    try limits.finishHandshake(&pair);
    const server = pair.accepted.?;
    const id = try pair.conn.openStream(true);
    try sendWithGap(&pair, id);
    ignoreStop(pair.conn, id);
    teardown(server, id);
    try testing.expectEqual(@as(u64, 30), server.conn_consumed_total);
    const steps = [_]struct { f: frame.Frame, total: u64 }{
        .{ .f = stream(id, 10, "0123456789"), .total = 30 },
        .{ .f = stream(id, 30, "0123456789"), .total = 40 },
        .{ .f = stream(id, 30, "0123456789"), .total = 40 },
        .{ .f = resetFrame(id, 3000), .total = 3000 },
        .{ .f = resetFrame(id, 3000), .total = 3000 },
        .{ .f = stream(id, 40, "0123456789"), .total = 3000 },
    };
    for (steps) |s| {
        try deliver(&pair, pair.conn, server, &.{s.f});
        try testing.expectEqual(s.total, server.conn_recv_highest_total);
        try testing.expectEqual(s.total, server.conn_consumed_total);
    }
    try testing.expect(server.isStreamRetired(id));
    try testing.expect(!server.closed);
    // The peer has the credit without asking for it.
    try testing.expectEqual(@as(u64, 3000 + 4096), pair.conn.peer_max_data);
}

test "a stream torn down early still has limits" {
    try skipUnsupported();
    const cases = [_]struct { f: frame.Frame, code: u64 }{
        .{ .f = stream(0, 2000, "x"), .code = flow_control_error },
        .{ .f = resetFrame(0, 2001), .code = flow_control_error },
        .{ .f = resetFrame(0, 29), .code = final_size_error },
    };
    for (cases) |case| {
        errdefer std.debug.print("{any}\n", .{case.f});
        var pair = newPair(4096, 2000);
        try pair.start();
        defer pair.stop();
        try limits.finishHandshake(&pair);
        const server = pair.accepted.?;
        try testing.expectEqual(@as(u64, 0), try pair.conn.openStream(true));
        try sendWithGap(&pair, 0);
        ignoreStop(pair.conn, 0);
        teardown(server, 0);
        pair.server.test_capture_enabled = true;
        try deliver(&pair, pair.conn, server, &.{case.f});
        try testing.expect(server.closed);
        try testing.expectEqual(@as(?u64, case.code), try support.sentAppCloseCode(&pair.server, server));
    }
}

test "a stream torn down early takes no more writes" {
    try skipUnsupported();
    for ([_]bool{ false, true }) |second| {
        errdefer std.debug.print("second stream: {}\n", .{second});
        var pair = newPair(4096, 4096);
        try pair.start();
        defer pair.stop();
        try limits.finishHandshake(&pair);
        const server = pair.accepted.?;
        var id = try pair.conn.openStream(true);
        if (second) id = try pair.conn.openStream(true);
        const data = [_]u8{0x61} ** 100;
        try deliver(&pair, pair.conn, server, &.{stream(id, 0, &data)});
        ignoreStop(pair.conn, id);
        teardown(server, id);
        // New state would count what the peer sends from offset 0 again.
        try testing.expectError(error.StreamStopped, server.writeStream(id, "x", false));
        try testing.expectError(error.StreamStopped, server.closeStream(id, 0));
        try testing.expectError(error.StreamStopped, server.resetStream(id, 0));
        try testing.expect(server.isStreamRetired(id));
        try deliver(&pair, pair.conn, server, &.{stream(id, 100, &data)});
        try testing.expectEqual(@as(u64, 200), server.conn_recv_highest_total);
        try testing.expectEqual(@as(u64, 200), server.conn_consumed_total);
    }
}

test "streams the application abandons do not use up the connection" {
    try skipUnsupported();
    const window = 4096;
    var pair = newPair(window, 1 << 16);
    try pair.start();
    defer pair.stop();
    try limits.finishHandshake(&pair);
    const server = pair.accepted.?;
    // Each stream sends more than a window after the server gave up on it.
    for (0..8) |i| {
        const id = try pair.conn.openStream(true);
        try writeAll(&pair, pair.conn, id, 1000);
        try awaitReceived(&pair, server, i * 9000 + 1000);
        teardownUnheard(server, id);
        try writeAll(&pair, pair.conn, id, 8000);
        try pair.conn.closeStream(id, 0);
    }
    try awaitReceived(&pair, server, 8 * 9000);
    try testing.expectEqual(@as(u64, 8 * 9000), server.conn_consumed_total);
}

test "DATA_BLOCKED brings a lost MAX_DATA back, once per packet at most" {
    try skipUnsupported();
    const window = 4096;
    var pair = newPair(window, 1 << 16);
    try pair.start();
    defer pair.stop();
    try limits.finishHandshake(&pair);
    const server = pair.accepted.?;
    for (0..20) |_| try pair.poll();
    const id = try pair.conn.openStream(true);
    try writeAll(&pair, pair.conn, id, window);
    try awaitReceived(&pair, server, window);
    var tap = Tap{ .inner_ctx = undefined, .inner_fn = undefined, .lose_first = 1 };
    tap.install(server);
    var buf: [window]u8 = undefined;
    try testing.expectEqual(@as(usize, window), try server.readStream(id, &buf));
    try testing.expectEqual(@as(usize, 1), tap.lost);
    try testing.expectEqual(@as(u64, 2 * window), server.local_max_data);
    try testing.expectEqual(@as(u64, window), pair.conn.peer_max_data);

    // Without the record of what was lost, only the answer can bring it back.
    server.deinitControlTracking();
    const blocked = [_]frame.Frame{.{ .data_blocked = .{ .limit = window } }} ** 30;
    try limits.sendFrames(pair.conn, &blocked);
    const deadline = nowMs() + support.exchange_timeout_ms;
    while (nowMs() < deadline and pair.conn.peer_max_data == window) try pair.poll();
    try testing.expectEqual(@as(u64, 2 * window), pair.conn.peer_max_data);
    // The lost one, the answer, and at most one retransmission.
    try testing.expect(tap.seen <= 3);
    try testing.expectEqual(@as(u64, 2 * window), server.local_max_data);
}

test "a lost MAX_DATA reaches a sender that only waits" {
    try skipUnsupported();
    const window = 4096;
    var pair = newPair(window, 1 << 16);
    try pair.start();
    defer pair.stop();
    try limits.finishHandshake(&pair);
    const server = pair.accepted.?;
    for (0..20) |_| try pair.poll();
    const id = try pair.conn.openStream(true);
    // The last write takes the last credit, so no DATA_BLOCKED is sent.
    try writeAll(&pair, pair.conn, id, window);
    try awaitReceived(&pair, server, window);
    var tap = Tap{ .inner_ctx = undefined, .inner_fn = undefined, .lose_first = 1 };
    tap.install(server);
    var buf: [window]u8 = undefined;
    try testing.expectEqual(@as(usize, window), try server.readStream(id, &buf));
    try testing.expectEqual(@as(usize, 1), tap.lost);
    const deadline = nowMs() + transfer_timeout_ms;
    while (nowMs() < deadline and !api.hasWritableStreams(pair.conn)) try pair.poll();
    try testing.expectEqual(@as(?u64, id), api.popWritableStream(pair.conn));
}

/// One stream from `sender` to `receiver`. The sender writes until it is out
/// of credit and then waits for the writable event; the receiver reads
/// `read_size` bytes per round, so it is the slower side.
const Transfer = struct {
    pair: *Pair,
    sender: *Connection,
    receiver: *Connection,
    window: u64,
    size: usize,
    read_size: usize,
    sent: usize = 0,
    received: usize = 0,
    reads: usize = 0,
    ready: bool = true,

    fn byteAt(off: usize) u8 {
        return @truncate(off *% 31 +% (off >> 8));
    }

    fn write(self: *Transfer, id: u64) !void {
        var chunk: [1300]u8 = undefined;
        while (self.ready and self.sent < self.size) {
            const len = @min(chunk.len, self.size - self.sent);
            for (chunk[0..len], self.sent..) |*b, off| b.* = byteAt(off);
            const n = self.sender.writeStream(id, chunk[0..len], self.sent + len == self.size) catch |err| switch (err) {
                error.FlowControlBlocked => {
                    self.ready = false;
                    break;
                },
                else => return err,
            };
            if (n == 0) break;
            self.sent += n;
        }
        if (api.popWritableStream(self.sender) != null) self.ready = true;
    }

    fn read(self: *Transfer, id: u64) !bool {
        var buf: [4096]u8 = undefined;
        // No data yet, or not even the stream.
        const n = self.receiver.readStream(id, buf[0..self.read_size]) catch |err| switch (err) {
            error.WouldBlock, error.InvalidStream => return false,
            error.ConnectionClosed => return err,
        };
        if (n == 0) return true;
        self.reads += 1;
        for (buf[0..n], self.received..) |b, off| try testing.expectEqual(byteAt(off), b);
        self.received += n;
        return false;
    }

    fn run(self: *Transfer) !void {
        errdefer std.debug.print("{s} sends: sent {d}, read {d} of {d}, limit {d}\n", .{ @tagName(self.sender.role), self.sent, self.received, self.size, self.sender.peer_max_data });
        const id = try self.sender.openStream(true);
        const deadline = nowMs() + transfer_timeout_ms;
        while (true) {
            if (nowMs() >= deadline) return error.TransferStalled;
            try self.write(id);
            try self.pair.poll();
            try testing.expect(self.receiver.conn_recv_highest_total - self.receiver.conn_consumed_total <= self.window);
            if (try self.read(id)) break;
        }
        try testing.expectEqual(self.size, self.received);
        try testing.expectEqual(@as(u64, self.size), self.receiver.conn_consumed_total);
    }
};

test "long transfers through a small window finish in both directions" {
    try skipUnsupported();
    const cases = [_]struct { window: u64, stream_window: u64, size: usize, read_size: usize, lose_every: usize = 0 }{
        .{ .window = 16 * 1024, .stream_window = 1 << 20, .size = 2 << 20, .read_size = 4096 },
        .{ .window = 1 << 20, .stream_window = 16 * 1024, .size = 1 << 20, .read_size = 4096 },
        // Smaller than one packet, and smaller than eight bytes.
        .{ .window = 500, .stream_window = 1 << 16, .size = 100_000, .read_size = 4096 },
        .{ .window = 7, .stream_window = 5, .size = 1000, .read_size = 4096 },
        // A reader that takes little at a time.
        .{ .window = 4096, .stream_window = 1 << 16, .size = 100_000, .read_size = 100 },
        // Every third MAX_DATA is lost.
        .{ .window = 4096, .stream_window = 1 << 16, .size = 100_000, .read_size = 4096, .lose_every = 3 },
    };
    for (cases) |case| for ([_]bool{ true, false }) |client_sends| {
        errdefer std.debug.print("{any}\n", .{case});
        var pair = newPair(case.window, case.stream_window);
        try pair.start();
        defer pair.stop();
        try limits.finishHandshake(&pair);
        const server = pair.accepted.?;
        const receiver = if (client_sends) server else pair.conn;
        var tap = Tap{ .inner_ctx = undefined, .inner_fn = undefined, .lose_every = case.lose_every };
        tap.install(receiver);
        var transfer = Transfer{
            .pair = &pair,
            .sender = if (client_sends) pair.conn else server,
            .receiver = receiver,
            .window = case.window,
            .size = case.size,
            .read_size = case.read_size,
        };
        try transfer.run();
        if (case.lose_every > 0) try testing.expect(tap.lost > 0);
    };
}

test "MAX_DATA goes out per share of the window, not per read" {
    try skipUnsupported();
    const window = 64 * 1024;
    const size = 1 << 20;
    var pair = newPair(window, 1 << 21);
    try pair.start();
    defer pair.stop();
    try limits.finishHandshake(&pair);
    const server = pair.accepted.?;
    for (0..20) |_| try pair.poll();
    var tap = Tap{ .inner_ctx = undefined, .inner_fn = undefined };
    tap.install(server);
    var transfer = Transfer{ .pair = &pair, .sender = pair.conn, .receiver = server, .window = window, .size = size, .read_size = 500 };
    try transfer.run();
    try testing.expect(transfer.reads >= size / 500);
    // One update per eighth of the window. The margin covers updates sent
    // again because a slow host took them for lost.
    const updates = size / (window / 8);
    try testing.expect(tap.seen >= size / window);
    try testing.expect(tap.seen <= updates + updates / 4);
}

test "the configured limits are advertised and enforced" {
    try skipUnsupported();
    for ([_]bool{ true, false }) |client_sends| {
        errdefer std.debug.print("client sends: {}\n", .{client_sends});
        var pair = newPair(7000, 3000);
        pair.client_cfg.max_data = 5000;
        pair.client_cfg.max_stream_data = 2000;
        try pair.start();
        defer pair.stop();
        try limits.finishHandshake(&pair);
        const server = pair.accepted.?;
        const sender = if (client_sends) pair.conn else server;
        const receiver = if (client_sends) server else pair.conn;
        const max_data: u64 = if (client_sends) 7000 else 5000;
        const max_stream: u64 = if (client_sends) 3000 else 2000;
        try testing.expectEqual(max_data, sender.peer_max_data);
        const got = sender.peer_stream_limits.?;
        for ([_]u64{ got.bidi_local, got.bidi_remote, got.uni }) |limit| try testing.expectEqual(max_stream, limit);
        for ([_]bool{ true, false }) |bidi| {
            const id = try sender.openStream(bidi);
            try writeAll(&pair, sender, id, @intCast(max_stream));
            try testing.expectError(error.FlowControlBlocked, sender.writeStream(id, "x", false));
        }
        const ep = if (client_sends) &pair.server else &pair.client;
        ep.test_capture_enabled = true;
        const id = try sender.openStream(true);
        try deliver(&pair, sender, receiver, &.{stream(id, max_stream, "x")});
        try testing.expect(receiver.closed);
        try testing.expectEqual(@as(?u64, flow_control_error), try support.sentAppCloseCode(ep, receiver));
    }
}

test "a limit beyond the largest offset still connects and transfers" {
    try skipUnsupported();
    const max = std.math.maxInt(u64);
    var pair = newPair(max, max);
    try pair.start();
    defer pair.stop();
    try limits.finishHandshake(&pair);
    try testing.expectEqual(@as(u64, (1 << 62) - 1), pair.conn.peer_max_data);
    const server = pair.accepted.?;
    var tap = Tap{ .inner_ctx = undefined, .inner_fn = undefined };
    tap.install(server);
    var transfer = Transfer{ .pair = &pair, .sender = pair.conn, .receiver = server, .window = max, .size = 100_000, .read_size = 4096 };
    try transfer.run();
    try testing.expectEqual(@as(usize, 0), tap.malformed);
    // As if the peer had sent far more: the limit stays one a frame can carry.
    server.local_max_data = 1 << 61;
    server.creditConnection(1 << 61);
    try testing.expectEqual(@as(u64, (1 << 62) - 1), server.local_max_data);
}
