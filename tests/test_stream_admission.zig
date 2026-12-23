// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 CodePros
//
//! Which streams a peer may name, and what that costs us. These tests drive
//! real endpoints: a frame for a stream that cannot exist closes the
//! connection and leaves no state, each stream waits for accept once, and
//! memory that runs out never loses data silently.

const std = @import("std");
const testing = std.testing;
const support = @import("peer_auth_support.zig");
const limits = @import("peer_limits_support.zig");
const frame = @import("quic_frame");

const api = support.api;
const Connection = api.Connection;
const Pair = support.Pair;
const nowMs = support.nowMs;
const skipUnsupported = support.skipUnsupported;

const internal_error: u64 = 0x01;
const stream_limit_error: u64 = 0x04;
const stream_state_error: u64 = 0x05;
/// Streams of each type that an endpoint lets its peer open.
const stream_limit: u64 = 1000;

fn startPair(pair: *Pair) !void {
    pair.* = limits.newPair(false, false);
    try pair.start();
    errdefer pair.stop();
    try limits.finishHandshake(pair);
    // Let the frames that follow the handshake arrive.
    for (0..5) |_| try pair.poll();
}

/// Deliver `payload` from `from` to `to` in one packet.
fn deliverBytes(pair: *Pair, from: *Connection, to: *Connection, payload: []const u8) !void {
    const pn = from.pn_app_tx;
    support.sendAppFrames(from, payload);
    const deadline = nowMs() + support.exchange_timeout_ms;
    while (to.pn_app.max < pn and !to.closed) {
        if (nowMs() >= deadline) return error.PacketNotDelivered;
        try pair.poll();
    }
}

fn deliver(pair: *Pair, from: *Connection, to: *Connection, frames: []const frame.Frame) !void {
    var buf: [256]u8 = undefined;
    var w: std.Io.Writer = .fixed(&buf);
    for (frames) |f| _ = try f.write(&w);
    try deliverBytes(pair, from, to, buf[0..w.end]);
}

fn stream(id: u64, offset: u64, data: []const u8, fin: bool) frame.Frame {
    return .{ .stream = .{ .stream_id = id, .offset = offset, .fin = fin, .data = data } };
}

fn reset(id: u64) frame.Frame {
    return .{ .reset_stream = .{ .stream_id = id, .error_code = 1, .final_size = 0 } };
}

fn blocked(id: u64) frame.Frame {
    return .{ .stream_data_blocked = .{ .stream_id = id, .limit = 0 } };
}

fn maxData(id: u64) frame.Frame {
    return .{ .max_stream_data = .{ .stream_id = id, .max = 1 << 40 } };
}

fn hasState(c: *const Connection, id: u64) bool {
    return c.streams_rx.contains(id) or (c.stream_txs_init and c.stream_txs.contains(id));
}

const FrameKind = enum { stream, reset, blocked, max_data };

fn frameFor(kind: FrameKind, id: u64) frame.Frame {
    return switch (kind) {
        .stream => stream(id, 0, "x", false),
        .reset => reset(id),
        .blocked => blocked(id),
        .max_data => maxData(id),
    };
}

/// A frame of `kind` for stream `id` must close the connection of the receiver
/// with `code` and leave no receive state.
fn expectRefused(kind: FrameKind, id: u64, code: u64, to_server: bool, prepare: ?*const fn (*Connection) anyerror!void) !void {
    errdefer std.debug.print("{s} for stream {d}, to the server: {}\n", .{ @tagName(kind), id, to_server });
    var pair: Pair = undefined;
    try startPair(&pair);
    defer pair.stop();
    const server = pair.accepted.?;
    const receiver = if (to_server) server else pair.conn;
    const ep = if (to_server) &pair.server else &pair.client;
    if (prepare) |f| try f(receiver);
    ep.test_capture_enabled = true;
    const had_state = receiver.streams_rx.contains(id);
    try deliver(&pair, if (to_server) pair.conn else server, receiver, &.{frameFor(kind, id)});
    try testing.expect(receiver.closed);
    try testing.expectEqual(@as(?u64, code), try support.sentAppCloseCode(ep, receiver));
    try testing.expectEqual(had_state, receiver.streams_rx.contains(id));
    try testing.expect(!receiver.hasIncomingStreams());
}

test "frames for a local stream that was never opened are STREAM_STATE_ERROR" {
    try skipUnsupported();
    for (std.enums.values(FrameKind)) |kind| {
        try expectRefused(kind, 1, stream_state_error, true, null);
        try expectRefused(kind, 0, stream_state_error, false, null);
    }
}

fn openUni(c: *Connection) anyerror!void {
    _ = try c.openStream(false);
}

test "frames of a sender on our send-only stream are STREAM_STATE_ERROR" {
    try skipUnsupported();
    for ([_]FrameKind{ .stream, .reset, .blocked }) |kind| {
        try expectRefused(kind, 3, stream_state_error, true, openUni);
    }
}

/// Open a stream that the peer does not allow yet, so it cannot know of it.
fn openHeld(c: *Connection) anyerror!void {
    _ = try c.openStream(true);
    c.peer_max_streams_bidi = 0;
}

test "a stream that the peer was never told about counts as not opened" {
    try skipUnsupported();
    for ([_]FrameKind{ .stream, .max_data }) |kind| {
        try expectRefused(kind, 0, stream_state_error, false, openHeld);
    }
}

test "frames for a stream above the advertised limit are STREAM_LIMIT_ERROR" {
    try skipUnsupported();
    for (std.enums.values(FrameKind)) |kind| {
        try expectRefused(kind, stream_limit << 2, stream_limit_error, true, null);
    }
}

fn raiseUniLimit(c: *Connection) anyerror!void {
    c.local_max_streams_uni += 5;
    c.last_sent_max_streams_uni = c.local_max_streams_uni;
}

fn raiseBidiLimit(c: *Connection) anyerror!void {
    c.local_max_streams_bidi += 5;
    c.last_sent_max_streams_bidi = c.local_max_streams_bidi;
}

test "each stream type has its own limit" {
    try skipUnsupported();
    for ([_]FrameKind{ .stream, .reset, .blocked }) |kind| {
        try expectRefused(kind, (stream_limit << 2) | 2, stream_limit_error, true, raiseBidiLimit);
        try expectRefused(kind, stream_limit << 2, stream_limit_error, true, raiseUniLimit);
    }
}

test "MAX_STREAM_DATA for a stream we only receive on is STREAM_STATE_ERROR" {
    try skipUnsupported();
    try expectRefused(.max_data, 2, stream_state_error, true, null);
}

test "streams are accepted in the order in which they became readable" {
    try skipUnsupported();
    var pair: Pair = undefined;
    try startPair(&pair);
    defer pair.stop();
    const server = pair.accepted.?;
    for (0..3) |_| _ = try sendOne(&pair);
    // A new stream for each accept must not hold up the ones that wait.
    for (0..20) |i| {
        try testing.expectEqual(@as(u64, i << 2), try server.acceptStream());
        _ = try sendOne(&pair);
    }
    // Nor may a stream that leaves the queue change the order.
    teardown(server, 21 << 2);
    try testing.expectEqual(@as(u64, 20 << 2), try server.acceptStream());
    try testing.expectEqual(@as(u64, 22 << 2), try server.acceptStream());
}

fn sendOne(pair: *Pair) !u64 {
    const id = try pair.conn.openStream(true);
    try deliver(pair, pair.conn, pair.accepted.?, &.{stream(id, 0, "x", false)});
    return id;
}

test "a stream torn down before the peer opened it does not come back" {
    try skipUnsupported();
    for ([_]u64{ 0, 4 }) |id| {
        errdefer std.debug.print("stream {d}\n", .{id});
        var pair: Pair = undefined;
        try startPair(&pair);
        defer pair.stop();
        const server = pair.accepted.?;
        // The client would refuse what the server sends on this stream.
        var gate = LostPackets{};
        gate.install(server);
        _ = try server.writeStream(id, "x", false);
        teardown(server, id);
        pair.conn.opened_bidi = 2;
        try deliver(&pair, pair.conn, server, &.{stream(id, 0, "abc", false)});
        try testing.expect(!hasState(server, id));
        try testing.expect(!server.hasIncomingStreams());
        try testing.expectEqual(@as(u64, 3), server.conn_consumed_total);
        try deliver(&pair, pair.conn, server, &.{stream(id, 3, "", true)});
        try testing.expectEqual(@as(usize, 0), server.aborted_recv.count());
        try testing.expectEqual(stream_limit + 1, server.local_max_streams_bidi);
    }
}

test "a packet full of refused frames causes one close" {
    try skipUnsupported();
    var pair: Pair = undefined;
    try startPair(&pair);
    defer pair.stop();
    const server = pair.accepted.?;
    const pn = server.pn_app_tx;
    const f = stream(1, 0, "x", false);
    try deliver(&pair, pair.conn, server, &.{ f, f, f, f, f, f, f, f });
    try testing.expect(server.closed);
    try testing.expectEqual(pn + 1, server.pn_app_tx);
}

/// Exchange one byte and FIN in both directions on stream `id`, until the
/// server released it. The server never accepts the stream.
fn finishStream(pair: *Pair, id: u64) !void {
    const server = pair.accepted.?;
    var buf: [8]u8 = undefined;
    const deadline = nowMs() + support.exchange_timeout_ms;
    while (!server.streams_rx.contains(id)) {
        if (nowMs() >= deadline) return error.StreamNotReceived;
        try pair.poll();
    }
    const got = try server.readAnyStream(&buf);
    try testing.expectEqual(id, got.id);
    _ = try server.writeStream(id, "y", true);
    while (!server.isStreamRetired(id)) {
        if (nowMs() >= deadline) return error.StreamNotReleased;
        try pair.poll();
        _ = pair.conn.readStream(id, &buf) catch |err| switch (err) {
            error.WouldBlock => 0,
            else => return err,
        };
    }
}

test "late frames for a released stream are ignored" {
    try skipUnsupported();
    var pair: Pair = undefined;
    try startPair(&pair);
    defer pair.stop();
    const server = pair.accepted.?;
    const id = try pair.conn.openStream(true);
    _ = try pair.conn.writeStream(id, "x", true);
    try finishStream(&pair, id);
    const total = server.conn_recv_highest_total;
    for ([_]frame.Frame{ stream(id, 0, "x", true), .{ .reset_stream = .{ .stream_id = id, .error_code = 1, .final_size = 1 } }, blocked(id), maxData(id) }) |f| {
        try deliver(&pair, pair.conn, server, &.{f});
        try testing.expect(!server.closed);
        try testing.expect(!hasState(server, id));
        try testing.expect(!server.hasIncomingStreams());
    }
    try testing.expectEqual(total, server.conn_recv_highest_total);
}

test "a stream that MAX_STREAM_DATA opened is released once and stays closed" {
    try skipUnsupported();
    var pair: Pair = undefined;
    try startPair(&pair);
    defer pair.stop();
    const server = pair.accepted.?;
    try testing.expectEqual(@as(u64, 0), try pair.conn.openStream(true));
    const id = try pair.conn.openStream(true);
    try deliver(&pair, pair.conn, server, &.{maxData(id)});
    try testing.expectEqual(@as(u64, 1 << 40), server.stream_txs.getPtr(id).?.peer_max_stream_data);
    // Stream 0 is open as well (RFC 9000 §3.2), but unused.
    try testing.expect(!server.isStreamRetired(0));
    _ = try pair.conn.writeStream(id, "x", true);
    try finishStream(&pair, id);
    const limit = server.local_max_streams_bidi;
    try deliver(&pair, pair.conn, server, &.{ stream(id, 0, "x", true), maxData(id) });
    try testing.expect(!hasState(server, id));
    try testing.expectEqual(limit, server.local_max_streams_bidi);
    _ = try pair.conn.writeStream(0, "x", true);
    try finishStream(&pair, 0);
}

test "the limit that counts is the one we advertised" {
    try skipUnsupported();
    // The credit of a released stream belongs to the peer once MAX_STREAMS
    // was sent, also if that packet is lost.
    for ([_]bool{ false, true }) |announced| {
        errdefer std.debug.print("announced: {}\n", .{announced});
        var pair: Pair = undefined;
        try startPair(&pair);
        defer pair.stop();
        const server = pair.accepted.?;
        // Any other packet of the server can announce the credit as well, so
        // go on until one stream was released after the last announcement.
        for (0..50) |_| {
            const id = try pair.conn.openStream(true);
            _ = try pair.conn.writeStream(id, "x", true);
            try finishStream(&pair, id);
            if (server.local_max_streams_bidi > server.last_sent_max_streams_bidi) break;
        } else return error.CreditAlwaysAnnounced;
        // The highest stream that the unannounced credit is for.
        const next = (server.local_max_streams_bidi - 1) << 2;
        if (announced) {
            const io = std.Io.Threaded.global_single_threaded.io();
            var gate = LostPackets{};
            gate.install(server);
            server.lockForEndpoint();
            server.maybeSendMaxStreams(true);
            server.mu.unlock(io);
            gate.remove(server);
            try testing.expectEqual(@as(usize, 1), gate.lost);
        }
        pair.server.test_capture_enabled = true;
        const f = [_]frame.Frame{stream(next, 0, "x", false)};
        try deliver(&pair, pair.conn, server, &f);
        try testing.expectEqual(!announced, server.closed);
        if (announced) continue;
        try testing.expectEqual(@as(?u64, stream_limit_error), try support.sentAppCloseCode(&pair.server, server));
    }
}

/// Loses every packet that a connection sends.
const LostPackets = struct {
    ctx: ?*anyopaque = null,
    lost: usize = 0,
    send_fn: @FieldType(Connection, "sender_fn") = null,

    fn install(self: *LostPackets, c: *Connection) void {
        self.ctx = c.sender_ctx;
        self.send_fn = c.sender_fn;
        c.setSender(@ptrCast(self), drop);
    }

    fn remove(self: *LostPackets, c: *Connection) void {
        c.setSender(self.ctx.?, self.send_fn.?);
    }

    fn drop(raw: *anyopaque, _: *Connection, data: []const u8) anyerror!usize {
        const self: *LostPackets = @ptrCast(@alignCast(raw));
        self.lost += 1;
        return data.len;
    }
};

/// Deliver at least `count` copies of `f`, as many in a packet as fit.
fn deliverMany(pair: *Pair, f: frame.Frame, count: usize) !void {
    var buf: [1100]u8 = undefined;
    var w: std.Io.Writer = .fixed(&buf);
    var in_packet: usize = 0;
    while (w.buffer.len - w.end > 32) : (in_packet += 1) _ = try f.write(&w);
    var sent: usize = 0;
    while (sent < count) : (sent += in_packet) try deliverBytes(pair, pair.conn, pair.accepted.?, buf[0..w.end]);
}

test "a stream waits for accept once, however many frames arrive" {
    try skipUnsupported();
    var pair: Pair = undefined;
    try startPair(&pair);
    defer pair.stop();
    const server = pair.accepted.?;
    const id = try pair.conn.openStream(true);
    try deliver(&pair, pair.conn, server, &.{stream(id, 0, "a", false)});
    for ([_]frame.Frame{ stream(id, 1, "", false), stream(id, 0, "", false), stream(id, 0, "a", false) }) |f| {
        try deliverMany(&pair, f, 50_000);
        try testing.expectEqual(@as(usize, 1), server.incoming_stream_queue.items.len);
    }
    try deliver(&pair, pair.conn, server, &.{stream(id, 1, "b", false)});
    try testing.expectEqual(id, try server.acceptStream());
    try testing.expectError(error.WouldBlock, server.acceptStream());

    // Nothing new: still not queued, though the data was not read yet.
    try deliver(&pair, pair.conn, server, &.{ stream(id, 2, "", false), stream(id, 0, "ab", false), stream(id, 3, "d", false) });
    try testing.expect(!server.hasIncomingStreams());
    // Data that can be read now queues the stream again, once.
    try deliver(&pair, pair.conn, server, &.{ stream(id, 2, "c", false), stream(id, 4, "e", false) });
    try testing.expectEqual(id, try server.acceptStream());
    try testing.expectError(error.WouldBlock, server.acceptStream());
    var buf: [8]u8 = undefined;
    const n = try server.readStream(id, &buf);
    try testing.expectEqualStrings("abcde", buf[0..n]);
}

test "the accept queue never outgrows the live streams" {
    try skipUnsupported();
    var pair: Pair = undefined;
    try startPair(&pair);
    defer pair.stop();
    const server = pair.accepted.?;
    const kept = try pair.conn.openStream(true);
    try deliver(&pair, pair.conn, server, &.{stream(kept, 0, "a", false)});
    var buf: [8]u8 = undefined;
    _ = try server.readAnyStream(&buf);
    // Read and answered without accept, as src/h3/server.zig does.
    for (0..200) |_| {
        const id = try pair.conn.openStream(true);
        _ = try pair.conn.writeStream(id, "x", true);
        try finishStream(&pair, id);
        try testing.expect(server.incoming_stream_queue.items.len <= server.streams_rx.count());
    }
    try testing.expectEqual(@as(usize, 1), server.incoming_stream_queue.items.len);
    try testing.expectEqual(kept, try server.acceptStream());
}

test "streams opened out of order cost no more than the stream limit" {
    try skipUnsupported();
    var pair: Pair = undefined;
    try startPair(&pair);
    defer pair.stop();
    const server = pair.accepted.?;
    // The client refuses credit for streams that it did not open.
    pair.conn.opened_bidi = stream_limit;
    pair.conn.opened_uni = stream_limit;
    // Highest first: that opens every lower stream (RFC 9000 §3.2).
    var num: u64 = stream_limit;
    while (num > stream_limit - 50) {
        num -= 1;
        try deliver(&pair, pair.conn, server, &.{ stream(num << 2, 0, "x", false), stream((num << 2) | 2, 0, "x", false) });
        try testing.expectEqual(@as(usize, 2 * stream_limit), server.peer_stream_gaps.count() + server.streams_rx.count());
    }
    try testing.expectEqual(@as(usize, 100), server.incoming_stream_queue.items.len);
    // They stay usable.
    try deliver(&pair, pair.conn, server, &.{stream(0, 0, "x", false)});
    var buf: [8]u8 = undefined;
    try testing.expectEqual(@as(usize, 1), try server.readStream(0, &buf));
    try testing.expect(!server.closed);
}

/// teardownStream wants Connection.mu held.
fn teardown(c: *Connection, id: u64) void {
    c.lockForEndpoint();
    defer c.mu.unlock(std.Io.Threaded.global_single_threaded.io());
    c.teardownStream(id);
}

test "a torn-down stream occupies its slot until the peer ends it" {
    try skipUnsupported();
    var pair: Pair = undefined;
    try startPair(&pair);
    defer pair.stop();
    const server = pair.accepted.?;
    const id = try pair.conn.openStream(true);
    try deliver(&pair, pair.conn, server, &.{stream(id, 0, "a", false)});
    // A peer that does not answer STOP_SENDING.
    pair.conn.stream_send_state = .DataSent;
    teardown(server, id);
    for (0..20) |_| try pair.poll();
    try testing.expect(server.aborted_recv.contains(id));
    // Else the peer could leave such streams behind without end.
    try testing.expectEqual(stream_limit, server.local_max_streams_bidi);
    try deliver(&pair, pair.conn, server, &.{stream(id, 1, "b", true)});
    try testing.expectEqual(@as(usize, 0), server.aborted_recv.count());
    try testing.expectEqual(stream_limit + 1, server.local_max_streams_bidi);
    // Only once.
    try deliver(&pair, pair.conn, server, &.{stream(id, 1, "b", true)});
    try testing.expectEqual(stream_limit + 1, server.local_max_streams_bidi);
    try testing.expect(!server.closed);
}

test "our own torn-down streams are limited while the peer leaves them open" {
    try skipUnsupported();
    var pair: Pair = undefined;
    try startPair(&pair);
    defer pair.stop();
    const server = pair.accepted.?;
    // The client does not hear of these streams, which it would refuse.
    var gate = LostPackets{};
    gate.install(server);
    server.peer_max_streams_bidi = 1 << 20;
    for (0..Connection.max_aborted_local_streams) |_| teardown(server, try server.openStream(true));
    try testing.expectError(error.OutOfStreams, server.openStream(true));
    // A stream without a receive side does not count.
    _ = try server.openStream(false);
    // The peer ends one of them, which makes room again.
    try deliver(&pair, pair.conn, server, &.{reset(1)});
    try testing.expect(!server.closed);
    _ = try server.openStream(true);
}

/// Poll until `done` holds for the server.
fn pollUntil(pair: *Pair, ctx: anytype, done: *const fn (*Pair, @TypeOf(ctx)) bool) !void {
    const deadline = nowMs() + support.exchange_timeout_ms;
    while (!done(pair, ctx)) {
        if (nowMs() >= deadline) return error.ConditionNotReached;
        try pair.poll();
    }
}

fn noneAborted(pair: *Pair, _: void) bool {
    return pair.accepted.?.aborted_recv.count() == 0;
}

fn retiredByClient(pair: *Pair, id: u64) bool {
    return pair.conn.isStreamRetired(id);
}

fn slots(c: *const Connection, uni: bool) u64 {
    return if (uni) c.local_max_streams_uni else c.local_max_streams_bidi;
}

/// Write to `id` until the peer's credit is used up.
fn writeUntilBlocked(pair: *Pair, id: u64) !void {
    const data = [_]u8{0x61} ** 500;
    const deadline = nowMs() + support.exchange_timeout_ms;
    while (nowMs() < deadline) {
        _ = pair.conn.writeStream(id, &data, false) catch |err| switch (err) {
            error.FlowControlBlocked => return,
            else => return err,
        };
        try pair.poll();
    }
    return error.NeverBlocked;
}

test "tearing a stream down makes the peer end it" {
    try skipUnsupported();
    for ([_]bool{ false, true }) |uni| {
        errdefer std.debug.print("unidirectional: {}\n", .{uni});
        var pair = limits.newPair(false, false);
        pair.server_cfg.max_stream_data = 4000;
        try pair.start();
        defer pair.stop();
        try limits.finishHandshake(&pair);
        const server = pair.accepted.?;
        // Stream 0 has its own send state; the second one is like all others.
        for (0..2) |i| {
            const id = try pair.conn.openStream(!uni);
            // More than a window: the peer cannot reach its FIN any more.
            try writeUntilBlocked(&pair, id);
            const before = slots(server, uni);
            teardown(server, id);
            try pollUntil(&pair, {}, noneAborted);
            try testing.expectEqual(before + 1, slots(server, uni));
            try testing.expectEqual(4000 * (i + 1), server.conn_recv_highest_total);
            try testing.expectEqual(server.conn_recv_highest_total, server.conn_consumed_total);
            // Neither side keeps the stream.
            try pollUntil(&pair, id, retiredByClient);
            try testing.expectError(error.StreamStopped, pair.conn.writeStream(id, "x", false));
        }
        try testing.expect(!server.closed and !pair.conn.closed);
    }
}

test "the end of a torn-down stream is sent again after a loss" {
    try skipUnsupported();
    var pair: Pair = undefined;
    try startPair(&pair);
    defer pair.stop();
    const server = pair.accepted.?;
    const other = try pair.conn.openStream(true);
    const id = try pair.conn.openStream(true);
    try deliver(&pair, pair.conn, server, &.{stream(other, 0, "", false)});
    _ = try pair.conn.writeStream(id, "abc", false);
    try pollUntil(&pair, id, receivedByServer);
    var gate = LostPackets{};
    gate.install(server);
    teardown(server, id);
    gate.remove(server);
    try testing.expect(gate.lost > 0);
    try testing.expect(server.aborted_recv.contains(id));
    // Later packets are acknowledged, which shows the loss.
    const deadline = nowMs() + support.exchange_timeout_ms;
    while (server.aborted_recv.count() > 0 or !pair.conn.isStreamRetired(id)) {
        if (nowMs() >= deadline) return error.StreamNotEnded;
        _ = try server.writeStream(other, "x", false);
        for (0..3) |_| try pair.poll();
    }
    try testing.expectEqual(stream_limit + 1, server.local_max_streams_bidi);
    try testing.expectEqual(@as(u64, 3), server.conn_consumed_total);
}

fn receivedByServer(pair: *Pair, id: u64) bool {
    return pair.accepted.?.streams_rx.contains(id);
}

test "a side that has ended is not ended again by a teardown" {
    try skipUnsupported();
    var pair: Pair = undefined;
    try startPair(&pair);
    defer pair.stop();
    const server = pair.accepted.?;
    const both = try pair.conn.openStream(true);
    const fin = try pair.conn.openStream(true);
    const answered = try pair.conn.openStream(true);
    for ([_]u64{ both, fin }) |id| _ = try pair.conn.writeStream(id, "abc", true);
    _ = try pair.conn.writeStream(answered, "abc", false);
    for ([_]u64{ both, fin, answered }) |id| try pollUntil(&pair, id, receivedByServer);
    for ([_]u64{ both, answered }) |id| _ = try server.writeStream(id, "x", true);
    pair.server.test_capture_enabled = true;
    for ([_]u64{ both, fin, answered }) |id| teardown(server, id);
    // A second teardown finds nothing to end.
    for ([_]u64{ both, fin, answered }) |id| teardown(server, id);
    var sent: std.ArrayList(limits.Sent) = .empty;
    defer sent.deinit(testing.allocator);
    try limits.takeSent(&pair.server, server, &sent);
    var count: usize = 0;
    for (sent.items) |item| count += @intFromBool(item.kind == .stop_sending or item.kind == .reset_stream);
    try testing.expectEqual(@as(usize, 2), count);
    try testing.expect(limits.findSent(sent.items, .reset_stream, fin) != null);
    try testing.expect(limits.findSent(sent.items, .stop_sending, answered) != null);
}

test "data after a discard and a teardown is credited once" {
    try skipUnsupported();
    const Answer = enum { open, finished, reset };
    for (std.enums.values(Answer)) |answer| {
        errdefer std.debug.print("our sending side: {}\n", .{answer});
        var pair: Pair = undefined;
        try startPair(&pair);
        defer pair.stop();
        const server = pair.accepted.?;
        const id = try pair.conn.openStream(true);
        // The test writes the frames of the client, which must not answer.
        pair.conn.stream_send_state = .DataSent;
        try deliver(&pair, pair.conn, server, &.{ stream(id, 0, "abc", false), stream(id, 5, "fg", false) });
        try testing.expectEqual(id, try server.acceptNewStream());

        pair.server.test_capture_enabled = true;
        switch (answer) {
            .open => {},
            .finished => _ = try server.writeStream(id, "x", true),
            .reset => try server.resetStream(id, 7),
        }
        try server.discardStream(id);
        try expectCredited(server, 7);
        teardown(server, id);
        teardown(server, id);
        try expectCredited(server, 7);
        var sent: std.ArrayList(limits.Sent) = .empty;
        defer sent.deinit(testing.allocator);
        try limits.takeSent(&pair.server, server, &sent);
        // The peer hears of each end once, whoever ended it.
        try testing.expectEqual(@as(usize, 1), countSent(sent.items, .stop_sending));
        try testing.expectEqual(@as(usize, if (answer == .finished) 0 else 1), countSent(sent.items, .reset_stream));

        // The gap, new data, all of it again, a new gap, and the end.
        const steps = [_]struct { f: frame.Frame, total: u64 }{
            .{ .f = stream(id, 3, "de", false), .total = 7 },
            .{ .f = stream(id, 5, "fghi", false), .total = 9 },
            .{ .f = stream(id, 0, "abcdefghi", false), .total = 9 },
            .{ .f = stream(id, 12, "m", false), .total = 13 },
            .{ .f = stream(id, 13, "n", true), .total = 14 },
            .{ .f = stream(id, 9, "jkl", false), .total = 14 },
        };
        for (steps) |s| {
            try deliver(&pair, pair.conn, server, &.{s.f});
            try expectCredited(server, s.total);
        }
        try testing.expectEqual(@as(usize, 0), server.aborted_recv.count());
        try testing.expectEqual(stream_limit + 1, server.local_max_streams_bidi);
        try testing.expect(!server.closed);
    }
}

/// `total` bytes count against the limit, and all of them came back.
fn expectCredited(c: *const Connection, total: u64) !void {
    try testing.expectEqual(total, c.conn_recv_highest_total);
    try testing.expectEqual(total, c.conn_consumed_total);
}

fn countSent(sent: []const limits.Sent, kind: std.meta.Tag(frame.Frame)) usize {
    var count: usize = 0;
    for (sent) |item| count += @intFromBool(item.kind == kind);
    return count;
}

test "a discarded stream that ends without data is released" {
    try skipUnsupported();
    var pair: Pair = undefined;
    try startPair(&pair);
    defer pair.stop();
    const server = pair.accepted.?;
    const id = try pair.conn.openStream(false);
    // Opens the stream; there is nothing to offer yet.
    try deliver(&pair, pair.conn, server, &.{stream(id, 0, "", false)});
    try server.discardStream(id);
    try deliver(&pair, pair.conn, server, &.{stream(id, 0, "", true)});
    try testing.expect(server.isStreamRetired(id));
    try testing.expect(!server.hasIncomingStreams());
    try testing.expectEqual(stream_limit + 1, server.local_max_streams_uni);
}

test "a stream that the peer does not allow yet is ended once it does" {
    try skipUnsupported();
    var pair: Pair = undefined;
    try startPair(&pair);
    defer pair.stop();
    const server = pair.accepted.?;
    const allowed = server.peer_max_streams_bidi;
    try openHeld(server);
    pair.server.test_capture_enabled = true;
    teardown(server, 1);
    var sent: std.ArrayList(limits.Sent) = .empty;
    defer sent.deinit(testing.allocator);
    try limits.takeSent(&pair.server, server, &sent);
    try limits.expectUnnamed(sent.items, &.{1});
    try testing.expect(server.aborted_recv.contains(1));
    try deliver(&pair, pair.conn, server, &.{.{ .max_streams_bidi = .{ .max = allowed } }});
    try pollUntil(&pair, {}, noneAborted);
    try testing.expect(!server.closed and !pair.conn.closed);
}

fn endedByServer(pair: *Pair, id: u64) bool {
    const rx = pair.accepted.?.streams_rx.getPtr(id) orelse return pair.accepted.?.isStreamRetired(id);
    return rx.fin_off != null;
}

test "a stream that ends without data is offered once" {
    try skipUnsupported();
    const Reader = enum { accept, any };
    for ([_]bool{ false, true }) |uni| for ([_]Reader{ .accept, .any }) |reader| {
        errdefer std.debug.print("unidirectional: {}, reader: {}\n", .{ uni, reader });
        var pair: Pair = undefined;
        try startPair(&pair);
        defer pair.stop();
        const server = pair.accepted.?;
        var buf: [8]u8 = undefined;
        for (0..2) |_| {
            const id = try pair.conn.openStream(!uni);
            const before = slots(server, uni);
            try pair.conn.closeStream(id, 0);
            try pollUntil(&pair, id, endedByServer);
            try deliver(&pair, pair.conn, server, &.{ stream(id, 0, "", true), stream(id, 0, "", true) });
            try testing.expectEqual(@as(usize, 1), server.incoming_stream_queue.items.len);
            switch (reader) {
                .accept => try testing.expectEqual(id, try server.acceptStream()),
                .any => {
                    const got = try server.readAnyStream(&buf);
                    try testing.expectEqual(id, got.id);
                    try testing.expectEqual(@as(usize, 0), got.n);
                },
            }
            try testing.expectError(error.WouldBlock, server.acceptStream());
            try testing.expectError(error.WouldBlock, server.readAnyStream(&buf));
            // The read reports the end of the stream.
            try testing.expectEqual(@as(usize, 0), try server.readStream(id, &buf));
            if (!uni) _ = try server.writeStream(id, "", true);
            const deadline = nowMs() + support.exchange_timeout_ms;
            while (!server.isStreamRetired(id)) {
                if (nowMs() >= deadline) return error.StreamNotReleased;
                try pair.poll();
            }
            try testing.expectEqual(before + 1, slots(server, uni));
            try testing.expect(!server.hasIncomingStreams());
        }
    };
}

test "an end after the data does not offer the stream again" {
    try skipUnsupported();
    var pair: Pair = undefined;
    try startPair(&pair);
    defer pair.stop();
    const server = pair.accepted.?;
    const id = try pair.conn.openStream(true);
    try deliver(&pair, pair.conn, server, &.{stream(id, 0, "a", false)});
    try testing.expectEqual(id, try server.acceptStream());
    try deliver(&pair, pair.conn, server, &.{stream(id, 1, "", true)});
    try testing.expect(!server.hasIncomingStreams());
}

test "a stream reset before it was offered is released on both sides" {
    try skipUnsupported();
    const Before = enum { nothing, credit, gap };
    for ([_]bool{ false, true }) |uni| for (std.enums.values(Before)) |before_reset| {
        if (uni and before_reset == .credit) continue;
        errdefer std.debug.print("unidirectional: {}, before the reset: {}\n", .{ uni, before_reset });
        var pair: Pair = undefined;
        try startPair(&pair);
        defer pair.stop();
        const server = pair.accepted.?;
        for (0..2) |_| {
            const id = try pair.conn.openStream(!uni);
            const before = slots(server, uni);
            switch (before_reset) {
                .nothing => {},
                .credit => try deliver(&pair, pair.conn, server, &.{maxData(id)}),
                // Data behind a gap cannot be read, so it offers nothing.
                .gap => {
                    try deliver(&pair, pair.conn, server, &.{stream(id, 5, "x", false)});
                    if (id == 0) pair.conn.stream_send_off = 6 else pair.conn.stream_txs.getPtr(id).?.off = 6;
                },
            }
            try pair.conn.resetStream(id, 7);
            try pollUntil(&pair, id, endedByServer);
            try testing.expect(!hasState(server, id));
            try testing.expect(server.isStreamRetired(id));
            try testing.expect(!server.hasIncomingStreams());
            try testing.expectEqual(before + 1, slots(server, uni));
            // The client learns that no answer comes.
            try pollUntil(&pair, id, retiredByClient);
        }
        try testing.expectEqual(server.conn_recv_highest_total, server.conn_consumed_total);
        try testing.expect(!server.closed and !pair.conn.closed);
    };
}

test "a reset leaves a stream alone that the application writes to" {
    try skipUnsupported();
    var pair: Pair = undefined;
    try startPair(&pair);
    defer pair.stop();
    const server = pair.accepted.?;
    const first = try pair.conn.openStream(true);
    const id = try pair.conn.openStream(true);
    // Opens the lower stream as well (RFC 9000 §3.2).
    try deliver(&pair, pair.conn, server, &.{stream(id, 0, "x", false)});
    _ = try server.writeStream(first, "a", false);
    try deliver(&pair, pair.conn, server, &.{reset(first)});
    try testing.expect(!server.isStreamRetired(first));
    try testing.expectEqual(@as(usize, 1), try server.writeStream(first, "b", true));
}

test "streams without data do not use up the stream limit" {
    try skipUnsupported();
    var pair: Pair = undefined;
    try startPair(&pair);
    defer pair.stop();
    const server = pair.accepted.?;
    const deadline = nowMs() + 6 * support.exchange_timeout_ms;
    var opened: usize = 0;
    while (opened < 3 * stream_limit) {
        if (nowMs() >= deadline) {
            std.debug.print("{d} streams\n", .{opened});
            return error.OutOfStreams;
        }
        if (pair.conn.openStream(true)) |id| {
            opened += 1;
            if (opened % 2 == 0) try pair.conn.resetStream(id, 0) else try pair.conn.closeStream(id, 0);
        } else |err| if (err != error.OutOfStreams) return err;
        try pair.poll();
        while (server.acceptStream()) |id| {
            try server.closeStream(id, 0);
        } else |_| {}
    }
    try testing.expect(!server.closed and !pair.conn.closed);
}

/// Deliver `frames` to a server whose `fail_index`th allocation and all later
/// ones fail. Returns whether the connection was closed, or null if no
/// allocation failed.
fn deliverWithoutMemory(frames: []const frame.Frame, fail_index: usize, expectDelivered: *const fn (*Connection) anyerror!void) !?bool {
    errdefer std.debug.print("allocation {d} failed\n", .{fail_index});
    var pair: Pair = undefined;
    try startPair(&pair);
    defer pair.stop();
    const server = pair.accepted.?;
    var failing = std.testing.FailingAllocator.init(testing.allocator, .{ .fail_index = fail_index });
    var alloc = failing.allocator();
    const real = server.allocator;
    pair.server.test_capture_enabled = true;
    const pn = pair.conn.pn_app_tx;
    {
        server.allocator = &alloc;
        server.streams_rx.allocator = alloc;
        server.stream_txs.allocator = alloc;
        defer {
            server.allocator = real;
            server.streams_rx.allocator = real.*;
            server.stream_txs.allocator = real.*;
        }
        try deliver(&pair, pair.conn, server, frames);
    }
    if (!server.closed) {
        try expectDelivered(server);
        return if (failing.has_induced_failure) false else null;
    }
    try testing.expectEqual(@as(?u64, internal_error), try support.sentAppCloseCode(&pair.server, server));
    for (0..20) |_| try pair.poll();
    try testing.expect(pair.conn.largest_acked < pn);
    return true;
}

/// Fail each allocation in turn. Returns how many closed the connection.
fn failEachAllocation(frames: []const frame.Frame, expectDelivered: *const fn (*Connection) anyerror!void) !usize {
    var closed: usize = 0;
    var i: usize = 0;
    while (try deliverWithoutMemory(frames, i, expectDelivered)) |was_closed| : (i += 1) closed += @intFromBool(was_closed);
    return closed;
}

fn expectAb(server: *Connection) anyerror!void {
    var buf: [8]u8 = undefined;
    try testing.expectEqual(@as(u64, 8), try server.acceptStream());
    const n = try server.readStream(8, &buf);
    try testing.expectEqualStrings("ab", buf[0..n]);
    try testing.expect(!server.isStreamRetired(4));
}

fn expectReset(server: *Connection) anyerror!void {
    try testing.expect(server.isStreamFinished(8));
}

fn expectCredit(server: *Connection) anyerror!void {
    try testing.expectEqual(@as(u64, 1 << 40), server.stream_txs.getPtr(8).?.peer_max_stream_data);
}

test "data that cannot be stored closes with INTERNAL_ERROR and is not acknowledged" {
    try skipUnsupported();
    // The implied streams, the stream, two segments, the inbox, the queue.
    const data = [_]frame.Frame{ stream(8, 1, "b", false), stream(8, 0, "a", false) };
    try testing.expect(try failEachAllocation(&data, expectAb) >= 5);
    try testing.expect(try failEachAllocation(&.{reset(8)}, expectReset) >= 2);
    try testing.expect(try failEachAllocation(&.{maxData(8)}, expectCredit) >= 2);
}
