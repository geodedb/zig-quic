// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 CodePros
//
//! How many separate pieces of out-of-order stream data a connection keeps.
//! Flow control bounds the bytes, not the pieces, and each piece costs a
//! record and an allocation. At the limit a packet that would add a piece is
//! dropped like a lost one, so the peer sends the data again later.

const std = @import("std");
const testing = std.testing;
const support = @import("peer_auth_support.zig");
const limits = @import("peer_limits_support.zig");
const frame = @import("quic_frame");

const Connection = support.api.Connection;
const Pair = support.Pair;
const nowMs = support.nowMs;
const skipUnsupported = support.skipUnsupported;
const StreamRx = @FieldType(@FieldType(Connection, "streams_rx").KV, "value");

/// Pieces that all streams of a connection may hold together.
const segment_limit = Connection.max_buffered_segments;

fn startPair(pair: *Pair) !void {
    try pair.start();
    errdefer pair.stop();
    try limits.finishHandshake(pair);
    for (0..5) |_| try pair.poll();
    // The tests make up frames for streams that the client did not open.
    pair.conn.opened_bidi = 1000;
}

fn recount(c: *const Connection) usize {
    var total: usize = 0;
    var it = c.streams_rx.valueIterator();
    while (it.next()) |rx| total += rx.bufs.items.len;
    return total;
}

/// Whether an ACK of `c` covers packet `pn`, one of the last 256.
fn recorded(c: *const Connection, pn: u64) bool {
    const base = (c.pn_app.max + 1) -| 256;
    return pn >= base and pn <= c.pn_app.max and c.pn_app.win.isSet(@intCast(pn - base));
}

/// Send `payload` and poll until the server took the packet or refused it.
/// Returns whether it took it.
fn offer(pair: *Pair, payload: []const u8) !bool {
    const server = pair.accepted.?;
    const refusals = server.segment_refusals;
    const pn = pair.conn.pn_app_tx;
    support.sendAppFrames(pair.conn, payload);
    const deadline = nowMs() + support.exchange_timeout_ms;
    while (nowMs() < deadline) {
        try pair.poll();
        if (server.closed) return error.ConnectionClosed;
        if (recorded(server, pn)) {
            try testing.expectEqual(refusals, server.segment_refusals);
            return true;
        }
        if (server.segment_refusals > refusals) {
            // Once, and no later ACK covers it.
            for (0..3) |_| try pair.poll();
            try testing.expectEqual(refusals + 1, server.segment_refusals);
            try testing.expect(!recorded(server, pn));
            return false;
        }
    }
    return error.PacketNotDelivered;
}

const Position = struct { id: u64, off: u64 };

/// Send single bytes with a gap before each, in full packets, on eight
/// streams. Returns the packets that the server did not take.
fn sendPieces(pair: *Pair, pieces: usize) !usize {
    var refused: usize = 0;
    var sent: usize = 0;
    var buf: [1100]u8 = undefined;
    while (sent < pieces) {
        var w: std.Io.Writer = .fixed(&buf);
        while (buf.len - w.end > 16 and sent < pieces) : (sent += 1) {
            const at = Position{ .id = (sent % 8) << 2, .off = 2 * (sent / 8) + 1 };
            _ = try (frame.Frame{ .stream = .{ .stream_id = at.id, .offset = at.off, .fin = false, .data = "b" } }).write(&w);
        }
        if (!try offer(pair, buf[0..w.end])) refused += 1;
    }
    return refused;
}

test "a connection keeps a bounded number of pieces and loses no data" {
    try skipUnsupported();
    var pair = limits.newPair(false, false);
    try startPair(&pair);
    defer pair.stop();
    const server = pair.accepted.?;
    const pieces = 80_000;
    const refused = try sendPieces(&pair, pieces);
    try testing.expect(recount(server) <= segment_limit);
    try testing.expect(refused > 0);
    try testing.expectEqual(refused, server.segment_refusals);

    // Data that closes a gap or adds to a piece is still taken, so sending it
    // all again completes every stream.
    const len = 2 * pieces / 8;
    var chunk: [1000]u8 = undefined;
    var out: [4096]u8 = undefined;
    for (0..8) |n| {
        const id: u64 = n << 2;
        var off: usize = 0;
        while (off < len) : (off += chunk.len) {
            for (&chunk, off..) |*b, i| b.* = if (i % 2 == 0) 'a' else 'b';
            var buf: [1100]u8 = undefined;
            var w: std.Io.Writer = .fixed(&buf);
            _ = try (frame.Frame{ .stream = .{ .stream_id = id, .offset = off, .fin = false, .data = &chunk } }).write(&w);
            try testing.expect(try offer(&pair, buf[0..w.end]));
        }
        var got: usize = 0;
        while (got < len) {
            const count = try server.readStream(id, &out);
            for (out[0..count], got..) |b, i| try testing.expectEqual(@as(u8, if (i % 2 == 0) 'a' else 'b'), b);
            got += count;
        }
    }
    try testing.expectEqual(@as(usize, 0), recount(server));
    try testing.expect(!server.closed);
}

test "heavy loss in a full window stays below the limit" {
    try skipUnsupported();
    // The windows Geode sets. Half of the packets lost at random leaves the
    // most pieces that random loss can leave.
    const window = 100 << 20;
    const stream_window = 10 << 20;
    var pair = limits.newPair(false, false);
    pair.server_cfg.max_data = window;
    pair.server_cfg.max_stream_data = stream_window;
    try startPair(&pair);
    defer pair.stop();
    const server = pair.accepted.?;
    var prng = std.Random.DefaultPrng.init(0x7461736b34);
    const data = [_]u8{0x61} ** 1100;
    for (0..window / stream_window) |n| {
        var off: u64 = data.len;
        while (off + data.len <= stream_window) : (off += data.len) {
            if (prng.random().boolean()) try server.pushStreamFrame(n << 2, off, &data, false);
        }
    }
    try testing.expect(recount(server) > 20_000);
    try testing.expect(recount(server) < segment_limit / 2);
}

test "a discarded stream neither holds nor adds pieces" {
    try skipUnsupported();
    var pair = limits.newPair(false, false);
    try startPair(&pair);
    defer pair.stop();
    const server = pair.accepted.?;
    // Eight streams with 8000 pieces each, and one with a single piece.
    _ = try sendPieces(&pair, 61_000);
    try testing.expect(server.segment_refusals == 0);
    try testing.expect(try offerByte(&pair, 32, 1));
    try testing.expectEqual(recount(server), server.buffered_segments);
    try server.discardStream(32);
    try testing.expectEqual(recount(server), server.buffered_segments);
    while (server.segment_refusals == 0) _ = try offerByte(&pair, 36, 2 * server.pn_app.max);
    // Its data needs no room, whatever the gaps.
    try testing.expect(try offerByte(&pair, 32, 100));
    try testing.expect(!try offerByte(&pair, 36, 1 << 18));

    try server.discardStream(0);
    try testing.expectEqual(recount(server), server.buffered_segments);
    try testing.expect(try offerByte(&pair, 36, 1 << 18));
}

fn offerByte(pair: *Pair, id: u64, off: u64) !bool {
    var buf: [32]u8 = undefined;
    var w: std.Io.Writer = .fixed(&buf);
    _ = try (frame.Frame{ .stream = .{ .stream_id = id, .offset = off, .fin = false, .data = "b" } }).write(&w);
    return offer(pair, buf[0..w.end]);
}

/// Fails about one allocation in sixteen while `on`.
const Flaky = struct {
    child: std.mem.Allocator,
    random: std.Random,
    on: bool = false,

    fn allocator(self: *Flaky) std.mem.Allocator {
        return .{ .ptr = self, .vtable = &.{ .alloc = alloc, .resize = resize, .remap = remap, .free = free } };
    }
    fn fails(self: *Flaky) bool {
        return self.on and self.random.uintLessThan(u8, 16) == 0;
    }
    fn alloc(ctx: *anyopaque, len: usize, a: std.mem.Alignment, ra: usize) ?[*]u8 {
        const self: *Flaky = @ptrCast(@alignCast(ctx));
        return if (self.fails()) null else self.child.rawAlloc(len, a, ra);
    }
    fn resize(ctx: *anyopaque, m: []u8, a: std.mem.Alignment, len: usize, ra: usize) bool {
        const self: *Flaky = @ptrCast(@alignCast(ctx));
        return self.child.rawResize(m, a, len, ra);
    }
    fn remap(ctx: *anyopaque, m: []u8, a: std.mem.Alignment, len: usize, ra: usize) ?[*]u8 {
        const self: *Flaky = @ptrCast(@alignCast(ctx));
        return self.child.rawRemap(m, a, len, ra);
    }
    fn free(ctx: *anyopaque, m: []u8, a: std.mem.Alignment, ra: usize) void {
        const self: *Flaky = @ptrCast(@alignCast(ctx));
        self.child.rawFree(m, a, ra);
    }
};

/// One random step on stream `id`. The errors are part of the game: the count
/// has to be right after them as well.
fn step(server: *Connection, random: std.Random, id: u64) void {
    const data = [_]u8{0x61} ** 64;
    var out: [200]u8 = undefined;
    switch (random.uintLessThan(u8, 100)) {
        0...84 => {
            const len = random.uintAtMost(usize, data.len);
            server.pushStreamFrame(id, random.uintLessThan(u64, 4000), data[0..len], random.uintLessThan(u8, 200) == 0) catch {};
        },
        // Lets a stream drain.
        85...92 => {
            const from = if (server.streams_rx.getPtr(id)) |rx| rx.recv_off else 0;
            server.pushStreamFrame(id, from, &data, false) catch {};
        },
        93...96 => _ = server.readStream(id, &out) catch 0,
        97 => server.discardStream(id) catch {},
        98 => server.handleResetStream(id, 0, random.uintLessThan(u64, 8000)) catch {},
        else => {
            server.lockForEndpoint();
            defer server.mu.unlock(std.Io.Threaded.global_single_threaded.io());
            server.teardownStream(id);
        },
    }
}

/// How many random steps a run has, and after how many of them a new stream
/// takes the place of the oldest one. A stream ends after about 30 steps on
/// it. Frames for an ended stream are ignored, so with a much larger interval
/// most steps test nothing.
const random_steps = 40_000;
const steps_per_stream = 40;
const streams_at_once = 8;

/// Take random steps and compare the count after each of them with a recount.
fn compareCounts(seed: u64, failing: bool) !void {
    errdefer std.debug.print("seed {d}, failing allocations {}\n", .{ seed, failing });
    var prng = std.Random.DefaultPrng.init(seed);
    const random = prng.random();
    var pair = limits.newPair(false, false);
    try startPair(&pair);
    defer pair.stop();
    const server = pair.accepted.?;
    const real = server.allocator;
    var flaky = Flaky{ .child = real.*, .random = random, .on = failing };
    var alloc = flaky.allocator();
    server.allocator = &alloc;
    defer server.allocator = real;
    var changes: usize = 0;
    for (0..random_steps) |i| {
        const id = (i / steps_per_stream + random.uintLessThan(u64, streams_at_once)) << 2;
        const before = server.buffered_segments;
        step(server, random, id);
        try testing.expectEqual(recount(server), server.buffered_segments);
        changes += @intFromBool(server.buffered_segments != before);
    }
    // The comparison means something only if the count moves. It changes in
    // more than 17000 steps.
    try testing.expect(changes > random_steps / 4);
    server.lockForEndpoint();
    defer server.mu.unlock(std.Io.Threaded.global_single_threaded.io());
    for (0..random_steps / steps_per_stream + streams_at_once) |n| server.teardownStream(n << 2);
    try testing.expectEqual(@as(usize, 0), server.buffered_segments);
}

test "the segment count matches a recount after every step" {
    try skipUnsupported();
    // The first two once left the streams too short-lived to test anything.
    for ([_]u64{ 0x676fbd0e, 17, testing.random_seed }) |seed| {
        for ([_]bool{ false, true }) |failing| try compareCounts(seed, failing);
    }
}

test "addsSegment tells what insert does" {
    var alloc = testing.allocator;
    var prng = std.Random.DefaultPrng.init(testing.random_seed);
    const random = prng.random();
    const data = [_]u8{0x61} ** 40;
    var added: usize = 0;
    for (0..200) |_| {
        var rx = StreamRx.init();
        defer rx.deinit(&alloc);
        rx.recv_off = 10;
        for (0..200) |_| {
            const off = random.uintLessThan(u64, 1000);
            const len = random.uintAtMost(usize, data.len);
            const before = rx.bufs.items.len;
            const adds = rx.addsSegment(off, len);
            // Readable data is drained at once, so it does not count.
            const readable = off <= rx.recv_off;
            try rx.insert(&alloc, off, data[0..len]);
            if (adds) {
                try testing.expectEqual(before + 1, rx.bufs.items.len);
            } else if (!readable) {
                try testing.expect(rx.bufs.items.len <= before);
            }
            added += @intFromBool(adds);
            if (readable) try rx.tryDrain(&alloc);
        }
    }
    try testing.expect(added > 1000);
}

test "frames that depend on each other cannot pass the limit" {
    try skipUnsupported();
    var pair = limits.newPair(false, false);
    try startPair(&pair);
    defer pair.stop();
    const server = pair.accepted.?;
    var off: u64 = 1;
    var id: u64 = 0;
    while (server.buffered_segments < segment_limit) : (off += 3) {
        // The limit of a single stream is lower.
        if (off > 3 * 10_000) {
            off = 1;
            id += 4;
        }
        try server.pushStreamFrame(id, off, "b", false);
    }
    try testing.expectError(error.TooManySegments, server.pushStreamFrame(id, off + 10, "b", false));
    // Continues a segment.
    try server.pushStreamFrame(0, 2, "b", false);
    try testing.expectEqual(segment_limit, server.buffered_segments);
    // Closes the first gap.
    try server.pushStreamFrame(0, 0, "b", false);
    try testing.expectEqual(segment_limit - 1, server.buffered_segments);
    try testing.expectEqual(recount(server), server.buffered_segments);
}
