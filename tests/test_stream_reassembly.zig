// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 CodePros
//
//! A stream holds each received byte at most once, in memory proportional to
//! the flow control credit the data used (RFC 9000 §4.1, §21.7). Otherwise a
//! peer could make us hold many times the connection window by sending the
//! same bytes in overlapping frames.

const std = @import("std");
const testing = std.testing;
const conn_mod = @import("quic_conn");

const Connection = conn_mod.Connection;
const StreamRx = conn_mod.StreamRx;

const window = 65_536;
const streams = 20;
/// Memory a stream may use whatever it holds: its map entries, MAX_STREAM_DATA
/// bookkeeping and the buffer kept for the next data (16 KiB).
const per_stream = 20 * 1024;

/// Counts what is allocated through it.
const Counting = struct {
    live: usize = 0,
    allocations: usize = 0,

    fn allocator(self: *Counting) std.mem.Allocator {
        return .{ .ptr = self, .vtable = &.{ .alloc = alloc, .resize = resize, .remap = remap, .free = free } };
    }

    fn alloc(raw: *anyopaque, len: usize, a: std.mem.Alignment, ra: usize) ?[*]u8 {
        const self: *Counting = @ptrCast(@alignCast(raw));
        const p = testing.allocator.rawAlloc(len, a, ra) orelse return null;
        self.live += len;
        self.allocations += 1;
        return p;
    }

    fn resize(raw: *anyopaque, mem: []u8, a: std.mem.Alignment, len: usize, ra: usize) bool {
        const self: *Counting = @ptrCast(@alignCast(raw));
        if (!testing.allocator.rawResize(mem, a, len, ra)) return false;
        self.live = self.live - mem.len + len;
        return true;
    }

    fn remap(raw: *anyopaque, mem: []u8, a: std.mem.Alignment, len: usize, ra: usize) ?[*]u8 {
        const self: *Counting = @ptrCast(@alignCast(raw));
        const p = testing.allocator.rawRemap(mem, a, len, ra) orelse return null;
        self.live = self.live - mem.len + len;
        return p;
    }

    fn free(raw: *anyopaque, mem: []u8, a: std.mem.Alignment, ra: usize) void {
        const self: *Counting = @ptrCast(@alignCast(raw));
        testing.allocator.rawFree(mem, a, ra);
        self.live -= mem.len;
    }
};

fn discardPacket(_: *anyopaque, _: *Connection, data: []const u8) anyerror!usize {
    return data.len;
}

/// A server connection with small windows whose packets go nowhere.
const Receiver = struct {
    count: Counting = .{},
    alloc: std.mem.Allocator = undefined,
    c: Connection = undefined,
    idle: usize = 0,

    fn init(self: *Receiver) void {
        self.* = .{};
        self.alloc = self.count.allocator();
        self.c.init(&self.alloc, .Server, 0, conn_mod.SockAddr.ipv4(127, 0, 0, 1, 4433));
        self.c.our_scid.len = 0;
        self.c.app_tx_keys = .{ .key = .{0} ** 16, .iv = .{0} ** 12, .hp = .{0} ** 16 };
        self.c.peer_finished_verified = true;
        self.c.address_validated = true;
        self.c.setSender(@ptrCast(self), discardPacket);
        self.c.setReceiveWindows(window, window);
        self.idle = self.count.live;
    }

    /// Bytes in reassembly segments, over all streams.
    fn segmentBytes(self: *Receiver) usize {
        var sum: usize = 0;
        var it = self.c.streams_rx.valueIterator();
        while (it.next()) |rx| for (rx.bufs.items) |seg| {
            sum += seg.data.len;
        };
        return sum;
    }

    fn expectLiveAtMost(self: *Receiver, limit: usize) !void {
        const live = self.count.live - self.idle;
        errdefer std.debug.print("{d} bytes allocated, allowed {d}\n", .{ live, limit });
        try testing.expect(live <= limit);
    }
};

test "overlapping frames hold no more memory than the credit they use" {
    var r: Receiver = undefined;
    r.init();
    defer r.c.deinit();
    const data = [_]u8{0x61} ** 1000;
    for (0..streams) |i| {
        var off: u64 = 65;
        while (off > 0) : (off -= 1) try r.c.pushStreamFrame(i * 4, off, &data, false);
    }
    const credit = r.c.conn_recv_highest_total;
    try testing.expectEqual(@as(u64, streams * 1065), credit);
    try testing.expectEqual(@as(usize, streams * 1064), r.segmentBytes());
    // The 64 segments of one byte need their entry in the segment list too.
    try r.expectLiveAtMost(2 * credit + streams * per_stream);
}

test "small segments that grow allocate in proportion" {
    var r: Receiver = undefined;
    r.init();
    defer r.c.deinit();
    const gaps = 1000;
    for (0..streams) |i| {
        for (0..gaps) |k| try r.c.pushStreamFrame(i * 4, 1 + 3 * k, "a", false);
        for (0..gaps) |k| try r.c.pushStreamFrame(i * 4, 2 + 3 * k, "b", false);
    }
    var held: usize = 0;
    var it = r.c.streams_rx.valueIterator();
    while (it.next()) |rx| for (rx.bufs.items) |seg| {
        held += seg.allocation().len;
    };
    try testing.expectEqual(@as(usize, streams * gaps * 2), r.segmentBytes());
    try testing.expect(held <= 2 * r.segmentBytes());
}

test "memory of data that was read is released" {
    var r: Receiver = undefined;
    r.init();
    defer r.c.deinit();
    const data = [_]u8{0x61} ** 1000;
    var buf: [window]u8 = undefined;
    const unread = 100;
    for (0..streams) |i| {
        const id = i * 4;
        // Every other byte first, so that the segment list grows as well.
        for (0..4000) |k| try r.c.pushStreamFrame(id, 1 + 2 * k, "a", false);
        for (0..60) |k| try r.c.pushStreamFrame(id, k * 1000, &data, false);
        try testing.expectEqual(@as(usize, 60_000 - unread), try r.c.readStream(id, buf[0 .. 60_000 - unread]));
        try testing.expectEqual(@as(usize, 0), r.c.streams_rx.getPtr(id).?.bufs.items.len);
    }
    try r.expectLiveAtMost(streams * per_stream);
    for (0..streams) |i| {
        try testing.expectEqual(@as(usize, unread), try r.c.readStream(i * 4, &buf));
        for (buf[0..unread]) |b| try testing.expectEqual(@as(u8, 0x61), b);
    }
}

test "a retransmission is accepted while the window is almost full" {
    var r: Receiver = undefined;
    r.init();
    defer r.c.deinit();
    const data = [_]u8{0x61} ** 1000;
    // Only the first 536 bytes are missing.
    for (0..65) |k| try r.c.pushStreamFrame(0, 536 + k * 1000, &data, false);
    for (0..65) |k| try r.c.pushStreamFrame(0, 536 + k * 1000, &data, false);
    try testing.expectEqual(@as(usize, 65_000), r.segmentBytes());
    try testing.expectError(error.FlowControlError, r.c.pushStreamFrame(0, window, "x", false));
}

test "any order of overlapping frames keeps the first copy of each byte" {
    const len = 2000;
    var prng = std.Random.DefaultPrng.init(0x5171);
    const rand = prng.random();
    for (0..200) |_| {
        var alloc = testing.allocator;
        var rx = StreamRx.init();
        defer rx.deinit(&alloc);
        // The first copy of each byte, null if it did not arrive yet.
        var first = [_]?u8{null} ** len;
        const max_frame = rand.intRangeAtMost(usize, 1, 300);
        for (0..150) |_| {
            const off = rand.uintLessThan(usize, len);
            var frame: [300]u8 = undefined;
            const n = @min(rand.intRangeAtMost(usize, 1, max_frame), len - off);
            rand.bytes(frame[0..n]);
            for (first[off..][0..n], frame[0..n]) |*slot, b| if (slot.* == null) {
                slot.* = b;
            };
            try rx.insert(&alloc, off, frame[0..n]);
            try rx.tryDrain(&alloc);
            try expectHolds(&rx, &first);
        }
        const rest = [_]u8{0x7a} ** len;
        try rx.insert(&alloc, 0, &rest);
        try rx.tryDrain(&alloc);
        for (&first) |*slot| slot.* = slot.* orelse 0x7a;
        try expectHolds(&rx, &first);
        try testing.expectEqual(@as(u64, len), rx.recv_off);
    }
}

/// `rx` holds exactly the bytes in `first`, each of them once.
fn expectHolds(rx: *const StreamRx, first: []const ?u8) !void {
    var arrived: usize = 0;
    for (first) |slot| arrived += @intFromBool(slot != null);
    for (rx.inbox.items, 0..) |b, i| try testing.expectEqual(first[i], b);
    var held: usize = rx.inbox.items.len;
    var end: u64 = rx.recv_off;
    for (rx.bufs.items) |seg| {
        try testing.expect(seg.off >= end);
        end = seg.off + seg.data.len;
        held += seg.data.len;
        for (seg.data, @intCast(seg.off)..) |b, i| try testing.expectEqual(first[i], b);
    }
    try testing.expectEqual(arrived, held);
    try testing.expectEqual(held - rx.inbox.items.len, rx.buffered_bytes);
}

test "a frame over many small segments merges them" {
    var alloc = testing.allocator;
    var rx = StreamRx.init();
    defer rx.deinit(&alloc);
    for (0..500) |k| try rx.insert(&alloc, 1 + 2 * k, "a");
    // It ends inside the last segment and must leave that one alone.
    try rx.insert(&alloc, 1100, "cc");
    const wide = [_]u8{0x62} ** 1100;
    try rx.insert(&alloc, 1, &wide);
    try testing.expectEqual(@as(usize, 2), rx.bufs.items.len);
    try testing.expectEqual(@as(u64, 1101), rx.buffered_bytes);
    try testing.expectEqualStrings("ababab", rx.bufs.items[0].data[0..6]);
    try testing.expectEqualStrings("cc", rx.bufs.items[1].data);
    // The list gives back the room that 501 segments took.
    try testing.expect(rx.bufs.capacity <= 64);
}

test "data in order costs one allocation per frame" {
    var r: Receiver = undefined;
    r.init();
    defer r.c.deinit();
    const data = [_]u8{0x61} ** 1200;
    var buf: [window]u8 = undefined;
    const frames = 2000;
    const before = r.count.allocations;
    var steps: u64 = 0;
    for (0..frames) |k| {
        try r.c.pushStreamFrame(0, k * data.len, &data, false);
        if (k % 8 == 7) try testing.expectEqual(@as(usize, 8 * data.len), try r.c.readStream(0, &buf));
        steps = r.c.streams_rx.getPtr(0).?.reassembly_steps;
    }
    // Some more per read, to track the MAX_* frames it sends.
    try testing.expect(r.count.allocations - before <= frames + 3 * (frames / 8));
    try testing.expectEqual(@as(u64, frames), steps);
}
