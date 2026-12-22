// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 CodePros

//! Which bytes of a CRYPTO stream still have to reach the peer. The recovery
//! itself is tested over loopback in tests/test_handshake_loss.zig.

const std = @import("std");
const testing = std.testing;
const crypto_retx = @import("quic_conn").crypto_retx;
const Range = crypto_retx.Range;
const Tracker = crypto_retx.Tracker;
const Interval = struct { lo: u64, hi: u64 };

const all: Range = .{ .start = 7, .end = 407 };

fn expectMissing(expected: ?Range, actual: ?Range) !void {
    try testing.expectEqual(expected, actual);
}

test "bytes are missing until their packet is acknowledged" {
    var t: Tracker = .{};
    defer t.deinit(testing.allocator);
    try expectMissing(all, t.nextMissing(all, true));
    for (0..4) |i| t.noteSent(testing.allocator, i, .{ .start = 7 + i * 100, .end = 107 + i * 100 });
    try expectMissing(null, t.nextMissing(all, true));
    try expectMissing(all, t.nextMissing(all, false));

    t.onAck(testing.allocator, &[_]Interval{ .{ .lo = 3, .hi = 3 }, .{ .lo = 1, .hi = 1 } });
    try expectMissing(.{ .start = 7, .end = 107 }, t.nextMissing(all, false));
    try expectMissing(.{ .start = 207, .end = 307 }, t.nextMissing(.{ .start = 107, .end = 407 }, false));
    try expectMissing(null, t.nextMissing(all, true));
}

test "the same bytes split in another way are acknowledged too" {
    var t: Tracker = .{};
    defer t.deinit(testing.allocator);
    t.noteSent(testing.allocator, 0, .{ .start = 107, .end = 207 });
    t.noteSent(testing.allocator, 1, .{ .start = 307, .end = 407 });
    t.noteSent(testing.allocator, 2, .{ .start = 50, .end = 350 });
    t.onAck(testing.allocator, &[_]Interval{.{ .lo = 0, .hi = 1 }});
    try testing.expectEqual(@as(usize, 2), t.acked.items.len);
    t.onAck(testing.allocator, &[_]Interval{.{ .lo = 2, .hi = 2 }});
    try testing.expectEqual(@as(usize, 1), t.acked.items.len);
    try expectMissing(.{ .start = 7, .end = 50 }, t.nextMissing(all, false));
}

test "without memory the bytes stay missing" {
    var t: Tracker = .{};
    defer t.deinit(testing.allocator);
    t.noteSent(testing.failing_allocator, 0, all);
    t.onAck(testing.allocator, &[_]Interval{.{ .lo = 0, .hi = 0 }});
    try expectMissing(all, t.nextMissing(all, true));
}
