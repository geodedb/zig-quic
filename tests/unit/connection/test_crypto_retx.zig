// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 CodePros

//! Which bytes of a CRYPTO stream still have to reach the peer. The recovery
//! itself is tested over loopback in tests/test_handshake_loss.zig.

const std = @import("std");
const testing = std.testing;
const conn_mod = @import("quic_conn");
const crypto_retx = conn_mod.crypto_retx;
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

test "a flight is kept without memory and unsent until a packet carries it" {
    var alloc = testing.allocator;
    var conn: conn_mod.Connection = undefined;
    conn.init(&alloc, .Server, -1, conn_mod.SockAddr.ipv4(127, 0, 0, 1, 4433));
    defer conn.deinit();
    // A HelloRetryRequest, then ServerHello.
    const first = try alloc.dupe(u8, "retry");
    const second = try alloc.dupe(u8, "server hello");
    // Allocates nothing, but still frees.
    var none = testing.FailingAllocator.init(alloc, .{ .fail_index = 0 });
    var none_alloc = none.allocator();
    conn.allocator = &none_alloc;
    defer conn.allocator = &alloc;
    conn.adoptFlight(.Initial, first);
    try testing.expectEqual(@as(u64, 5), conn.crypto_tx_off_initial);
    conn.adoptFlight(.Initial, second);
    try testing.expectEqual(@as(u64, 5), conn.crypto_retx_initial_off);
    try testing.expectEqual(@as(u64, 17), conn.crypto_tx_off_initial);
    try testing.expect(conn.hasUnsentFlight());

    conn.allocator = &alloc;
    const head = conn.unsentCrypto(.Initial, 0, 6).?;
    try testing.expectEqual(@as(u64, 5), head.offset);
    try testing.expectEqualStrings("server", head.data);
    conn.noteCryptoSent(.Initial, 0, 5, 6);
    try testing.expectEqualStrings(" hello", conn.unsentCrypto(.Initial, 0, 100).?.data);
    conn.noteCryptoSent(.Initial, 1, 11, 6);
    try testing.expect(conn.unsentCrypto(.Initial, 0, 100) == null);
    try testing.expect(!conn.hasUnsentFlight());
}
