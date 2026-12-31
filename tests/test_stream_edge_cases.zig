const std = @import("std");
const conn_mod = @import("quic_conn");

fn makeConn(a: *std.mem.Allocator) conn_mod.Connection {
    var c: conn_mod.Connection = undefined;
    c.init(a, .Server, 0, conn_mod.SockAddr.ipv4(127, 0, 0, 1, 4433));
    c.our_scid.len = 0;
    c.app_tx_keys = .{ .key = .{0} ** 16, .iv = .{0} ** 12, .hp = .{0} ** 16 };
    return c;
}

test "stream: overlapping segments prefer earliest arrival for duplicate bytes" {
    var gpa = std.heap.DebugAllocator(.{}){};
    defer std.testing.expect(gpa.deinit() == .ok) catch @panic("leak");
    var alloc = gpa.allocator();
    var c = makeConn(&alloc);
    defer c.deinit();

    // Push first segment [0..5) = "hello"
    try c.pushStreamFrame(0, 0, "hello", false);
    // Now overlapping segment [3..8) = "ZZXXX": its first two bytes must not
    // regress already-received bytes, and its last three are new stream
    // data that must be delivered (RFC 9000 §2.2). v0.1.49 dropped the whole
    // segment because it started below the received offset, losing "XXX"
    // (SONNY-6475).
    try c.pushStreamFrame(0, 3, "ZZXXX", false);

    var buf: [16]u8 = undefined;
    const n = try c.readStream(0, &buf);
    try std.testing.expectEqualStrings("helloXXX", buf[0..n]);
}

test "stream: FIN before data gap holds completion until hole filled" {
    var gpa = std.heap.DebugAllocator(.{}){};
    defer std.testing.expect(gpa.deinit() == .ok) catch @panic("leak");
    var alloc = gpa.allocator();
    var c = makeConn(&alloc);
    defer c.deinit();

    // Deliver FIN at final size 6 while only 0..3 have arrived
    try c.pushStreamFrame(0, 0, "abc", false);
    try c.pushStreamFrame(0, 6, &[_]u8{}, true);
    try std.testing.expect(!c.stream_recv_fin);
    // Fill the hole [3..6)
    try c.pushStreamFrame(0, 3, "def", false);
    try std.testing.expect(c.stream_recv_fin);
}

test "stream: recovery interplay—acked stream bytes update send offset" {
    var gpa = std.heap.DebugAllocator(.{}){};
    defer std.testing.expect(gpa.deinit() == .ok) catch @panic("leak");
    var alloc = gpa.allocator();
    var c = makeConn(&alloc);
    defer c.deinit();
    // Simulate sent bytes
    c.stream_send_off = 10;
    c.pn_app_tx = 1;
    // Recovery ack callback should not decrease offset; idempotent on duplicate ack
    try c.onAckReceived(0, 0, &[_]conn_mod.AckRange{});
    try std.testing.expectEqual(@as(u64, 10), c.stream_send_off);
    try c.onAckReceived(0, 0, &[_]conn_mod.AckRange{});
    try std.testing.expectEqual(@as(u64, 10), c.stream_send_off);
}

test "stream: out-of-order reassembly drains contiguous data after sorting" {
    var gpa = std.heap.DebugAllocator(.{}){};
    defer std.testing.expect(gpa.deinit() == .ok) catch @panic("leak");
    var alloc = gpa.allocator();
    var rx = conn_mod.StreamRx.init();
    defer rx.deinit(&alloc);

    try rx.insert(&alloc, 6, "ghi");
    try rx.insert(&alloc, 3, "def");
    try rx.insert(&alloc, 0, "abc");
    try rx.insert(&alloc, 9, "jkl");

    try rx.tryDrain(&alloc);

    try std.testing.expectEqual(@as(u64, 12), rx.recv_off);
    try std.testing.expectEqual(@as(usize, 0), rx.bufs.items.len);
    try std.testing.expectEqualStrings("abcdefghijkl", rx.inbox.items);
}

test "stream: reads advance cursor without shifting remaining inbox each time" {
    var gpa = std.heap.DebugAllocator(.{}){};
    defer std.testing.expect(gpa.deinit() == .ok) catch @panic("leak");
    var alloc = gpa.allocator();
    var rx = conn_mod.StreamRx.init();
    defer rx.deinit(&alloc);

    try rx.insert(&alloc, 0, "abcdef");
    try rx.tryDrain(&alloc);

    var out: [2]u8 = undefined;
    try std.testing.expectEqual(@as(usize, 2), rx.readInto(&out));
    try std.testing.expectEqualStrings("ab", out[0..2]);
    try std.testing.expectEqual(@as(usize, 2), rx.inbox_read_off);
    try std.testing.expectEqualStrings("abcdef", rx.inbox.items);

    try std.testing.expectEqual(@as(usize, 2), rx.readInto(&out));
    try std.testing.expectEqualStrings("cd", out[0..2]);
    try std.testing.expectEqual(@as(usize, 4), rx.inbox_read_off);
    try std.testing.expectEqual(@as(usize, 2), rx.available());

    try std.testing.expectEqual(@as(usize, 2), rx.readInto(&out));
    try std.testing.expectEqualStrings("ef", out[0..2]);
    try std.testing.expectEqual(@as(usize, 0), rx.inbox_read_off);
    try std.testing.expectEqual(@as(usize, 0), rx.inbox.items.len);
}
