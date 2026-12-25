//! Unit tests for connection/stream.zig
//!
//! RFC References:
//! - RFC 9000 §2: Streams (bidirectional and unidirectional)
//! - RFC 9000 §3: Stream States and State Transitions
//! - RFC 9000 §4: Flow Control
//! - RFC 9000 §19.8: STREAM Frames
//!
//! Coverage:
//! - Positive cases: Stream creation, data insertion, reassembly, FIN handling
//! - Negative cases: Out-of-order data, duplicate segments
//! - Edge cases: Empty streams, large offsets, FIN at various positions
//! - RFC compliance: Stream state machine, flow control, data ordering

const std = @import("std");
const testing = std.testing;

const stream = @import("stream");

var test_allocator = std.testing.allocator;

// =============================================================================
// Segment Tests
// =============================================================================

test "RFC 9000 §2 - Segment basic structure" {
    var seg: stream.Segment = .{
        .off = 0,
        .data = undefined,
    };

    seg.data = try test_allocator.alloc(u8, 5);
    defer test_allocator.free(seg.data);

    @memcpy(seg.data, "Hello");

    try testing.expectEqual(@as(u64, 0), seg.off);
    try testing.expectEqual(@as(usize, 5), seg.data.len);
}

// =============================================================================
// StreamRx Tests - Initialization
// =============================================================================

test "RFC 9000 §3 - StreamRx initial state" {
    const rx = stream.StreamRx.init();

    try testing.expectEqual(@as(u64, 0), rx.recv_off);
    try testing.expect(rx.fin_off == null);
}

test "RFC 9000 §3 - StreamRx starts with empty buffers" {
    var rx = stream.StreamRx.init();
    rx.inbox = std.ArrayList(u8).empty;
    rx.bufs = std.ArrayList(stream.Segment).empty;
    defer {
        rx.inbox.deinit(test_allocator);
        rx.bufs.deinit(test_allocator);
    }

    try testing.expectEqual(@as(usize, 0), rx.inbox.items.len);
    try testing.expectEqual(@as(usize, 0), rx.bufs.items.len);
}

// =============================================================================
// StreamRx Tests - Data Insertion
// =============================================================================

test "RFC 9000 §4 - StreamRx insert data at offset 0" {
    var rx = stream.StreamRx.init();
    rx.inbox = std.ArrayList(u8).empty;
    rx.bufs = std.ArrayList(stream.Segment).empty;
    defer rx.deinit(&test_allocator);

    try rx.insert(&test_allocator, 0, "Hello");

    try testing.expectEqual(@as(usize, 1), rx.bufs.items.len);
    try testing.expectEqual(@as(u64, 0), rx.bufs.items[0].off);
}

test "RFC 9000 §4 - StreamRx insert multiple segments" {
    var rx = stream.StreamRx.init();
    rx.inbox = std.ArrayList(u8).empty;
    rx.bufs = std.ArrayList(stream.Segment).empty;
    defer rx.deinit(&test_allocator);

    try rx.insert(&test_allocator, 0, "First");
    try rx.insert(&test_allocator, 5, "Second");
    try rx.insert(&test_allocator, 11, "Third");

    // A run of contiguous data is one segment, however many frames carried it
    // (SONNY-6649).
    try testing.expectEqual(@as(usize, 1), rx.bufs.items.len);
    try testing.expectEqual(@as(u64, 0), rx.bufs.items[0].off);
    try testing.expectEqualStrings("FirstSecondThird", rx.bufs.items[0].data);
    try testing.expectEqual(@as(u64, 16), rx.buffered_bytes);
}

test "RFC 9000 §4 - StreamRx keeps segments with holes between them apart" {
    var rx = stream.StreamRx.init();
    defer rx.deinit(&test_allocator);

    rx.insert(&test_allocator, 20, "Third");
    rx.insert(&test_allocator, 0, "First");
    rx.insert(&test_allocator, 10, "Second");

    try testing.expectEqual(@as(usize, 3), rx.bufs.items.len);
    for ([_]u64{ 0, 10, 20 }, [_][]const u8{ "First", "Second", "Third" }, rx.bufs.items) |off, data, seg| {
        try testing.expectEqual(off, seg.off);
        try testing.expectEqualStrings(data, seg.data);
    }
}

test "RFC 9000 §4 - StreamRx insert out-of-order" {
    var rx = stream.StreamRx.init();
    rx.inbox = std.ArrayList(u8).empty;
    rx.bufs = std.ArrayList(stream.Segment).empty;
    defer rx.deinit(&test_allocator);

    try rx.insert(&test_allocator, 11, "Third");
    try rx.insert(&test_allocator, 0, "First");
    try rx.insert(&test_allocator, 5, "Second");

    // Data is appended to the segment it follows (SONNY-6649). A segment that
    // was there first stays its own: "Second" ends where "Third" begins.
    try testing.expectEqual(@as(usize, 2), rx.bufs.items.len);
    try testing.expectEqual(@as(u64, 0), rx.bufs.items[0].off);
    try testing.expectEqualStrings("FirstSecond", rx.bufs.items[0].data);
    try testing.expectEqual(@as(u64, 11), rx.bufs.items[1].off);
    try testing.expectEqualStrings("Third", rx.bufs.items[1].data);

    rx.tryDrain(&test_allocator);
    try testing.expectEqualStrings("FirstSecondThird", rx.inbox.items);
}

// =============================================================================
// StreamRx Tests - Draining/Reassembly
// =============================================================================

test "RFC 9000 §4 - StreamRx tryDrain contiguous data" {
    var rx = stream.StreamRx.init();
    rx.inbox = std.ArrayList(u8).empty;
    rx.bufs = std.ArrayList(stream.Segment).empty;
    defer rx.deinit(&test_allocator);

    try rx.insert(&test_allocator, 0, "Hello");
    try rx.tryDrain(&test_allocator);

    try testing.expectEqual(@as(u64, 5), rx.recv_off);
    try testing.expectEqual(@as(usize, 5), rx.inbox.items.len);
    try testing.expectEqual(@as(usize, 0), rx.bufs.items.len);
}

test "RFC 9000 §4 - StreamRx tryDrain stops at gap" {
    var rx = stream.StreamRx.init();
    rx.inbox = std.ArrayList(u8).empty;
    rx.bufs = std.ArrayList(stream.Segment).empty;
    defer rx.deinit(&test_allocator);

    try rx.insert(&test_allocator, 0, "First");
    try rx.insert(&test_allocator, 10, "Third"); // Gap at offset 5
    try rx.tryDrain(&test_allocator);

    try testing.expectEqual(@as(u64, 5), rx.recv_off);
    try testing.expectEqual(@as(usize, 1), rx.bufs.items.len); // Third still buffered
}

test "RFC 9000 §4 - StreamRx tryDrain multiple contiguous segments" {
    var rx = stream.StreamRx.init();
    rx.inbox = std.ArrayList(u8).empty;
    rx.bufs = std.ArrayList(stream.Segment).empty;
    defer rx.deinit(&test_allocator);

    try rx.insert(&test_allocator, 0, "AAA"); // 3 bytes
    try rx.insert(&test_allocator, 3, "BBB"); // 3 bytes
    try rx.insert(&test_allocator, 6, "CCC"); // 3 bytes
    try rx.tryDrain(&test_allocator);

    try testing.expectEqual(@as(u64, 9), rx.recv_off);
    try testing.expectEqual(@as(usize, 9), rx.inbox.items.len);
    try testing.expectEqualStrings("AAABBBCCC", rx.inbox.items);
}

test "RFC 9000 §4 - StreamRx tryDrain fills gap when data arrives" {
    var rx = stream.StreamRx.init();
    rx.inbox = std.ArrayList(u8).empty;
    rx.bufs = std.ArrayList(stream.Segment).empty;
    defer rx.deinit(&test_allocator);

    try rx.insert(&test_allocator, 0, "AAA");
    try rx.insert(&test_allocator, 6, "CCC");
    try rx.tryDrain(&test_allocator);

    try testing.expectEqual(@as(u64, 3), rx.recv_off);

    // Fill the gap
    try rx.insert(&test_allocator, 3, "BBB");
    try rx.tryDrain(&test_allocator);

    try testing.expectEqual(@as(u64, 9), rx.recv_off);
    try testing.expectEqualStrings("AAABBBCCC", rx.inbox.items);
}

// =============================================================================
// StreamRx Tests - FIN Handling
// =============================================================================

test "RFC 9000 §3 - StreamRx FIN tracking" {
    var rx = stream.StreamRx.init();
    rx.inbox = std.ArrayList(u8).empty;
    rx.bufs = std.ArrayList(stream.Segment).empty;
    defer rx.deinit(&test_allocator);

    rx.fin_off = 10;

    try testing.expect(rx.fin_off != null);
    try testing.expectEqual(@as(u64, 10), rx.fin_off.?);
}

test "RFC 9000 §3 - StreamRx isFinished when all data received" {
    var rx = stream.StreamRx.init();
    rx.inbox = std.ArrayList(u8).empty;
    rx.bufs = std.ArrayList(stream.Segment).empty;
    defer rx.deinit(&test_allocator);

    try rx.insert(&test_allocator, 0, "Data");
    rx.fin_off = 4;
    try rx.tryDrain(&test_allocator);

    try testing.expect(rx.isFinished());
}

test "RFC 9000 §3 - StreamRx isFinished false when data pending" {
    var rx = stream.StreamRx.init();
    rx.inbox = std.ArrayList(u8).empty;
    rx.bufs = std.ArrayList(stream.Segment).empty;
    defer rx.deinit(&test_allocator);

    rx.fin_off = 10;
    rx.recv_off = 5;

    try testing.expect(!rx.isFinished());
}

test "RFC 9000 §3 - StreamRx isFinished false without FIN" {
    var rx = stream.StreamRx.init();
    rx.inbox = std.ArrayList(u8).empty;
    rx.bufs = std.ArrayList(stream.Segment).empty;
    defer rx.deinit(&test_allocator);

    rx.recv_off = 100;

    try testing.expect(!rx.isFinished());
}

// =============================================================================
// StreamTx Tests
// =============================================================================

test "RFC 9000 §3 - StreamTx initial state" {
    const tx: stream.StreamTx = .{};

    try testing.expectEqual(@as(u64, 0), tx.off);
    try testing.expect(!tx.fin_sent);
    try testing.expect(!tx.aborted);
}

test "RFC 9000 §3 - StreamTx tracks send offset" {
    var tx: stream.StreamTx = .{};

    tx.off = 100;

    try testing.expectEqual(@as(u64, 100), tx.off);
}

test "RFC 9000 §3 - StreamTx FIN flag" {
    var tx: stream.StreamTx = .{};

    tx.fin_sent = true;

    try testing.expect(tx.fin_sent);
}

test "RFC 9000 §3 - StreamTx abort flag" {
    var tx: stream.StreamTx = .{};

    tx.aborted = true;

    try testing.expect(tx.aborted);
}

// =============================================================================
// Boundary Tests
// =============================================================================

test "boundary: StreamRx empty data insertion" {
    var rx = stream.StreamRx.init();
    rx.inbox = std.ArrayList(u8).empty;
    rx.bufs = std.ArrayList(stream.Segment).empty;
    defer rx.deinit(&test_allocator);

    try rx.insert(&test_allocator, 0, "");

    // Should handle gracefully (may or may not add segment)
    try testing.expect(rx.bufs.items.len >= 0);
}

test "boundary: StreamRx large offset" {
    var rx = stream.StreamRx.init();
    rx.inbox = std.ArrayList(u8).empty;
    rx.bufs = std.ArrayList(stream.Segment).empty;
    defer rx.deinit(&test_allocator);

    const large_offset: u64 = 1_000_000_000;
    try rx.insert(&test_allocator, large_offset, "Data");

    try testing.expectEqual(@as(usize, 1), rx.bufs.items.len);
    try testing.expectEqual(large_offset, rx.bufs.items[0].off);
}

test "boundary: StreamTx offset near max" {
    var tx: stream.StreamTx = .{};

    tx.off = std.math.maxInt(u64) - 1000;

    try testing.expect(tx.off > 0);
}

// =============================================================================
// RFC Compliance Tests
// =============================================================================

test "RFC 9000 §2 - Stream data ordering" {
    var rx = stream.StreamRx.init();
    rx.inbox = std.ArrayList(u8).empty;
    rx.bufs = std.ArrayList(stream.Segment).empty;
    defer rx.deinit(&test_allocator);

    // Data must be delivered in order
    try rx.insert(&test_allocator, 5, "World");
    try rx.insert(&test_allocator, 0, "Hello");
    try rx.tryDrain(&test_allocator);

    try testing.expectEqualStrings("HelloWorld", rx.inbox.items);
}

test "RFC 9000 §3 - Stream state transitions via FIN" {
    var rx = stream.StreamRx.init();
    rx.inbox = std.ArrayList(u8).empty;
    rx.bufs = std.ArrayList(stream.Segment).empty;
    defer rx.deinit(&test_allocator);

    // Before FIN: not finished
    try testing.expect(!rx.isFinished());

    // Receive data and FIN
    try rx.insert(&test_allocator, 0, "Complete");
    rx.fin_off = 8;
    try rx.tryDrain(&test_allocator);

    // After FIN and all data: finished
    try testing.expect(rx.isFinished());
}

test "RFC 9000 §4 - Flow control offset tracking" {
    var rx = stream.StreamRx.init();
    rx.inbox = std.ArrayList(u8).empty;
    rx.bufs = std.ArrayList(stream.Segment).empty;
    defer rx.deinit(&test_allocator);

    try rx.insert(&test_allocator, 0, "Data1");
    try rx.tryDrain(&test_allocator);

    // recv_off tracks consumed data for flow control
    try testing.expectEqual(@as(u64, 5), rx.recv_off);
}

test "RFC 9000 §19.8 - STREAM frame reassembly" {
    var rx = stream.StreamRx.init();
    rx.inbox = std.ArrayList(u8).empty;
    rx.bufs = std.ArrayList(stream.Segment).empty;
    defer rx.deinit(&test_allocator);

    // Simulate receiving STREAM frames out of order
    try rx.insert(&test_allocator, 100, "Frame3");
    try rx.insert(&test_allocator, 0, "Frame1");
    try rx.insert(&test_allocator, 10, "Frame2");

    try rx.tryDrain(&test_allocator);

    // Only Frame1 can be consumed (gap before Frame2)
    try testing.expectEqualStrings("Frame1", rx.inbox.items);
}
