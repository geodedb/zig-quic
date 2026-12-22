//! Unit tests for connection/crypto_buffer.zig
//!
//! RFC References:
//! - RFC 9000 §4.9.2: Handling Out-of-Order CRYPTO Frames
//! - RFC 9000 §7: Cryptographic Handshake
//! - RFC 9001 §4: CRYPTO Frames
//!
//! Coverage:
//! - Positive cases: In-order addition, out-of-order reassembly, contiguous detection
//! - Negative cases: Buffer overflow, duplicate fragments, overlapping data
//! - Edge cases: Empty fragments, byte and fragment limits, offset wraparound
//! - RFC compliance: Out-of-order handling, contiguous data consumption

const std = @import("std");
const testing = std.testing;

// Direct imports - module paths configured in build.zig
const crypto_buffer = @import("crypto_buffer");
const CryptoBuffer = crypto_buffer.CryptoBuffer;
const Fragment = crypto_buffer.Fragment;

var test_allocator = std.testing.allocator;

// =============================================================================
// Basic Addition Tests
// =============================================================================

test "RFC 9000 §4.9.2 - CryptoBuffer add single fragment at offset 0" {
    var buffer: CryptoBuffer = .{};
    const data = "Hello";

    try buffer.add(0, data, test_allocator);
    defer buffer.clear(test_allocator);

    try testing.expectEqual(@as(usize, 1), buffer.count);
    try testing.expectEqual(@as(u64, 0), buffer.fragments.items[0].offset);
}

test "RFC 9000 §4.9.2 - CryptoBuffer add sequential fragments" {
    var buffer: CryptoBuffer = .{};
    defer buffer.clear(test_allocator);

    try buffer.add(0, "Hello", test_allocator);
    try buffer.add(5, " World", test_allocator);
    try buffer.add(11, "!", test_allocator);

    try testing.expectEqual(@as(usize, 3), buffer.count);
}

test "RFC 9000 §4.9.2 - CryptoBuffer add out-of-order fragments" {
    var buffer: CryptoBuffer = .{};
    defer buffer.clear(test_allocator);

    // Add in reverse order
    try buffer.add(10, "Third", test_allocator);
    try buffer.add(0, "First", test_allocator);
    try buffer.add(5, "Second", test_allocator);

    try testing.expectEqual(@as(usize, 3), buffer.count);

    // Verify sorted order
    try testing.expectEqual(@as(u64, 0), buffer.fragments.items[0].offset);
    try testing.expectEqual(@as(u64, 5), buffer.fragments.items[1].offset);
    try testing.expectEqual(@as(u64, 10), buffer.fragments.items[2].offset);
}

test "RFC 9000 §4.9.2 - CryptoBuffer preserves data content" {
    var buffer: CryptoBuffer = .{};
    defer buffer.clear(test_allocator);

    const test_data = "Test Data";
    try buffer.add(0, test_data, test_allocator);

    const stored_data = buffer.fragments.items[0].data;
    try testing.expectEqualStrings(test_data, stored_data);
}

// =============================================================================
// Contiguous Detection Tests
// =============================================================================

test "RFC 9000 §4.9.2 - getContiguous returns single fragment at start offset" {
    var buffer: CryptoBuffer = .{};
    defer buffer.clear(test_allocator);

    try buffer.add(0, "Data", test_allocator);

    const result = buffer.getContiguous(0);
    try testing.expect(result != null);
    try testing.expectEqual(@as(usize, 1), result.?.len);
}

test "RFC 9000 §4.9.2 - getContiguous returns null when no data at start offset" {
    var buffer: CryptoBuffer = .{};
    defer buffer.clear(test_allocator);

    try buffer.add(10, "Data", test_allocator);

    const result = buffer.getContiguous(0);
    try testing.expect(result == null);
}

test "RFC 9000 §4.9.2 - getContiguous returns multiple contiguous fragments" {
    var buffer: CryptoBuffer = .{};
    defer buffer.clear(test_allocator);

    try buffer.add(0, "Hello", test_allocator); // 5 bytes
    try buffer.add(5, "World", test_allocator); // 5 bytes
    try buffer.add(10, "!", test_allocator); // 1 byte

    const result = buffer.getContiguous(0);
    try testing.expect(result != null);
    try testing.expectEqual(@as(usize, 3), result.?.len);
}

test "RFC 9000 §4.9.2 - getContiguous stops at gap" {
    var buffer: CryptoBuffer = .{};
    defer buffer.clear(test_allocator);

    try buffer.add(0, "AAA", test_allocator); // offset 0, len 3
    try buffer.add(3, "BBB", test_allocator); // offset 3, len 3
    // Gap here - no data at offset 6
    try buffer.add(10, "CCC", test_allocator); // offset 10, len 3

    const result = buffer.getContiguous(0);
    try testing.expect(result != null);
    try testing.expectEqual(@as(usize, 2), result.?.len); // Only AAA and BBB
}

test "RFC 9000 §4.9.2 - getContiguous handles overlapping fragments" {
    var buffer: CryptoBuffer = .{};
    defer buffer.clear(test_allocator);

    try buffer.add(0, "AAAAA", test_allocator); // offset 0, len 5
    try buffer.add(3, "BBB", test_allocator); // offset 3, len 3 (overlaps)

    const result = buffer.getContiguous(0);
    try testing.expect(result != null);
    try testing.expectEqual(@as(usize, 2), result.?.len);
    try testing.expectEqualStrings("AAAAA", result.?[0].data);
    try testing.expectEqualStrings("B", result.?[1].data);
    buffer.removeProcessed(result.?.len, test_allocator);
    try testing.expectEqual(@as(usize, 0), buffer.count);
}

// =============================================================================
// Fragment Removal Tests
// =============================================================================

test "RFC 9000 §4.9.2 - removeProcessed shifts remaining fragments" {
    var buffer: CryptoBuffer = .{};
    defer buffer.clear(test_allocator);

    try buffer.add(0, "A", test_allocator);
    try buffer.add(1, "B", test_allocator);
    try buffer.add(2, "C", test_allocator);

    buffer.removeProcessed(2, test_allocator);

    try testing.expectEqual(@as(usize, 1), buffer.count);
    try testing.expectEqual(@as(u64, 2), buffer.fragments.items[0].offset);
}

test "RFC 9000 §4.9.2 - removeProcessed updates count correctly" {
    var buffer: CryptoBuffer = .{};
    defer buffer.clear(test_allocator);

    try buffer.add(0, "Data1", test_allocator);
    try buffer.add(5, "Data2", test_allocator);
    try buffer.add(10, "Data3", test_allocator);

    buffer.removeProcessed(1, test_allocator);
    try testing.expectEqual(@as(usize, 2), buffer.count);

    buffer.removeProcessed(1, test_allocator);
    try testing.expectEqual(@as(usize, 1), buffer.count);
}

test "RFC 9000 §4.9.2 - removeProcessed all fragments leaves empty buffer" {
    var buffer: CryptoBuffer = .{};

    try buffer.add(0, "Data", test_allocator);

    buffer.removeProcessed(1, test_allocator);

    try testing.expectEqual(@as(usize, 0), buffer.count);
}

// =============================================================================
// Clear Tests
// =============================================================================

test "RFC 9000 §4.9.2 - clear removes all fragments" {
    var buffer: CryptoBuffer = .{};

    try buffer.add(0, "A", test_allocator);
    try buffer.add(1, "B", test_allocator);
    try buffer.add(2, "C", test_allocator);

    buffer.clear(test_allocator);

    try testing.expectEqual(@as(usize, 0), buffer.count);
}

test "RFC 9000 §4.9.2 - clear on empty buffer is safe" {
    var buffer: CryptoBuffer = .{};

    buffer.clear(test_allocator);

    try testing.expectEqual(@as(usize, 0), buffer.count);
}

// =============================================================================
// Boundary and Edge Cases
// =============================================================================

test "boundary: CryptoBuffer holds the bytes RFC 9000 §7.5 requires, one at a time" {
    var buffer: CryptoBuffer = .{};
    defer buffer.clear(test_allocator);

    // Every second byte, so that no two fragments touch.
    for (0..4096) |i| try buffer.add(1 + 2 * i, "x", test_allocator);
    try testing.expectEqual(@as(usize, 4096), buffer.count);
    try testing.expectError(error.BufferFull, buffer.add(9000, "x", test_allocator));
    // Data that is held already needs no room.
    try buffer.add(1, "x", test_allocator);
}

test "negative: CryptoBuffer add beyond the byte limit returns error" {
    var buffer: CryptoBuffer = .{};
    defer buffer.clear(test_allocator);

    const half = [_]u8{'x'} ** (crypto_buffer.max_buffered_bytes / 2);
    try buffer.add(1, &half, test_allocator);
    try buffer.add(1 + half.len, half[1..], test_allocator);
    try testing.expectError(error.BufferFull, buffer.add(200_000, "ab", test_allocator));
    try buffer.add(200_000, "a", test_allocator);
    try testing.expectEqual(crypto_buffer.max_buffered_bytes, buffer.bytes);

    // Consumed data makes room again.
    buffer.removeProcessed(buffer.getContiguous(1).?.len, test_allocator);
    try testing.expectEqual(@as(usize, 1), buffer.bytes);
    try buffer.add(300_000, &half, test_allocator);
}

test "retransmission with other frame boundaries is not stored twice" {
    var buffer: CryptoBuffer = .{};
    defer buffer.clear(test_allocator);

    try buffer.add(10, "abcd", test_allocator);
    try buffer.add(14, "efgh", test_allocator);
    try buffer.add(12, "cdef", test_allocator);
    try testing.expectEqual(@as(usize, 2), buffer.count);
    // This one brings a new byte, and makes the second fragment useless.
    try buffer.add(12, "cdefghi", test_allocator);
    try testing.expectEqual(@as(usize, 2), buffer.count);
}

/// Time to add data that a buffer of `count` separate fragments already holds.
fn duplicateAddNs(count: usize) !u64 {
    var buffer: CryptoBuffer = .{};
    defer buffer.clear(test_allocator);
    for (0..count) |i| try buffer.add(1 + 2 * i, "x", test_allocator);
    const io = std.testing.io;
    var best: u64 = std.math.maxInt(u64);
    for (0..5) |_| {
        const start = std.Io.Clock.awake.now(io).nanoseconds;
        for (0..2000) |_| try buffer.add(1 + 2 * (count - 1), "x", test_allocator);
        best = @min(best, @as(u64, @intCast(std.Io.Clock.awake.now(io).nanoseconds - start)));
    }
    try testing.expectEqual(count, buffer.count);
    return best;
}

test "a full buffer finds a duplicate without a scan" {
    // 256 times the fragments: a scan takes about 256 times as long, a
    // binary search 3 times. The bound leaves room for a busy host.
    const small = try duplicateAddNs(16);
    const large = try duplicateAddNs(crypto_buffer.max_fragments);
    errdefer std.debug.print("16 fragments: {d} ns, full: {d} ns\n", .{ small, large });
    try testing.expect(large < small * 32);
}

test "a fragment replaces those that it covers" {
    var buffer: CryptoBuffer = .{};
    defer buffer.clear(test_allocator);
    try buffer.add(20, "", test_allocator);
    try buffer.add(12, "c", test_allocator);
    try buffer.add(14, "ef", test_allocator);
    try buffer.add(30, "z", test_allocator);
    try buffer.add(10, "abcdefghijk", test_allocator);
    try testing.expectEqual(@as(usize, 2), buffer.count);
    try testing.expectEqual(@as(usize, 12), buffer.bytes);
    try testing.expectEqualStrings("abcdefghijk", buffer.getContiguous(10).?[0].data);
}

test "random fragments reassemble to the stream" {
    var prng = std.Random.DefaultPrng.init(0x0b);
    const random = prng.random();
    var stream: [600]u8 = undefined;
    for (&stream, 0..) |*byte, i| byte.* = @truncate(i *% 31);
    for (0..300) |_| {
        var buffer: CryptoBuffer = .{};
        defer buffer.clear(test_allocator);
        var held = [_]bool{false} ** stream.len;
        var read: usize = 0;
        while (read < stream.len) {
            const start = random.uintLessThan(usize, stream.len);
            const len = random.uintAtMost(usize, @min(40, stream.len - start));
            try buffer.add(start, stream[start..][0..len], test_allocator);
            @memset(held[start..][0..len], true);
            // Sorted, and no fragment inside another: lookups rely on it.
            for (buffer.fragments.items[1..], buffer.fragments.items[0 .. buffer.count - 1]) |next, previous| {
                try testing.expect(previous.offset < next.offset);
                try testing.expect(previous.offset + previous.data.len < next.offset + next.data.len);
            }
            const ready = buffer.getContiguous(read) orelse continue;
            for (ready) |fragment| {
                try testing.expectEqualSlices(u8, stream[read..][0..fragment.data.len], fragment.data);
                read += fragment.data.len;
            }
            buffer.removeProcessed(ready.len, test_allocator);
            if (read < stream.len) try testing.expect(!held[read]);
            if (buffer.count == 0) try testing.expectEqual(@as(usize, 0), buffer.bytes);
        }
    }
}

test "boundary: CryptoBuffer empty data" {
    var buffer: CryptoBuffer = .{};
    defer buffer.clear(test_allocator);

    try buffer.add(0, "", test_allocator);

    try testing.expectEqual(@as(usize, 1), buffer.count);
}

test "boundary: CryptoBuffer large offset" {
    var buffer: CryptoBuffer = .{};
    defer buffer.clear(test_allocator);

    const large_offset: u64 = 1_000_000_000;
    try buffer.add(large_offset, "Data", test_allocator);

    try testing.expectEqual(large_offset, buffer.fragments.items[0].offset);
}

test "boundary: CryptoBuffer adjacent fragments are contiguous" {
    var buffer: CryptoBuffer = .{};
    defer buffer.clear(test_allocator);

    try buffer.add(0, "AAA", test_allocator); // 3 bytes
    try buffer.add(3, "BBB", test_allocator); // 3 bytes at offset 3

    const result = buffer.getContiguous(0);
    try testing.expect(result != null);
    try testing.expectEqual(@as(usize, 2), result.?.len);
}

// =============================================================================
// RFC Compliance Tests
// =============================================================================

test "RFC 9000 §4.9.2 - Buffer handles out-of-order TLS handshake messages" {
    var buffer: CryptoBuffer = .{};
    defer buffer.clear(test_allocator);

    // Simulate TLS handshake arriving out of order
    try buffer.add(1000, "ServerHello", test_allocator);
    try buffer.add(0, "ClientHello", test_allocator);
    try buffer.add(1011, "Certificate", test_allocator);

    // Should be sorted by offset
    try testing.expectEqual(@as(u64, 0), buffer.fragments.items[0].offset);
    try testing.expectEqual(@as(u64, 1000), buffer.fragments.items[1].offset);
    try testing.expectEqual(@as(u64, 1011), buffer.fragments.items[2].offset);
}

test "RFC 9000 §7 - Progressive handshake consumption" {
    var buffer: CryptoBuffer = .{};
    defer buffer.clear(test_allocator);

    // Add initial fragment
    try buffer.add(0, "Part1", test_allocator);

    // Can consume it
    var result = buffer.getContiguous(0);
    try testing.expect(result != null);

    // Remove processed
    buffer.removeProcessed(1, test_allocator);

    // Add next fragment
    try buffer.add(5, "Part2", test_allocator);

    // Can consume from new offset
    result = buffer.getContiguous(5);
    try testing.expect(result != null);
}

test "RFC 9001 §4 - CRYPTO frame data integrity" {
    var buffer: CryptoBuffer = .{};
    defer buffer.clear(test_allocator);

    const original_data = "Sensitive TLS Data";
    try buffer.add(0, original_data, test_allocator);

    // Verify data is not corrupted
    const stored = buffer.fragments.items[0].data;
    try testing.expectEqualStrings(original_data, stored);
}

test "duplicate future fragments preserve capacity without another allocation" {
    var buffer: CryptoBuffer = .{};
    defer buffer.clear(test_allocator);
    try buffer.add(4, "EFGH", test_allocator);
    for (0..16) |_| try buffer.add(4, "EFGH", test_allocator);
    try testing.expectEqual(@as(usize, 1), buffer.count);
    const data = buffer.getContiguous(4).?;
    try testing.expectEqualStrings("EFGH", data[0].data);
    buffer.removeProcessed(data.len, test_allocator);
    try testing.expectEqual(@as(usize, 0), buffer.count);
}

test "already consumed queued fragments are removed without replaying bytes" {
    var buffer: CryptoBuffer = .{};
    defer buffer.clear(test_allocator);
    try buffer.add(0, "ABCD", test_allocator);
    try buffer.add(4, "EFGH", test_allocator);
    const data = buffer.getContiguous(8).?;
    try testing.expectEqual(@as(usize, 2), data.len);
    for (data) |fragment| try testing.expectEqual(@as(usize, 0), fragment.data.len);
    buffer.removeProcessed(data.len, test_allocator);
    try testing.expectEqual(@as(usize, 0), buffer.count);
}

test "overflowed CRYPTO fragment cannot alter queue state" {
    var buffer: CryptoBuffer = .{};
    defer buffer.clear(test_allocator);
    try testing.expectError(error.InvalidCryptoOffset, buffer.add(std.math.maxInt(u64), "X", test_allocator));
    try testing.expectEqual(@as(usize, 0), buffer.count);
}
