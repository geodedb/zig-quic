// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2024-2025 CodePros

//! Buffer for reassembling out-of-order CRYPTO frames.
//!
//! RFC 9000 §19.6 lets CRYPTO data arrive in any order, and §7.5 requires an
//! endpoint to buffer at least 4096 bytes of it. This helper keeps fragments
//! sorted so handshake processing can consume them in order.

const std = @import("std");
const logger = @import("quic_logger");

/// Most out-of-order bytes held for one CRYPTO stream. TLS buffers the same
/// amount for one message, and no certificate chain in use comes near it.
pub const max_buffered_bytes: usize = 65536;

/// Most fragments held for one CRYPTO stream. It bounds the bookkeeping for a
/// flood of tiny fragments, and still admits the 4096 bytes of RFC 9000 §7.5
/// if every fragment holds a single byte.
pub const max_fragments: usize = 4096;

/// Fragment representing a piece of CRYPTO data at a specific offset.
pub const Fragment = struct {
    offset: u64,
    data: []u8,

    fn end(self: Fragment) u64 {
        return self.offset + self.data.len;
    }
};

/// CryptoBuffer manages out-of-order CRYPTO frame reassembly.
pub const CryptoBuffer = struct {
    /// Owned fragments, sorted by offset. They may overlap.
    fragments: std.ArrayList(Fragment) = .empty,
    /// Number of fragments held.
    count: usize = 0,
    /// Number of data bytes held.
    bytes: usize = 0,
    /// Views returned by getContiguous. Capacity follows `fragments`.
    contiguous: std.ArrayList(Fragment) = .empty,

    pub const AddError = error{ BufferFull, InvalidCryptoOffset, OutOfMemory };

    /// Keep a copy of `data`. Data that is already held is accepted without a
    /// second copy. After an error the buffer is unchanged.
    pub fn add(self: *CryptoBuffer, offset: u64, data: []const u8, allocator: std.mem.Allocator) AddError!void {
        _ = std.math.add(u64, offset, data.len) catch return error.InvalidCryptoOffset;
        if (self.holds(offset, data.len)) return;
        if (self.count >= max_fragments or data.len > max_buffered_bytes - self.bytes) {
            logger.debugPrint("CryptoBuffer full (count={}, bytes={}), refusing {} bytes at offset {}\n", .{ self.count, self.bytes, data.len, offset });
            return error.BufferFull;
        }
        try self.fragments.ensureUnusedCapacity(allocator, 1);
        try self.contiguous.ensureTotalCapacity(allocator, self.count + 1);
        const copy = try allocator.dupe(u8, data);
        self.fragments.insertAssumeCapacity(self.upperBound(offset), .{ .offset = offset, .data = copy });
        self.count += 1;
        self.bytes += data.len;
    }

    /// Whether the fragments cover all of `len` bytes at `offset`.
    fn holds(self: *const CryptoBuffer, offset: u64, len: usize) bool {
        var covered = offset;
        for (self.fragments.items) |fragment| {
            if (fragment.offset > covered) return false;
            if (len == 0 and fragment.offset == offset) return true;
            covered = @max(covered, fragment.end());
            if (len > 0 and covered >= offset + len) return true;
        }
        return false;
    }

    /// Index of the first fragment that starts after `offset`.
    fn upperBound(self: *const CryptoBuffer, offset: u64) usize {
        return std.sort.upperBound(Fragment, self.fragments.items, offset, struct {
            fn order(key: u64, fragment: Fragment) std.math.Order {
                return std.math.order(key, fragment.offset);
            }
        }.order);
    }

    /// Check if we have contiguous data starting from the given offset.
    /// Returns the fragments that can be processed, or null if no contiguous
    /// data exists. The result is valid until the buffer changes.
    pub fn getContiguous(self: *CryptoBuffer, start_offset: u64) ?[]const Fragment {
        self.contiguous.clearRetainingCapacity();
        var expected_offset = start_offset;
        for (self.fragments.items) |fragment| {
            if (fragment.offset > expected_offset) break;
            const consumed: usize = @intCast(@min(expected_offset - fragment.offset, fragment.data.len));
            const tail = fragment.data[consumed..];
            // Keep an entry for every consumed fragment, including a fully
            // duplicate one with an empty tail. Callers skip empty data, then
            // removeProcessed(result.len) frees exactly this prefix.
            self.contiguous.appendAssumeCapacity(.{ .offset = expected_offset, .data = tail });
            expected_offset += tail.len;
        }
        if (self.contiguous.items.len == 0) return null;
        return self.contiguous.items;
    }

    /// Free the first `count` fragments. An empty buffer keeps no memory: most
    /// connections never need it again after the handshake.
    pub fn removeProcessed(self: *CryptoBuffer, count: usize, allocator: std.mem.Allocator) void {
        for (self.fragments.items[0..count]) |fragment| {
            self.bytes -= fragment.data.len;
            allocator.free(fragment.data);
        }
        self.fragments.replaceRangeAssumeCapacity(0, count, &.{});
        self.count -= count;
        if (self.count == 0) self.clear(allocator);
    }

    /// Free all fragments and the bookkeeping. The buffer can be used again.
    pub fn clear(self: *CryptoBuffer, allocator: std.mem.Allocator) void {
        for (self.fragments.items) |fragment| allocator.free(fragment.data);
        self.fragments.deinit(allocator);
        self.contiguous.deinit(allocator);
        self.* = .{};
    }
};
