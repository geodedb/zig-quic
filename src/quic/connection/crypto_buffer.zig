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

/// Most CRYPTO data that a server takes from a client in Initial packets, in
/// order or not. Anyone can send it, so it is less than for the Handshake space.
/// RFC 9000 §7.5 asks for 4096 bytes. A ClientHello with a post-quantum key share
/// has about 2 KB with X25519MLKEM768 and 4 KB with several large shares, and a
/// HelloRetryRequest makes the client send a second one in the same stream.
pub const max_client_initial_bytes: usize = 16 * 1024;

/// Most fragments held for one CRYPTO stream. It bounds the bookkeeping for a
/// flood of tiny fragments, and still admits the 4096 bytes of RFC 9000 §7.5
/// if every fragment holds a single byte.
pub const max_fragments: usize = 4096;

/// What a buffer holds at most.
pub const Limits = struct {
    fragments: usize = max_fragments,
    bytes: usize = max_buffered_bytes,
};

/// Most fragments of a client's Initial CRYPTO data held by a server. A
/// ClientHello in a few packets has some tens of them, also when the client
/// splits and mixes it on purpose. Each costs up to 72 bytes of bookkeeping,
/// so without this limit single bytes would cost far more than the data.
/// The 4096 bytes of RFC 9000 §7.5 fit if the fragments average 16 bytes.
pub const max_client_initial_fragments: usize = 256;

/// The byte limit also covers fragments that repeat each other's data.
pub const client_initial_limits: Limits = .{
    .fragments = max_client_initial_fragments,
    .bytes = max_client_initial_bytes,
};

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
    /// Owned fragments. They may overlap, but none lies inside another, so
    /// both their offsets and their ends increase strictly. Lookups rely on
    /// it: an unauthenticated peer chooses the fragments, and must not be
    /// able to make each one cost a scan of all others.
    fragments: std.ArrayList(Fragment) = .empty,
    /// Number of fragments held.
    count: usize = 0,
    /// Number of data bytes held.
    bytes: usize = 0,
    /// Views returned by getContiguous. Capacity follows `fragments`.
    contiguous: std.ArrayList(Fragment) = .empty,

    pub const AddError = error{ BufferFull, InvalidCryptoOffset, OutOfMemory };

    /// Keep a copy of `data`. Data that is already held is accepted without a
    /// second copy, and fragments inside the new one are replaced by it.
    /// After an error the buffer is unchanged.
    pub fn add(self: *CryptoBuffer, offset: u64, data: []const u8, allocator: std.mem.Allocator) AddError!void {
        return self.addWithin(.{}, offset, data, allocator);
    }

    /// `add` with limits other than the general ones.
    pub fn addWithin(self: *CryptoBuffer, limits: Limits, offset: u64, data: []const u8, allocator: std.mem.Allocator) AddError!void {
        const end = std.math.add(u64, offset, data.len) catch return error.InvalidCryptoOffset;
        if (self.holds(offset, end)) return;

        const first = std.sort.lowerBound(Fragment, self.fragments.items, offset, orderByOffset);
        var last = first;
        var replaced_bytes: usize = 0;
        while (last < self.count and self.fragments.items[last].end() <= end) : (last += 1) {
            replaced_bytes += self.fragments.items[last].data.len;
        }
        const count = self.count - (last - first) + 1;
        const bytes = self.bytes - replaced_bytes + data.len;
        if (count > limits.fragments or bytes > limits.bytes) {
            logger.debugPrint("CryptoBuffer full (count={}, bytes={}), refusing {} bytes at offset {}\n", .{ self.count, self.bytes, data.len, offset });
            return error.BufferFull;
        }
        try self.fragments.ensureUnusedCapacity(allocator, 1);
        try self.contiguous.ensureTotalCapacity(allocator, count);
        const copy = try allocator.dupe(u8, data);
        for (self.fragments.items[first..last]) |fragment| allocator.free(fragment.data);
        self.fragments.replaceRangeAssumeCapacity(first, last - first, &.{.{ .offset = offset, .data = copy }});
        self.count = count;
        self.bytes = bytes;
    }

    /// Whether the fragments cover `offset` to `end`. The loop advances by at
    /// least one byte per fragment, so it is bounded by the length asked for.
    fn holds(self: *const CryptoBuffer, offset: u64, end: u64) bool {
        const first = std.sort.lowerBound(Fragment, self.fragments.items, offset, orderByEnd);
        var covered = offset;
        for (self.fragments.items[first..]) |fragment| {
            if (fragment.offset > covered) return false;
            covered = fragment.end();
            if (covered >= end) return true;
        }
        return false;
    }

    fn orderByOffset(offset: u64, fragment: Fragment) std.math.Order {
        return std.math.order(offset, fragment.offset);
    }

    fn orderByEnd(offset: u64, fragment: Fragment) std.math.Order {
        return std.math.order(offset, fragment.end());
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
