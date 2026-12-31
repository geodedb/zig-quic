// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 CodePros

//! Remembers which Retry tokens a server has accepted, so that each of them
//! admits one connection (RFC 9000 §8.1.4, §21.3).

const std = @import("std");
const compat = @import("compat");

/// Fixed in size and safe to use from several threads. The mutex is a leaf:
/// nothing else is locked while it is held.
///
/// A new entry goes into one of the `ways` slots of the set that its ID
/// selects. When all of them hold tokens that are still valid, it replaces the
/// one that expires first. So a full cache never refuses a client: it forgets
/// a used token early, which its owner can then use again until it expires,
/// from the same address and port and for the same connection ID.
///
/// A client can also cause this on purpose: it sees the IDs of its tokens, and
/// about `capacity` (8,000) Retry requests yield the `ways` tokens it takes to
/// push one chosen token out of its set. So replay is limited here, as RFC 9000
/// §8.1.4 allows, and not impossible.
pub const RetryTokenCache = struct {
    /// A part of the token's HMAC. 128 bits make a collision, which would
    /// refuse a client, as unlikely as a forged token.
    pub const Id = [16]u8;

    const Entry = struct { id: Id = @splat(0), expiry_ms: u64 = 0 };

    /// Enough that a set is rarely full at 60 new connections per second with
    /// the default token lifetime of 60 s. The cache takes 192 KiB.
    const sets = 1024;
    const ways = 8;
    pub const capacity = sets * ways;

    mu: std.Io.Mutex = .init,
    entries: [sets][ways]Entry = @splat(@splat(.{})),

    /// Record the use of a token. Returns false when it was used before.
    pub fn claim(self: *RetryTokenCache, id: Id, expiry_ms: u64, now_ms: u64) bool {
        compat.mutexLock(&self.mu);
        defer compat.mutexUnlock(&self.mu);
        const set = self.setOf(id);
        // An expired entry also expires before any valid one.
        var oldest = &set[0];
        for (set) |*entry| {
            if (entry.expiry_ms >= now_ms and sameId(entry.id, id)) return false;
            if (entry.expiry_ms < oldest.expiry_ms) oldest = entry;
        }
        oldest.* = .{ .id = id, .expiry_ms = expiry_ms };
        return true;
    }

    /// Undo a claim that did not lead to a connection.
    pub fn release(self: *RetryTokenCache, id: Id) void {
        compat.mutexLock(&self.mu);
        defer compat.mutexUnlock(&self.mu);
        for (self.setOf(id)) |*entry| {
            if (sameId(entry.id, id)) entry.* = .{};
        }
    }

    fn setOf(self: *RetryTokenCache, id: Id) *[ways]Entry {
        return &self.entries[std.mem.readInt(u64, id[0..8], .little) % sets];
    }

    fn sameId(a: Id, b: Id) bool {
        // fips-exempt: non-security — constant-time compare, not a FIPS algorithm.
        return std.crypto.timing_safe.eql(Id, a, b);
    }
};
