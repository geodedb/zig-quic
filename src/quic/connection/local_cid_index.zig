// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 CodePros

//! The connection IDs that the connections of one endpoint have issued, each
//! with its connection (RFC 9000 §5.1, §5.2).
//!
//! `mu` is a leaf lock. IDs come and go under Connection.mu, where nobody may
//! wait for Endpoint.mu, so the index cannot be guarded by the latter.
//!
//! A connection takes its IDs out before it is freed, and the endpoint frees
//! one only under Endpoint.mu. So whoever holds Endpoint.mu may use what `find`
//! returns, until it releases that mutex. Take an RX reference before.

const std = @import("std");

/// RFC 9000 §17.2: at most 20 bytes in QUIC versions 1 and 2.
const max_len = 20;

pub fn LocalCidIndex(comptime Connection: type) type {
    return struct {
        const Self = @This();

        /// Unused bytes are zero, since the whole key is hashed and compared.
        const Key = struct {
            len: u8,
            bytes: [max_len]u8,

            fn of(cid: []const u8) Key {
                var key = Key{ .len = @intCast(cid.len), .bytes = @splat(0) };
                @memcpy(key.bytes[0..cid.len], cid);
                return key;
            }
        };

        pub const Match = struct { conn: *Connection, len: usize };

        allocator: std.mem.Allocator,
        mu: std.Io.Mutex = .init,
        // Not std.AutoHashMap: that marks removed entries, and a search for an
        // unknown key passes over every mark. This one leaves none.
        map: std.AutoArrayHashMapUnmanaged(Key, *Connection) = .empty,
        /// How many IDs have each length. A short header does not say how long
        /// its ID is, so `find` tries the lengths that exist.
        by_len: [max_len + 1]usize = @splat(0),
        /// How many connections chose an empty ID. Those are not in `map`: only
        /// the peer's address tells them apart (RFC 9000 §5.2).
        empty: std.atomic.Value(usize) = .init(0),

        pub fn init(allocator: std.mem.Allocator) Self {
            return .{ .allocator = allocator };
        }

        pub fn deinit(self: *Self) void {
            self.map.deinit(self.allocator);
        }

        /// On failure the index is as it was.
        pub fn add(self: *Self, cid: []const u8, conn: *Connection) error{ OutOfMemory, DuplicateConnectionId }!void {
            if (cid.len == 0) {
                _ = self.empty.fetchAdd(1, .acq_rel);
                return;
            }
            const io = std.Io.Threaded.global_single_threaded.io();
            self.mu.lockUncancelable(io);
            defer self.mu.unlock(io);
            const slot = try self.map.getOrPut(self.allocator, .of(cid));
            if (slot.found_existing) return error.DuplicateConnectionId;
            slot.value_ptr.* = conn;
            self.by_len[cid.len] += 1;
        }

        /// Undo one `add` with the same arguments.
        pub fn remove(self: *Self, cid: []const u8, conn: *Connection) void {
            if (cid.len == 0) {
                _ = self.empty.fetchSub(1, .acq_rel);
                return;
            }
            const io = std.Io.Threaded.global_single_threaded.io();
            self.mu.lockUncancelable(io);
            defer self.mu.unlock(io);
            const key = Key.of(cid);
            if (self.map.get(key) != conn) return;
            _ = self.map.swapRemove(key);
            self.by_len[cid.len] -= 1;
        }

        /// The connection that issued the ID at the start of `bytes`, the
        /// longest if there are several. Caller holds Endpoint.mu.
        pub fn find(self: *Self, bytes: []const u8) ?Match {
            const io = std.Io.Threaded.global_single_threaded.io();
            self.mu.lockUncancelable(io);
            defer self.mu.unlock(io);
            var len = @min(bytes.len, max_len);
            while (len > 0) : (len -= 1) {
                if (self.by_len[len] == 0) continue;
                if (self.map.get(.of(bytes[0..len]))) |conn| return .{ .conn = conn, .len = len };
            }
            return null;
        }

        pub fn count(self: *Self) usize {
            const io = std.Io.Threaded.global_single_threaded.io();
            self.mu.lockUncancelable(io);
            defer self.mu.unlock(io);
            return self.map.count();
        }
    };
}
