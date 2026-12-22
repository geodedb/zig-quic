// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 CodePros

//! Streams that wait for credit from the peer (RFC 9000 §4.1, §4.6;
//! QUIC-H3-004).
//!
//! A stream waits when a call on it was refused with `FlowControlBlocked`,
//! when a write used up its credit, or when it was opened during the handshake
//! beyond the limit the peer then set. MAX_DATA, MAX_STREAM_DATA and
//! MAX_STREAMS move the waiting streams that can go on to `writable_streams`,
//! where the application finds them. `StreamTx.wait` says which list holds a
//! stream, so each is listed once.
//!
//! Callers hold `Connection.mu`.

const std = @import("std");
const logger = @import("quic_logger");

pub fn bind(comptime Connection: type) type {
    return struct {
        /// Refuse to name stream `id` in a frame while it lies beyond the
        /// peer's stream limit: the peer would close the connection with
        /// STREAM_LIMIT_ERROR (RFC 9000 §4.6). The stream stays as it is, and
        /// is reported as writable once MAX_STREAMS allows it.
        pub fn requirePeerStreamCredit(self: *Connection, id: u64) !void {
            if (!self.exceedsPeerStreamCount(id)) return;
            try waitForCredit(self, id, .stream_limit);
            return error.FlowControlBlocked;
        }

        /// Report stream `id` as writable once `need` is met.
        pub fn waitForCredit(self: *Connection, id: u64, need: enum { stream_limit, data }) !void {
            self.ensureStreamTxInit();
            if (!self.stream_txs.contains(id)) {
                try self.stream_txs.put(id, .{ .peer_max_stream_data = self.initialPeerStreamLimit(id) });
            }
            const tx = self.stream_txs.getPtr(id).?;
            switch (tx.wait) {
                // Not taken by the application yet; it will try again.
                .reported => return,
                .none => try self.blocked_streams.append(self.allocator.*, id),
                .stream_limit, .data => {},
            }
            // Ending a stream needs no data credit, so that wait ends first.
            tx.wait = if (need == .stream_limit or tx.wait == .stream_limit) .stream_limit else .data;
        }

        /// Report stream `id` if it waited and can go on now.
        pub fn wakeStream(self: *Connection, id: u64) void {
            const tx = self.stream_txs.getPtr(id) orelse return;
            if (tx.wait != .stream_limit and tx.wait != .data) return;
            const i = std.mem.indexOfScalar(u64, self.blocked_streams.items, id) orelse return;
            _ = wakeAt(self, i);
        }

        /// Report every waiting stream that can go on now.
        pub fn wakeStreams(self: *Connection) void {
            var i: usize = 0;
            while (i < self.blocked_streams.items.len) {
                if (!wakeAt(self, i)) i += 1;
            }
        }

        /// Whether the stream at `i` left `blocked_streams`.
        fn wakeAt(self: *Connection, i: usize) bool {
            const id = self.blocked_streams.items[i];
            const tx = self.stream_txs.getPtr(id) orelse {
                _ = self.blocked_streams.swapRemove(i);
                return true;
            };
            if (sendSideEnded(self, id, tx)) {
                tx.wait = .none;
            } else {
                if (self.exceedsPeerStreamCount(id)) return false;
                if (tx.wait == .data and !hasDataCredit(self, id, tx)) return false;
                self.writable_streams.append(self.allocator.*, id) catch |err| {
                    // Stays blocked; the next credit tries again.
                    logger.err("writable_streams.append failed: {s}", .{@errorName(err)});
                    return false;
                };
                tx.wait = .reported;
            }
            _ = self.blocked_streams.swapRemove(i);
            return true;
        }

        /// Stream 0 keeps its send state in fields of the connection.
        fn sendSideEnded(self: *const Connection, id: u64, tx: anytype) bool {
            if (id == 0) return !self.stream_send_state.canWrite() or self.stream_send_aborted or self.stream_send_fin_sent;
            return !tx.state.canWrite() or tx.fin_sent or tx.aborted;
        }

        fn hasDataCredit(self: *const Connection, id: u64, tx: anytype) bool {
            const off = if (id == 0) self.stream_send_off else tx.off;
            const limit = if (id == 0) self.peer_max_stream_data else tx.peer_max_stream_data;
            return off < limit and self.conn_send_off < self.peer_max_data;
        }

        /// Take the next stream that became writable.
        pub fn popWritableStream(self: *Connection) ?u64 {
            if (self.writable_streams.items.len == 0) return null;
            const id = self.writable_streams.swapRemove(0);
            if (self.stream_txs_init) {
                if (self.stream_txs.getPtr(id)) |tx| tx.wait = .none;
            }
            return id;
        }

        /// Forget stream `id`, whose state is about to be released.
        pub fn forgetWaitingStream(self: *Connection, id: u64) void {
            const tx = self.stream_txs.getPtr(id) orelse return;
            const list = switch (tx.wait) {
                .none => return,
                .stream_limit, .data => &self.blocked_streams,
                .reported => &self.writable_streams,
            };
            if (std.mem.indexOfScalar(u64, list.items, id)) |i| _ = list.swapRemove(i);
        }
    };
}
