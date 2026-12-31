// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 CodePros

//! Telling the peer that we gave up a stream (RFC 9000 §3.3, §3.5).
//!
//! Without our state for a stream, the peer has to learn that nobody reads
//! what it sends (STOP_SENDING) and that no more data comes (RESET_STREAM).
//! Else it keeps the stream open, and with it a slot of the stream limit.
//! ctrl_retx.zig sends both frames again after a loss.
//!
//! Callers hold `Connection.mu`.

const std = @import("std");
const frame = @import("quic_frame");
const logger = @import("quic_logger");

/// Application error code of streams that end without a code of the
/// application.
const no_code: u64 = 0;

/// What the peer has to hear about stream `id`.
pub const StreamEnd = struct {
    id: u64,
    /// Our receive side has not ended.
    stop: bool = false,
    /// Our send side has not ended, and this is its final size.
    final_size: ?u64 = null,
};

pub fn bind(comptime Connection: type) type {
    return struct {
        /// The final size for a RESET_STREAM, or null if our send side of
        /// stream `id` has ended or does not exist. The stream has state.
        pub fn unendedSendSize(self: *Connection, id: u64) ?u64 {
            if (self.isPeerInitiatedStream(id) and (id & 0x2) != 0) return null;
            if (id == 0) {
                const open = self.stream_send_state.canWrite() and !self.stream_send_aborted and !self.stream_send_fin_sent;
                return if (open) self.stream_send_off else null;
            }
            if (!self.stream_txs_init) return 0;
            // No send state: nothing was sent yet.
            const tx = self.stream_txs.getPtr(id) orelse return 0;
            tx.canWrite() catch return null;
            return tx.off;
        }

        /// Send what `end` says. If that is not possible yet, it goes out
        /// with the next ACK or MAX_STREAMS (flushStreamEnds).
        pub fn endStreamAtPeer(self: *Connection, end: StreamEnd) void {
            if (!end.stop and end.final_size == null) return;
            if (sendStreamEnd(self, end)) return;
            self.pending_stream_ends.append(self.allocator.*, end) catch |err| {
                logger.err("the peer is not told that stream {d} ended: {s}", .{ end.id, @errorName(err) });
            };
        }

        /// Send the ends that could not be sent before.
        pub fn flushStreamEnds(self: *Connection) void {
            var i: usize = 0;
            while (i < self.pending_stream_ends.items.len) {
                if (sendStreamEnd(self, self.pending_stream_ends.items[i])) {
                    _ = self.pending_stream_ends.swapRemove(i);
                } else i += 1;
            }
        }

        /// Whether nothing is left to send.
        fn sendStreamEnd(self: *Connection, end: StreamEnd) bool {
            if (self.closed) return true;
            // The peer would close the connection (§4.6).
            if (self.exceedsPeerStreamCount(end.id)) return false;
            if (!self.canSendUnderAmplification()) return false;
            var buf: [64]u8 = undefined;
            var w: std.Io.Writer = .fixed(&buf);
            if (end.final_size) |size| {
                _ = (frame.Frame{ .reset_stream = .{ .stream_id = end.id, .error_code = no_code, .final_size = size } }).write(&w) catch unreachable;
            }
            if (end.stop) {
                _ = (frame.Frame{ .stop_sending = .{ .stream_id = end.id, .error_code = no_code } }).write(&w) catch unreachable;
            }
            const pn = self.pn_app_tx;
            self.sendControlFrames(buf[0..w.end]);
            return self.pn_app_tx != pn;
        }
    };
}
