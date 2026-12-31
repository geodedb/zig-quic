// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 CodePros

//! Connection-level receive credit (RFC 9000 §4.1).
//!
//! `conn_recv_highest_total` counts what the peer sent: the highest offset of
//! every stream, so retransmitted data counts once. `conn_consumed_total`
//! counts the part that needs no buffer any more, because the application
//! read it or the stream was reset or torn down. The limit is the consumed
//! part plus the window, so at most a window is ever buffered: a stream holds
//! each byte once (StreamRx.insert). What the peer asks for with DATA_BLOCKED
//! does not matter.
//!
//! Every byte the peer counts has to come back, or its credit shrinks until
//! the connection stalls. `StreamRx.conn_credited` holds what a stream
//! returned already, and `aborted_recv` the streams that were torn down while
//! the peer could still send on them.
//!
//! Callers hold `Connection.mu`.

const std = @import("std");
const compat = @import("compat");
const frame = @import("quic_frame");
const logger = @import("quic_logger");

/// Largest value a MAX_DATA or MAX_STREAM_DATA frame can carry (§16).
pub const max_limit: u64 = (1 << 62) - 1;

/// The limit rises once 1/8 of the window was consumed: a frame per read
/// would cost a packet each, and a peer at the limit still gets an update
/// while 7/8 of the window waits to be read. The same share as MAX_STREAM_DATA.
const update_share = 8;

/// Least time between two answers to DATA_BLOCKED. Hundreds of these frames
/// fit in one packet and must not cause a packet each; a blocked sender
/// repeats the frame far less often than this.
const blocked_answer_interval_ns = 10 * std.time.ns_per_ms;

/// Streams that we opened and tore down while the peer has not ended its side.
/// The peer decides how long they stay in `aborted_recv`, so opening another
/// one fails at this number (a table of about 50 KiB, for more streams than a
/// peer allows at once by default). Streams of the peer need no such number:
/// they keep their slot of the stream limit.
pub const max_aborted_local_streams: usize = 1024;

/// A stream torn down before its final size was known.
pub const AbortedRecv = struct {
    /// As in StreamRx.
    highest_off: u64,
    /// The last MAX_STREAM_DATA that the peer may use.
    limit: u64,
};

pub fn bind(comptime Connection: type) type {
    return struct {
        /// Set the configured windows, which are also the first limits the
        /// peer gets. Call before the transport parameters are encoded.
        pub fn setReceiveWindows(self: *Connection, max_data: u64, max_stream_data: u64) void {
            self.conn_receive_window = @min(max_data, max_limit);
            self.local_max_data = self.conn_receive_window;
            self.local_max_stream_data = @min(max_stream_data, max_limit);
        }

        /// Return `bytes` that were read or discarded. This may raise the
        /// limit; the caller sends it (flushMaxData).
        pub fn creditConnection(self: *Connection, bytes: u64) void {
            self.conn_consumed_total += bytes;
            const limit = @min(self.conn_consumed_total + self.conn_receive_window, max_limit);
            const step = @max(1, self.conn_receive_window / update_share);
            if (limit >= self.local_max_data +| step) self.local_max_data = limit;
        }

        /// Return what stream state `rx` received and nobody will read,
        /// except its last `readable` bytes, which may still be read.
        pub fn creditDiscarded(self: *Connection, rx: anytype, readable: u64) void {
            const lost = rx.highest_off -| rx.conn_credited -| readable;
            if (lost == 0) return;
            rx.conn_credited += lost;
            creditConnection(self, lost);
        }

        /// Send MAX_DATA if the limit rose. If it cannot go out now, the next
        /// ACK or read sends it.
        pub fn flushMaxData(self: *Connection) void {
            if (self.local_max_data <= self.last_sent_max_data) return;
            sendMaxData(self);
        }

        fn sendMaxData(self: *Connection) void {
            if (!self.canSendUnderAmplification()) return;
            var buf: [16]u8 = undefined;
            var w: std.Io.Writer = .fixed(&buf);
            _ = (frame.Frame{ .max_data = .{ .max = self.local_max_data } }).write(&w) catch |err| {
                logger.err("MAX_DATA frame write failed: {s}", .{@errorName(err)});
                return;
            };
            // Not sent if no packet was built. One that was built but not sent
            // counts as lost, and ctrl_retx sends the limit again.
            const pn = self.pn_app_tx;
            self.sendControlFrames(buf[0..w.end]);
            if (self.pn_app_tx != pn) self.last_sent_max_data = self.local_max_data;
        }

        /// The peer is blocked at `limit`. If it has not seen the current
        /// limit, the MAX_DATA may be lost: send it again. Asking does not
        /// raise the limit; only consumed data does.
        pub fn onDataBlocked(self: *Connection, limit: u64) void {
            if (limit >= self.local_max_data) return;
            const now = compat.nanoTimestamp();
            if (now - self.data_blocked_answered_ns < blocked_answer_interval_ns) return;
            self.data_blocked_answered_ns = now;
            sendMaxData(self);
        }

        /// Stream `id` is about to be torn down. If the peer can still send
        /// on it, remember what it sent, so that the rest is counted too.
        /// Returns whether it can.
        pub fn noteStreamAborted(self: *Connection, id: u64) bool {
            var entry = AbortedRecv{ .highest_off = 0, .limit = self.local_max_stream_data };
            if (if (self.streams_rx_init) self.streams_rx.getPtr(id) else null) |rx| {
                if (rx.fin_off != null) return false;
                entry = .{
                    .highest_off = rx.highest_off,
                    .limit = @max(rx.local_max_stream_data, rx.last_sent_max_stream_data, rx.initial_window_size),
                };
            } else {
                const receives = self.isPeerInitiatedStream(id) or (id & 0x2) == 0;
                if (!receives or !self.stream_txs_init or !self.stream_txs.contains(id)) return false;
            }
            const slot = self.aborted_recv.getOrPut(self.allocator.*, id) catch |err| {
                logger.err("aborted_recv.put failed for stream {d}, its later data will not be credited: {s}", .{ id, @errorName(err) });
                return true;
            };
            if (!slot.found_existing and !self.isPeerInitiatedStream(id)) self.aborted_local += 1;
            slot.value_ptr.* = entry;
            return true;
        }

        /// Data up to `end`, or with `final` the final size, arrived for the
        /// retired stream `id`. Count and return it if the stream was torn
        /// down early; every other retired stream had its final size.
        pub fn dropRetiredData(self: *Connection, id: u64, end: u64, final: bool) error{ FinalSizeError, FlowControlError }!void {
            const entry = self.aborted_recv.getPtr(id) orelse return;
            if (final and end < entry.highest_off) return error.FinalSizeError;
            if (end > entry.highest_off) {
                const fresh = end - entry.highest_off;
                if (end > entry.limit or self.conn_recv_highest_total + fresh > self.local_max_data) return error.FlowControlError;
                self.conn_recv_highest_total += fresh;
                entry.highest_off = end;
                creditConnection(self, fresh);
                flushMaxData(self);
            }
            if (final) {
                _ = self.aborted_recv.remove(id);
                if (!self.isPeerInitiatedStream(id)) self.aborted_local -= 1;
                self.returnStreamSlot(id);
            }
        }

        /// Whether `max_aborted_local_streams` is reached.
        pub fn tooManyAbortedStreams(self: *const Connection) bool {
            return self.aborted_local >= max_aborted_local_streams;
        }
    };
}
