// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 CodePros

//! Giving up the receive side of a stream that nobody reads any more.
//!
//! What is buffered is freed and what still arrives is dropped, but the stream
//! goes on counting: the final size and the limits are checked as before (RFC
//! 9000 §4.1, §4.5), and dropped bytes return their credit, so that the peer
//! can reach the end of the stream. Its FIN or RESET_STREAM then finishes the
//! receive side, which lets the stream retire (see stream_retire.zig).
//!
//! STOP_SENDING (§3.5), which would spare the peer the rest, is not sent.
//!
//! Except for `discardStream`, callers hold `Connection.mu`.

const std = @import("std");
const max_limit = @import("recv_credit.zig").max_limit;

/// New credit is announced once it is this part of the window: rarely enough
/// not to answer every packet, and long before the peer runs out.
const credit_fraction: u64 = 8;

pub fn bind(comptime Connection: type) type {
    const StreamRx = @FieldType(@FieldType(Connection, "streams_rx").KV, "value");
    return struct {
        /// Give up the receive side of `id`. Our sending side goes on. The
        /// stream must not be read any more. Can be repeated.
        pub fn discardStream(self: *Connection, id: u64) error{InvalidStream}!void {
            const io = std.Io.Threaded.global_single_threaded.io();
            self.mu.lockUncancelable(io);
            defer self.mu.unlock(io);
            const send_only = !self.isPeerInitiatedStream(id) and (id & 0x2) != 0;
            if (send_only or self.isStreamRetired(id)) return;
            if (!self.streams_rx_init) return error.InvalidStream;
            const rx = self.streams_rx.getPtr(id) orelse return error.InvalidStream;
            if (rx.discarded) return;
            rx.discard(self.allocator.*);
            self.countSegments(rx);
            self.unqueueIncomingStream(id);
            creditDropped(self, id, rx);
            self.maybeRetireStream(id);
        }

        /// Return the credit of everything that the discarded stream `rx` has
        /// received and not returned yet: to the connection (recv_credit.zig),
        /// and to the stream until its final size is known.
        pub fn creditDropped(self: *Connection, id: u64, rx: *StreamRx) void {
            self.creditDiscarded(rx, 0);
            if (rx.fin_off == null) {
                const window = if (rx.initial_window_size > 0) rx.initial_window_size else self.local_max_stream_data;
                rx.bytes_consumed_total = rx.highest_off;
                rx.local_max_stream_data = @max(rx.local_max_stream_data, @min(rx.highest_off + window, max_limit));
                if (rx.local_max_stream_data - rx.last_sent_max_stream_data >= window / credit_fraction) {
                    self.markStreamFlowControlDirty(id);
                    // This sends MAX_DATA too.
                    return self.advertiseInitialFlowControl();
                }
            }
            self.flushMaxData();
        }
    };
}
