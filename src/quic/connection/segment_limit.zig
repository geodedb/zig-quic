// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 CodePros

//! Limit on the out-of-order segments of all streams of a connection.
//!
//! Flow control bounds the bytes that wait behind a gap, not the number of
//! pieces they come in, and each piece costs a record and an allocation. The
//! limit per stream alone allows that many on every stream.
//!
//! A packet that would add a segment near the limit is dropped before its
//! number is recorded, so no ACK covers it and none of its frames took
//! effect. To the peer it is a lost packet: it slows down and sends the data
//! again. The connection cannot get stuck, because the next bytes a stream
//! waits for never need a segment, nor does data that continues or covers a
//! buffered one. Those are always taken, and they free segments.
//!
//! Callers hold `Connection.mu`.

const std = @import("std");
const frame = @import("quic_frame");

/// Most segments that a connection buffers. A record is 32 bytes, so all of
/// them take 2 MiB, plus one small allocation each if the peer sends single
/// bytes. A list may keep up to four times the records it needs.
///
/// Loss at a random rate p leaves about p(1-p) pieces per packet of a full
/// window, 1/4 at most. That is 57,000 pieces for the default window of 256
/// MiB in packets of 1200 bytes at 50% loss, and 23,000 for 100 MiB. More
/// takes gaps made on purpose, or very small packets, and costs the peer a
/// retransmission, not the connection.
pub const max_buffered_segments: usize = 64 * 1024;

/// Packets are dropped from here on. The rest is for what the check of a
/// packet cannot see: frames of one packet that depend on each other, and
/// packets that other threads process at the same time.
const drop_from: usize = max_buffered_segments - 4096;

pub fn bind(comptime Connection: type) type {
    return struct {
        /// Bring `buffered_segments` up to date after the segments of `rx`
        /// changed.
        pub fn countSegments(self: *Connection, rx: anytype) void {
            self.buffered_segments = self.buffered_segments - rx.counted_segments + rx.bufs.items.len;
            rx.counted_segments = rx.bufs.items.len;
        }

        /// Whether to drop a packet with the frames `payload`, because the
        /// connection has too many segments and the packet adds one.
        pub fn refusesForSegments(self: *Connection, payload: []const u8) bool {
            if (self.buffered_segments < drop_from) return false;
            var off: usize = 0;
            while (off < payload.len) {
                // A malformed packet closes the connection as usual.
                const fr = frame.decodeOne(payload[off..]) catch return false;
                if (fr.n == 0) return false;
                off += fr.n;
                switch (fr.f) {
                    .stream => |s| if (addsSegment(self, s.stream_id, s.offset orelse 0, s.data.len)) {
                        self.segment_refusals +%= 1;
                        return true;
                    },
                    else => {},
                }
            }
            return false;
        }

        fn addsSegment(self: *Connection, id: u64, off: u64, len: usize) bool {
            if (off == 0 or len == 0) return false;
            // A frame that may not name the stream closes the connection.
            self.validateRecvStream(id) catch return false;
            if (self.streams_rx_init) {
                if (self.streams_rx.getPtr(id)) |rx| return rx.addsSegment(off, len);
            }
            return !self.isStreamRetired(id);
        }
    };
}
