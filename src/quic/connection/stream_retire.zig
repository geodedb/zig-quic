// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2024-2026 CodePros

//! Stream retirement (RFC 9000 §3, §4.6; SONNY-6478).
//!
//! A stream's state is released once both directions are finished: the send
//! side has every byte and the FIN acknowledged ("Data Recvd", §3.1) or was
//! reset, and the receive side has delivered everything to the application
//! ("Data Read", §3.2) or was reset. Retiring a peer-initiated stream returns
//! one unit of stream-count credit (MAX_STREAMS, §4.6) to the peer.
//!
//! Retired streams leave no per-stream state behind. Whether a stream id is
//! retired is derived from what remains:
//! - a locally initiated stream below the opened count with no state;
//! - a peer-initiated stream below the highest one seen, with no state, that
//!   is not an implicitly opened stream the peer has not used yet (§3.2: a
//!   frame for stream N opens every lower-numbered stream of its type).
//! Only those not-yet-used ids are kept, so the bookkeeping is bounded by the
//! stream-count limit, not by how many streams a connection has completed.
//!
//! A reader can ask how a stream ended after its state is gone: see
//! `EndMemory`.
//!
//! Callers hold `Connection.mu`.

const std = @import("std");
const frame = @import("quic_frame");
const logger = @import("quic_logger");

/// Streams of each kind (reset, finished) that `EndMemory` keeps by id. A peer
/// can open and end streams without limit, so there has to be one: 8 KiB for
/// each kind, and about as many streams as the peer may have open at once.
pub const max_remembered_ends: usize = 1024;

/// How the peer ended a stream. `unknown`: that was forgotten.
pub const StreamEnd = enum { finished, reset, unknown };

/// How the released streams of a connection ended, for a reader that asks
/// late. A reset must never pass for a normal end, nor a normal end for a
/// reset, so once a reset had to be forgotten, the end of an older stream is
/// `unknown` unless it is kept by id.
pub const EndMemory = struct {
    resets: RecentIds = .{},
    /// Only ends that no `readStreamResult` has reported: the others are known
    /// to the reader and need no room.
    finished: RecentIds = .{},
    /// By stream type (the low two bits of the id): one past the highest
    /// stream number whose reset was forgotten. A stream at or above it ended
    /// normally unless `resets` has it.
    forgotten: [4]u64 = @splat(0),

    pub fn deinit(self: *EndMemory, alloc: std.mem.Allocator) void {
        self.resets.deinit(alloc);
        self.finished.deinit(alloc);
        self.* = .{};
    }

    fn rememberReset(self: *EndMemory, alloc: std.mem.Allocator, id: u64) void {
        const lost = self.resets.add(alloc, id) orelse return;
        const mark = &self.forgotten[@intCast(lost & 0x3)];
        mark.* = @max(mark.*, (lost >> 2) + 1);
    }

    /// Also while the stream is above the mark, which later resets can move.
    fn rememberFinished(self: *EndMemory, alloc: std.mem.Allocator, id: u64) void {
        // Losing one can only turn its end into `unknown`.
        _ = self.finished.add(alloc, id);
    }

    fn lookUp(self: *const EndMemory, id: u64) StreamEnd {
        if (self.resets.contains(id)) return .reset;
        if ((id >> 2) >= self.forgotten[@intCast(id & 0x3)]) return .finished;
        return if (self.finished.contains(id)) .finished else .unknown;
    }
};

/// The last `max_remembered_ends` ids that were added.
const RecentIds = struct {
    /// Used as a ring once it is full; `oldest` is replaced next.
    ids: std.ArrayList(u64) = .empty,
    oldest: usize = 0,

    fn deinit(self: *RecentIds, alloc: std.mem.Allocator) void {
        self.ids.deinit(alloc);
    }

    /// Returns the id that is not kept: the oldest one, or `id` itself if
    /// there is no memory for it.
    fn add(self: *RecentIds, alloc: std.mem.Allocator, id: u64) ?u64 {
        if (self.ids.items.len < max_remembered_ends) {
            self.ids.append(alloc, id) catch |err| {
                logger.warn("the end of stream {d} is not remembered: {s}", .{ id, @errorName(err) });
                return id;
            };
            return null;
        }
        const lost = self.ids.items[self.oldest];
        self.ids.items[self.oldest] = id;
        self.oldest = (self.oldest + 1) % max_remembered_ends;
        return lost;
    }

    pub fn contains(self: *const RecentIds, id: u64) bool {
        return std.mem.indexOfScalar(u64, self.ids.items, id) != null;
    }
};

pub fn bind(comptime Connection: type) type {
    return struct {
        fn isUni(id: u64) bool {
            return (id & 0x2) != 0;
        }

        fn typeIdx(id: u64) usize {
            return if (isUni(id)) 1 else 0;
        }

        /// Whether anything is kept for `id`.
        pub fn hasStreamState(self: *const Connection, id: u64) bool {
            if (self.streams_rx_init and self.streams_rx.contains(id)) return true;
            if (self.stream_txs_init and self.stream_txs.contains(id)) return true;
            return false;
        }

        /// True if `id` was used and its state has since been released.
        /// Frames for a retired stream are ignored (RFC 9000 §3.2/§3.5: an
        /// endpoint may discard data for a closed stream); reads report the
        /// end of the stream and writes fail with StreamStopped.
        pub fn isStreamRetired(self: *const Connection, id: u64) bool {
            if (hasStreamState(self, id)) return false;
            const num = id >> 2;
            if (!self.isPeerInitiatedStream(id)) {
                const opened = if (isUni(id)) self.opened_uni else self.opened_bidi;
                return num < opened;
            }
            if (num >= self.peer_stream_next[typeIdx(id)]) return false;
            return !self.peer_stream_gaps.contains(id);
        }

        /// Record that a peer-initiated stream is about to get state. Opening
        /// stream N implicitly opens every lower-numbered stream of its type
        /// (RFC 9000 §3.2); those are remembered until used. Returns false if
        /// `id` is retired, in which case no state must be created for it.
        /// Locally initiated ids are left to their own open/close paths.
        ///
        /// Without memory for them nothing is recorded: an implicitly opened
        /// id that is missing would count as retired and lose its data.
        pub fn admitStream(self: *Connection, id: u64) error{OutOfMemory}!bool {
            if (!self.isPeerInitiatedStream(id)) return !isStreamRetired(self, id);
            const t = typeIdx(id);
            const num = id >> 2;
            const next = self.peer_stream_next[t];
            if (num >= next) {
                // validatePeerStreamLimit() bounds `num` by our stream limit,
                // so this records at most that many implicitly opened ids.
                const implied = std.math.cast(u32, num - next) orelse return error.OutOfMemory;
                try self.peer_stream_gaps.ensureUnusedCapacity(self.allocator.*, implied);
                var n = next;
                while (n < num) : (n += 1) {
                    self.peer_stream_gaps.putAssumeCapacity((n << 2) | (id & 0x3), {});
                }
                self.peer_stream_next[t] = num + 1;
                return true;
            }
            // Also for a stream with state, which the application can create
            // for an implicitly opened stream by writing to it.
            if (self.peer_stream_gaps.count() > 0 and self.peer_stream_gaps.remove(id)) return true;
            return hasStreamState(self, id);
        }

        /// How the peer ended a retired stream.
        pub fn retiredStreamEnd(self: *const Connection, id: u64) StreamEnd {
            return self.stream_ends.lookUp(id);
        }

        fn sendSideFinished(self: *Connection, id: u64) bool {
            if (self.isPeerInitiatedStream(id) and isUni(id)) return true; // receive-only
            if (!self.stream_txs_init) return false;
            // No send state yet: the application has not started this side.
            const stx = self.stream_txs.getPtr(id) orelse return false;
            if (id == 0) {
                // Stream 0 keeps its send flags in dedicated connection fields.
                if (self.stream_send_aborted) return true;
                return self.stream_send_fin_sent and stx.retx_outstanding == 0;
            }
            return stx.sendTerminal();
        }

        fn recvSideFinished(self: *Connection, id: u64) bool {
            if (!self.isPeerInitiatedStream(id) and isUni(id)) return true; // send-only
            if (!self.streams_rx_init) return false;
            const srx = self.streams_rx.getPtr(id) orelse return false;
            return srx.state.terminal() and !srx.emptyEndPending();
        }

        /// Whether the application has not used our send side of `id` yet, if
        /// there is one. MAX_STREAM_DATA creates send state on its own.
        fn sendSideUnused(self: *Connection, id: u64) bool {
            if (self.isPeerInitiatedStream(id) and isUni(id)) return true;
            const stx = (if (self.stream_txs_init) self.stream_txs.getPtr(id) else null) orelse return true;
            if (stx.wait != .none) return false;
            if (id == 0) return self.stream_send_state == .Ready and self.stream_send_off == 0;
            return stx.state == .Ready;
        }

        /// The peer reset its stream `id`. Release the state if both
        /// directions are finished, or if the application never heard of the
        /// stream: nobody will end our send side then, so the peer is told
        /// that it ended.
        pub fn retireResetStream(self: *Connection, id: u64) void {
            const srx = self.streams_rx.getPtr(id) orelse return;
            if (!self.isPeerInitiatedStream(id) or srx.offered or !sendSideUnused(self, id)) return maybeRetireStream(self, id);
            const final_size = self.unendedSendSize(id);
            releaseStreamState(self, id);
            self.endStreamAtPeer(.{ .id = id, .final_size = final_size });
        }

        /// Release `id`'s state if both directions are finished.
        pub fn maybeRetireStream(self: *Connection, id: u64) void {
            if (!hasStreamState(self, id)) return;
            if (!sendSideFinished(self, id)) return;
            if (!recvSideFinished(self, id)) return;
            releaseStreamState(self, id);
        }

        /// Drop every piece of per-stream state for `id` and, for a
        /// peer-initiated stream, return its stream-count credit.
        pub fn releaseStreamState(self: *Connection, id: u64) void {
            const had_state = hasStreamState(self, id);
            if (self.streams_rx_init) {
                if (self.streams_rx.fetchRemove(id)) |kv| {
                    var rx = kv.value;
                    self.creditDiscarded(&rx, 0);
                    // Nobody asks how a discarded stream ended.
                    if (!rx.discarded) switch (rx.state) {
                        .ResetRead => self.stream_ends.rememberReset(self.allocator.*, id),
                        .DataRead => if (!rx.end_reported) self.stream_ends.rememberFinished(self.allocator.*, id),
                        // Torn down by the application before it ended.
                        else => {},
                    };
                    if (rx.queued) self.unqueueIncomingStream(id);
                    self.buffered_segments -= rx.counted_segments;
                    rx.deinit(self.allocator);
                }
            }
            if (self.stream_txs_init) {
                self.forgetWaitingStream(id);
                _ = self.stream_txs.remove(id);
            }
            if (!had_state) return;
            self.flushMaxData();
            self.streams_retired +%= 1;
            _ = self.peer_stream_gaps.remove(id);
            // Torn down early: the slot returns with the final size.
            if (!self.aborted_recv.contains(id)) returnStreamSlot(self, id);
        }

        /// The peer may open another stream in place of `id`, if it opened it.
        pub fn returnStreamSlot(self: *Connection, id: u64) void {
            if (!self.isPeerInitiatedStream(id)) return;
            // RFC 9000 §4.6: a closed peer-initiated stream frees a slot.
            const t = typeIdx(id);
            self.peer_streams_retired[t] +%= 1;
            if (t == 1) {
                self.local_max_streams_uni +|= 1;
            } else {
                self.local_max_streams_bidi +|= 1;
            }
            maybeSendMaxStreams(self, false);
        }

        /// A STREAM packet for `stream_id` is now tracked for retransmission.
        pub fn noteStreamPacketTracked(self: *Connection, stream_id: u64) void {
            if (!self.stream_txs_init) return;
            const stx = self.stream_txs.getPtr(stream_id) orelse return;
            stx.retx_outstanding +|= 1;
        }

        /// A tracked STREAM packet for `stream_id` left retransmission
        /// tracking: acknowledged, or (on allocation failure) dropped.
        pub fn noteStreamPacketReleased(self: *Connection, stream_id: u64) void {
            if (!self.stream_txs_init) return;
            const stx = self.stream_txs.getPtr(stream_id) orelse return;
            stx.retx_outstanding -|= 1;
            if (stx.retx_outstanding == 0) maybeRetireStream(self, stream_id);
        }

        /// Stream-count credit the peer has used up since our last
        /// MAX_STREAMS, per direction. Sent once half of the initial limit
        /// has been returned (so the peer never waits for it while it has
        /// streams left), when the peer reports it is blocked, or when
        /// another frame is going out anyway (`force`).
        pub fn maybeSendMaxStreams(self: *Connection, force: bool) void {
            var buf: [32]u8 = undefined;
            var w: std.Io.Writer = .fixed(&buf);
            var send_bidi: ?u64 = null;
            var send_uni: ?u64 = null;
            if (creditDue(self.local_max_streams_bidi, self.last_sent_max_streams_bidi, self.peer_streams_retired[0], force)) {
                _ = (frame.Frame{ .max_streams_bidi = .{ .max = self.local_max_streams_bidi } }).write(&w) catch return;
                send_bidi = self.local_max_streams_bidi;
            }
            if (creditDue(self.local_max_streams_uni, self.last_sent_max_streams_uni, self.peer_streams_retired[1], force)) {
                _ = (frame.Frame{ .max_streams_uni = .{ .max = self.local_max_streams_uni } }).write(&w) catch return;
                send_uni = self.local_max_streams_uni;
            }
            if (w.end == 0) return;
            if (!self.hasConfirmedAppTxKeys()) return;
            self.sendControlFrames(buf[0..w.end]);
            if (send_bidi) |v| self.last_sent_max_streams_bidi = v;
            if (send_uni) |v| self.last_sent_max_streams_uni = v;
        }

        fn creditDue(local: u64, last_sent: u64, retired: u64, force: bool) bool {
            if (local <= last_sent) return false;
            if (force) return true;
            // The initial limit is what remains after the credit returned.
            const initial = local -| retired;
            return local - last_sent >= @max(@as(u64, 1), initial / 2);
        }
    };
}
