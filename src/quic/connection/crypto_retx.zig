// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 CodePros

//! Recovery of lost CRYPTO data in the Initial and Handshake spaces.
//!
//! The sender keeps each flight (`crypto_retx_*`) and records here which
//! packet carried which bytes. An ACK marks its bytes as delivered. Bytes are
//! sent again when their packet is declared lost (RFC 9000 §13.3) and when a
//! probe timeout expires (RFC 9002 §6.2.4). This is the only place that builds
//! Initial and Handshake probes.
//!
//! `endpoint_rx_serial_mu` owns this state, the kept flights and the packet
//! numbers of both spaces. Every path that reads, replaces or frees them holds
//! it and releases it with `unlockRxSerial`; only `Connection.deinit`, which
//! runs once no other thread can reach the connection, does not.
//! `Connection.mu` is not enough. A path that holds `Connection.mu` or
//! `Endpoint.mu` may only try the lock, because the receive path takes both of
//! them after it. So closing a connection leaves the flights to `deinit`.

const std = @import("std");
const compat = @import("compat");
const frame = @import("quic_frame");
const ks = @import("quic_tls");
const logger = @import("quic_logger");
const packet = @import("quic_packet");
const recovery = @import("quic_recovery");

/// RFC 9000 §14: no larger datagram before the path is known to carry it, and
/// at least this size for an ack-eliciting Initial packet (§14.1).
pub const datagram_size: usize = 1200;
/// RFC 9002 §6.2.4: a sender may send up to two full-sized datagrams when a
/// PTO expires. What is still missing after them follows as soon as their ACK
/// shows the loss.
const max_probe_datagrams: usize = 2;
const packet_number_len: usize = 2;
const aead_tag_len: usize = 16;
/// Type byte, 8-byte offset and 2-byte length: the largest CRYPTO frame header
/// that fits a datagram of `datagram_size`.
const max_crypto_header: usize = 11;
/// RFC 9000 §20.1 APPLICATION_ERROR: stands for the application's own code
/// while the handshake is not confirmed.
const application_error: u64 = 0x0c;
/// The longest header, packet number and tag without a token. The last three
/// 2s are the Token Length and Length fields and the packet number.
const max_overhead: usize = 1 + 4 + 1 + 20 + 1 + 20 + 2 + 2 + packet_number_len + aead_tag_len;
/// Behind a longer Retry token, an Initial packet of `datagram_size` has no
/// room for a useful piece of the ClientHello.
pub const max_retry_token: usize = datagram_size - max_overhead - max_crypto_header - 64;

/// Bytes [start, end) of a CRYPTO stream.
pub const Range = struct { start: u64, end: u64 };

/// What happened to the bytes of one CRYPTO stream.
pub const Tracker = struct {
    const Sent = struct { pn: u64, range: Range };

    /// Packets that are neither acknowledged nor known to be lost.
    sent: std.ArrayList(Sent) = .empty,
    /// Acknowledged bytes: sorted, disjoint and not adjacent.
    acked: std.ArrayList(Range) = .empty,

    pub fn deinit(self: *Tracker, alloc: std.mem.Allocator) void {
        self.sent.deinit(alloc);
        self.acked.deinit(alloc);
        self.* = .{};
    }

    /// Without memory the packet is not recorded. Its bytes then count as
    /// missing and are sent once more, which is harmless.
    pub fn noteSent(self: *Tracker, alloc: std.mem.Allocator, pn: u64, range: Range) void {
        if (range.start >= range.end) return;
        self.sent.append(alloc, .{ .pn = pn, .range = range }) catch |err| {
            logger.warn("CRYPTO packet {d} not tracked: {s}", .{ pn, @errorName(err) });
        };
    }

    /// `intervals`: inclusive `.lo`/`.hi` packet number ranges.
    pub fn onAck(self: *Tracker, alloc: std.mem.Allocator, intervals: anytype) void {
        var i: usize = 0;
        while (i < self.sent.items.len) {
            const pn = self.sent.items[i].pn;
            const covered = for (intervals) |iv| {
                if (pn >= iv.lo and pn <= iv.hi) break true;
            } else false;
            if (covered) self.markAcked(alloc, self.sent.swapRemove(i).range) else i += 1;
        }
    }

    fn markAcked(self: *Tracker, alloc: std.mem.Allocator, range: Range) void {
        var merged = range;
        var first: usize = 0;
        while (first < self.acked.items.len and self.acked.items[first].end < range.start) first += 1;
        var last = first;
        while (last < self.acked.items.len and self.acked.items[last].start <= range.end) : (last += 1) {
            merged.start = @min(merged.start, self.acked.items[last].start);
            merged.end = @max(merged.end, self.acked.items[last].end);
        }
        self.acked.replaceRange(alloc, first, last - first, &.{merged}) catch |err| {
            logger.warn("CRYPTO acknowledgement not recorded: {s}", .{@errorName(err)});
        };
    }

    /// The first bytes of `within` that are not acknowledged and, with
    /// `skip_in_flight`, that no packet in `sent` carries either.
    pub fn nextMissing(self: *const Tracker, within: Range, skip_in_flight: bool) ?Range {
        var out = within;
        var moved = true;
        while (moved) {
            moved = false;
            for (self.acked.items) |r| moved = skip(&out, r) or moved;
            if (skip_in_flight) for (self.sent.items) |s| {
                moved = skip(&out, s.range) or moved;
            };
        }
        if (out.start >= out.end) return null;
        for (self.acked.items) |r| {
            if (r.start > out.start) out.end = @min(out.end, r.start);
        }
        if (skip_in_flight) for (self.sent.items) |s| {
            if (s.range.start > out.start) out.end = @min(out.end, s.range.start);
        };
        return out;
    }

    fn skip(out: *Range, known: Range) bool {
        if (out.start < known.start or out.start >= known.end) return false;
        out.start = known.end;
        return true;
    }
};

/// Recovery state of both CRYPTO streams.
pub const State = struct {
    initial: Tracker = .{},
    handshake: Tracker = .{},
    /// The bytes in `pending_initial_packet`, which waits to be coalesced.
    pending_initial: Range = .{ .start = 0, .end = 0 },
    /// Client: an ACK in the Handshake space proved that the server has
    /// validated our address (RFC 9002 §6.2.2.1).
    peer_validated_us: bool = false,
    /// Lost data of a space that did not fit the congestion window, or could
    /// not be sent. The next ACK continues with it.
    resend_waits: [2]bool = .{ false, false },
    /// When a space began to need a probe with nothing in flight, or 0.
    idle_since_ns: [2]u64 = .{ 0, 0 },

    pub fn deinit(self: *State, alloc: std.mem.Allocator) void {
        self.initial.deinit(alloc);
        self.handshake.deinit(alloc);
    }
};

pub fn bind(comptime Connection: type) type {
    return struct {
        const Space = recovery.PacketNumberSpace;

        fn tracker(self: *Connection, space: Space) *Tracker {
            return switch (space) {
                .Initial => &self.crypto_recovery.initial,
                .Handshake => &self.crypto_recovery.handshake,
                .Application => unreachable,
            };
        }

        /// The flight kept for `space` and its place in the CRYPTO stream.
        fn flight(self: *const Connection, space: Space) struct { data: []const u8, range: Range } {
            const data: []const u8, const start = switch (space) {
                .Initial => .{ self.crypto_retx_initial orelse &.{}, self.crypto_retx_initial_off },
                .Handshake => .{ self.crypto_retx_handshake orelse &.{}, self.crypto_retx_handshake_off },
                .Application => unreachable,
            };
            return .{ .data = data, .range = .{ .start = start, .end = start + data.len } };
        }

        /// Record that packet `pn` carried `len` CRYPTO bytes at `offset`.
        pub fn noteCryptoSent(self: *Connection, space: Space, pn: u64, offset: u64, len: usize) void {
            tracker(self, space).noteSent(self.allocator.*, pn, .{ .start = offset, .end = offset + len });
        }

        /// The coalesced Initial packet went out as packet `pn`.
        pub fn notePendingInitialSent(self: *Connection, pn: u64) void {
            const range = self.crypto_recovery.pending_initial;
            tracker(self, .Initial).noteSent(self.allocator.*, pn, range);
        }

        /// The CRYPTO streams start again after a Retry.
        pub fn resetCryptoRecovery(self: *Connection) void {
            self.crypto_recovery.deinit(self.allocator.*);
            self.crypto_recovery = .{};
        }

        /// Make `data`, which TLS has just handed out, the flight of `space`
        /// and the next bytes of its CRYPTO stream. Takes ownership and cannot
        /// fail: TLS does not hand the bytes out a second time. Until a packet
        /// that carries them is recorded, they count as unsent.
        pub fn adoptFlight(self: *Connection, space: Space, data: []u8) void {
            if (data.len == 0) return self.allocator.free(data);
            const kept, const start, const next = switch (space) {
                .Initial => .{ &self.crypto_retx_initial, &self.crypto_retx_initial_off, &self.crypto_tx_off_initial },
                .Handshake => .{ &self.crypto_retx_handshake, &self.crypto_retx_handshake_off, &self.crypto_tx_off_handshake },
                .Application => unreachable,
            };
            if (kept.*) |old| self.allocator.free(old);
            kept.* = data;
            start.* = next.*;
            next.* += data.len;
        }

        pub const Unsent = struct { offset: u64, data: []const u8 };

        /// The first bytes of the flight at or after `from`, `max` at most,
        /// that are neither acknowledged nor in a recorded packet.
        pub fn unsentCrypto(self: *const Connection, space: Space, from: u64, max: usize) ?Unsent {
            const all = flight(self, space);
            const known = if (space == .Initial) &self.crypto_recovery.initial else &self.crypto_recovery.handshake;
            const range = known.nextMissing(.{ .start = @max(from, all.range.start), .end = all.range.end }, true) orelse return null;
            const at: usize = @intCast(range.start - all.range.start);
            return .{ .offset = range.start, .data = all.data[at..][0..@min(max, @as(usize, @intCast(range.end - range.start)))] };
        }

        /// Whether a part of the server's flight still has to go out.
        pub fn hasUnsentFlight(self: *const Connection) bool {
            return (!self.initial_keys_dropped and
                (self.pending_initial_packet != null or unsentCrypto(self, .Initial, 0, 1) != null)) or
                unsentCrypto(self, .Handshake, 0, 1) != null;
        }

        /// Handle an ACK in the Initial or Handshake space. `lost`: recovery
        /// declared packets of this space lost while it processed the ACK.
        pub fn onAckCrypto(self: *Connection, space: Space, intervals: anytype, lost: bool) void {
            if (self.role == .Client and space == .Handshake) self.crypto_recovery.peer_validated_us = true;
            tracker(self, space).onAck(self.allocator.*, intervals);
            // The ACK of either space makes room in the window, which they share.
            for ([_]Space{ .Initial, .Handshake }, self.crypto_recovery.resend_waits) |s, waits| {
                if (waits or (lost and s == space)) self.resendLostCrypto(s);
            }
        }

        /// Send the CRYPTO data of lost packets again, as far as the congestion
        /// window allows (RFC 9002 §7). The rest follows with the next ACKs. If
        /// none comes, the next PTO probes, which the window does not limit
        /// (§7.5).
        pub fn resendLostCrypto(self: *Connection, space: Space) void {
            const t = tracker(self, space);
            var i: usize = 0;
            while (i < t.sent.items.len) {
                if (self.rec.getPacketDeliveryState(space, t.sent.items[i].pn) == .in_flight) {
                    i += 1;
                } else _ = t.sent.swapRemove(i);
            }
            const room = self.rec.cwndSnapshot() -| self.rec.bytesInFlightSnapshot();
            _ = sendMissing(self, space, true, room / datagram_size);
            self.crypto_recovery.resend_waits[if (space == .Initial) 0 else 1] =
                t.nextMissing(flight(self, space).range, true) != null;
        }

        /// Client: send the kept ClientHello for the first time after a Retry.
        pub fn sendInitialFlight(self: *Connection) void {
            _ = sendMissing(self, .Initial, true, std.math.maxInt(usize));
        }

        /// RFC 9002 §6.2.4: send unacknowledged CRYPTO data, or a PING when
        /// there is none. The data of the other space goes along: otherwise a
        /// lost flight takes one timeout, twice as long each time, per space.
        fn sendProbe(self: *Connection, space: Space) void {
            if (self.closed) return;
            const sent = sendMissing(self, .Initial, false, max_probe_datagrams);
            if (sent + sendMissing(self, .Handshake, false, max_probe_datagrams - sent) > 0) return;
            if (tracker(self, space).nextMissing(flight(self, space).range, false) == null) {
                var buf: [8]u8 = undefined;
                var w: std.Io.Writer = .fixed(&buf);
                _ = (frame.Frame{ .ping = {} }).write(&w) catch unreachable; // one byte
                if (sendFrames(self, space, buf[0..w.end])) return;
            }
            // Nothing went out, so nothing else arms the timer again.
            self.markPtoDirty();
        }

        pub fn sendPtoProbeInitial(self: *Connection) void {
            sendProbe(self, .Initial);
        }

        pub fn sendPtoProbeHandshake(self: *Connection) void {
            sendProbe(self, .Handshake);
        }

        /// Send missing CRYPTO data in at most `max` datagrams. Returns how
        /// many were sent.
        fn sendMissing(self: *Connection, space: Space, skip_in_flight: bool, max: usize) usize {
            const all = flight(self, space);
            const chunk = maxCryptoChunk(self, space);
            var rest = all.range;
            var count: usize = 0;
            while (count < max) : (count += 1) {
                var range = tracker(self, space).nextMissing(rest, skip_in_flight) orelse break;
                range.end = @min(range.end, range.start + chunk);
                var buf: [datagram_size + max_crypto_header]u8 = undefined;
                var w: std.Io.Writer = .fixed(&buf);
                const data = all.data[@intCast(range.start - all.range.start)..@intCast(range.end - all.range.start)];
                _ = (frame.Frame{ .crypto = .{ .offset = range.start, .data = data } }).write(&w) catch |err| {
                    logger.err("CRYPTO frame write failed: {s}", .{@errorName(err)});
                    break;
                };
                const pn = if (space == .Initial) self.pn_initial_tx else self.pn_handshake_tx;
                if (!sendFrames(self, space, buf[0..w.end])) break;
                self.noteCryptoSent(space, pn, range.start, data.len);
                rest.start = range.end;
            }
            return count;
        }

        /// Server: send unacknowledged ServerHello bytes again, in one datagram.
        /// Nothing goes out when all are acknowledged.
        pub fn repeatServerHello(self: *Connection) void {
            _ = sendMissing(self, .Initial, false, 1);
        }

        fn destination(self: *const Connection, space: Space) []const u8 {
            const cid = if (space == .Initial and self.role == .Client) &self.peer_initial_dcid else &self.peer_initial_scid;
            return cid.bytes[0..cid.len];
        }

        fn initialToken(self: *const Connection, space: Space) []const u8 {
            return if (space == .Initial and self.role == .Client) self.initial_token.items else &.{};
        }

        /// Bytes that a long header, packet number and tag add to the frames.
        pub fn packetOverhead(self: *const Connection, space: Space) usize {
            const fixed = 1 + 4 + 1 + destination(self, space).len + 1 + self.our_scid.len +
                2 + packet_number_len + aead_tag_len; // 2: the Length field
            if (space != .Initial) return fixed;
            const token_len = initialToken(self, space).len;
            return fixed + token_len + @as(usize, if (token_len < 64) 1 else 2);
        }

        /// The most CRYPTO bytes for a packet that has a datagram for itself.
        pub fn maxCryptoChunk(self: *const Connection, space: Space) usize {
            // A NEW_TOKEN frame may leave a longer token, but only once no
            // Initial packet is sent any more. The value must stay above 0.
            return @max(1, datagram_size -| (packetOverhead(self, space) + max_crypto_header));
        }

        fn initialKeys(self: *const Connection) packet.InitialKeys {
            // RFC 9001 §5.2: the destination connection ID of the client's
            // first Initial packet; after a Retry the one the server chose.
            const cid = if (self.role == .Server and self.retry_sent and self.address_validated and self.our_scid.len > 0)
                &self.our_scid
            else
                &self.peer_initial_dcid;
            const pair = ks.deriveClientServerInitial(ks.deriveInitialSecret(self.version_v2, cid.bytes[0..cid.len]));
            const secret = if (self.role == .Client) pair.client else pair.server;
            if (self.version_v2) {
                const k = ks.deriveKeyIvHpV2(secret);
                return .{ .key = k.key, .iv = k.iv, .hp = k.hp };
            }
            const k = ks.deriveKeyIvHp(secret);
            return .{ .key = k.key, .iv = k.iv, .hp = k.hp };
        }

        /// Whether packets of `space` can still be sent.
        pub fn canSendCrypto(self: *const Connection, space: Space) bool {
            return switch (space) {
                // A packet that waits to be coalesced owns the next number.
                .Initial => !self.initial_keys_dropped and self.pending_initial_packet == null and
                    // A server that uses Retry keeps no state for an address
                    // that has not returned the token.
                    !(self.role == .Server and self.retry_sent and !self.address_validated),
                .Handshake => self.hs_tx_keys != null,
                .Application => false,
            };
        }

        /// Send one ack-eliciting packet in its own datagram, subject to the
        /// anti-amplification check in `send`. A failure uses no packet
        /// number and counts nothing as in flight.
        fn sendFrames(self: *Connection, space: Space, frames: []const u8) bool {
            // Another thread may close the connection between two packets.
            if (self.closed or !self.canSendCrypto(space)) return false;
            self.crypto_recovery.idle_since_ns = .{ 0, 0 };
            const pn = if (space == .Initial) self.pn_initial_tx else self.pn_handshake_tx;
            const len = sendPacket(self, space, frames) catch |err| {
                // Expected at the anti-amplification limit.
                if (err != error.WouldBlock) logger.warn("{s} probe not sent: {s}", .{ @tagName(space), @errorName(err) });
                return false;
            };
            self.onPacketSent(space, pn, len, true);
            if (space == .Handshake) self.handshake_packet_sent = true;
            return true;
        }

        /// Send one packet in its own datagram and return its length. A
        /// failure uses no packet number.
        fn sendPacket(self: *Connection, space: Space, frames: []const u8) !usize {
            const pn = if (space == .Initial) &self.pn_initial_tx else &self.pn_handshake_tx;
            const pkt = try encode(self, space, @truncate(pn.*), frames);
            defer self.allocator.free(pkt);
            if (try self.send(pkt) != pkt.len) return error.ShortWrite;
            pn.* +%= 1;
            return pkt.len;
        }

        /// Send the CONNECTION_CLOSE that `closeByApplication` asked for,
        /// unless a thread holds endpoint_rx_serial_mu: that thread sends it
        /// when it unlocks. Never waits, because the application may close
        /// from a callback that runs under the lock.
        pub fn flushEarlyClose(self: *Connection) !void {
            const io = std.Io.Threaded.global_single_threaded.io();
            while (self.early_close_requested.load(.seq_cst)) {
                if (!self.endpoint_rx_serial_mu.tryLock()) return;
                defer self.endpoint_rx_serial_mu.unlock(io);
                if (self.early_close_requested.swap(false, .seq_cst)) try sendEarlyClose(self);
            }
        }

        /// Release endpoint_rx_serial_mu.
        pub fn unlockRxSerial(self: *Connection) void {
            self.endpoint_rx_serial_mu.unlock(std.Io.Threaded.global_single_threaded.io());
            self.flushEarlyClose() catch |err| {
                logger.warn("CONNECTION_CLOSE during the handshake not sent: {s}", .{@errorName(err)});
            };
        }

        /// RFC 9000 §10.2.3: the peer may have only Initial keys, or have
        /// discarded them, so it gets the close in every space we have keys
        /// for. Neither the code nor the reason of the application may be
        /// revealed there: the frame says APPLICATION_ERROR.
        fn sendEarlyClose(self: *Connection) !void {
            if (self.pending_initial_packet) |unsent| {
                // It never went out, so the close takes its packet number.
                self.allocator.free(unsent);
                self.pending_initial_packet = null;
            }
            var buf: [16]u8 = undefined;
            var w: std.Io.Writer = .fixed(&buf);
            _ = try (frame.Frame{ .connection_close = .{ .error_code = application_error } }).write(&w);
            var failure: ?anyerror = error.KeysNotReady;
            for ([_]Space{ .Initial, .Handshake }) |space| {
                if (!self.canSendCrypto(space)) continue;
                if (sendPacket(self, space, buf[0..w.end])) |_| {
                    failure = null;
                } else |err| {
                    logger.warn("{s} CONNECTION_CLOSE not sent: {s}", .{ @tagName(space), @errorName(err) });
                    if (failure != null) failure = err;
                }
            }
            if (failure) |err| return err;
        }

        fn encode(self: *Connection, space: Space, pn: u32, frames: []const u8) ![]u8 {
            const dcid = destination(self, space);
            const scid = self.our_scid.bytes[0..self.our_scid.len];
            // PADDING frames are zero bytes. A Handshake packet gets a few, so
            // that header protection has enough bytes to sample (RFC 9001 §5.4.2).
            var payload: [2 * datagram_size]u8 = @splat(0);
            @memcpy(payload[0..frames.len], frames);
            if (space == .Handshake) return packet.encodeHandshakeProtected(
                self.allocator.*,
                self.version,
                dcid,
                scid,
                pn,
                packet_number_len,
                payload[0..@max(frames.len, 4)],
                self.hs_tx_keys orelse return error.NoHandshakeKeys,
            );
            const padded = @max(frames.len, datagram_size -| packetOverhead(self, space));
            return packet.encodeInitialProtected(
                self.allocator.*,
                self.version,
                dcid,
                scid,
                initialToken(self, space),
                pn,
                packet_number_len,
                payload[0..padded],
                initialKeys(self),
            );
        }

        /// Whether `space` needs a probe although nothing ack-eliciting is in
        /// flight there: lost data could not be sent again, or the server may
        /// wait for more bytes from us before it can send (RFC 9002 §6.2.2.1).
        fn needsIdleProbe(self: *Connection, space: Space) bool {
            if (self.closed or !self.canSendCrypto(space)) return false;
            const sent_any = (if (space == .Initial) self.pn_initial_tx else self.pn_handshake_tx) != 0;
            if (sent_any and tracker(self, space).nextMissing(flight(self, space).range, false) != null) return true;
            if (self.role != .Client or self.pn_initial_tx == 0) return false;
            if (self.crypto_recovery.peer_validated_us or self.handshake_done_seen) return false;
            const probe_space: Space = if (self.hs_tx_keys != null) .Handshake else .Initial;
            const other: Space = if (probe_space == .Initial) .Handshake else .Initial;
            return space == probe_space and self.rec.ptoDeadlineNs(other) == null;
        }

        /// Whether the anti-amplification limit leaves no room for a full
        /// probe. A timer would then only raise the backoff.
        pub fn handshakeProbeBlocked(self: *const Connection) bool {
            return !self.withinAmplification(datagram_size);
        }

        /// When the PTO of the Initial or Handshake space expires. Caller holds
        /// endpoint_rx_serial_mu.
        pub fn handshakePtoDeadlineNs(self: *Connection, space: Space, now_ns: u64) ?u64 {
            var now: ?u64 = now_ns;
            return handshakePtoDeadlineLazy(self, space, &now);
        }

        /// As above. If `now_ns` is null, the clock is read when a space begins
        /// to need a probe and the value is left there. Most calls find no
        /// deadline and do not need the time.
        pub fn handshakePtoDeadlineLazy(self: *Connection, space: Space, now_ns: *?u64) ?u64 {
            // RFC 9002 §6.2.2.1: no timer while the server may not send. The
            // next datagram from the client arms it again.
            if (handshakeProbeBlocked(self)) return null;
            const since = &self.crypto_recovery.idle_since_ns[if (space == .Initial) 0 else 1];
            if (self.rec.ptoDeadlineNs(space)) |deadline| {
                since.* = 0;
                return deadline;
            }
            if (!needsIdleProbe(self, space)) {
                since.* = 0;
                return null;
            }
            if (since.* == 0) {
                if (now_ns.* == null) now_ns.* = @intCast(@max(0, compat.nanoTimestamp()));
                since.* = now_ns.*.?;
            }
            return since.* +| self.rec.rtt.computePtoNsWithBackoff(self.rec.pto_count, self.rec.timer_granularity_ns);
        }

        /// Take TLS output for a CRYPTO stream. After an error TLS queues a
        /// raw alert there. QUIC carries alerts in CONNECTION_CLOSE only and
        /// never in CRYPTO frames (RFC 9001 §4.8). Caller holds
        /// tls_context_mu.
        pub fn pollTlsCrypto(self: *Connection, alloc: std.mem.Allocator, level: anytype) ![]u8 {
            const tls_ctx = self.tls_context orelse return error.NoTlsContext;
            if (tls_ctx.phase == .terminated) return error.NothingToRead;
            return tls_ctx.pollCrypto(alloc, level);
        }
    };
}
