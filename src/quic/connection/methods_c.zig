const std = @import("std");
const compat = @import("compat");
const packet = @import("quic_packet");
const frame = @import("quic_frame");
const recovery = @import("quic_recovery");
const ks = @import("quic_tls");
const tparams = @import("quic_transport_params");
const logger = @import("quic_logger");
const builtin = @import("builtin");
const reset_token_mod = @import("reset_token.zig");

pub fn bind(comptime Connection: type) type {
    return struct {
        const StreamTxMap = @FieldType(Connection, "stream_txs");
        const StreamRxMap = @FieldType(Connection, "streams_rx");
        const StreamTx = @FieldType(StreamTxMap.KV, "value");
        const StreamRx = @FieldType(StreamRxMap.KV, "value");

        /// Read from any stream that has data, like readStream. A stream
        /// that ended without data is returned once, with `n` 0.
        pub fn readAnyStream(self: *Connection, buf: []u8) !struct { id: u64, n: usize } {
            const io = std.Io.Threaded.global_single_threaded.io();
            self.mu.lockUncancelable(io);
            defer self.mu.unlock(io);
            if (!self.streams_rx_init) return error.WouldBlock;
            var it2 = self.streams_rx.iterator();
            while (it2.next()) |e| {
                const sid = e.key_ptr.*;
                if (e.value_ptr.emptyEndPending()) {
                    // As with accept: report the end once.
                    self.unqueueIncomingStream(sid);
                    self.maybeRetireStream(sid);
                    return .{ .id = sid, .n = 0 };
                }
                if (e.value_ptr.available() == 0) continue;
                // Returns credit, and may release the stream: `it2` ends here.
                return .{ .id = sid, .n = try self.readStreamUnlocked(sid, buf) };
            }
            return error.WouldBlock;
        }

        /// Record a short-header 1-RTT packet as sent and maybe trigger key update.
        /// Bookkeeping when a short-header packet (1-RTT) is sent: CC accounting & key update thresholds.
        pub fn onShortHeaderPacketSent(self: *Connection, bytes_sent: usize, ack_eliciting: bool) void {
            // Track recovery for Application space
            const now_i = compat.nanoTimestamp();
            const now_ns: u64 = @intCast(if (now_i > 0) now_i else 0);

            // PHASE 51: Debug logging to verify this function is called
            logger.debugPrint("[PHASE51] onShortHeaderPacketSent called: bytes={d} ack_eliciting={} pn={d}\n", .{
                bytes_sent, ack_eliciting, self.pn_app_tx,
            });

            // PHASE 51: Properly handle and report errors instead of silently swallowing them
            self.rec.onPacketSent(.Application, self.pn_app_tx, bytes_sent, ack_eliciting, now_ns) catch |err| {
                logger.debugPrint("[PHASE51] ERROR in rec.onPacketSent: {s}\n", .{@errorName(err)});
            };

            if (ack_eliciting) self.idle.onAckElicitingSent();
            self.pn_app_tx +%= 1;
            self.aead_tx_encrypted_count +%= 1;
            // After counting this packet: it was protected with the current
            // keys, so an update it triggers starts at the next packet
            // number (RFC 9001 §6.1, SONNY-6522).
            if (ack_eliciting) self.maybeTriggerKeyUpdateOnSend(bytes_sent);
            self.markPtoDirty();
            // RFC 9001 §6.6: act in the last 1% before the limit, and at
            // least one packet before it, which CONNECTION_CLOSE may need.
            const limit = self.aead_confidentiality_limit;
            if (self.aead_tx_encrypted_count >= limit -| @max(limit / 100, 1)) {
                @branchHint(.unlikely);
                self.enforceConfidentialityLimit();
            }
        }

        /// Build and send a DPLPMTUD probe at the requested UDP payload size using
        /// an ack-eliciting PING followed by PADDING to reach target. Returns bytes sent.
        /// Emit a sized PING+PADDING probe for DPLPMTUD (not congestion controlled beyond size bounds).
        pub fn sendPmtudProbe(self: *Connection, target_udp_payload: u16) !usize {
            if (!self.hasConfirmedAppTxKeys()) return error.KeysNotReady;
            const tx = self.app_tx_keys.?;
            // Minimum QUIC/UDP payload size is 1200 (RFC 9000 §14.1)
            if (target_udp_payload < 1200) return error.InvalidProbeSize;
            // CC-aware pacing guard: do not send a probe if it would exceed cwnd.
            // This keeps PMTUD probing from competing with data under tight congestion windows.
            const cc_state = self.rec.getCongestionState();
            const bif: usize = cc_state.bytes_in_flight;
            const cwnd: usize = cc_state.cwnd;
            if (bif + target_udp_payload > cwnd) {
                return error.WouldBlock;
            }
            // Compute short-header overhead: 1 (first byte) + DCID length + PN length (2)
            const dcid_len: usize = self.our_scid.len;
            const header_overhead: usize = 1 + dcid_len + 2;
            const aead_tag: usize = 16;
            // Frames: 1 byte for PING + N bytes of PADDING
            if (target_udp_payload < header_overhead + aead_tag + 1) return error.InvalidProbeSize;
            const needed_padding: usize = target_udp_payload - header_overhead - aead_tag - 1;
            var frames: std.ArrayList(u8) = .empty;
            defer frames.deinit(self.allocator.*);
            const w = compat.arrayListWriter(&frames, self.allocator.*);
            _ = (frame.Frame{ .ping = {} }).write(w) catch 0;
            if (needed_padding > 0) {
                // Frame.padding counts total padding bytes to emit (writes that many 0x00)
                _ = (frame.Frame{ .padding = needed_padding }).write(w) catch 0;
            }
            // Record pending probe PN before send
            self.probe_pending_pn = self.pn_app_tx;
            self.probe_pending_size = target_udp_payload;
            const packet_storage = try self.packet_pool.checkout();
            defer self.packet_pool.release(packet_storage);
            const pkt_len = try packet.encodeShortProtectedInto(
                packet_storage,
                self.shortHeaderDcid(),
                self.pn_app_tx,
                self.appPacketNumberLen(self.pn_app_tx),
                frames.items,
                .{ .key = tx.key, .iv = tx.iv, .hp = tx.hp },
                self.tx_key_phase,
            );
            const pkt = packet_storage[0..pkt_len];
            const n = try self.send(pkt);
            self.onShortHeaderPacketSent(pkt.len, true);
            return n;
        }

        /// Handle an ICMP/ICMPv6 Packet-Too-Big (PTB) signal by clamping path_mtu.
        /// Reported MTU is validated to never drop below 1200.
        /// Handle validated ICMP PTB by clamping path_mtu (never below 1200) and canceling search.
        pub fn onIcmpPacketTooBig(self: *Connection, reported_mtu: u16) void {
            const clamp: u16 = if (reported_mtu < 1200) 1200 else reported_mtu;
            if (clamp < self.path_mtu) self.path_mtu = clamp;
            // Clear any pending probe if it exceeds the new clamp
            if (self.probe_pending_pn != null and self.probe_pending_size > clamp) {
                self.probe_pending_pn = null;
                self.probe_pending_size = 0;
            }
        }

        /// Count a received packet that failed authentication. True once the
        /// integrity limit is reached; the caller must then close with
        /// AEAD_LIMIT_REACHED (RFC 9001 §6.6).
        pub fn countAeadAuthFailure(self: *Connection) bool {
            self.aead_rx_invalid_count +|= 1;
            return self.aead_rx_invalid_count >= self.aead_integrity_limit;
        }

        /// A 1-RTT packet failed authentication: count it, and close the
        /// connection at the integrity limit. The caller does not hold
        /// Connection.mu.
        pub fn onAeadAuthFailure(self: *Connection) void {
            if (!self.countAeadAuthFailure()) return;
            self.lockForEndpoint();
            defer self.mu.unlock(std.Io.Threaded.global_single_threaded.io());
            if (self.closed) return;
            self.sendConnectionClose(Connection.aead_limit_reached_code, "AEAD integrity limit reached") catch |err| {
                logger.warn("AEAD_LIMIT_REACHED CONNECTION_CLOSE not sent: {s}", .{@errorName(err)});
                self.markClosed();
            };
        }

        /// Record a packet as sent in the given PN space for Recovery bookkeeping.
        /// Notify recovery of sent packet (per-space) for loss tracking & congestion control.
        pub fn onPacketSent(self: *Connection, space: recovery.PacketNumberSpace, pn: u64, bytes: usize, ack_eliciting: bool) void {
            self.markPtoDirty(); // #182: notify endpoint dirty-set
            if (ack_eliciting) self.idle.onAckElicitingSent();
            // Record via Recovery (authoritative)
            const now_i = compat.nanoTimestamp();
            const now_ns: u64 = @intCast(if (now_i > 0) now_i else 0);
            _ = self.rec.onPacketSent(space, pn, bytes, ack_eliciting, now_ns) catch |err| {
                logger.err("recovery onPacketSent failed: {s}", .{@errorName(err)});
            };
            // Legacy maps retained for compatibility with tests expecting them.
            // Endpoint poll workers can concurrently send PTO probes for the
            // same connection, so protect the HashMaps independently from the
            // broader connection mutex. Several call sites already hold
            // self.mu and Zig mutexes are non-recursive.
            const io = std.Io.Threaded.global_single_threaded.io();
            self.sent_history_mu.lockUncancelable(io);
            defer self.sent_history_mu.unlock(io);
            if (!self.sent_time_init) {
                self.sent_time = std.AutoHashMap(u64, i128).init(self.allocator.*);
                self.sent_time_init = true;
            }
            if (!self.sent_sizes_init) {
                self.sent_sizes = std.AutoHashMap(u64, u16).init(self.allocator.*);
                self.sent_sizes_init = true;
            }
            // These legacy maps are write-only retained-for-compat history (no
            // production reader consults them; recovery.zig holds the
            // authoritative per-packet time/size in its bounded `sent` list).
            // Left unbounded they grew one entry per sent packet for the life of
            // the connection — a per-connection accumulator whose `getOrPut`
            // (Wyhash) cost showed up in the sustained-sequential-load profile.
            // Cap them so they stay bounded: when the retained history exceeds
            // `max_sent_history` we clear it (cheap, amortized O(1), and safe
            // precisely because nothing reads the contents). The cap is far above
            // any in-flight window and above the concurrency thread-safety test's
            // working set, so observable behavior is unchanged.
            const max_sent_history: u32 = 4096;
            if (self.sent_time.count() >= max_sent_history) self.sent_time.clearRetainingCapacity();
            if (self.sent_sizes.count() >= max_sent_history) self.sent_sizes.clearRetainingCapacity();
            _ = self.sent_time.put(pn, @as(i128, @intCast(now_ns))) catch |err| {
                logger.err("sent_time.put failed (OOM): {s}", .{@errorName(err)});
            };
            _ = self.sent_sizes.put(pn, @intCast(@min(bytes, @as(usize, std.math.maxInt(u16))))) catch |err| {
                logger.err("sent_sizes.put failed (OOM): {s}", .{@errorName(err)});
            };
        }

        /// Ensure stream_txs HashMap is initialized
        pub fn ensureStreamTxInit(self: *Connection) void {
            if (!self.stream_txs_init) {
                self.stream_txs = std.AutoHashMap(u64, StreamTx).init(self.allocator.*);
                self.stream_txs_init = true;
            }
        }

        pub fn ensureStreamRx(self: *Connection, id: u64) error{OutOfMemory}!*StreamRx {
            // Ensure hashmaps are initialized - they can't use .empty (tracked via _init flag)
            if (!self.streams_rx_init) {
                self.streams_rx = std.AutoHashMap(u64, StreamRx).init(self.allocator.*);
                self.streams_rx_init = true;
            }
            // ArrayLists use .empty default, which has capacity=0 but is valid - no need to reinitialize
            if (self.streams_rx.getPtr(id)) |s| return s;
            var sr = StreamRx.init();
            // PHASE 42 PART 9: Initialize per-stream flow control window (RFC 9000 §4.2)
            sr.local_max_stream_data = self.local_max_stream_data;
            sr.last_sent_max_stream_data = 0;
            // PHASE 46: Store initial window size for quinn-style threshold calculation
            sr.initial_window_size = self.local_max_stream_data;
            try self.streams_rx.put(id, sr);
            return self.streams_rx.getPtr(id).?;
        }

        /// Check if a stream ID was initiated by the peer
        pub fn isPeerInitiatedStream(self: *const Connection, stream_id: u64) bool {
            // Stream ID format: [stream_num:62][dir:1][initiator:1]
            // Bit 0: 0=client-initiated, 1=server-initiated
            const initiator_bit = stream_id & 0x1;
            const is_client_initiated = (initiator_bit == 0);
            const is_server_initiated = (initiator_bit == 1);

            if (self.role == .Client) {
                // If we're the client, peer-initiated means server-initiated
                return is_server_initiated;
            } else {
                // If we're the server, peer-initiated means client-initiated
                return is_client_initiated;
            }
        }

        /// Whether a frame about data that the peer sends (STREAM,
        /// RESET_STREAM, STREAM_DATA_BLOCKED) may name `stream_id`. This has
        /// to hold before any state is created for the stream.
        pub fn validateRecvStream(self: *const Connection, stream_id: u64) error{ StreamStateError, StreamLimitExceeded }!void {
            if (isPeerInitiatedStream(self, stream_id)) return validatePeerStreamLimit(self, stream_id);
            // RFC 9000 §19.4, §19.8, §19.13: we only send on this stream.
            if ((stream_id & 0x2) != 0) return error.StreamStateError;
            return validateLocalStream(self, stream_id);
        }

        /// The same for a frame about data that we send (MAX_STREAM_DATA).
        pub fn validateSendStream(self: *const Connection, stream_id: u64) error{ StreamStateError, StreamLimitExceeded }!void {
            if (!isPeerInitiatedStream(self, stream_id)) return validateLocalStream(self, stream_id);
            // RFC 9000 §19.10: we only receive on this stream.
            if ((stream_id & 0x2) != 0) return error.StreamStateError;
            return validatePeerStreamLimit(self, stream_id);
        }

        /// A peer may name our streams only once we opened them, and those it
        /// does not allow yet it cannot have heard of.
        fn validateLocalStream(self: *const Connection, stream_id: u64) error{StreamStateError}!void {
            const opened = if ((stream_id & 0x2) != 0) self.opened_uni else self.opened_bidi;
            if ((stream_id >> 2) >= opened or self.exceedsPeerStreamCount(stream_id)) return error.StreamStateError;
        }

        /// CWE-400 mitigation: Validate peer-initiated stream against local limits.
        /// RFC 9000 §4.6: "An endpoint MUST NOT open more streams than the peer permits."
        /// Returns error.StreamLimitExceeded if the peer exceeds our advertised limits.
        pub fn validatePeerStreamLimit(self: *const Connection, stream_id: u64) error{StreamLimitExceeded}!void {
            // Only check peer-initiated streams
            if (!isPeerInitiatedStream(self, stream_id)) return;

            // Already known stream - no limit check needed
            if (self.streams_rx_init and self.streams_rx.contains(stream_id)) return;

            const limit = if ((stream_id & 0x2) != 0)
                advertisedLimit(self.local_max_streams_uni, self.last_sent_max_streams_uni, self.peer_streams_retired[1])
            else
                advertisedLimit(self.local_max_streams_bidi, self.last_sent_max_streams_bidi, self.peer_streams_retired[0]);
            if ((stream_id >> 2) >= limit) {
                logger.debugPrint("validatePeerStreamLimit: Peer exceeded stream limit (stream_id={}, limit={})\n", .{ stream_id, limit });
                return error.StreamLimitExceeded;
            }
        }

        /// The highest stream limit that we sent: the transport parameter,
        /// which is what remains of `local` without the credit of `retired`
        /// streams, or the last MAX_STREAMS. The peer may not have received
        /// that frame, and does not know of credit that was not sent yet.
        fn advertisedLimit(local: u64, last_sent: u64, retired: u64) u64 {
            return @min(local, @max(last_sent, local -| retired));
        }

        /// Check if we already know about this stream
        pub fn isStreamKnown(self: *const Connection, stream_id: u64) bool {
            // Check if it's in our RX map (only if initialized)
            if (self.streams_rx_init) {
                if (self.streams_rx.get(stream_id) != null) return true;
            }

            // Check if it's already in the incoming queue
            for (self.incoming_stream_queue.items) |id| {
                if (id == stream_id) return true;
            }

            return false;
        }

        /// Queue a stream for acceptStream: a new one, or one with new data.
        /// Applications use the second kind to learn that a stream they have
        /// can be read again. A stream has one entry at most, so the queue
        /// is never longer than `streams_rx`.
        pub fn queueIncomingStream(self: *Connection, stream_id: u64) !void {
            const rx = self.streams_rx.getPtr(stream_id) orelse return;
            if (rx.queued) return;
            try self.incoming_stream_queue.append(self.allocator.*, stream_id);
            rx.queued = true;
            rx.offered = true;

            // Update highest seen stream ID
            const dir_bit = (stream_id >> 1) & 0x1;
            const is_bidi = (dir_bit == 0);

            if (is_bidi) {
                if (self.highest_peer_bidi_stream == null or stream_id > self.highest_peer_bidi_stream.?) {
                    self.highest_peer_bidi_stream = stream_id;
                }
            } else {
                if (self.highest_peer_uni_stream == null or stream_id > self.highest_peer_uni_stream.?) {
                    self.highest_peer_uni_stream = stream_id;
                }
            }
        }

        /// Take a stream whose state goes away out of the accept queue.
        pub fn unqueueIncomingStream(self: *Connection, stream_id: u64) void {
            if (self.streams_rx.getPtr(stream_id)) |rx| rx.queued = false;
            const i = std.mem.indexOfScalar(u64, self.incoming_stream_queue.items, stream_id) orelse return;
            _ = self.incoming_stream_queue.orderedRemove(i);
        }

        // RFC-9000 2.1.  Stream Types and Identifiers
        //
        // Streams can be unidirectional or bidirectional.  Unidirectional
        // streams carry data in one direction: from the initiator of the stream
        // to its peer.  Bidirectional streams allow for data to be sent in both
        // directions.
        //
        // Streams are identified within a connection by a numeric value,
        // referred to as the stream ID.  A stream ID is a 62-bit integer (0 to
        // 2^62-1) that is unique for all streams on a connection.  Stream IDs
        // are encoded as variable-length integers; see Section 16.  A QUIC
        // endpoint MUST NOT reuse a stream ID within a connection.
        //
        // The least significant bit (0x01) of the stream ID identifies the
        // initiator of the stream.  Client-initiated streams have even-numbered
        // stream IDs (with the bit set to 0), and server-initiated streams have
        // odd-numbered stream IDs (with the bit set to 1).
        //
        // The second least significant bit (0x02) of the stream ID
        // distinguishes between bidirectional streams (with the bit set to 0)
        // and unidirectional streams (with the bit set to 1).
        //
        // The two least significant bits from a stream ID therefore identify a
        // stream as one of four types, as summarized in Table 1.
        //
        //             +======+==================================+
        //             | Bits | Stream Type                      |
        //             +======+==================================+
        //             | 0x00 | Client-Initiated, Bidirectional  |
        //             +------+----------------------------------+
        //             | 0x01 | Server-Initiated, Bidirectional  |
        //             +------+----------------------------------+
        //             | 0x02 | Client-Initiated, Unidirectional |
        //             +------+----------------------------------+
        //             | 0x03 | Server-Initiated, Unidirectional |
        //             +------+----------------------------------+
        //
        //                         Table 1: Stream ID Types
        //
        // The stream space for each type begins at the minimum value (0x00
        // through 0x03, respectively); successive streams of each type are
        // created with numerically increasing stream IDs.  A stream ID that is
        // used out of order results in all streams of that type with lower-
        // numbered stream IDs also being opened.

        /// Accept an incoming peer-initiated stream (non-blocking). Returns a
        /// stream again when data arrived on it after the last time.
        /// A stream that ended without data is returned too, once; reading it
        /// reports the end.
        ///
        /// Read a returned stream until WouldBlock or its end. Neither data
        /// that was already there nor a FIN after the data returns it again.
        /// GAP-0200: Thread-safe - acquires connection mutex
        pub fn acceptStream(self: *Connection) !u64 {
            self.mu.lockUncancelable(std.Io.Threaded.global_single_threaded.io());
            defer self.mu.unlock(std.Io.Threaded.global_single_threaded.io());
            return takeIncomingStream(self);
        }

        /// As acceptStream, but return each stream once, also when several
        /// threads call this. From then on acceptStream does not return the
        /// stream either.
        pub fn acceptNewStream(self: *Connection) !u64 {
            self.mu.lockUncancelable(std.Io.Threaded.global_single_threaded.io());
            defer self.mu.unlock(std.Io.Threaded.global_single_threaded.io());
            const stream_id = try takeIncomingStream(self);
            // A stream that ended without data can be gone already. It does
            // not come back.
            if (self.streams_rx.getPtr(stream_id)) |rx| rx.accepted = true;
            return stream_id;
        }

        /// Caller holds `mu`.
        fn takeIncomingStream(self: *Connection) !u64 {
            if (self.incoming_stream_queue.items.len == 0) {
                return self.nothingReceived();
            }

            // Remove and return a stream from the queue.
            // In order, or a stream could wait behind newer ones for good; the
            // queue is no longer than the stream limit allows.
            // A stream leaves the queue when its state is released, so a
            // queued one has receive state.
            const stream_id = self.incoming_stream_queue.orderedRemove(0);
            if (self.streams_rx.getPtr(stream_id)) |rx| rx.queued = false;

            // Also ensure TX state for bidirectional streams
            const dir_bit = (stream_id >> 1) & 0x1;
            const is_bidi = (dir_bit == 0);
            if (is_bidi) {
                ensureStreamTxInit(self);
                if (self.stream_txs.getPtr(stream_id) == null) {
                    // PHASE 42 PART 10: Initialize per-stream peer window
                    _ = self.stream_txs.put(stream_id, .{ .peer_max_stream_data = self.initialPeerStreamLimit(stream_id) }) catch |err| {
                        logger.err("stream_txs.put failed for stream {d} (OOM): {s}", .{ stream_id, @errorName(err) });
                    };
                }
            }
            // A stream that ended without data waited only for this call.
            self.maybeRetireStream(stream_id);

            return stream_id;
        }

        /// Check if any incoming streams are available
        pub fn hasIncomingStreams(self: *const Connection) bool {
            return self.incoming_stream_queue.items.len > 0;
        }

        /// Get the first available stream from received data (for compatibility).
        /// The caller holds Connection.mu.
        pub fn getFirstStream(self: *Connection) ?u64 {
            // Check if we have any streams in RX map that are peer-initiated
            if (!self.streams_rx_init) return null;
            var it = self.streams_rx.iterator();
            while (it.next()) |entry| {
                const stream_id = entry.key_ptr.*;
                if (isPeerInitiatedStream(self, stream_id)) {
                    // Ensure TX state for bidirectional streams
                    const dir_bit = (stream_id >> 1) & 0x1;
                    const is_bidi = (dir_bit == 0);
                    if (is_bidi and self.stream_txs_init) {
                        if (self.stream_txs.getPtr(stream_id) == null) {
                            // PHASE 42 PART 10: Initialize per-stream peer window
                            _ = self.stream_txs.put(stream_id, .{ .peer_max_stream_data = self.initialPeerStreamLimit(stream_id) }) catch |err| {
                                logger.err("stream_txs.put failed for stream {d} (OOM): {s}", .{ stream_id, @errorName(err) });
                            };
                        }
                    }
                    return stream_id;
                }
            }
            return null;
        }

        /// The peer's initial limit for what we send on stream `id`. The
        /// peer's "local" streams are those it opened (RFC 9000 §18.2).
        /// Before its transport parameters are applied nothing can be sent,
        /// and streams get a provisional limit that applying them replaces.
        pub fn initialPeerStreamLimit(self: *const Connection, id: u64) u64 {
            const limits = self.peer_stream_limits orelse return self.peer_max_stream_data;
            const peer_opened = isPeerInitiatedStream(self, id);
            const is_uni = id & 0x2 != 0;
            // We cannot send on a unidirectional stream that the peer opened.
            if (is_uni) return if (peer_opened) 0 else limits.uni;
            return if (peer_opened) limits.bidi_local else limits.bidi_remote;
        }

        /// Whether we opened stream `id` beyond the peer's stream limit (RFC
        /// 9000 §4.6). This happens only to streams opened before that limit
        /// was known; they wait for MAX_STREAMS.
        pub fn exceedsPeerStreamCount(self: *const Connection, id: u64) bool {
            if (isPeerInitiatedStream(self, id)) return false;
            const limit = if (id & 0x2 != 0) self.peer_max_streams_uni else self.peer_max_streams_bidi;
            return (id >> 2) >= limit;
        }

        /// Replace the provisional limits. An omitted one is 0 (RFC 9000
        /// §18.2). Caller holds Connection.mu.
        fn applyPeerLimits(self: *Connection, params: *const tparams.TransportParams) !void {
            self.peer_max_data = params.initial_max_data orelse 0;
            self.peer_max_streams_bidi = params.initial_max_streams_bidi orelse 0;
            self.peer_max_streams_uni = params.initial_max_streams_uni orelse 0;
            self.peer_max_datagram_frame_size = params.max_datagram_frame_size orelse 0;
            self.peer_stream_limits = params.streamDataLimits();
            self.peer_max_stream_data = self.initialPeerStreamLimit(0);
            if (!self.stream_txs_init) return;
            // Streams that the application opened during the handshake.
            var it = self.stream_txs.iterator();
            while (it.next()) |entry| {
                entry.value_ptr.peer_max_stream_data = self.initialPeerStreamLimit(entry.key_ptr.*);
                // The application learns when it can use a held stream. The
                // entry exists, so this does not invalidate the iterator.
                if (self.exceedsPeerStreamCount(entry.key_ptr.*)) try self.waitForCredit(entry.key_ptr.*, .data);
            }
        }

        /// RFC 9000 §7.3 (NEWGAP-01): compare the connection IDs in the peer's
        /// transport parameters with those seen in the packet headers, which
        /// nothing else authenticates. `validate` has checked that all are there.
        fn checkPeerConnectionIds(self: *const Connection, peer: *const tparams.TransportParams) error{TransportParameterCidMismatch}!void {
            const matches = struct {
                fn matches(sent: ?[]const u8, seen: anytype) bool {
                    return std.mem.eql(u8, sent orelse return false, seen.bytes[0..seen.len]);
                }
            }.matches;
            if (!matches(peer.initial_source_connection_id, &self.peer_initial_scid)) return error.TransportParameterCidMismatch;
            if (self.role == .Server) return;
            if (!matches(peer.original_destination_connection_id, &self.original_dcid)) return error.TransportParameterCidMismatch;
            // After a Retry, the client sends to the connection ID it names.
            if (self.retry_received and !matches(peer.retry_source_connection_id, &self.peer_initial_dcid)) return error.TransportParameterCidMismatch;
        }

        /// Decode and apply peer transport parameters (limits, ack_delay_exponent, max_ack_delay, active_connection_id_limit).
        /// On malformed or invalid parameters, returns an error and leaves
        /// `transport_params_applied` false so callers can fail the handshake.
        pub fn applyPeerTransportParameters(self: *Connection, encoded: []const u8) !void {
            if (self.transport_params_applied) return; // already applied
            var arena = std.heap.ArenaAllocator.init(self.allocator.*);
            defer arena.deinit();
            const alloc = arena.allocator();
            const tp_dec = tparams.TransportParams.decode(alloc, encoded) catch |err| return switch (err) {
                error.OutOfMemory => error.OutOfMemory,
                else => error.MalformedTransportParams,
            };

            // RFC 9000 §7.4: Validate required parameters are present
            // peer_is_server = true if we're a client receiving from server
            const peer_is_server = (self.role == .Client);
            const retry_sent = self.retry_received;
            tp_dec.validate(peer_is_server, retry_sent) catch return error.InvalidTransportParams;

            // RFC 9000 §18.2: Check that parameter values are within allowed ranges
            tp_dec.checkLimits() catch return error.InvalidTransportParams;

            if (!peer_is_server and tp_dec.hasServerOnly()) return error.InvalidTransportParams;

            // Also a TRANSPORT_PARAMETER_ERROR, which RFC 9000 §7.3 allows.
            try checkPeerConnectionIds(self, &tp_dec);

            // Application threads open streams and write under Connection.mu.
            const io = std.Io.Threaded.global_single_threaded.io();
            self.lockForEndpoint();
            defer self.mu.unlock(io);
            // The token belongs to the connection ID of the handshake,
            // sequence number 0 (RFC 9000 §10.3). First, because it can fail.
            if (tp_dec.stateless_reset_token) |token| {
                try self.reset_tokens.append(self.allocator.*, .{ .sequence = 0, .token = token });
            }
            try applyPeerLimits(self, &tp_dec);
            self.idle.peer_timeout_ms.store(tp_dec.max_idle_timeout orelse 0, .monotonic);
            if (tp_dec.ack_delay_exponent) |v| {
                if (v <= 20) self.ack_delay_exponent = @intCast(v); // cap defensively
            }
            {
                // max_ack_delay is in milliseconds; absent means the RFC 9000
                // §18.2 default of 25 ms. The peer may delay ACKs that long,
                // so the PTO must include it (RFC 9002 §6.2.1); without it a
                // peer delaying its ACK triggered a probe that resent the
                // request (SONNY-6478). Cap to 4000ms for safety.
                const v = tp_dec.max_ack_delay orelse 25;
                const capped: u64 = if (v > 4000) 4000 else v;
                self.max_ack_delay_ms = @intCast(capped);
                // Feed into recovery RTT estimator (nanoseconds)
                self.rec.rtt.max_ack_delay_ns = capped * std.time.ns_per_ms;
            }
            if (tp_dec.max_udp_payload_size) |v| {
                // Enforce minimum 1200 and clamp path_mtu & cc.mds
                if (v >= 1200 and v <= 65527) {
                    const lim: u16 = @intCast(v);
                    if (lim < self.path_mtu) self.path_mtu = lim;
                    if (lim < self.rec.getMds()) self.rec.setMds(lim);
                    self.peer_max_udp_payload_size = lim;
                }
            }
            self.peer_disable_active_migration = tp_dec.disable_active_migration;
            if (tp_dec.active_connection_id_limit) |v| {
                if (v >= 2) self.active_connection_id_limit = v;
            }
            // Mark applied (even if partial) to avoid reprocessing.
            self.transport_params_applied = true;
        }

        /// Determine whether a NEW_CONNECTION_ID frame may be issued without exceeding peer limit.
        /// Return true if a new CID can be issued without first retiring an existing one.
        pub fn canIssueNewConnectionId(self: *const Connection) bool {
            return self.issued_cids < self.active_connection_id_limit;
        }

        /// Register issuance of a new connection ID; returns error when limit reached.
        /// Bookkeeping after issuing a new CID: increments issued counter and enforces limit.
        pub fn onIssuedNewConnectionId(self: *Connection) !void {
            if (!self.canIssueNewConnectionId()) return error.ActiveConnectionIdLimitReached;
            self.issued_cids += 1;
        }

        /// Fill local CID inventory up to the peer active_connection_id_limit.
        ///
        /// This is the proactive lifecycle hook used after 1-RTT key confirmation
        /// and after RETIRE_CONNECTION_ID frees capacity. Newly allocated CIDs are
        /// marked pending; packet builders flush or piggyback the resulting
        /// NEW_CONNECTION_ID frames.
        pub fn ensureLocalConnectionIdSupply(self: *Connection) !usize {
            if (!self.hasConfirmedAppTxKeys()) return 0;
            var issued: usize = 0;
            while (self.canIssueNewConnectionId()) {
                _ = self.issueNewConnectionId() catch |err| switch (err) {
                    error.ConnectionIdInventoryFull, error.ActiveConnectionIdLimitReached => break,
                    else => return err,
                };
                issued += 1;
            }
            return issued;
        }

        /// Issue a new locally-generated Connection ID, mark it pending for
        /// advertisement, and return its sequence number.
        pub fn issueNewConnectionId(self: *Connection) !u64 {
            try self.onIssuedNewConnectionId();
            errdefer self.issued_cids -= 1;
            // Allocate new CID slot and mark pending for advertisement.
            const alloc = try self.acquireLocalCid();
            self.markPendingNewCid(alloc.idx);
            return alloc.sequence;
        }

        /// Flush any pending NEW_CONNECTION_ID frames in a standalone short-header packet.
        /// Returns number of frames flushed. No-op if no 1-RTT keys or amplification limit reached.
        /// Force emission of all pending NEW_CONNECTION_ID frames immediately (test helper / control packet).
        pub fn flushPendingNewConnectionIds(self: *Connection) !usize {
            if (self.app_tx_keys == null) return 0;
            if (!self.canSendUnderAmplification()) return 0;
            if (self.pending_new_cid.count() == 0) return 0;
            var fb: std.ArrayList(u8) = .empty;
            defer fb.deinit(self.allocator.*);
            const w = compat.arrayListWriter(&fb, self.allocator.*);
            const wrote = try self.writePendingNewConnectionIds(w, 4);
            if (wrote == 0) return 0;
            self.sendControlFrames(fb.items);
            return wrote;
        }

        /// Mark a local CID slot as pending advertisement.
        /// Mark a local CID slot index pending for NEW_CONNECTION_ID advertisement.
        pub fn markPendingNewCid(self: *Connection, idx: u8) void {
            if (idx < self.local_cids.len) self.pending_new_cid.set(idx);
        }

        /// Write pending NEW_CONNECTION_ID frames to writer (up to max_frames). Returns frames written.
        /// Write up to max_frames NEW_CONNECTION_ID frames for currently pending local CIDs; returns frames written.
        pub fn writePendingNewConnectionIds(self: *Connection, w: anytype, max_frames: usize) !usize {
            if (max_frames == 0) return 0;
            var written: usize = 0;
            const retire_prior_to: u64 = self.retired_prior_to; // monotonic threshold updated by rotation logic
            var i: usize = 0;
            while (i < self.local_cids.len and written < max_frames) : (i += 1) {
                if (!self.pending_new_cid.isSet(@intCast(i))) continue;
                const lc = self.local_cids[i];
                if (!lc.in_use or lc.sequence == 0) { // never advertise initial again
                    self.pending_new_cid.unset(@intCast(i));
                    continue;
                }
                const fr = frame.Frame{ .new_connection_id = .{
                    .sequence = lc.sequence,
                    .retire_prior_to = retire_prior_to,
                    .connection_id = lc.cid.bytes[0..lc.cid.len],
                    .stateless_reset_token = lc.reset_token,
                } };
                _ = try fr.write(w);
                self.pending_new_cid.unset(@intCast(i));
                written += 1;
            }
            return written;
        }

        /// Handle RETIRE_CONNECTION_ID received from peer; frees local CID with given sequence.
        /// Handle RETIRE_CONNECTION_ID from peer; updates inventory and retired_prior_to if contiguous prefix retired.
        pub fn onRetireConnectionId(self: *Connection, sequence: u64) void {
            var retired = false;
            var i: usize = 0;
            while (i < self.local_cids.len) : (i += 1) {
                if (self.local_cids[i].in_use and self.local_cids[i].sequence == sequence) {
                    dropLocalCid(self, i);
                    retired = true;
                    // Decrement active issued count (sequence 0 initial SCID still counts until retired by policy).
                    if (self.issued_cids > 0 and sequence != 0) {
                        self.issued_cids -= 1;
                    }
                    // Advance retired_prior_to if this retirement allows earlier sequences to be fully retired.
                    if (sequence + 1 > self.retired_prior_to) {
                        // Ensure all sequences < (sequence + 1) (except 0) are not in use before advancing.
                        var can_advance = true;
                        var j: usize = 0;
                        while (j < self.local_cids.len) : (j += 1) {
                            const lcj = self.local_cids[j];
                            if (lcj.in_use and lcj.sequence > 0 and lcj.sequence < sequence + 1) {
                                can_advance = false;
                                break;
                            }
                        }
                        if (can_advance) self.retired_prior_to = sequence + 1;
                    }
                    break;
                }
            }
            if (retired) {
                _ = self.ensureLocalConnectionIdSupply() catch |err| {
                    logger.debugPrint("CID replacement after RETIRE_CONNECTION_ID failed: {s}\n", .{@errorName(err)});
                };
            }
        }

        /// Free slot `i` of `local_cids`. Its ID no longer leads here.
        fn dropLocalCid(self: *Connection, i: usize) void {
            const local = &self.local_cids[i];
            if (self.local_cid_index) |index| index.remove(local.cid.bytes[0..local.cid.len], self);
            local.in_use = false;
            self.pending_new_cid.unset(@intCast(i));
        }

        const deriveStatelessResetToken = reset_token_mod.deriveStatelessResetToken;

        fn ensureStatelessResetBase(self: *Connection) !void {
            var any_non_zero = false;
            for (self.stateless_reset_base) |b| {
                if (b != 0) {
                    any_non_zero = true;
                    break;
                }
            }
            if (any_non_zero) return;
            if (self.app_tx_secret) |secret| {
                const label = "stateless reset base";
                const prk = ks.extract(secret.slice(), label);
                @memcpy(self.stateless_reset_base[0..], prk[0..]);
            } else {
                // Fail closed (QC-04): a discarded getrandom return previously let
                // a zero/stale base through on entropy failure, making reset
                // tokens predictable.
                try @import("compat").secureRandomBytes(&self.stateless_reset_base);
            }
        }

        /// Acquire a free local CID slot, populate with a CSPRNG-generated CID &
        /// derived token, return slot index and sequence. CID bytes come straight
        /// from the OS CSPRNG (QC-04) rather than a 64-bit-seeded Xoshiro PRNG, so
        /// advertised CIDs are unpredictable and unlinkable (RFC 9000 §5.1).
        /// The endpoint finds the connection by the new CID from here on. On
        /// failure nothing has changed. Caller holds Connection.mu.
        pub fn acquireLocalCid(self: *Connection) !struct { idx: u8, sequence: u64 } {
            if (self.active_local_cids >= self.local_cids.len and self.pending_new_cid.count() != 0) {
                return error.ConnectionIdInventoryFull;
            }
            var i: usize = 0;
            while (i < self.local_cids.len) : (i += 1) {
                if (!self.local_cids[i].in_use) break;
            }
            if (i == self.local_cids.len) return error.ConnectionIdInventoryFull;
            var cid_bytes: [8]u8 = undefined;
            try @import("compat").secureRandomBytes(&cid_bytes);
            const seq: u64 = self.next_cid_sequence;
            try ensureStatelessResetBase(self);
            const reset_token = try deriveStatelessResetToken(&self.stateless_reset_base, seq, cid_bytes[0..]);
            if (self.local_cid_index) |index| try index.add(&cid_bytes, self);
            self.next_cid_sequence += 1;
            const lc = &self.local_cids[i];
            lc.* = .{ .in_use = true, .sequence = seq, .cid = .{ .len = cid_bytes.len }, .reset_token = reset_token };
            @memcpy(lc.cid.bytes[0..cid_bytes.len], &cid_bytes);
            if (i + 1 > self.active_local_cids) self.active_local_cids = @intCast(i + 1);
            return .{ .idx = @intCast(i), .sequence = seq };
        }

        /// Issue new CID performing rotation if at active limit (retires oldest non-zero sequence first).
        pub fn issueNewConnectionIdRotating(self: *Connection) !u64 {
            if (self.canIssueNewConnectionId()) {
                return try self.issueNewConnectionId();
            }
            var oldest_idx: ?usize = null;
            var oldest_seq: u64 = std.math.maxInt(u64);
            var k: usize = 0;
            while (k < self.local_cids.len) : (k += 1) {
                const lc = self.local_cids[k];
                if (!lc.in_use or lc.sequence == 0) continue;
                if (lc.sequence < oldest_seq) {
                    oldest_seq = lc.sequence;
                    oldest_idx = k;
                }
            }
            if (oldest_idx) |oi| {
                dropLocalCid(self, oi);
                if (oldest_seq + 1 > self.retired_prior_to) self.retired_prior_to = oldest_seq + 1;
                if (self.issued_cids > 0) self.issued_cids -= 1;
            } else {
                return error.ActiveConnectionIdLimitReached;
            }
            return try self.issueNewConnectionId();
        }
    };
}
