const std = @import("std");
const compat = @import("compat");
const logger = @import("quic_logger");
const conn_mod = @import("quic_conn");
const packet = @import("packet");
const cfg = @import("config");
const endpoint_types = @import("types");
const posix = std.posix;
const frame = @import("frame");
const frame_handler = @import("frame_handler");
const handshake_integration = @import("handshake_integration");
const lookup = @import("lookup");
const shared = @import("shared.zig");
const RxContext = shared.RxContext;
const SendFn = shared.SendFn;

fn invalidSocket() posix.socket_t {
    if (comptime @import("builtin").os.tag == .windows) {
        return @ptrFromInt(~@as(usize, 0));
    } else {
        return -1;
    }
}

pub const FrameProcessResult = struct {
    /// Whether any ack-eliciting frames were seen (RFC 9000 §13.2.1)
    saw_ack_eliciting: bool = false,
    /// Whether the packet included an ack-eliciting frame other than STREAM.
    saw_non_stream_ack_eliciting: bool = false,
    /// Whether any STREAM frames delivered application-visible bytes.
    saw_stream: bool = false,
    /// Whether HANDSHAKE_DONE was received (triggers key drop)
    saw_handshake_done: bool = false,
    /// Whether CONNECTION_CLOSE was received (terminates processing)
    saw_close: bool = false,
    /// Whether a PATH_RESPONSE validated the peer's address
    path_validated: bool = false,
    /// The data of the last PATH_CHALLENGE in the packet
    path_challenge: ?frame.PathChallenge = null,
};

/// Parse and process frames from decrypted 1-RTT payload.
/// Extracted from endpoint.zig lines 1347-1492 (Phase 4b.5 Session 3).
///
/// RFC 9000 §12: "After removing packet protection, the unprotected payload
/// includes frames."
///
/// This function:
/// 1. Parses frames one by one using frame.decodeOne()
/// 2. Dispatches each frame to frame_handler.processFrame()
/// 3. Tracks ack-eliciting status, HANDSHAKE_DONE, CONNECTION_CLOSE
/// 4. Handles post-frame-processing logic (key drops, connection closure)
///
/// Parameters:
/// - ctx: RxContext with allocator, config, connections
/// - conn: Connection receiving the frames
/// - peer: Socket address of the peer
/// - payload: Decrypted frame payload
/// - send_fn: Function to send UDP datagrams
///
/// Returns:
/// - FrameProcessResult with saw_ack_eliciting, saw_handshake_done, saw_close flags
///
/// RFC 9000 §13.2.1: "Packets that are ack-eliciting MUST be acknowledged
/// within the maximum ack delay."
pub fn processFrames(
    ctx: *RxContext,
    conn: *conn_mod.Connection,
    peer: conn_mod.SockAddr,
    payload: []const u8,
    send_fn: SendFn,
) !FrameProcessResult {
    // RFC 9000 §10.2: Discard frames for connections in the closing/draining state.
    // After sendConnectionClose() sets closed=true, no further frame processing
    // should occur to prevent accessing inconsistent connection state.
    if (conn.closed) return FrameProcessResult{};

    var result = FrameProcessResult{};
    var offset: usize = 0;

    logger.debugPrint("Parsing frames from payload, total_len={}, role={s}\n", .{
        payload.len,
        if (conn.role == .Server) "Server" else "Client",
    });

    // Parse frames from payload
    while (offset < payload.len) {
        const first_byte = if (payload[offset..].len > 0) payload[offset] else 0;
        var fr = frame.decodeOne(payload[offset..]) catch |err| {
            logger.debugPrint("Frame decode error at offset {}: {} (first_byte=0x{X:0>2})\n", .{ offset, err, first_byte });
            // RFC 9000 §12.4: "An endpoint MUST treat receipt of a frame of
            // unknown type as a connection error of type FRAME_ENCODING_ERROR."
            // Signal CONNECTION_CLOSE with FRAME_ENCODING_ERROR (0x07) for any
            // frame decode failure (Unsupported, Truncated, FrameTooLarge).
            // Under Connection.mu, as every 1-RTT send (SONNY-4379).
            conn.lockForEndpoint();
            conn.sendConnectionClose(0x07, "FRAME_ENCODING_ERROR") catch |close_err| {
                logger.debugPrint("Failed to send CONNECTION_CLOSE for frame error: {}\n", .{close_err});
            };
            conn.mu.unlock(std.Io.Threaded.global_single_threaded.io());
            conn.markClosed();
            return FrameProcessResult{ .saw_close = true };
        };
        // ACK ranges into this copy, not decodeOne's dead stack frame (SONNY-6673).
        fr.anchor();
        logger.debugPrint("Decoded frame at offset {}: type={s}\n", .{ offset, @tagName(fr.f) });
        if (fr.f == .stream) {
            const s = fr.f.stream;
            logger.debugPrint("[STREAM-FRAME] id={} off={} len={} fin={}\n", .{ s.stream_id, s.offset orelse 0, s.data.len, s.fin });
        }
        offset += fr.n;

        // Create frame handler context
        var frame_ctx = frame_handler.FrameContext{
            .conn = conn,
            .allocator = ctx.allocator,
            .send_fn = send_fn,
            .peer = peer,
            .space = .Application,
            .cfg = ctx.cfg,
            .endpoint = null, // Will be set by caller if needed
        };

        // Process frame through handler
        const frame_result = try frame_handler.processFrame(&frame_ctx, fr.f);

        logger.debugPrint("[processFrames] Frame processed: saw_handshake_done={}\n", .{frame_result.saw_handshake_done});

        // Accumulate flags
        result.saw_ack_eliciting = result.saw_ack_eliciting or frame_result.saw_ack_eliciting;
        if (frame_result.saw_ack_eliciting and fr.f != .stream) {
            result.saw_non_stream_ack_eliciting = true;
        }
        result.saw_stream = result.saw_stream or frame_result.saw_stream;
        result.saw_handshake_done = result.saw_handshake_done or frame_result.saw_handshake_done;
        result.saw_close = result.saw_close or frame_result.saw_close;
        result.path_validated = result.path_validated or frame_result.path_validated;
        result.path_challenge = frame_result.path_challenge orelse result.path_challenge;
        // RFC 9000 §10.2: a closed connection processes no more frames.
        if (result.saw_close) break;
    }

    logger.debugPrint("[processFrames] Returning result: saw_ack_eliciting={}, saw_handshake_done={}, saw_close={}\n", .{
        result.saw_ack_eliciting,
        result.saw_handshake_done,
        result.saw_close,
    });

    return result;
}

/// Answer a PATH_CHALLENGE on the path it came from (RFC 9000 §8.2.2). A
/// packet gets one answer however many challenges it has: its source address
/// may be spoofed, and one answer stays within three times the bytes that came
/// from there (§8.1, §9.3.1). For the connection's own address the answer
/// counts for the limit like every other packet. Caller holds Connection.mu:
/// this is a 1-RTT packet like any other (SONNY-4379).
pub fn sendPathResponse(
    conn: *conn_mod.Connection,
    peer: conn_mod.SockAddr,
    data: frame.PathChallenge,
    packet_len: usize,
    send_fn: SendFn,
) !void {
    const on_current_path = conn_mod.SockAddr.eq(&conn.peer, &peer);
    if (on_current_path and conn.overAmplification()) return;
    const keys = conn.app_tx_keys orelse return;

    var frame_buf: [16]u8 = undefined;
    var writer = compat.fixedBufWriter(&frame_buf);
    _ = try (frame.Frame{ .path_response = data }).write(writer.writer());
    // The peer asks whether this endpoint still uses the path. Only a
    // non-probing packet says so (§9.3.3).
    if (on_current_path) _ = try (frame.Frame{ .ping = {} }).write(writer.writer());
    const packet_storage = try conn.packet_pool.checkout();
    defer conn.packet_pool.release(packet_storage);
    const pkt_len = try packet.encodeShortProtectedInto(
        packet_storage,
        conn.shortHeaderDcid(),
        conn.pn_app_tx,
        conn.appPacketNumberLen(conn.pn_app_tx),
        frame_buf[0..writer.pos],
        keys,
        conn.tx_key_phase,
    );
    if (!on_current_path and pkt_len > 3 *| packet_len) return;
    _ = try send_fn(peer, packet_storage[0..pkt_len]);
    if (on_current_path) conn.addTxUnvalidated(pkt_len);
    conn.onShortHeaderPacketSent(pkt_len, true);
}

/// Context for ACK generation and transmission.
/// Contains only what's needed for generating and sending ACK responses.
pub const AckContext = struct {
    allocator: *std.mem.Allocator,
    conn: *conn_mod.Connection,
    peer: conn_mod.SockAddr,
    send_fn: SendFn,
    cfg: *const cfg.QuicConfig,
    test_capture_enabled: bool,
};

/// Generate and send ACK frame for received 1-RTT packet.
/// Extracted from endpoint.zig lines 1493-1669 (Phase 4b.5 Session 3).
///
/// RFC 9000 §13.2: "Receivers send ACK frames to inform senders of packets
/// they have received and processed."
///
/// This function handles:
/// 1. Deferred ECN ACK emission when amplification allows
/// 2. AEAD integrity limit CONNECTION_CLOSE (RFC 9000 §20, code 0x0f)
/// 3. Main ACK generation with ECN support
/// 4. Amplification limit enforcement (RFC 9000 §8.1)
/// 5. MAX_DATA, MAX_STREAM_DATA, MAX_STREAMS piggybacking
/// 6. NEW_CONNECTION_ID frame piggybacking
/// 7. ACK-only fallback when amplification-limited
///
/// Parameters:
/// - ack_ctx: AckContext with allocator, connection, peer, send_fn, config
/// - frame_result: Result from frame processing (for ack-eliciting check)
/// - ecn_bits: ECN bits from IP header (if available)
///
/// Returns: void (errors are logged but not propagated)
///
/// RFC 9000 §8.1: "A server MAY send a single packet containing only an ACK
/// frame in response to each received datagram when under amplification limit."
// CANARY: REQ=REQ-QUIC-HC-074; FEATURE="QUIC High-Concurrency Requests"; ASPECT=AckSendAccounting; STATUS=IMPL; TEST=test_quic_condition_timedwait_cadence; OWNER=transport; UPDATED=2026-05-27
fn sendAppPacketAndTrack(
    ack_ctx: *AckContext,
    pkt: []const u8,
    ack_eliciting: bool,
    comptime label: []const u8,
) bool {
    const sent = ack_ctx.send_fn(ack_ctx.peer, pkt) catch |err| {
        logger.warn(label ++ " send failed: {s}", .{@errorName(err)});
        return false;
    };
    if (sent != pkt.len) {
        logger.warn(label ++ " short send: sent={d} expected={d}", .{ sent, pkt.len });
        return false;
    }
    ack_ctx.conn.onShortHeaderPacketSent(pkt.len, ack_eliciting);
    ack_ctx.conn.markAppAckSent();
    return true;
}

pub fn generateAndSendAck(
    ack_ctx: *AckContext,
    frame_result: FrameProcessResult,
    ecn_bits: ?u8,
) !void {
    const conn = ack_ctx.conn;
    const now_ns: u64 = @intCast(compat.nanoTimestamp());

    // Test-only debug logging
    if (ack_ctx.test_capture_enabled) {
        logger.debugPrint("APP saw_any={s}\n", .{if (frame_result.saw_ack_eliciting) "y" else "n"});
    }

    // Check if connection is closed (from CONNECTION_CLOSE frame)
    if (conn.closed) {
        return; // Stop processing
    }

    // If deferred ECN ACK is pending and amplification allows, emit it now
    if (conn.ecn_app_ack_pending and conn.app_tx_keys != null and conn.canSendUnderAmplification()) {
        var ack_buf: std.ArrayList(u8) = .empty;
        defer ack_buf.deinit(ack_ctx.allocator.*);
        const w = @import("compat").arrayListWriter(&ack_buf, ack_ctx.allocator.*);
        const ad = conn.buildAckApp();
        const ack_ecn_now = conn.getAckEcn(.Application);

        if (ack_ctx.test_capture_enabled and ack_ecn_now != null) {
            logger.debugPrint("APP pending ACK_ECN flush ce={d} ect0={d} ect1={d}\n", .{ ack_ecn_now.?.ce, ack_ecn_now.?.ect0, ack_ecn_now.?.ect1 });
        }

        const ack_delay = conn.getAckDelayEncoded(.Application, now_ns);
        const ackf = frame.Frame{ .ack = .{ .largest = ad.largest, .ack_delay = ack_delay, .first_range = ad.first_range, .ranges = ad.ranges, .ecn = ack_ecn_now } };
        _ = ackf.write(w) catch 0;

        // BUG_LONG_RESPONSE_STREAM_STALL fix: the ACK packet's DCID must match
        // a CID the peer recognises for its connection. `localDcidMatchLen`
        // requires a full-length match against the peer's `our_scid`
        // (8 bytes by default), so truncating to 4 bytes silently drops the
        // packet at the receiver. The previous `@min(.., 4)` truncation broke
        // routing for every standalone ACK once the deferred-ECN path fired,
        // pinning the sender's cwnd at the initial value because no ACKs
        // advanced largest_acked. Send the full connection ID every 1-RTT
        // packet uses (`shortHeaderDcid`: the peer's initial SCID until the
        // peer retires it, SONNY-6655), as the paths below do.
        const dcid_ack = conn.shortHeaderDcid();

        const packet_storage = try conn.packet_pool.checkout();
        defer conn.packet_pool.release(packet_storage);
        const pkt_len = packet.encodeShortProtectedInto(
            packet_storage,
            dcid_ack,
            conn.pn_app_tx,
            conn.appPacketNumberLen(conn.pn_app_tx),
            ack_buf.items,
            conn.app_tx_keys.?,
            conn.tx_key_phase,
        ) catch 0;

        if (pkt_len != 0) {
            const pkt = packet_storage[0..pkt_len];
            if (sendAppPacketAndTrack(ack_ctx, pkt, false, "deferred ECN ACK")) {
                conn.ecn_app_ack_pending = false;
                return; // Stop further processing
            }
        }
    }

    // Enforce AEAD integrity limit: send CONNECTION_CLOSE if limit reached
    if (conn.closed) {
        if (conn.app_tx_keys) |tx_keys| {
            var fb: std.ArrayList(u8) = .empty;
            defer fb.deinit(ack_ctx.allocator.*);
            const w = @import("compat").arrayListWriter(&fb, ack_ctx.allocator.*);

            // AEAD_LIMIT_REACHED = 0x0f per RFC 9000 §20
            _ = (frame.Frame{ .connection_close = .{ .error_code = 0x0f, .frame_type = 0, .reason = "AEAD integrity limit reached" } }).write(w) catch 0;

            // Amplification gating: only send if validated or within 3x limit
            const allow_send = conn.canSendUnderAmplification();
            if (allow_send) {
                const dcid_ack2 = conn.shortHeaderDcid();

                const packet_storage = try conn.packet_pool.checkout();
                defer conn.packet_pool.release(packet_storage);
                const pkt_len = packet.encodeShortProtectedInto(
                    packet_storage,
                    dcid_ack2,
                    conn.pn_app_tx,
                    conn.appPacketNumberLen(conn.pn_app_tx),
                    fb.items,
                    tx_keys,
                    conn.tx_key_phase,
                ) catch 0;

                if (pkt_len != 0) {
                    const pkt = packet_storage[0..pkt_len];
                    _ = sendAppPacketAndTrack(ack_ctx, pkt, true, "AEAD limit CONNECTION_CLOSE");
                }
            }
        }
        return;
    }

    // Generate ACK if we saw ack-eliciting frames or ECN bits
    if (frame_result.saw_ack_eliciting or (ecn_bits != null)) {
        if (ack_ctx.test_capture_enabled) {
            logger.debugPrint("APP have_tx_keys={s}\n", .{if (conn.app_tx_keys != null) "y" else "n"});
        }

        // PHASE 42 PART 21: Comprehensive ACK timing and trigger logging
        const ack_trigger_ns = now_ns;
        const last_rx_ns = conn.last_ack_eliciting_rx_app_ns;
        const delay_since_rx_us = if (last_rx_ns > 0 and ack_trigger_ns >= last_rx_ns)
            (ack_trigger_ns - last_rx_ns) / 1000
        else
            0;

        logger.debugPrint("[P42-21-ACK-TRIGGER] ⏰ ACK triggered: saw_ack_elicit={s} ecn={s} delay_since_rx={d}us\n", .{
            if (frame_result.saw_ack_eliciting) "Y" else "N",
            if (ecn_bits != null) "Y" else "N",
            delay_since_rx_us,
        });

        if (conn.app_tx_keys) |tx_keys| {
            const allow_send = conn.canSendUnderAmplification();

            // PHASE 42 PART 21: Enhanced amplification logging with timing context
            logger.debugPrint("[P42-21-ACK-AMPLIF] allow_send={s} rx_unval={d} tx_unval={d} validated={s} ratio={d:.2}\n", .{
                if (allow_send) "Y" else "N",
                conn.bytes_rx_unvalidated,
                conn.bytes_tx_unvalidated,
                if (conn.address_validated) "Y" else "N",
                if (conn.bytes_rx_unvalidated > 0)
                    @as(f64, @floatFromInt(conn.bytes_tx_unvalidated)) / @as(f64, @floatFromInt(conn.bytes_rx_unvalidated))
                else
                    0.0,
            });

            // Precompute ACK_ECN selection to keep consistent across branches
            var ack_ecn_common = conn.getAckEcn(.Application);
            if (ack_ecn_common == null) {
                if (ecn_bits) |e_cur| {
                    const bcur: u8 = e_cur & 0x03;
                    if (bcur != 0) {
                        ack_ecn_common = switch (bcur) {
                            0x01 => .{ .ect0 = 0, .ect1 = 1, .ce = 0 },
                            0x02 => .{ .ect0 = 1, .ect1 = 0, .ce = 0 },
                            0x03 => .{ .ect0 = 0, .ect1 = 0, .ce = 1 },
                            else => null,
                        };
                    }
                }
            }

            // If ECN observed and amplification blocks, mark pending
            if (ack_ecn_common != null and !allow_send) {
                conn.ecn_app_ack_pending = true;
            }

            if (allow_send) {
                // Emit immediate ACK_ECN if ECN observed
                if (ack_ecn_common != null) {
                    var ack_only: std.ArrayList(u8) = .empty;
                    defer ack_only.deinit(ack_ctx.allocator.*);
                    const wa = @import("compat").arrayListWriter(&ack_only, ack_ctx.allocator.*);
                    const ad = conn.buildAckApp();

                    if (ack_ctx.test_capture_enabled) {
                        logger.debugPrint("APP immediate ACK_ECN ce={d} ect0={d} ect1={d}\n", .{ ack_ecn_common.?.ce, ack_ecn_common.?.ect0, ack_ecn_common.?.ect1 });
                    }

                    const ack_delay = conn.getAckDelayEncoded(.Application, now_ns);
                    const ackf = frame.Frame{ .ack = .{ .largest = ad.largest, .ack_delay = ack_delay, .first_range = ad.first_range, .ranges = ad.ranges, .ecn = ack_ecn_common } };
                    _ = ackf.write(wa) catch 0;

                    // BUG_LONG_RESPONSE_STREAM_STALL fix (paired with dcid_ack
                    // above): same routing failure mode — a 4-byte truncated
                    // DCID never matches the peer's full 8-byte `our_scid`,
                    // so every immediate ACK_ECN was being silently dropped at
                    // the receiver. Use the full connection ID (shortHeaderDcid).
                    const dcid_ack3 = conn.shortHeaderDcid();

                    const packet_storage = try conn.packet_pool.checkout();
                    defer conn.packet_pool.release(packet_storage);
                    const pkt_len = packet.encodeShortProtectedInto(
                        packet_storage,
                        dcid_ack3,
                        conn.pn_app_tx,
                        conn.appPacketNumberLen(conn.pn_app_tx),
                        ack_only.items,
                        tx_keys,
                        conn.tx_key_phase,
                    ) catch 0;

                    if (pkt_len != 0) {
                        const pkt = packet_storage[0..pkt_len];
                        const send_start_ns = compat.nanoTimestamp();
                        const sent_ok = sendAppPacketAndTrack(ack_ctx, pkt, false, "ECN ACK");
                        const send_end_ns = compat.nanoTimestamp();
                        const send_duration_us = @as(u64, @intCast(@abs(send_end_ns - send_start_ns))) / 1000;
                        const total_delay_us = delay_since_rx_us + send_duration_us;

                        logger.debugPrint("[P42-21-ACK-SENT] ✅ ECN ACK sent: pkt_len={d}B largest={d} delay_rx_to_tx={d}us send_us={d}us total={d}us\n", .{
                            pkt.len,
                            ad.largest,
                            delay_since_rx_us,
                            send_duration_us,
                            total_delay_us,
                        });
                        if (!sent_ok) conn.ecn_app_ack_pending = true;
                    }
                    return; // Stop further processing
                } else {
                    // Build ACK with MAX_* frame piggybacking
                    var frames_buf: std.ArrayList(u8) = .empty;
                    defer frames_buf.deinit(ack_ctx.allocator.*);
                    const w = @import("compat").arrayListWriter(&frames_buf, ack_ctx.allocator.*);
                    const ack_desc = conn.buildAckApp();

                    if (ack_ctx.test_capture_enabled) {
                        logger.debugPrint("APP ACK (no ECN) allow_send\n", .{});
                    }

                    const ack_delay = conn.getAckDelayEncoded(.Application, now_ns);
                    const ack = frame.Frame{ .ack = .{ .largest = ack_desc.largest, .ack_delay = ack_delay, .first_range = ack_desc.first_range, .ranges = ack_desc.ranges, .ecn = null } };
                    _ = ack.write(w) catch 0;

                    // Stream-level FC updates: emit only dirty streams to avoid full-map scans.
                    const fc_frames_sent = conn.appendDirtyMaxStreamDataFrames(w, 64);
                    if (fc_frames_sent > 0) {
                        logger.debugPrint("[P42-19-FC-SUMMARY] Sent {} MAX_STREAM_DATA frames in this ACK packet\n", .{fc_frames_sent});
                    }

                    var sent_max_data: ?u64 = null;
                    var sent_max_streams_bidi: ?u64 = null;
                    var sent_max_streams_uni: ?u64 = null;
                    const pending_new_cid_before = conn.pending_new_cid;

                    if (conn.local_max_data > conn.last_sent_max_data) {
                        _ = (frame.Frame{ .max_data = .{ .max = conn.local_max_data } }).write(w) catch |err| {
                            logger.err("MAX_DATA frame write failed: {s}", .{@errorName(err)});
                        };
                        sent_max_data = conn.local_max_data;
                    }

                    if (conn.local_max_streams_bidi > conn.last_sent_max_streams_bidi) {
                        _ = (frame.Frame{ .max_streams_bidi = .{ .max = conn.local_max_streams_bidi } }).write(w) catch |err| {
                            logger.err("MAX_STREAMS_BIDI frame write failed: {s}", .{@errorName(err)});
                        };
                        sent_max_streams_bidi = conn.local_max_streams_bidi;
                    }
                    if (conn.local_max_streams_uni > conn.last_sent_max_streams_uni) {
                        _ = (frame.Frame{ .max_streams_uni = .{ .max = conn.local_max_streams_uni } }).write(w) catch |err| {
                            logger.err("MAX_STREAMS_UNI frame write failed: {s}", .{@errorName(err)});
                        };
                        sent_max_streams_uni = conn.local_max_streams_uni;
                    }

                    // Append pending NEW_CONNECTION_ID frames
                    var any_pending = false;
                    {
                        var bi: usize = 0;
                        while (bi < conn.local_cids.len) : (bi += 1) {
                            if (conn.pending_new_cid.isSet(@intCast(bi))) {
                                any_pending = true;
                                break;
                            }
                        }
                    }
                    var new_cids_sent: usize = 0;
                    if (any_pending) {
                        new_cids_sent = conn.writePendingNewConnectionIds(w, 2) catch 0;
                    }

                    const dcid_ack4 = conn.shortHeaderDcid();

                    const packet_storage = try conn.packet_pool.checkout();
                    defer conn.packet_pool.release(packet_storage);
                    const pkt_len = packet.encodeShortProtectedInto(
                        packet_storage,
                        dcid_ack4,
                        conn.pn_app_tx,
                        conn.appPacketNumberLen(conn.pn_app_tx),
                        frames_buf.items,
                        tx_keys,
                        conn.tx_key_phase,
                    ) catch 0;

                    if (pkt_len != 0) {
                        const pkt = packet_storage[0..pkt_len];
                        const send_start_ns = compat.nanoTimestamp();
                        // MAX_* frames make the packet ack-eliciting, and it
                        // is resent with current values if lost (RFC 9000
                        // §13.3; SONNY-6486), as is NEW_CONNECTION_ID
                        // (SONNY-6655).
                        const carries_control = fc_frames_sent > 0 or sent_max_data != null or
                            sent_max_streams_bidi != null or sent_max_streams_uni != null or new_cids_sent > 0;
                        const ack_pn = conn.pn_app_tx;
                        // CANARY: REQ=REQ-QUIC-HC-086; FEATURE="QUIC High-Concurrency Requests"; ASPECT=AckOnlySingleSend; STATUS=IMPL; TEST=test_quic_condition_timedwait_cadence; OWNER=transport; UPDATED=2026-05-27
                        // sendAppPacketAndTrack is the single send/accounting
                        // path. Sending once here and once inside the helper
                        // doubled normal ACK traffic during response fan-out.
                        const sent_ok = sendAppPacketAndTrack(ack_ctx, pkt, carries_control, "normal ACK");
                        if (sent_ok and carries_control) conn.noteControlPacket(ack_pn, frames_buf.items);
                        const send_end_ns = compat.nanoTimestamp();
                        const send_duration_us = @as(u64, @intCast(@abs(send_end_ns - send_start_ns))) / 1000;
                        const total_delay_us = delay_since_rx_us + send_duration_us;

                        logger.debugPrint("[P42-21-ACK-SENT] ✅ Normal ACK sent: pkt_len={d}B largest={d} delay_rx_to_tx={d}us send_us={d}us total={d}us\n", .{
                            pkt.len,
                            ack_desc.largest,
                            delay_since_rx_us,
                            send_duration_us,
                            total_delay_us,
                        });
                        if (sent_ok) {
                            if (sent_max_data) |value| conn.last_sent_max_data = value;
                            if (sent_max_streams_bidi) |value| conn.last_sent_max_streams_bidi = value;
                            if (sent_max_streams_uni) |value| conn.last_sent_max_streams_uni = value;
                        } else {
                            conn.pending_new_cid = pending_new_cid_before;
                        }
                    }
                }
            } else {
                // RFC 9000 §8.1: Send ACK-only when under amplification limit
                logger.debugPrint("[P42-21-ACK-BLOCKED] ⚠️  ACK blocked by amplification limit\n", .{});
                var ack_only: std.ArrayList(u8) = .empty;
                defer ack_only.deinit(ack_ctx.allocator.*);
                const w2 = @import("compat").arrayListWriter(&ack_only, ack_ctx.allocator.*);
                const ack_desc2 = conn.buildAckApp();

                if (ack_ctx.test_capture_enabled) {
                    logger.debugPrint("APP ack-only branch\n", .{});
                    if (ack_ecn_common) |e2| {
                        logger.debugPrint("APP ACK_ECN ack-only ce={d} ect0={d} ect1={d}\n", .{ e2.ce, e2.ect0, e2.ect1 });
                    } else {
                        logger.debugPrint("APP ACK ack-only (no ECN)\n", .{});
                    }
                }

                const ack_delay2 = conn.getAckDelayEncoded(.Application, now_ns);
                const ack2 = frame.Frame{ .ack = .{ .largest = ack_desc2.largest, .ack_delay = ack_delay2, .first_range = ack_desc2.first_range, .ranges = ack_desc2.ranges, .ecn = ack_ecn_common } };
                _ = ack2.write(w2) catch 0;

                const dcid_ack5 = conn.shortHeaderDcid();

                const packet_storage = try conn.packet_pool.checkout();
                defer conn.packet_pool.release(packet_storage);
                const pkt_len = packet.encodeShortProtectedInto(
                    packet_storage,
                    dcid_ack5,
                    conn.pn_app_tx,
                    conn.appPacketNumberLen(conn.pn_app_tx),
                    ack_only.items,
                    tx_keys,
                    conn.tx_key_phase,
                ) catch 0;

                if (pkt_len != 0) {
                    const pkt = packet_storage[0..pkt_len];
                    // ACK-only is not ack-eliciting
                    _ = sendAppPacketAndTrack(ack_ctx, pkt, false, "ACK-only");
                }
            }
        }
    }
}

// =============================================================================
// Phase 4b.5 Session 3: Main processShortHeader() Coordinator
// =============================================================================

/// Process 1-RTT short header packet.
/// Extracted from endpoint.zig lines 1092-1671 (Phase 4b.5 Session 3).
///
/// This coordinator function integrates all extracted components:
/// 1. Connection lookup via peer address + DCID
/// 2. Decryption with DCID enumeration and key rotation
/// 3. Key promotion/demotion after successful decryption
/// 4. Packet number tracking
/// 5. Frame parsing and dispatch
/// 6. ACK generation and transmission
///
/// RFC 9000 §17.3: "Short header packets are used after the version and
/// 1-RTT keys are negotiated."
///
/// Parameters:
/// - ctx: RxContext with allocator, connections, config
/// - peer: Socket address of the peer
/// - bytes: Raw short header packet bytes
/// - ecn_bits: ECN bits from IP header (if available)
/// - send_fn: Function to send UDP datagrams
///
/// Returns: void (errors are logged but not propagated)
///
/// RFC 9000 §12: "QUIC packets are carried in UDP datagrams."
var g_app_decrypt_start: u64 = 0;
var g_app_decrypt_success: u64 = 0;
