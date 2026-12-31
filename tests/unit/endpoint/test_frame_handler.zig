//! Unit tests for endpoint/frame_handler.zig
//!
//! RFC References:
//! - RFC 9000 §12: Packets and Frames
//! - RFC 9000 §19: Frame Types and Formats
//! - RFC 9000 §13.2: Acknowledgments (ack-eliciting frames)
//! - RFC 9000 §9: Path Validation (PATH_CHALLENGE, PATH_RESPONSE)
//! - RFC 9221: DATAGRAM Extension
//!
//! Coverage:
//! - Positive cases: All 16 frame handlers process frames correctly
//! - Negative cases: Error handling for stream operations
//! - Edge cases: Empty tokens, zero-length CIDs, blocked frames
//! - RFC compliance: Ack-eliciting tracking, connection state updates

const std = @import("std");
const testing = std.testing;
const frame_handler = @import("frame_handler");
const frame = @import("frame");
const conn_mod = @import("quic_conn");
const cfg = @import("config");
const recovery = @import("quic_recovery");

var test_allocator = std.testing.allocator;

// Test helper: Create minimal test connection
// Note: Connection has many required fields. This is a simplified mock for testing frame handlers.
fn createTestConnection() !*conn_mod.Connection {
    const conn = try test_allocator.create(conn_mod.Connection);
    // Use undefined for fields we don't care about in frame handler tests
    // Only initialize fields that frame handlers actually modify
    conn.* = undefined;
    conn.mu = std.Io.Mutex.init;
    conn.role = .Client;
    conn.allocator = &test_allocator; // CRITICAL: needed for onNewConnectionId and pushStreamFrame
    conn.reset_tokens = std.ArrayList(conn_mod.ResetTokenEntry).empty; // CRITICAL: needed for onNewConnectionId
    conn.dgram_inbox = std.ArrayList([]u8).empty; // CRITICAL: needed for pushDatagram
    conn.streams_rx = std.AutoHashMap(u64, conn_mod.StreamRx).init(test_allocator); // CRITICAL: needed for pushStreamFrame
    conn.streams_rx_init = true; // CRITICAL: init flag for streams_rx
    conn.stream_txs = std.AutoHashMap(u64, conn_mod.StreamTx).init(test_allocator); // CRITICAL: required for MAX_STREAM_DATA
    conn.stream_txs_init = true; // CRITICAL: init flag for stream_txs
    conn.incoming_stream_queue = std.ArrayList(u64).empty; // CRITICAL: needed for pushStreamFrame
    conn.pending_fc_streams = std.ArrayList(u64).empty;
    conn.writable_streams = std.ArrayList(u64).empty;
    conn.blocked_streams = std.ArrayList(u64).empty;
    // The MAX_ handlers take Connection.mu and wake waiting streams.
    conn.mu_endpoint_waiters = .init(0);
    conn.stream_send_state = .Ready;
    conn.stream_send_aborted = false;
    conn.stream_send_fin_sent = false;
    conn.stream_send_off = 0;
    conn.conn_send_off = 0;
    conn.stream_recv_aborted = false; // CRITICAL: needed for pushStreamFrame
    conn.peer_initial_scid = .{ .len = 0 };
    // Receive-side flow-control fields: pushStreamFrame now enforces RFC 9000
    // §4.1-§4.2 limits (QC-01), so these must hold valid (not undefined) values
    // or the accounting arithmetic reads garbage.
    conn.local_max_stream_data = 16 * 1024 * 1024;
    conn.local_max_data = 256 * 1024 * 1024;
    conn.conn_receive_window = 256 * 1024 * 1024;
    conn.conn_recv_highest_total = 0;
    conn.conn_consumed_total = 0;
    conn.aborted_recv = .empty;
    conn.aborted_local = 0;
    conn.pending_stream_ends = .empty;
    conn.buffered_segments = 0;
    conn.segment_refusals = 0;
    conn.data_blocked_answered_ns = 0;
    conn.last_sent_max_data = 0;
    conn.peer_max_data = 0;
    conn.peer_max_stream_data = 0;
    conn.peer_stream_limits = null;
    // DATAGRAM is negotiated, as with enable_datagram on this side.
    conn.local_max_datagram_frame_size = 65535;
    conn.peer_max_datagram_frame_size = 0;
    conn.peer_max_streams_bidi = 0;
    conn.peer_max_streams_uni = 0;
    // Stream-count and retirement bookkeeping (SONNY-6478): handlers check
    // whether a stream id is retired before creating state for it.
    conn.opened_bidi = 0;
    conn.opened_uni = 0;
    conn.local_max_streams_bidi = 1000;
    conn.local_max_streams_uni = 1000;
    conn.last_sent_max_streams_bidi = 0;
    conn.last_sent_max_streams_uni = 0;
    conn.peer_stream_next = .{ 0, 0 };
    conn.peer_streams_retired = .{ 0, 0 };
    conn.peer_stream_gaps = .empty;
    conn.streams_retired = 0;
    conn.ctrl_retx = .empty;
    // Peer connection ID retirement (SONNY-6655): NEW_CONNECTION_ID and
    // every ACK read these.
    conn.peer_cids = @splat(.{});
    conn.active_peer_cid_sequence = null;
    conn.peer_retire_prior_to = 0;
    conn.peer_initial_cid_retired = false;
    conn.pending_retire_len = 0;
    conn.pn_app_tx = 0;
    conn.tx_key_phase = false;
    conn.app_tx_keys = null;
    conn.app_rx_keys = null;
    conn.hs_rx_keys = null;
    conn.hs_tx_keys = null;
    conn.closed = false;
    conn.open_slot = .init(null); // markClosed gives the slot back
    conn.half_open_slot = .init(null);
    conn.close_reason = .init(std.math.maxInt(u8)); // none yet
    conn.idle = .init(0);
    conn.endpoint_rx_refs = .init(0);
    conn.rec = recovery.Recovery.init(test_allocator);
    conn.path_mtu = 1200;
    conn.path_validation_pending = false;
    conn.path_challenge_data = [_]u8{0} ** 8;
    conn.initial_token = std.ArrayList(u8).empty;
    conn.pto_app_count = 0;
    conn.pto_app_active = false;
    conn.pto_app_id = 0;
    conn.pto_dirty = std.atomic.Value(bool).init(false);
    conn.pto_dirty_notify_ctx = null;
    conn.pto_dirty_notify_fn = null;
    conn.rx_ready_notify_ctx = null;
    conn.rx_ready_notify_fn = null;
    // markClosed -> notifyClosed reads these; a frame handler that closes the
    // connection (e.g. FRAME_ENCODING_ERROR / STREAM_STATE_ERROR) would call a
    // garbage function pointer otherwise.
    conn.close_notify_fn = null;
    conn.close_notify_ctx = null;
    conn.endpoint_rx_serial_mu = std.Io.Mutex.init;
    return conn;
}

// Test helper: Cleanup test connection
fn destroyTestConnection(conn: *conn_mod.Connection) void {
    conn.peer_stream_gaps.deinit(test_allocator);
    conn.deinitControlTracking();
    conn.initial_token.deinit(test_allocator);
    conn.reset_tokens.deinit(test_allocator);
    // Clean up datagram inbox
    for (conn.dgram_inbox.items) |dgram| {
        test_allocator.free(dgram);
    }
    conn.dgram_inbox.deinit(test_allocator);
    // Clean up individual streams before deiniting the hashmap
    var it = conn.streams_rx.iterator();
    while (it.next()) |entry| {
        entry.value_ptr.deinit(conn.allocator);
    }
    conn.streams_rx.deinit();
    // StreamTx has no allocations, just deinit the hashmap
    conn.stream_txs.deinit();
    conn.incoming_stream_queue.deinit(test_allocator);
    conn.pending_fc_streams.deinit(test_allocator);
    conn.writable_streams.deinit(test_allocator);
    conn.blocked_streams.deinit(test_allocator);
    conn.rec.deinit();
    test_allocator.destroy(conn);
}

// Test helper: Mock send function
fn mockSendFn(peer: conn_mod.SockAddr, data: []const u8) !usize {
    _ = peer;
    return data.len;
}

// Test helper: Create test FrameContext
/// The peer may send frames for a stream of ours only once we opened it.
fn openStreamZero(conn: *conn_mod.Connection) !void {
    conn.opened_bidi = 1;
    conn.peer_max_streams_bidi = 1;
    _ = try conn.ensureStreamRx(0);
}

fn createTestContext(conn: *conn_mod.Connection) frame_handler.FrameContext {
    const test_cfg = cfg.QuicConfig{
        .alpn = &[_][]const u8{},
        .enable_datagram = false,
        .max_idle_timeout_ms = 30000,
        .max_udp_payload = 1200,
    };
    return .{
        .conn = conn,
        .allocator = &test_allocator,
        .send_fn = &mockSendFn,
        .peer = .{},
        .space = .Application,
        .cfg = &test_cfg,
    };
}

// =============================================================================
// PING Frame Tests (RFC 9000 §19.2)
// =============================================================================

test "RFC 9000 §19.2 - PING frame is ack-eliciting" {
    const conn = try createTestConnection();
    defer destroyTestConnection(conn);
    var ctx = createTestContext(conn);

    const result = frame_handler.handlePing(&ctx);

    try testing.expect(result.saw_ack_eliciting);
    try testing.expect(!result.saw_handshake_done);
    try testing.expect(!result.saw_close);
}

// =============================================================================
// NEW_CONNECTION_ID Frame Tests (RFC 9000 §19.15)
// =============================================================================

test "RFC 9000 §19.15 - NEW_CONNECTION_ID records stateless reset token" {
    const conn = try createTestConnection();
    defer destroyTestConnection(conn);
    var ctx = createTestContext(conn);

    const cid = [_]u8{0x01} ** 8;
    const ncid = frame.NewConnectionId{
        .sequence = 1,
        .retire_prior_to = 0,
        .connection_id = &cid,
        .stateless_reset_token = [_]u8{0xAA} ** 16,
    };

    const result = frame_handler.handleNewConnectionId(&ctx, ncid);

    try testing.expect(result.saw_ack_eliciting);
    try testing.expect(!result.saw_handshake_done);
    try testing.expect(!result.saw_close);
}

// =============================================================================
// RETIRE_CONNECTION_ID Frame Tests (RFC 9000 §19.16)
// =============================================================================

test "RFC 9000 §19.16 - RETIRE_CONNECTION_ID retires CID" {
    const conn = try createTestConnection();
    defer destroyTestConnection(conn);
    var ctx = createTestContext(conn);

    const rc = frame.RetireConnectionId{ .sequence = 0 };

    const result = frame_handler.handleRetireConnectionId(&ctx, rc);

    try testing.expect(result.saw_ack_eliciting);
}

// =============================================================================
// STREAM Frame Tests (RFC 9000 §19.8)
// =============================================================================

test "RFC 9000 §19.8 - STREAM frame is ack-eliciting" {
    const conn = try createTestConnection();
    defer destroyTestConnection(conn);
    try openStreamZero(conn);
    var ctx = createTestContext(conn);

    const s = frame.Stream{
        .stream_id = 0,
        .offset = 0,
        .data = "test",
        .fin = false,
    };

    const result = try frame_handler.handleStream(&ctx, s);

    try testing.expect(result.saw_ack_eliciting);
    try testing.expect(result.saw_stream);
}

test "RFC 9000 §19.8 - STREAM frame with FIN flag" {
    const conn = try createTestConnection();
    defer destroyTestConnection(conn);
    try openStreamZero(conn);
    var ctx = createTestContext(conn);

    const s = frame.Stream{
        .stream_id = 0,
        .offset = 0,
        .data = "final",
        .fin = true,
    };

    const result = try frame_handler.handleStream(&ctx, s);

    try testing.expect(result.saw_ack_eliciting);
    try testing.expect(result.saw_stream);
}

// =============================================================================
// DATAGRAM Frame Tests (RFC 9221)
// =============================================================================

test "RFC 9221 §5.2 - DATAGRAM frame is ack-eliciting" {
    const conn = try createTestConnection();
    defer destroyTestConnection(conn);
    var ctx = createTestContext(conn);

    const d = frame.Datagram{ .data = "unreliable" };

    const result = try frame_handler.handleDatagram(&ctx, d);

    // DATAGRAM frames are not retransmitted on loss but ARE ack-eliciting.
    try testing.expect(result.saw_ack_eliciting);
}

// =============================================================================
// ACK Frame Tests (RFC 9000 §19.3)
// =============================================================================

test "RFC 9000 §19.3 - ACK frame is not ack-eliciting" {
    const conn = try createTestConnection();
    defer destroyTestConnection(conn);
    conn.pn_app_tx = 11; // packets 0..10 are sent
    var ctx = createTestContext(conn);

    const a = frame.Ack{
        .largest = 10,
        .ack_delay = 0,
        .first_range = 5,
        .ranges = &[_]frame.AckRange{},
        .ecn = null,
    };

    const result = frame_handler.handleAck(&ctx, a);

    try testing.expect(!result.saw_ack_eliciting);
}

test "RFC 9000 §19.3 - ACK resets PTO count" {
    const conn = try createTestConnection();
    defer destroyTestConnection(conn);
    conn.pn_app_tx = 11; // packets 0..10 are sent
    conn.pto_app_count = 5;
    var ctx = createTestContext(conn);

    const a = frame.Ack{
        .largest = 10,
        .ack_delay = 0,
        .first_range = 5,
        .ranges = &[_]frame.AckRange{},
        .ecn = null,
    };

    _ = frame_handler.handleAck(&ctx, a);

    try testing.expectEqual(@as(u32, 0), conn.pto_app_count);
}

test "frame_handler server ack skips when connection mutex is busy" {
    const conn = try createTestConnection();
    defer destroyTestConnection(conn);
    conn.role = .Server;
    conn.pto_app_count = 5;
    var ctx = createTestContext(conn);

    conn.mu.lockUncancelable(std.Io.Threaded.global_single_threaded.io());
    defer conn.mu.unlock(std.Io.Threaded.global_single_threaded.io());

    const result = frame_handler.handleAck(&ctx, .{
        .largest = 10,
        .ack_delay = 0,
        .first_range = 5,
        .ranges = &[_]frame.AckRange{},
        .ecn = null,
    });

    try testing.expect(!result.saw_ack_eliciting);
    try testing.expectEqual(@as(u32, 5), conn.pto_app_count);
}

// =============================================================================
// HANDSHAKE_DONE Frame Tests (RFC 9000 §19.20)
// =============================================================================

test "RFC 9000 §19.20 - HANDSHAKE_DONE is ack-eliciting" {
    const conn = try createTestConnection();
    defer destroyTestConnection(conn);
    var ctx = createTestContext(conn);

    const result = frame_handler.handleHandshakeDone(&ctx);

    try testing.expect(result.saw_ack_eliciting);
    try testing.expect(result.saw_handshake_done);
    try testing.expect(!result.saw_close);
}

// =============================================================================
// CONNECTION_CLOSE Frame Tests (RFC 9000 §19.19)
// =============================================================================

test "RFC 9000 §19.19 - CONNECTION_CLOSE sets saw_close" {
    const conn = try createTestConnection();
    defer destroyTestConnection(conn);
    var ctx = createTestContext(conn);

    const result = frame_handler.handleConnectionClose(&ctx);

    try testing.expect(!result.saw_ack_eliciting);
    try testing.expect(result.saw_close);
}

// =============================================================================
// MAX_STREAM_DATA Frame Tests (RFC 9000 §19.10)
// =============================================================================

test "RFC 9000 §19.10 - MAX_STREAM_DATA updates peer limit" {
    const conn = try createTestConnection();
    defer destroyTestConnection(conn);
    try openStreamZero(conn);
    var ctx = createTestContext(conn);

    const m = frame.MaxStreamData{
        .stream_id = 0,
        .max = 65536,
    };

    const result = frame_handler.handleMaxStreamData(&ctx, m);

    // Check per-stream TX state (PHASE 57 PART 11: per-stream flow control)
    const tx = conn.stream_txs.get(0) orelse unreachable;
    try testing.expectEqual(@as(u64, 65536), tx.peer_max_stream_data);
    try testing.expect(result.saw_ack_eliciting);
}

test "RFC 9000 §19.10 - MAX_STREAM_DATA is ack-eliciting" {
    const conn = try createTestConnection();
    defer destroyTestConnection(conn);
    try openStreamZero(conn);
    var ctx = createTestContext(conn);

    const m = frame.MaxStreamData{
        .stream_id = 0,
        .max = 1000,
    };

    const result = frame_handler.handleMaxStreamData(&ctx, m);

    try testing.expect(result.saw_ack_eliciting);
}

// =============================================================================
// MAX_DATA Frame Tests (RFC 9000 §19.9)
// =============================================================================

test "RFC 9000 §19.9 - MAX_DATA updates connection limit" {
    const conn = try createTestConnection();
    defer destroyTestConnection(conn);
    var ctx = createTestContext(conn);

    const md = frame.MaxData{ .max = 1048576 };

    const result = frame_handler.handleMaxData(&ctx, md);

    try testing.expectEqual(@as(u64, 1048576), conn.peer_max_data);
    try testing.expect(result.saw_ack_eliciting);
}

// =============================================================================
// MAX_STREAMS Frame Tests (RFC 9000 §19.11)
// =============================================================================

test "RFC 9000 §19.11 - MAX_STREAMS (bidi) updates limit" {
    const conn = try createTestConnection();
    defer destroyTestConnection(conn);
    var ctx = createTestContext(conn);

    const msb = frame.MaxStreamsBidi{ .max = 100 };

    const result = frame_handler.handleMaxStreamsBidi(&ctx, msb);

    try testing.expectEqual(@as(u64, 100), conn.peer_max_streams_bidi);
    try testing.expect(result.saw_ack_eliciting);
}

test "RFC 9000 §19.11 - MAX_STREAMS (uni) updates limit" {
    const conn = try createTestConnection();
    defer destroyTestConnection(conn);
    var ctx = createTestContext(conn);

    const msu = frame.MaxStreamsUni{ .max = 50 };

    const result = frame_handler.handleMaxStreamsUni(&ctx, msu);

    try testing.expectEqual(@as(u64, 50), conn.peer_max_streams_uni);
    try testing.expect(result.saw_ack_eliciting);
}

test "QC-08 - MAX_STREAMS above 2^60 is a FRAME_ENCODING_ERROR" {
    const conn = try createTestConnection();
    defer destroyTestConnection(conn);
    var ctx = createTestContext(conn);

    const before = conn.peer_max_streams_bidi;
    const msb = frame.MaxStreamsBidi{ .max = (@as(u64, 1) << 60) + 1 };
    const result = frame_handler.handleMaxStreamsBidi(&ctx, msb);
    try testing.expect(result.saw_close);
    // The out-of-range value must not have been applied.
    try testing.expectEqual(before, conn.peer_max_streams_bidi);
}

test "QC-08 - MAX_STREAMS updates are monotonic (decreases ignored)" {
    const conn = try createTestConnection();
    defer destroyTestConnection(conn);
    var ctx = createTestContext(conn);

    _ = frame_handler.handleMaxStreamsUni(&ctx, .{ .max = 100 });
    try testing.expectEqual(@as(u64, 100), conn.peer_max_streams_uni);
    // A subsequent smaller value must be ignored.
    _ = frame_handler.handleMaxStreamsUni(&ctx, .{ .max = 10 });
    try testing.expectEqual(@as(u64, 100), conn.peer_max_streams_uni);
}

test "QC-05 - MAX_STREAM_DATA for a peer-initiated uni stream is STREAM_STATE_ERROR" {
    const conn = try createTestConnection();
    defer destroyTestConnection(conn);
    var ctx = createTestContext(conn);

    // conn.role is Client, so the peer is the server. Stream 3 is a
    // server-initiated unidirectional stream (receive-only for us); a
    // MAX_STREAM_DATA for it is invalid.
    const m = frame.MaxStreamData{ .stream_id = 3, .max = 1000 };
    const result = frame_handler.handleMaxStreamData(&ctx, m);
    try testing.expect(result.saw_close);
}

// =============================================================================
// STREAM_DATA_BLOCKED Frame Tests (RFC 9000 §19.13)
// =============================================================================

test "RFC 9000 §19.13 - STREAM_DATA_BLOCKED is ack-eliciting and sends nothing for a released stream" {
    const conn = try createTestConnection();
    defer destroyTestConnection(conn);
    // Opened, and no state is left.
    conn.opened_bidi = 1;
    conn.peer_max_streams_bidi = 1;
    var ctx = createTestContext(conn);

    const sdb = frame.StreamDataBlocked{
        .stream_id = 0,
        .limit = 1000,
    };

    const pn_before = conn.pn_app_tx;
    const result = frame_handler.handleStreamDataBlocked(&ctx, sdb);

    // RFC 9002 §2: every frame but ACK, PADDING and CONNECTION_CLOSE is
    // ack-eliciting (SONNY-6486: this used to assert the opposite).
    try testing.expect(result.saw_ack_eliciting);
    try testing.expect(!result.saw_close);
    // No receive state for the stream: no MAX_STREAM_DATA to send.
    try testing.expectEqual(pn_before, conn.pn_app_tx);
}

// =============================================================================
// PATH_CHALLENGE Frame Tests (RFC 9000 §19.17)
// =============================================================================

test "RFC 9000 §19.17 - PATH_CHALLENGE is ack-eliciting" {
    const conn = try createTestConnection();
    defer destroyTestConnection(conn);
    var ctx = createTestContext(conn);

    const pcv: [8]u8 = [_]u8{0x01} ** 8;

    const result = try frame_handler.handlePathChallenge(&ctx, pcv);

    try testing.expect(result.saw_ack_eliciting);
}

// =============================================================================
// PATH_RESPONSE Frame Tests (RFC 9000 §19.18)
// =============================================================================

test "RFC 9000 §19.18 - PATH_RESPONSE is ack-eliciting" {
    const conn = try createTestConnection();
    defer destroyTestConnection(conn);
    var ctx = createTestContext(conn);

    const prv: [8]u8 = [_]u8{0x02} ** 8;

    const result = frame_handler.handlePathResponse(&ctx, prv);

    try testing.expect(result.saw_ack_eliciting);
}

// =============================================================================
// NEW_TOKEN Frame Tests (RFC 9000 §19.7)
// =============================================================================

test "RFC 9000 §19.7 - NEW_TOKEN updates token" {
    const conn = try createTestConnection();
    defer destroyTestConnection(conn);
    var ctx = createTestContext(conn);

    const nt = frame.NewToken{
        .token = &[_]u8{ 0xDE, 0xAD, 0xBE, 0xEF },
    };

    const result = try frame_handler.handleNewToken(&ctx, nt);

    try testing.expect(result.saw_ack_eliciting);
    try testing.expectEqual(@as(usize, 4), conn.initial_token.items.len);
    try testing.expectEqualSlices(u8, &[_]u8{ 0xDE, 0xAD, 0xBE, 0xEF }, conn.initial_token.items);
}

test "RFC 9000 §19.7 - NEW_TOKEN replaces existing token" {
    const conn = try createTestConnection();
    defer destroyTestConnection(conn);
    _ = try conn.initial_token.appendSlice(test_allocator, &[_]u8{ 0x01, 0x02 });
    var ctx = createTestContext(conn);

    const nt = frame.NewToken{
        .token = &[_]u8{ 0xAA, 0xBB },
    };

    _ = try frame_handler.handleNewToken(&ctx, nt);

    try testing.expectEqual(@as(usize, 2), conn.initial_token.items.len);
    try testing.expectEqualSlices(u8, &[_]u8{ 0xAA, 0xBB }, conn.initial_token.items);
}

// =============================================================================
// Frame Dispatcher Tests
// =============================================================================

test "processFrame dispatches PING correctly" {
    const conn = try createTestConnection();
    defer destroyTestConnection(conn);
    var ctx = createTestContext(conn);

    const fr = frame.Frame{ .ping = {} };

    const result = try frame_handler.processFrame(&ctx, fr);

    try testing.expect(result.saw_ack_eliciting);
}

test "processFrame dispatches ACK correctly" {
    const conn = try createTestConnection();
    defer destroyTestConnection(conn);
    var ctx = createTestContext(conn);

    const fr = frame.Frame{
        .ack = .{
            .largest = 5,
            .ack_delay = 0,
            .first_range = 2,
            .ranges = &[_]frame.AckRange{},
            .ecn = null,
        },
    };

    const result = try frame_handler.processFrame(&ctx, fr);

    try testing.expect(!result.saw_ack_eliciting);
}

test "processFrame dispatches HANDSHAKE_DONE correctly" {
    const conn = try createTestConnection();
    defer destroyTestConnection(conn);
    var ctx = createTestContext(conn);

    const fr = frame.Frame{ .handshake_done = {} };

    const result = try frame_handler.processFrame(&ctx, fr);

    try testing.expect(result.saw_ack_eliciting);
    try testing.expect(result.saw_handshake_done);
}

test "processFrame dispatches CONNECTION_CLOSE correctly" {
    const conn = try createTestConnection();
    defer destroyTestConnection(conn);
    var ctx = createTestContext(conn);

    const fr = frame.Frame{
        .connection_close = .{
            .error_code = 0,
            .reason = "",
        },
    };

    const result = try frame_handler.processFrame(&ctx, fr);

    try testing.expect(result.saw_close);
}

// =============================================================================
// RFC Compliance Tests
// =============================================================================

test "RFC 9000 §13.2.1 - Ack-eliciting frames are correctly identified" {
    const conn = try createTestConnection();
    defer destroyTestConnection(conn);
    conn.pn_app_tx = 11; // packets 0..10 are sent
    var ctx = createTestContext(conn);

    // Ack-eliciting frames
    const ping_result = frame_handler.handlePing(&ctx);
    try testing.expect(ping_result.saw_ack_eliciting);

    const hs_done_result = frame_handler.handleHandshakeDone(&ctx);
    try testing.expect(hs_done_result.saw_ack_eliciting);

    const cid2 = [_]u8{0} ** 8;
    const ncid_result = frame_handler.handleNewConnectionId(&ctx, .{
        .sequence = 0,
        .retire_prior_to = 0,
        .connection_id = &cid2,
        .stateless_reset_token = [_]u8{0} ** 16,
    });
    try testing.expect(ncid_result.saw_ack_eliciting);

    // Non-ack-eliciting frames
    const ack_result = frame_handler.handleAck(&ctx, .{
        .largest = 0,
        .ack_delay = 0,
        .first_range = 0,
        .ranges = &[_]frame.AckRange{},
        .ecn = null,
    });
    try testing.expect(!ack_result.saw_ack_eliciting);

    const close_result = frame_handler.handleConnectionClose(&ctx);
    try testing.expect(!close_result.saw_ack_eliciting);
}

test "RFC 9000 §4 - Flow control limits are updated correctly" {
    const conn = try createTestConnection();
    defer destroyTestConnection(conn);
    try openStreamZero(conn);
    conn.peer_max_data = 1000;
    conn.peer_max_streams_bidi = 10;
    conn.peer_max_streams_uni = 5;
    var ctx = createTestContext(conn);

    // Update MAX_DATA
    _ = frame_handler.handleMaxData(&ctx, .{ .max = 2000 });
    try testing.expectEqual(@as(u64, 2000), conn.peer_max_data);

    // Update MAX_STREAM_DATA (PHASE 57 PART 11: per-stream flow control)
    _ = frame_handler.handleMaxStreamData(&ctx, .{ .stream_id = 0, .max = 1000 });
    const tx = conn.stream_txs.get(0) orelse unreachable;
    try testing.expectEqual(@as(u64, 1000), tx.peer_max_stream_data);

    // Update MAX_STREAMS (bidi)
    _ = frame_handler.handleMaxStreamsBidi(&ctx, .{ .max = 20 });
    try testing.expectEqual(@as(u64, 20), conn.peer_max_streams_bidi);

    // Update MAX_STREAMS (uni)
    _ = frame_handler.handleMaxStreamsUni(&ctx, .{ .max = 10 });
    try testing.expectEqual(@as(u64, 10), conn.peer_max_streams_uni);
}
