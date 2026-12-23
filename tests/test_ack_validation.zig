// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 CodePros
//
//! ACK frames are peer input. An acknowledgement of a packet that was never
//! sent (RFC 9000 §13.1) or whose ranges reach below packet number zero
//! (§19.3.1) must be refused before it changes any state. These tests send
//! such frames to a real server over loopback UDP.
//!
//! In the Handshake and 1-RTT spaces a refused ACK closes the connection.
//! Initial keys derive from public values, so anyone who sees the first
//! datagram can forge an Initial packet: there the whole packet is dropped
//! and the connection survives.

const std = @import("std");
const builtin = @import("builtin");
const testing = std.testing;
const api = @import("quic_api");
const cfg = @import("quic_config");
const endpoint_mod = @import("quic_endpoint");
const frame = @import("quic_frame");
const packet = @import("quic_packet");
const recovery = @import("quic_recovery");
const test_certs = @import("test_certs");
const build_options = @import("quic_build_options");

const Space = recovery.PacketNumberSpace;
const io = std.Io.Threaded.global_single_threaded.io();
const alpn = [_][]const u8{"h3"};
/// Generous: the tests also run on heavily loaded hosts.
const wait_ms: i64 = 60_000;
const protocol_violation: u64 = 0x0a;
const frame_encoding_error: u64 = 0x07;
/// Minimum size of a client Initial datagram (RFC 9000 §14.1).
const min_initial_size = 1200;

fn nowMs() i64 {
    return @intCast(@divFloor(std.Io.Clock.awake.now(io).nanoseconds, std.time.ns_per_ms));
}

fn skipUnsupported() !void {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    // Loopback handshakes do not complete under the FIPS key-share policy.
    if (build_options.fips) return error.SkipZigTest;
}

const BadAck = enum {
    unsent,
    far_unsent,
    first_range_underflow,
    gap_underflow,
    range_underflow,

    /// The frame, for a space whose next packet number is `next`.
    fn write(self: BadAck, next: u64, out: []u8) ![]const u8 {
        const gap_range = [_]frame.AckRange{.{ .gap = 0, .len = 0 }};
        const long_range = [_]frame.AckRange{.{ .gap = 0, .len = next }};
        return writeAck(out, switch (self) {
            .unsent => .{ .largest = next, .ack_delay = 0, .first_range = 0 },
            .far_unsent => .{ .largest = 1_000_000_000, .ack_delay = 0, .first_range = 0 },
            .first_range_underflow => .{ .largest = next - 1, .ack_delay = 0, .first_range = next },
            .gap_underflow => .{ .largest = next - 1, .ack_delay = 0, .first_range = next - 1, .ranges = &gap_range },
            .range_underflow => .{ .largest = next - 1, .ack_delay = 0, .first_range = 0, .ranges = &long_range },
        });
    }

    fn closeCode(self: BadAck) u64 {
        return switch (self) {
            .unsent, .far_unsent => protocol_violation,
            else => frame_encoding_error,
        };
    }

    fn reason(self: BadAck) anyerror {
        return switch (self) {
            .unsent, .far_unsent => error.AckOfUnsentPacket,
            else => error.MalformedAckRanges,
        };
    }
};

fn writeAck(out: []u8, ack: frame.Ack) ![]const u8 {
    var w: std.Io.Writer = .fixed(out);
    _ = try (frame.Frame{ .ack = ack }).write(&w);
    return out[0..w.end];
}

/// Everything an accepted ACK can change.
const State = struct {
    rtt: recovery.RttState,
    recovery_largest: ?u64,
    largest_acked: u64,
    update_in_progress: bool,
    old_keys_kept: bool,
    retransmissions: u64,
    tracked_streams: usize,
    pto_counts: [3]u32,

    fn of(conn: *api.Connection, space: Space) State {
        return .{
            .rtt = conn.rec.rtt,
            .recovery_largest = conn.rec.spaces[@intFromEnum(space)].largest_acked,
            .largest_acked = conn.largest_acked,
            .update_in_progress = conn.tx_update_in_progress,
            .old_keys_kept = conn.tx_prev_keys != null,
            .retransmissions = conn.stream_retx_packets,
            .tracked_streams = conn.app_stream_retx.count(),
            .pto_counts = .{ conn.pto_initial_count, conn.pto_handshake_count, conn.pto_app_count },
        };
    }
};

const Pair = struct {
    server_cfg: cfg.QuicConfig = .{
        .alpn = &alpn,
        .inline_server_cert_der = test_certs.server_cert_der,
        .inline_server_priv_p256 = test_certs.server_key_der,
        .allow_insecure = true,
        .enable_pacing = false,
    },
    // Authentication is not under test here (test_peer_authentication.zig).
    client_cfg: cfg.QuicConfig = .{
        .alpn = &alpn,
        .allow_insecure = true,
        .enable_pacing = false,
    },
    server: endpoint_mod.Endpoint = undefined,
    client: endpoint_mod.Endpoint = undefined,
    conn: *api.Connection = undefined,
    accepted: ?*api.Connection = null,

    fn start(self: *Pair) !void {
        self.server = try endpoint_mod.Endpoint.init(testing.allocator, "127.0.0.1:0", &self.server_cfg);
        errdefer self.server.deinit();
        self.client = try endpoint_mod.Endpoint.init(testing.allocator, "127.0.0.1:0", &self.client_cfg);
        errdefer self.client.deinit();
        var buf: [32]u8 = undefined;
        const addr = try std.fmt.bufPrint(&buf, "127.0.0.1:{d}", .{api.getPort(&self.server)});
        self.conn = try api.connect(&self.client, addr, "localhost");
    }

    fn stop(self: *Pair) void {
        self.client.deinit();
        self.server.deinit();
    }

    fn pollServer(self: *Pair) !void {
        _ = try self.server.pollWithStats(1);
        if (self.accepted == null) self.accepted = self.server.popAccepted();
    }

    /// Run until the server has sent its first flight, which the client has
    /// not read: the server then holds Initial and Handshake keys.
    fn serverFlightSent(self: *Pair) !*api.Connection {
        const deadline = nowMs() + wait_ms;
        while (nowMs() < deadline) {
            try self.pollServer();
            const s = self.accepted orelse {
                // Resends the ClientHello if the server dropped it.
                _ = try self.client.pollWithStats(1);
                continue;
            };
            if (s.crypto_retx_initial != null and s.crypto_retx_handshake != null) {
                quietTimers(s);
                return s;
            }
        }
        return error.ServerFlightNotSent;
    }

    fn finishHandshake(self: *Pair) !*api.Connection {
        const deadline = nowMs() + wait_ms;
        while (nowMs() < deadline) {
            try self.pollServer();
            _ = try self.client.pollWithStats(1);
            const s = self.accepted orelse continue;
            if (self.conn.handshake_done_seen and s.peer_finished_verified) return s;
        }
        return error.HandshakeNotCompleted;
    }

    /// Process every packet the client has already sent, so that none of
    /// its genuine ACKs arrives later. Loopback delivery is synchronous.
    fn drainServer(self: *Pair) !void {
        const deadline = nowMs() + wait_ms;
        while (nowMs() < deadline) {
            if ((try self.server.pollWithStats(0)).packets_processed == 0) return;
        }
        return error.ServerNotIdle;
    }

    /// Send `payload` from the client in its next packet of `space`, and
    /// run the server until it has processed that packet.
    fn deliver(self: *Pair, s: *api.Connection, space: Space, payload: []const u8) !void {
        const c = self.conn;
        const pn = switch (space) {
            .Initial => c.pn_initial_tx,
            .Handshake => c.pn_handshake_tx,
            .Application => c.pn_app_tx,
        };
        switch (space) {
            .Initial => {
                // Derived as an observer would: from the connection ID in
                // the client's first datagram.
                const odcid = c.peer_initial_dcid.bytes[0..c.peer_initial_dcid.len];
                var padded: [min_initial_size]u8 = @splat(0);
                @memcpy(padded[0..payload.len], payload);
                const pkt = try packet.encodeInitialProtected(testing.allocator, c.version, odcid, c.our_scid.bytes[0..c.our_scid.len], "", @intCast(pn), 2, &padded, packet.initialAeadKeys(false, true, odcid).rx);
                defer testing.allocator.free(pkt);
                c.pn_initial_tx += 1;
                // Processed on return. A dropped packet leaves no trace to
                // wait for: it is not recorded as received.
                self.server.testInject(s.peer, pkt);
                return;
            },
            .Handshake => {
                const keys = s.hs_rx_keys orelse return error.MissingHandshakeKeys;
                const pkt = try packet.encodeHandshakeProtected(testing.allocator, c.version, s.our_scid.bytes[0..s.our_scid.len], c.our_scid.bytes[0..c.our_scid.len], @intCast(pn), 2, payload, keys);
                defer testing.allocator.free(pkt);
                try testing.expectEqual(pkt.len, try c.send(pkt));
                c.pn_handshake_tx += 1;
            },
            .Application => {
                c.mu.lockUncancelable(io);
                defer c.mu.unlock(io);
                c.sendControlFrames(payload);
            },
        }
        const deadline = nowMs() + wait_ms;
        while (nowMs() < deadline) {
            try self.pollServer();
            const seen = switch (space) {
                .Initial => &s.pn_initial,
                .Handshake => &s.pn_handshake,
                .Application => &s.pn_app,
            };
            if (seen.have_any and seen.max >= pn) return;
        }
        return error.PacketNotProcessed;
    }
};

/// Keep PTO and loss timers out of a test on a slow host.
fn quietTimers(conn: *api.Connection) void {
    conn.rec.rtt.smoothed_rtt_ns = 600 * std.time.ns_per_s;
    conn.rec.rtt.latest_rtt_ns = 600 * std.time.ns_per_s;
    conn.rec.refreshAtomicMirrors();
    conn.markPtoDirty();
}

fn nextPn(conn: *api.Connection, space: Space) u64 {
    return switch (space) {
        .Initial => conn.pn_initial_tx,
        .Handshake => conn.pn_handshake_tx,
        .Application => conn.pn_app_tx,
    };
}

test "an Initial packet with a bad ACK is dropped and the handshake still completes" {
    try skipUnsupported();
    for (std.enums.values(BadAck)) |bad| {
        errdefer std.debug.print("bad ACK: {s}\n", .{@tagName(bad)});
        var pair: Pair = .{};
        try pair.start();
        defer pair.stop();
        const s = try pair.serverFlightSent();
        s.pto_initial_count = 2;
        const next = nextPn(s, .Initial);
        const before = State.of(s, .Initial);
        const last_eliciting = s.last_ack_eliciting_rx_initial_ns;
        const received = s.pn_initial;

        // PING frames around the ACK show whether the rest is processed.
        var buf: [64]u8 = undefined;
        buf[0] = 0x01;
        const ack = try bad.write(next, buf[1..]);
        buf[1 + ack.len] = 0x01;
        try pair.deliver(s, .Initial, buf[0 .. ack.len + 2]);
        try testing.expectEqual(received, s.pn_initial);

        try testing.expectEqual(before, State.of(s, .Initial));
        try testing.expectEqual(last_eliciting, s.last_ack_eliciting_rx_initial_ns);
        try testing.expectEqual(next, nextPn(s, .Initial));
        try testing.expect(!s.closed);

        _ = try pair.finishHandshake();
        try testing.expect(!s.closed);
        try testing.expect(!pair.conn.closed);
    }
}

test "a Handshake packet with a bad ACK closes the connection" {
    try skipUnsupported();
    for (std.enums.values(BadAck)) |bad| {
        errdefer std.debug.print("bad ACK: {s}\n", .{@tagName(bad)});
        var pair: Pair = .{};
        try pair.start();
        defer pair.stop();
        const s = try pair.serverFlightSent();
        s.pto_handshake_count = 2;
        const next = nextPn(s, .Handshake);
        const before = State.of(s, .Handshake);
        const tx_keys = s.hs_tx_keys orelse return error.MissingHandshakeKeys;

        startCapture(&pair);
        var buf: [64]u8 = undefined;
        try pair.deliver(s, .Handshake, try bad.write(next, &buf));

        try testing.expectEqual(before, State.of(s, .Handshake));
        try testing.expect(s.closed);
        try testing.expectEqual(@as(?anyerror, bad.reason()), s.last_handshake_error);

        // The only packet sent is the CONNECTION_CLOSE with the code.
        var close_buf: [32]u8 = undefined;
        var w: std.Io.Writer = .fixed(&close_buf);
        _ = try (frame.Frame{ .connection_close = .{ .error_code = bad.closeCode() } }).write(&w);
        const expected = try packet.encodeHandshakeProtected(testing.allocator, s.version, s.peer_initial_scid.bytes[0..s.peer_initial_scid.len], s.our_scid.bytes[0..s.our_scid.len], @intCast(next), 2, close_buf[0..w.end], tx_keys);
        defer testing.allocator.free(expected);
        try testing.expectEqual(@as(usize, 1), pair.server.captureLen());
        const sent = pair.server.capturePop().?;
        defer testing.allocator.free(sent.bytes);
        try testing.expectEqualSlices(u8, expected, sent.bytes);
    }
}

fn startCapture(pair: *Pair) void {
    pair.server.test_capture_enabled = true;
    pair.server.captureClear();
}

/// Leave `s` with unacknowledged STREAM data and a key update that waits for
/// an acknowledgement of the new keys.
fn startUpdateWithStreamData(s: *api.Connection) !void {
    quietTimers(s);
    s.pto_app_count = 2;
    {
        s.mu.lockUncancelable(io);
        defer s.mu.unlock(io);
        // The next ack-eliciting packet reaches any packet threshold.
        s.tx_sent_packets_since_key = 1 << 20;
        s.sendControlFrames(&.{ 0x01, 0x00, 0x00, 0x00 });
    }
    try testing.expect(s.tx_update_in_progress);
    const sid = try s.openStream(true);
    for (0..5) |_| try testing.expectEqual(@as(usize, 4), try s.writeStream(sid, "DATA", false));
    try testing.expectEqual(@as(usize, 5), s.app_stream_retx.count());
}

test "a 1-RTT packet with a bad ACK closes the connection" {
    try skipUnsupported();
    for (std.enums.values(BadAck)) |bad| {
        errdefer std.debug.print("bad ACK: {s}\n", .{@tagName(bad)});
        var pair: Pair = .{};
        try pair.start();
        defer pair.stop();
        const s = try pair.finishHandshake();
        try pair.drainServer();
        try startUpdateWithStreamData(s);
        const next = nextPn(s, .Application);
        const before = State.of(s, .Application);

        startCapture(&pair);
        var buf: [64]u8 = undefined;
        try pair.deliver(s, .Application, try bad.write(next, &buf));

        try testing.expectEqual(before, State.of(s, .Application));
        try testing.expect(s.closed);

        // The only packet sent is the CONNECTION_CLOSE with the code.
        try testing.expectEqual(next + 1, nextPn(s, .Application));
        try testing.expectEqual(@as(usize, 1), pair.server.captureLen());
        const sent = pair.server.capturePop().?;
        defer testing.allocator.free(sent.bytes);
        const decoded = try packet.decodeShortProtected(testing.allocator, sent.bytes, s.shortHeaderDcid().len, s.app_tx_keys.?, next - 1);
        defer testing.allocator.free(decoded.payload);
        const close = try frame.decodeOne(decoded.payload);
        try testing.expectEqual(bad.closeCode(), close.f.connection_close.error_code);
    }
}

test "an ACK of the newest sent packet is accepted in every space" {
    try skipUnsupported();
    var buf: [64]u8 = undefined;
    inline for (.{ Space.Initial, Space.Handshake, Space.Application }) |space| {
        errdefer std.debug.print("space: {s}\n", .{@tagName(space)});
        var pair: Pair = .{};
        try pair.start();
        defer pair.stop();
        const s = if (space == .Application) try pair.finishHandshake() else try pair.serverFlightSent();
        if (space == .Application) {
            try pair.drainServer();
            try startUpdateWithStreamData(s);
        }
        const newest = nextPn(s, space) - 1;

        // Down to packet number zero, the largest valid first range.
        try pair.deliver(s, space, try writeAck(&buf, .{ .largest = newest, .ack_delay = 0, .first_range = newest }));

        try testing.expect(!s.closed);
        try testing.expectEqual(@as(?u64, newest), s.rec.spaces[@intFromEnum(space)].largest_acked);
        if (space == .Application) {
            try testing.expectEqual(newest, s.largest_acked);
            try testing.expect(!s.tx_update_in_progress);
            try testing.expectEqual(@as(usize, 0), s.app_stream_retx.count());
        }
    }
}
