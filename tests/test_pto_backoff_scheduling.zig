// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 CodePros
const std = @import("std");
const builtin = @import("builtin");
const api = @import("quic_api");
const conn_mod = @import("quic_conn");
const recovery = @import("quic_recovery");
const packet = @import("quic_packet");
const frame = @import("quic_frame");
const Space = recovery.PacketNumberSpace;

fn nowMs() !i64 {
    var ts: std.os.linux.timespec = undefined;
    if (std.os.linux.clock_gettime(.REALTIME, &ts) != 0) return error.ClockUnavailable;
    return @as(i64, ts.sec) * 1000 + @divTrunc(@as(i64, ts.nsec), std.time.ns_per_ms);
}

fn arm(comptime space: Space, conn: *conn_mod.Connection, ep: *api.QuicEndpoint) void {
    switch (space) {
        .Initial => conn.computeAndMaybeArmPtoInitial(ep),
        .Handshake => conn.computeAndMaybeArmPtoHandshake(ep),
        .Application => conn.computeAndMaybeArmPto(ep),
    }
}

fn timerId(comptime space: Space, conn: *conn_mod.Connection) u64 {
    return switch (space) {
        .Initial => conn.pto_initial_id,
        .Handshake => conn.pto_handshake_id,
        .Application => conn.pto_app_id,
    };
}

fn expire(comptime space: Space, conn: *conn_mod.Connection) void {
    // These are the production expiry hooks. The standalone connection has
    // no traffic keys, so this changes recovery state without sending packets.
    switch (space) {
        .Initial => conn.setPtoExpiredInitial(),
        .Handshake => conn.setPtoExpiredHandshake(),
        .Application => conn.setPtoExpiredApp(),
    }
}

fn expectScheduledDelay(comptime space: Space, conn: *conn_mod.Connection, ep: *api.QuicEndpoint, expected_ms: u32) !void {
    const before = try nowMs();
    // Recovery counts from the most recent send. Place the
    // synthetic send on the clock boundary used by the endpoint timer.
    conn.rec.spaces[@intFromEnum(space)].last_ack_eliciting_sent_ns =
        @as(u64, @intCast(before)) * std.time.ns_per_ms;
    arm(space, conn, ep);
    const after = try nowMs();
    const id = timerId(space, conn);
    try std.testing.expect(id != 0);
    defer _ = ep.cancelTimer(id);
    for (ep.timers.items) |timer| {
        if (timer.id != id) continue;
        try std.testing.expect(timer.conn == conn);
        const valid = timer.deadline_ms >= before + expected_ms and timer.deadline_ms <= after + expected_ms;
        if (!valid) std.debug.print("PTO timer deadline regression: space={s} expected_ms={d} observed_ms={d}\n", .{
            @tagName(space), expected_ms, timer.deadline_ms - before,
        });
        try std.testing.expect(valid);
        // Calling the arming path again must preserve the existing timer.
        const timer_count = ep.timers.items.len;
        arm(space, conn, ep);
        try std.testing.expectEqual(id, timerId(space, conn));
        try std.testing.expectEqual(timer_count, ep.timers.items.len);
        return;
    }
    return error.MissingPtoTimer;
}

fn backoffCase(comptime space: Space) !void {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    var allocator = std.testing.allocator;
    const config = api.QuicConfig{ .alpn = &.{"h3"} };
    var ep = try api.QuicEndpoint.init(allocator, "127.0.0.1:0", &config);
    defer ep.deinit();
    var conn: conn_mod.Connection = undefined;
    conn.init(&allocator, .Client, -1, conn_mod.SockAddr.ipv4(127, 0, 0, 1, 4433));
    defer conn.deinit();
    conn.rec.rtt = .{ .smoothed_rtt_ns = 300 * std.time.ns_per_ms, .rttvar_ns = 0 };
    conn.rec.timer_granularity_ns = std.time.ns_per_ms;
    try conn.rec.onPacketSent(space, 0, 1200, true, 0);
    // Assert actual Endpoint deadlines, without sleeping or substituting a
    // scheduler. RFC 9002 section 6.2.1 requires consecutive PTOs to back off.
    for ([_]u32{ 301, 602, 1204 }, 0..) |delay, count| {
        try std.testing.expectEqual(@as(u32, @intCast(count)), conn.rec.pto_count);
        try expectScheduledDelay(space, &conn, &ep, delay);
        expire(space, &conn);
    }
}

test "Initial PTO preserves recovery backoff in the actual Endpoint timer" {
    try backoffCase(.Initial);
}

test "Handshake PTO preserves recovery backoff in the actual Endpoint timer" {
    try backoffCase(.Handshake);
}

test "Application PTO preserves recovery backoff in the actual Endpoint timer" {
    try backoffCase(.Application);
}

test "PTO timers round up fractional milliseconds and saturate the scheduler bound" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    inline for (.{ Space.Initial, Space.Handshake, Space.Application }) |space| {
        var allocator = std.testing.allocator;
        const config = api.QuicConfig{ .alpn = &.{"h3"} };
        var ep = try api.QuicEndpoint.init(allocator, "127.0.0.1:0", &config);
        defer ep.deinit();
        var conn: conn_mod.Connection = undefined;
        conn.init(&allocator, .Client, -1, conn_mod.SockAddr.ipv4(127, 0, 0, 1, 4433));
        defer conn.deinit();
        try conn.rec.onPacketSent(space, 0, 1200, true, 0);
        conn.rec.rtt = .{ .smoothed_rtt_ns = 2 * std.time.ns_per_ms + 1, .rttvar_ns = 0 };
        conn.rec.timer_granularity_ns = 0;
        try expectScheduledDelay(space, &conn, &ep, 3);
        expire(space, &conn);
        conn.rec.pto_count = 63;
        try expectScheduledDelay(space, &conn, &ep, std.math.maxInt(u32));
    }
}

test "PTO timers remain idle without outstanding ack-eliciting packets" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    var allocator = std.testing.allocator;
    const config = api.QuicConfig{ .alpn = &.{"h3"} };
    var ep = try api.QuicEndpoint.init(allocator, "127.0.0.1:0", &config);
    defer ep.deinit();
    var conn: conn_mod.Connection = undefined;
    conn.init(&allocator, .Client, -1, conn_mod.SockAddr.ipv4(127, 0, 0, 1, 4433));
    defer conn.deinit();
    inline for (.{ Space.Initial, Space.Handshake, Space.Application }) |space| {
        try conn.rec.onPacketSent(space, 0, 64, false, 0);
        arm(space, &conn, &ep);
        try std.testing.expectEqual(@as(u64, 0), timerId(space, &conn));
    }
    try std.testing.expectEqual(@as(usize, 0), ep.timers.items.len);
}

test "ACK-established loss deadline schedules an endpoint alarm before the later PTO" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    const config = api.QuicConfig{ .alpn = &.{"h3"} };
    var ep = try api.QuicEndpoint.init(std.testing.allocator, "127.0.0.1:0", &config);
    defer ep.deinit();
    const conn = try ep.connectClient("127.0.0.1:4433");

    const now_ns: u64 = @as(u64, @intCast(try nowMs())) * std.time.ns_per_ms;
    conn.rec.rtt = .{
        .have_sample = true,
        .smoothed_rtt_ns = 100 * std.time.ns_per_ms,
        .latest_rtt_ns = 100 * std.time.ns_per_ms,
        .rttvar_ns = 25 * std.time.ns_per_ms,
    };
    // Packet 1 establishes delivery evidence for packet 0, but packet 0 is
    // younger than the time threshold and below the three-packet threshold.
    try conn.rec.onPacketSent(.Application, 0, 1200, true, now_ns - 50 * std.time.ns_per_ms);
    try conn.rec.onPacketSent(.Application, 1, 1200, true, now_ns - 40 * std.time.ns_per_ms);
    const ack = conn.rec.onAckReceived(.Application, &.{1}, 0, now_ns);
    try std.testing.expectEqual(@as(usize, 1200), ack.bytes_acked);
    try std.testing.expectEqual(@as(usize, 0), ack.bytes_lost);
    const loss_ns = conn.rec.spaces[@intFromEnum(Space.Application)].loss_time_ns orelse return error.MissingLossDeadline;
    const pto_ns = conn.rec.computeSpacePtoTimeNs(.Application, now_ns).?;
    try std.testing.expect(loss_ns > now_ns and loss_ns < pto_ns);

    // Run the real endpoint dirty-connection path. No further ACK is supplied;
    // recovery must arrange to process the earlier loss deadline on its own.
    conn.markPtoDirty();
    _ = try ep.pollWithStats(0);
    var earliest_ms: ?i64 = null;
    for (ep.timers.items) |timer| {
        if (timer.conn != conn) continue;
        if (earliest_ms == null or timer.deadline_ms < earliest_ms.?) earliest_ms = timer.deadline_ms;
    }
    const loss_ms: i64 = @intCast((loss_ns + std.time.ns_per_ms - 1) / std.time.ns_per_ms);
    if (earliest_ms == null or earliest_ms.? > loss_ms + 1) {
        std.debug.print("Loss alarm missing: loss_in_ms={d}, first_alarm_in_ms={d}, PTO_in_ms={d}\n", .{
            loss_ms - @as(i64, @intCast(now_ns / std.time.ns_per_ms)),
            if (earliest_ms) |value| value - @as(i64, @intCast(now_ns / std.time.ns_per_ms)) else -1,
            (pto_ns - now_ns) / std.time.ns_per_ms,
        });
        return error.LossDeadlineNotScheduled;
    }
}

fn seedLossDeadline(conn: *conn_mod.Connection, comptime space: Space, ack_time_ns: u64) !u64 {
    conn.rec.rtt = .{
        .have_sample = true,
        .smoothed_rtt_ns = 100 * std.time.ns_per_ms,
        .latest_rtt_ns = 100 * std.time.ns_per_ms,
        .rttvar_ns = 25 * std.time.ns_per_ms,
    };
    try conn.rec.onPacketSent(space, 0, 1200, true, ack_time_ns - 50 * std.time.ns_per_ms);
    try conn.rec.onPacketSent(space, 1, 1200, true, ack_time_ns - 40 * std.time.ns_per_ms);
    const result = conn.rec.onAckReceived(space, &.{1}, 0, ack_time_ns);
    try std.testing.expectEqual(@as(usize, 1200), result.bytes_acked);
    try std.testing.expectEqual(@as(usize, 0), result.bytes_lost);
    conn.markPtoDirty();
    return conn.rec.spaces[@intFromEnum(space)].loss_time_ns orelse error.MissingLossDeadline;
}

test "loss alarm replaces an existing PTO and repeated dirty polls retain one alarm" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    const config = api.QuicConfig{ .alpn = &.{"h3"} };
    var ep = try api.QuicEndpoint.init(std.testing.allocator, "127.0.0.1:0", &config);
    defer ep.deinit();
    const conn = try ep.connectClient("127.0.0.1:4433");
    const now_ns: u64 = @as(u64, @intCast(try nowMs())) * std.time.ns_per_ms;
    const deadline = try seedLossDeadline(conn, .Application, now_ns);
    conn.rec.pto_count = 3;
    conn.pto_app_count = 3;
    conn.computeAndMaybeArmPto(&ep);
    const old_pto = conn.pto_app_id;
    try std.testing.expect(old_pto != 0);
    _ = try ep.pollWithStats(0);
    try std.testing.expect(!conn.pto_app_active);
    try std.testing.expectEqual(@as(u64, 0), conn.pto_app_id);
    try std.testing.expectEqual(@as(u32, 3), conn.rec.pto_count);
    try std.testing.expectEqual(@as(?u64, deadline), conn.loss_timer_deadline_ns);
    const alarm = conn.loss_timer_id;
    try std.testing.expect(alarm != 0 and alarm != old_pto);
    try std.testing.expectEqual(@as(usize, 1), ep.timers.items.len);
    conn.markPtoDirty();
    _ = try ep.pollWithStats(0);
    try std.testing.expectEqual(alarm, conn.loss_timer_id);
    try std.testing.expectEqual(@as(usize, 1), ep.timers.items.len);
}

test "endpoint loss alarm processes an overdue loss without PTO backoff or another ACK" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    const config = api.QuicConfig{ .alpn = &.{"h3"} };
    var ep = try api.QuicEndpoint.init(std.testing.allocator, "127.0.0.1:0", &config);
    defer ep.deinit();
    const conn = try ep.connectClient("127.0.0.1:4433");
    const now_ns: u64 = @as(u64, @intCast(try nowMs())) * std.time.ns_per_ms;
    const deadline = try seedLossDeadline(conn, .Application, now_ns - 100 * std.time.ns_per_ms);
    try std.testing.expect(deadline < now_ns);
    conn.rec.pto_count = 4;
    conn.pto_app_count = 4;
    const generation = conn.tx_credit_generation.load(.acquire);
    _ = try ep.pollWithStats(0);
    try std.testing.expect(conn.loss_timer_id != 0);
    ep.forceExpireAllTimers();
    try std.testing.expectEqual(@as(usize, 0), conn.rec.getBytesInFlight());
    try std.testing.expectEqual(@as(usize, 0), conn.rec.bytesInFlightSnapshot());
    try std.testing.expectEqual(@as(u32, 4), conn.rec.pto_count);
    try std.testing.expectEqual(@as(u32, 4), conn.pto_app_count);
    try std.testing.expectEqual(generation + 1, conn.tx_credit_generation.load(.acquire));
    _ = try ep.pollWithStats(0);
    try std.testing.expectEqual(@as(usize, 0), ep.timers.items.len);
}

test "early loss alarm callback rearms its deadline without declaring loss or backing off" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    const config = api.QuicConfig{ .alpn = &.{"h3"} };
    var ep = try api.QuicEndpoint.init(std.testing.allocator, "127.0.0.1:0", &config);
    defer ep.deinit();
    const conn = try ep.connectClient("127.0.0.1:4433");
    const now_ns: u64 = @as(u64, @intCast(try nowMs())) * std.time.ns_per_ms;
    const deadline = try seedLossDeadline(conn, .Application, now_ns);
    conn.rec.pto_count = 2;
    _ = try ep.pollWithStats(0);
    const first_id = conn.loss_timer_id;
    // Drive the production handler at an explicit early instant; avoid a
    // scheduler/sleep race while checking the loss threshold itself.
    _ = ep.cancelTimer(first_id);
    conn.onLossTimerExpired(deadline - 1);
    try std.testing.expectEqual(@as(usize, 1200), conn.rec.getBytesInFlight());
    try std.testing.expectEqual(@as(u32, 2), conn.rec.pto_count);
    _ = try ep.pollWithStats(0);
    try std.testing.expect(conn.loss_timer_id != 0 and conn.loss_timer_id != first_id);
    try std.testing.expectEqual(@as(?u64, deadline), conn.loss_timer_deadline_ns);
}

test "ACK completion and handshake key discard cancel obsolete loss alarms" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    inline for (.{ Space.Initial, Space.Handshake, Space.Application }) |space| {
        const config = api.QuicConfig{ .alpn = &.{"h3"} };
        var ep = try api.QuicEndpoint.init(std.testing.allocator, "127.0.0.1:0", &config);
        defer ep.deinit();
        const conn = try ep.connectClient("127.0.0.1:4433");
        const now_ns: u64 = @as(u64, @intCast(try nowMs())) * std.time.ns_per_ms;
        _ = try seedLossDeadline(conn, space, now_ns);
        _ = try ep.pollWithStats(0);
        try std.testing.expect(conn.loss_timer_id != 0);
        if (space == .Application) {
            conn.pn_app_tx = 2; // seedLossDeadline recorded packets 0 and 1
            try conn.onAckReceivedSpace(space, 0, 0, &.{}, null);
        } else {
            conn.discardSpaceRecovery(space);
        }
        _ = try ep.pollWithStats(0);
        try std.testing.expectEqual(@as(u64, 0), conn.loss_timer_id);
        try std.testing.expectEqual(@as(?u64, null), conn.loss_timer_deadline_ns);
        try std.testing.expectEqual(@as(usize, 0), ep.timers.items.len);
    }
}

test "loss expiry resends compacted STREAM payload and preserves later in-flight data" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    const config = api.QuicConfig{ .alpn = &.{"h3"}, .enable_pacing = false };
    var ep = try api.QuicEndpoint.init(allocator, "127.0.0.1:0", &config);
    defer ep.deinit();
    ep.test_capture_enabled = true;
    const conn = try ep.connectClient("127.0.0.1:4433");
    conn.app_tx_keys = .{ .key = .{0} ** 16, .iv = .{0} ** 12, .hp = .{0} ** 16 };
    conn.peer_finished_verified = true;
    conn.address_validated = true;
    try std.testing.expectEqual(@as(usize, 4), try conn.writeStream(0, "AAAA", false));
    try std.testing.expectEqual(@as(usize, 4), try conn.writeStream(0, "BBBB", false));
    try std.testing.expectEqual(@as(usize, 4), try conn.writeStream(0, "CCCC", true));
    const now_ns: u64 = @as(u64, @intCast(try nowMs())) * std.time.ns_per_ms;
    conn.rec.rtt = .{
        .have_sample = true,
        .smoothed_rtt_ns = std.time.ns_per_s,
        .latest_rtt_ns = std.time.ns_per_s,
        .rttvar_ns = 250 * std.time.ns_per_ms,
    };
    for (conn.rec.spaces[@intFromEnum(Space.Application)].sent.items) |*sent| {
        sent.time_ns = if (sent.pn == 0) now_ns - 500 * std.time.ns_per_ms else now_ns;
    }
    try conn.onAckReceivedSpace(.Application, 2, 0, &.{}, null);
    try std.testing.expectEqual(@as(u64, 3), conn.pn_app_tx);
    try std.testing.expectEqual(@as(usize, 2), conn.app_stream_retx.count());
    ep.captureClear();
    const deadline = conn.rec.spaces[@intFromEnum(Space.Application)].loss_time_ns.?;
    conn.onLossTimerExpired(deadline);
    try std.testing.expectEqual(@as(u64, 4), conn.pn_app_tx);
    try std.testing.expect(!conn.app_stream_retx.contains(0));
    try std.testing.expect(conn.app_stream_retx.contains(1));
    try std.testing.expect(conn.app_stream_retx.contains(3));
    try std.testing.expectEqual(recovery.Recovery.PacketDeliveryState.in_flight, conn.rec.getPacketDeliveryState(.Application, 1));
    try std.testing.expectEqual(@as(u32, 0), conn.rec.pto_count);
    try std.testing.expectEqual(@as(usize, 1), ep.captureLen());
    const captured = ep.capturePop().?;
    defer allocator.free(captured.bytes);
    const decoded = try packet.decodeShortProtected(allocator, captured.bytes, conn.shortHeaderDcid().len, conn.app_tx_keys.?, 2);
    defer allocator.free(decoded.payload);
    try std.testing.expectEqual(@as(u64, 3), decoded.packet_number);
    const payload = try frame.decodeOne(decoded.payload);
    switch (payload.f) {
        .stream => |stream| {
            try std.testing.expectEqual(@as(u64, 0), stream.stream_id);
            try std.testing.expectEqual(@as(u64, 0), stream.offset);
            try std.testing.expect(!stream.fin);
            try std.testing.expectEqualStrings("AAAA", stream.data);
        },
        else => return error.MissingRetransmittedStream,
    }
}

test "a stale loss callback and a retired PTO cannot advance recovery" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    const config = api.QuicConfig{ .alpn = &.{"h3"} };
    var ep = try api.QuicEndpoint.init(std.testing.allocator, "127.0.0.1:0", &config);
    defer ep.deinit();
    const conn = try ep.connectClient("127.0.0.1:4433");
    const now_ns: u64 = @as(u64, @intCast(try nowMs())) * std.time.ns_per_ms;
    _ = try seedLossDeadline(conn, .Application, now_ns - 100 * std.time.ns_per_ms);
    // Simulate timers already detached from the heap at cancellation.
    _ = try ep.scheduleConnPto(conn, .LossTime, 1);
    _ = try ep.scheduleConnPto(conn, .PtoApp, 1);
    ep.forceExpireAllTimers();
    try std.testing.expectEqual(@as(usize, 1200), conn.rec.getBytesInFlight());
    try std.testing.expectEqual(@as(u32, 0), conn.rec.pto_count);
    try std.testing.expectEqual(@as(u32, 0), conn.pto_app_count);
}

test "a busy receive worker defers loss recovery without losing the alarm" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    const config = api.QuicConfig{ .alpn = &.{"h3"} };
    var ep = try api.QuicEndpoint.init(std.testing.allocator, "127.0.0.1:0", &config);
    defer ep.deinit();
    const conn = try ep.connectClient("127.0.0.1:4433");
    const now_ns: u64 = @as(u64, @intCast(try nowMs())) * std.time.ns_per_ms;
    const deadline = try seedLossDeadline(conn, .Application, now_ns - 100 * std.time.ns_per_ms);
    _ = try ep.pollWithStats(0);
    const alarm = conn.loss_timer_id;
    try std.testing.expect(alarm != 0);
    {
        const io = std.Io.Threaded.global_single_threaded.io();
        conn.endpoint_rx_serial_mu.lockUncancelable(io);
        defer conn.endpoint_rx_serial_mu.unlock(io);
        ep.forceExpireAllTimers();
    }
    try std.testing.expectEqual(@as(usize, 1200), conn.rec.getBytesInFlight());
    _ = try ep.pollWithStats(0);
    try std.testing.expect(conn.loss_timer_id != 0 and conn.loss_timer_id != alarm);
    try std.testing.expectEqual(@as(?u64, deadline), conn.loss_timer_deadline_ns);
    ep.forceExpireAllTimers();
    try std.testing.expectEqual(@as(usize, 0), conn.rec.getBytesInFlight());
    try std.testing.expectEqual(@as(u32, 0), conn.rec.pto_count);
}

test "loss expiry resends only expired control frames and preserves later in-flight data" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    const config = api.QuicConfig{ .alpn = &.{"h3"}, .enable_pacing = false };
    var ep = try api.QuicEndpoint.init(allocator, "127.0.0.1:0", &config);
    defer ep.deinit();
    ep.test_capture_enabled = true;
    const conn = try ep.connectClient("127.0.0.1:4433");
    conn.app_tx_keys = .{ .key = .{0} ** 16, .iv = .{0} ** 12, .hp = .{0} ** 16 };
    conn.peer_finished_verified = true;
    conn.address_validated = true;
    var buf: [32]u8 = undefined;
    for ([_]frame.Frame{
        .{ .max_data = .{ .max = conn.local_max_data } },
        .{ .max_streams_bidi = .{ .max = conn.local_max_streams_bidi } },
        .{ .max_streams_uni = .{ .max = conn.local_max_streams_uni } },
    }) |item| {
        var writer: std.Io.Writer = .fixed(&buf);
        _ = try item.write(&writer);
        conn.sendControlFrames(buf[0..writer.end]);
    }
    const now_ns: u64 = @as(u64, @intCast(try nowMs())) * std.time.ns_per_ms;
    conn.rec.rtt = .{
        .have_sample = true,
        .smoothed_rtt_ns = std.time.ns_per_s,
        .latest_rtt_ns = std.time.ns_per_s,
        .rttvar_ns = 250 * std.time.ns_per_ms,
    };
    for (conn.rec.spaces[@intFromEnum(Space.Application)].sent.items) |*sent| {
        sent.time_ns = if (sent.pn == 0) now_ns - 500 * std.time.ns_per_ms else now_ns;
    }
    try conn.onAckReceivedSpace(.Application, 2, 0, &.{}, null);
    try std.testing.expectEqual(@as(u64, 3), conn.pn_app_tx);
    try std.testing.expectEqual(@as(usize, 2), conn.ctrl_retx.count());
    ep.captureClear();
    const deadline = conn.rec.spaces[@intFromEnum(Space.Application)].loss_time_ns.?;
    conn.onLossTimerExpired(deadline);
    try std.testing.expectEqual(@as(u64, 4), conn.pn_app_tx);
    try std.testing.expect(!conn.ctrl_retx.contains(0));
    try std.testing.expect(conn.ctrl_retx.contains(1));
    try std.testing.expect(conn.ctrl_retx.contains(3));
    try std.testing.expectEqual(recovery.Recovery.PacketDeliveryState.in_flight, conn.rec.getPacketDeliveryState(.Application, 1));
    try std.testing.expectEqual(@as(u32, 0), conn.rec.pto_count);
    try std.testing.expectEqual(@as(usize, 1), ep.captureLen());
    try std.testing.expect(conn.ctrl_retx.get(3).?.max_data);
    try std.testing.expect(!conn.ctrl_retx.get(3).?.max_streams_bidi);
}

/// A client connection with an ack-eliciting packet in flight in each of the
/// Initial and Handshake spaces, and no timer.
fn seedHandshakeFlights(ep: *api.QuicEndpoint) !*conn_mod.Connection {
    const conn = try ep.connectClient("127.0.0.1:4433");
    conn.address_validated = true;
    conn.hs_tx_keys = .{ .key = @splat(1), .iv = @splat(2), .hp = @splat(3) };
    const now_ns: u64 = @as(u64, @intCast(try nowMs())) * std.time.ns_per_ms;
    for ([_]Space{ .Initial, .Handshake }) |space| try conn.rec.onPacketSent(space, 0, 1200, true, now_ns);
    conn.markPtoDirty();
    return conn;
}

test "handshake timers wait for the mutex of the receive path" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    const io = std.Io.Threaded.global_single_threaded.io();
    const config = api.QuicConfig{ .alpn = &.{"h3"} };
    var ep = try api.QuicEndpoint.init(std.testing.allocator, "127.0.0.1:0", &config);
    defer ep.deinit();
    const conn = try seedHandshakeFlights(&ep);
    {
        conn.endpoint_rx_serial_mu.lockUncancelable(io);
        defer conn.endpoint_rx_serial_mu.unlock(io);
        for (0..2) |_| {
            _ = try ep.pollWithStats(0);
            try std.testing.expect(!conn.pto_initial_active and !conn.pto_handshake_active);
            try std.testing.expectEqual(@as(usize, 0), ep.timers.items.len);
            try std.testing.expect(conn.pto_dirty.load(.acquire));
        }
    }
    _ = try ep.pollWithStats(0);
    try std.testing.expect(conn.pto_initial_active and conn.pto_handshake_active);
    try std.testing.expectEqual(@as(usize, 2), ep.timers.items.len);
    try std.testing.expect(!conn.pto_dirty.load(.acquire));
}

test "a handshake timer that expires while the receive path is busy is armed again" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    const io = std.Io.Threaded.global_single_threaded.io();
    const config = api.QuicConfig{ .alpn = &.{"h3"} };
    var ep = try api.QuicEndpoint.init(std.testing.allocator, "127.0.0.1:0", &config);
    defer ep.deinit();
    const conn = try seedHandshakeFlights(&ep);
    _ = try ep.pollWithStats(0);
    const before = [_]u64{ conn.pto_initial_id, conn.pto_handshake_id };
    try std.testing.expect(before[0] != 0 and before[1] != 0);
    {
        conn.endpoint_rx_serial_mu.lockUncancelable(io);
        defer conn.endpoint_rx_serial_mu.unlock(io);
        ep.forceExpireAllTimers();
        // These fields belong to whoever holds the mutex.
        try std.testing.expect(conn.pto_initial_active and conn.pto_handshake_active);
        try std.testing.expectEqual(before, [_]u64{ conn.pto_initial_id, conn.pto_handshake_id });
    }
    try std.testing.expectEqual(@as(u32, 0), conn.rec.pto_count);
    _ = try ep.pollWithStats(0);
    try std.testing.expect(conn.pto_initial_active and conn.pto_handshake_active);
    try std.testing.expect(conn.pto_initial_id != before[0] and conn.pto_handshake_id != before[1]);
    try std.testing.expectEqual(@as(usize, 2), ep.timers.items.len);
}

test "after the handshake the timers do not wait for the receive path" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    const io = std.Io.Threaded.global_single_threaded.io();
    const config = api.QuicConfig{ .alpn = &.{"h3"} };
    var ep = try api.QuicEndpoint.init(std.testing.allocator, "127.0.0.1:0", &config);
    defer ep.deinit();
    const conn = try seedHandshakeFlights(&ep);
    conn.initial_keys_dropped = true;
    conn.discardSpaceRecovery(.Initial);
    conn.hs_tx_keys = null;
    conn.discardSpaceRecovery(.Handshake);
    const now_ns: u64 = @as(u64, @intCast(try nowMs())) * std.time.ns_per_ms;
    try conn.rec.onPacketSent(.Application, 0, 1200, true, now_ns);
    conn.markPtoDirty();

    conn.endpoint_rx_serial_mu.lockUncancelable(io);
    defer conn.endpoint_rx_serial_mu.unlock(io);
    _ = try ep.pollWithStats(0);
    try std.testing.expect(conn.pto_app_active);
    try std.testing.expectEqual(@as(usize, 1), ep.timers.items.len);
    try std.testing.expect(!conn.pto_dirty.load(.acquire));
}

test "a poll does not sleep while a connection waits for its timers" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    const io = std.Io.Threaded.global_single_threaded.io();
    const config = api.QuicConfig{ .alpn = &.{"h3"} };
    var ep = try api.QuicEndpoint.init(std.testing.allocator, "127.0.0.1:0", &config);
    defer ep.deinit();
    const conn = try seedHandshakeFlights(&ep);
    {
        // As an application thread that sends the first packet.
        conn.endpoint_rx_serial_mu.lockUncancelable(io);
        defer conn.endpoint_rx_serial_mu.unlock(io);
        _ = try ep.pollWithStats(0);
        // Not a busy loop either while the mutex is held.
        ShortWait.install(&ep);
        _ = try ep.pollWithStats(60_000);
        try std.testing.expect(ShortWait.last_ms > 0 and ShortWait.last_ms <= 10);
    }
    _ = try ep.pollWithStats(60_000);
    try std.testing.expect(ShortWait.last_ms > 0 and ShortWait.last_ms <= 10);
    try std.testing.expect(conn.pto_initial_active and conn.pto_handshake_active);
}

/// Records how long a poll wants to wait, and does not wait.
const ShortWait = struct {
    var last_ms: i32 = 0;

    fn install(ep: *api.QuicEndpoint) void {
        // A sweep that is due soon would shorten the wait as well.
        ep.sweep_needed.store(false, .release);
        ep.last_sweep_ns.store(std.math.maxInt(i64), .release);
        ep.transport.pollFn = poll;
    }

    fn poll(_: *anyopaque, timeout_ms: i32) anyerror!void {
        last_ms = timeout_ms;
    }
};
