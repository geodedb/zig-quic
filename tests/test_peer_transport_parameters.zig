// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 CodePros
//
//! The peer's transport parameters decide what we may send (RFC 9000 §7.4,
//! §18.2; RFC 9221 §3). Both endpoints of this library advertise the same
//! limit for every stream type, so the tests encode unequal limits, apply
//! them to a connection that finished a real handshake over loopback UDP, and
//! make the other endpoint enforce the same limits: one byte too many closes
//! the connection with FLOW_CONTROL_ERROR.

const std = @import("std");
const testing = std.testing;
const support = @import("peer_auth_support.zig");
const frame = @import("quic_frame");
const packet = @import("quic_packet");
const tp = @import("quic_transport_params");
const test_certs = @import("test_certs");

const Connection = support.api.Connection;
const Pair = support.Pair;
const nowMs = support.nowMs;
const skipUnsupported = support.skipUnsupported;

const bidi_local: u64 = 64 * 1024;
const bidi_remote: u64 = 16 * 1024;
const uni: u64 = 4 * 1024;
const unequal = tp.TransportParams{
    .initial_max_data = 1 << 20,
    .initial_max_stream_data_bidi_local = bidi_local,
    .initial_max_stream_data_bidi_remote = bidi_remote,
    .initial_max_stream_data_uni = uni,
    .initial_max_streams_bidi = 10,
    .initial_max_streams_uni = 10,
};

fn newPair(client_datagram: bool, server_datagram: bool) Pair {
    return .{
        .server_cfg = .{
            .alpn = &support.alpn,
            .inline_server_cert_der = test_certs.server_cert_der,
            .inline_server_priv_p256 = test_certs.server_key_der,
            .enable_datagram = server_datagram,
        },
        .client_cfg = .{
            .alpn = &support.alpn,
            // Identity is not the subject; tests/test_peer_authentication.zig covers it.
            .allow_insecure = true,
            .enable_datagram = client_datagram,
        },
    };
}

fn finishHandshake(pair: *Pair) !void {
    const deadline = nowMs() + support.exchange_timeout_ms;
    while (nowMs() < deadline) {
        try pair.poll();
        if (pair.accepted != null and pair.conn.handshake_done_seen) return;
    }
    return error.HandshakeTimeout;
}

/// Apply `params`, followed by the already encoded `extra`, as if the peer of
/// `conn` had sent them in the handshake.
fn applyAsPeer(conn: *Connection, params: tp.TransportParams, extra: []const u8) !void {
    var scid = conn.peer_initial_scid;
    var p = params;
    p.initial_source_connection_id = scid.bytes[0..scid.len];
    // Required after a Retry (RFC 9000 §7.3).
    if (conn.retry_received) p.retry_source_connection_id = scid.bytes[0..scid.len];
    const head = try p.encode(testing.allocator);
    defer testing.allocator.free(head);
    const encoded = try std.mem.concat(testing.allocator, u8, &.{ head, extra });
    defer testing.allocator.free(encoded);
    conn.transport_params_applied = false;
    try conn.applyPeerTransportParameters(encoded);
}

/// max_datagram_frame_size (0x20, RFC 9221 §3) as a four-byte varint.
fn datagramParameter(size: u30) [6]u8 {
    var out = [_]u8{ 0x20, 4, 0, 0, 0, 0 };
    std.mem.writeInt(u32, out[2..6], @as(u32, 0x8000_0000) | size, .big);
    return out;
}

/// The value of parameter `id`. Every id and length used here is below 64, so
/// each is one byte.
fn parameter(encoded: []const u8, id: u8) ?[]const u8 {
    var i: usize = 0;
    while (i + 2 <= encoded.len) {
        const len: usize = encoded[i + 1];
        const value = encoded[i + 2 ..][0..len];
        if (encoded[i] == id) return value;
        i += 2 + len;
    }
    return null;
}

/// Make `receiver` hold its peer to `limit` on stream `id`, as an endpoint
/// that advertised this limit does.
fn enforceStreamLimit(receiver: *Connection, id: u64, limit: u64) void {
    const rx = receiver.ensureStreamRx(id);
    rx.local_max_stream_data = limit;
    rx.last_sent_max_stream_data = limit;
    rx.initial_window_size = limit;
}

/// Write to `id` until flow control stops the sender, then check that exactly
/// `limit` bytes were sent and that the receiver has all of them.
fn expectStopsAt(pair: *Pair, sender: *Connection, receiver: *Connection, id: u64, limit: u64) !void {
    errdefer std.debug.print("{s}: stream {d}, limit {d}\n", .{ @tagName(sender.role), id, limit });
    const chunk = [_]u8{0x5a} ** 1000;
    var sent: u64 = 0;
    var blocked = false;
    const deadline = nowMs() + support.exchange_timeout_ms;
    while (nowMs() < deadline) {
        const n = sender.writeStream(id, &chunk, false) catch |err| switch (err) {
            error.FlowControlBlocked => blk: {
                blocked = true;
                break :blk 0;
            },
            error.WouldBlock => 0,
            else => return err,
        };
        sent += n;
        if (sent > limit) return error.SentBeyondPeerLimit;
        if (n == 0) try pair.poll();
        if (receiver.closed or sender.closed) return error.ConnectionClosed;
        if (blocked and received(receiver, id) == sent) break;
    } else return error.Timeout;
    try testing.expectEqual(limit, sent);
}

fn received(receiver: *Connection, id: u64) u64 {
    if (!receiver.streams_rx_init) return 0;
    const rx = receiver.streams_rx.getPtr(id) orelse return 0;
    return rx.available();
}

/// Poll until `sender` knows the stream `id` that its peer opened.
fn awaitPeerStream(pair: *Pair, sender: *Connection, id: u64) !void {
    const deadline = nowMs() + support.exchange_timeout_ms;
    while (nowMs() < deadline) {
        try pair.poll();
        if (sender.acceptStream()) |got| {
            if (got == id) return;
        } else |err| if (err != error.WouldBlock) return err;
    }
    return error.PeerStreamTimeout;
}

fn checkUnequalLimits(role: enum { client, server }) !void {
    var pair = newPair(false, false);
    try pair.start();
    defer pair.stop();
    try finishHandshake(&pair);
    const sender = if (role == .client) pair.conn else pair.accepted.?;
    const receiver = if (role == .client) pair.accepted.? else pair.conn;
    try applyAsPeer(sender, unequal, "");

    // Two of each: stream 0 keeps its state apart from the other streams.
    for (0..2) |_| {
        const own = try sender.openStream(true);
        enforceStreamLimit(receiver, own, bidi_remote);
        try expectStopsAt(&pair, sender, receiver, own, bidi_remote);

        const theirs = try receiver.openStream(true);
        enforceStreamLimit(receiver, theirs, bidi_local);
        try testing.expectEqual(@as(usize, 1), try receiver.writeStream(theirs, "x", false));
        try awaitPeerStream(&pair, sender, theirs);
        try expectStopsAt(&pair, sender, receiver, theirs, bidi_local);

        const one_way = try sender.openStream(false);
        enforceStreamLimit(receiver, one_way, uni);
        try expectStopsAt(&pair, sender, receiver, one_way, uni);
    }
}

test "client: each stream type stops at the limit the server gave it" {
    try skipUnsupported();
    try checkUnequalLimits(.client);
}

test "server: each stream type stops at the limit the client gave it" {
    try skipUnsupported();
    try checkUnequalLimits(.server);
}

test "streams opened before the handshake get the limits it brings" {
    try skipUnsupported();
    var pair = newPair(false, false);
    try pair.start();
    defer pair.stop();
    const first = try pair.conn.openStream(true);
    const second = try pair.conn.openStream(true);
    const beyond = try pair.conn.openStream(true);
    const one_way = try pair.conn.openStream(false);
    var params = unequal;
    params.initial_max_streams_bidi = 2;
    // The first parameters applied stay; the handshake's own are ignored.
    try applyAsPeer(pair.conn, params, "");
    try finishHandshake(&pair);

    const server = pair.accepted.?;
    for ([_]u64{ first, second, one_way }, [_]u64{ bidi_remote, bidi_remote, uni }) |id, limit| {
        enforceStreamLimit(server, id, limit);
        try expectStopsAt(&pair, pair.conn, server, id, limit);
    }
    // The server allows two bidirectional streams (RFC 9000 §4.6). Apply that
    // again: its HANDSHAKE_DONE packet also carried its real MAX_STREAMS.
    try applyAsPeer(pair.conn, params, "");
    const next_pn = pair.conn.pn_app_tx;
    try testing.expectError(error.FlowControlBlocked, pair.conn.writeStream(beyond, "x", false));
    try testing.expectError(error.FlowControlBlocked, pair.conn.closeStream(beyond, 0));
    try testing.expectEqual(next_pn, pair.conn.pn_app_tx);
    enforceStreamLimit(server, beyond, bidi_remote);
    try sendFrames(server, &.{.{ .max_streams_bidi = .{ .max = 3 } }});
    const deadline = nowMs() + support.exchange_timeout_ms;
    while (nowMs() < deadline and pair.conn.peer_max_streams_bidi < 3) try pair.poll();
    try expectStopsAt(&pair, pair.conn, server, beyond, bidi_remote);
}

/// Send `frames` from `conn` in one 1-RTT packet.
fn sendFrames(conn: *Connection, frames: []const frame.Frame) !void {
    var buf: [128]u8 = undefined;
    var w: std.Io.Writer = .fixed(&buf);
    for (frames) |f| _ = try f.write(&w);
    const io = std.Io.Threaded.global_single_threaded.io();
    conn.mu.lockUncancelable(io);
    defer conn.mu.unlock(io);
    conn.sendControlFrames(buf[0..w.end]);
}

test "an omitted limit is zero until a MAX_ frame arrives" {
    try skipUnsupported();
    const credit = 100;
    inline for (.{ "client", "server" }) |role| {
        errdefer std.debug.print("sender: {s}\n", .{role});
        const is_client = comptime std.mem.eql(u8, role, "client");
        var pair = newPair(false, false);
        try pair.start();
        defer pair.stop();
        try finishHandshake(&pair);
        const sender = if (is_client) pair.conn else pair.accepted.?;
        const receiver = if (is_client) pair.accepted.? else pair.conn;
        try applyAsPeer(sender, .{}, "");
        // Nothing the receiver sends by itself may raise a limit.
        receiver.last_sent_max_data = receiver.local_max_data;

        try testing.expectError(error.OutOfStreams, sender.openStream(true));
        try testing.expectError(error.OutOfStreams, sender.openStream(false));
        try sendFrames(receiver, &.{
            .{ .max_streams_bidi = .{ .max = 1 } },
            .{ .max_streams_uni = .{ .max = 1 } },
        });
        const deadline = nowMs() + support.exchange_timeout_ms;
        while (nowMs() < deadline and sender.peer_max_streams_uni == 0) try pair.poll();

        for ([_]u64{ try sender.openStream(true), try sender.openStream(false) }) |id| {
            enforceStreamLimit(receiver, id, credit);
            const sent_before = sender.conn_send_off;
            try testing.expectError(error.FlowControlBlocked, sender.writeStream(id, "data", false));
            // Stream credit alone is not enough; the connection has none.
            try sendFrames(receiver, &.{.{ .max_stream_data = .{ .stream_id = id, .max = credit } }});
            for (0..20) |_| try pair.poll();
            try testing.expectError(error.FlowControlBlocked, sender.writeStream(id, "data", false));
            try testing.expectEqual(sent_before, sender.conn_send_off);
            try sendFrames(receiver, &.{.{ .max_data = .{ .max = sent_before + credit } }});
            const data_deadline = nowMs() + support.exchange_timeout_ms;
            while (nowMs() < data_deadline and sender.peer_max_data < sent_before + credit) try pair.poll();
            try expectStopsAt(&pair, sender, receiver, id, credit);
        }
    }
}

test "credit for stream 0 does not raise the limit of later streams" {
    try skipUnsupported();
    var pair = newPair(false, false);
    try pair.start();
    defer pair.stop();
    try finishHandshake(&pair);
    const server = pair.accepted.?;
    try applyAsPeer(pair.conn, unequal, "");
    const first = try pair.conn.openStream(true);
    try testing.expectEqual(@as(u64, 0), first);
    enforceStreamLimit(server, first, bidi_remote + 500);
    try sendFrames(server, &.{.{ .max_stream_data = .{ .stream_id = first, .max = bidi_remote + 500 } }});
    const deadline = nowMs() + support.exchange_timeout_ms;
    while (nowMs() < deadline and pair.conn.peer_max_stream_data == bidi_remote) try pair.poll();
    try expectStopsAt(&pair, pair.conn, server, first, bidi_remote + 500);
    const second = try pair.conn.openStream(true);
    enforceStreamLimit(server, second, bidi_remote);
    try expectStopsAt(&pair, pair.conn, server, second, bidi_remote);
}

test "max_datagram_frame_size is advertised only with enable_datagram" {
    try skipUnsupported();
    for ([_]bool{ false, true }) |client_on| for ([_]bool{ false, true }) |server_on| {
        errdefer std.debug.print("client {}, server {}\n", .{ client_on, server_on });
        var pair = newPair(client_on, server_on);
        try pair.start();
        defer pair.stop();
        try finishHandshake(&pair);
        const server = pair.accepted.?;
        const from_server = pair.conn.getPeerTransportParams() orelse return error.NoPeerParameters;
        const from_client = server.getPeerTransportParams() orelse return error.NoPeerParameters;
        try testing.expectEqual(server_on, parameter(from_server, 0x20) != null);
        try testing.expectEqual(client_on, parameter(from_client, 0x20) != null);

        for ([_]*Connection{ pair.conn, server }, [_]bool{ server_on, client_on }) |conn, peer_on| {
            const next_pn = conn.pn_app_tx;
            if (peer_on) {
                try conn.sendDatagram("hello");
            } else {
                try testing.expectError(error.DatagramNotSupported, conn.sendDatagram("hello"));
                try testing.expectEqual(next_pn, conn.pn_app_tx);
            }
        }
        // Whoever enabled the extension gets the DATAGRAM, and nobody closes.
        var buf: [16]u8 = undefined;
        for ([_]*Connection{ pair.conn, server }, [_]bool{ client_on, server_on }) |conn, on| {
            const deadline = nowMs() + support.exchange_timeout_ms;
            while (on and nowMs() < deadline and conn.dgram_inbox.items.len == 0) try pair.poll();
            if (on) try testing.expectEqualStrings("hello", buf[0..try conn.popDatagram(&buf)]);
        }
        for (0..20) |_| try pair.poll();
        try testing.expect(!pair.conn.closed and !server.closed);
    };
}

test "sendDatagram refuses a frame that the peer or the path does not take" {
    try skipUnsupported();
    var pair = newPair(false, true);
    try pair.start();
    defer pair.stop();
    try finishHandshake(&pair);
    const conn = pair.conn;
    const server = pair.accepted.?;

    // The limit counts the type, the length and the data (RFC 9221 §3).
    var params = unequal;
    params.max_udp_payload_size = 1200;
    try applyAsPeer(conn, params, &datagramParameter(10));
    var next_pn = conn.pn_app_tx;
    try testing.expectError(error.DatagramTooLarge, conn.sendDatagram("123456789"));
    try testing.expectEqual(next_pn, conn.pn_app_tx);
    try conn.sendDatagram("12345678");

    // 65535 means whatever fits in a packet, which the UDP payload limit of
    // 1200 bytes bounds here.
    try applyAsPeer(conn, params, &datagramParameter(65535));
    const data = [_]u8{0xd5} ** 3000;
    next_pn = conn.pn_app_tx;
    for ([_]usize{ 1200, 2045, 2046, 3000 }) |len| {
        try testing.expectError(error.DatagramTooLarge, conn.sendDatagram(data[0..len]));
    }
    try testing.expectEqual(next_pn, conn.pn_app_tx);
    var largest: usize = 1200;
    while (true) : (largest -= 1) {
        conn.sendDatagram(data[0..largest]) catch |err| {
            if (err != error.DatagramTooLarge) return err;
            continue;
        };
        break;
    }
    try testing.expect(largest >= 1100);

    var buf: [3000]u8 = undefined;
    for ([_][]const u8{ "12345678", data[0..largest] }) |want| {
        const deadline = nowMs() + support.exchange_timeout_ms;
        while (nowMs() < deadline and server.dgram_inbox.items.len == 0) try pair.poll();
        try testing.expectEqualSlices(u8, want, buf[0..try server.popDatagram(&buf)]);
    }
    try testing.expect(!server.closed);
}

/// The error code of the CONNECTION_CLOSE among the 1-RTT packets that
/// `conn` sent. Set `ep.test_capture_enabled` first.
fn sentCloseCode(ep: anytype, conn: *Connection) !u64 {
    const keys = conn.app_tx_keys orelse return error.MissingKeys;
    var code: ?u64 = null;
    while (ep.capturePop()) |sent| {
        defer testing.allocator.free(sent.bytes);
        if (sent.bytes[0] & 0x80 != 0) continue;
        const dec = packet.decodeShortProtected(
            testing.allocator,
            sent.bytes,
            conn.shortHeaderDcid().len,
            .{ .key = keys.key, .iv = keys.iv, .hp = keys.hp },
            conn.pn_app_tx - 1,
        ) catch continue;
        defer testing.allocator.free(dec.payload);
        const first = try frame.decodeOne(dec.payload);
        if (first.f == .connection_close) code = first.f.connection_close.error_code;
    }
    return code orelse error.NoCloseSent;
}

test "a DATAGRAM that was not advertised closes with PROTOCOL_VIOLATION" {
    try skipUnsupported();
    var pair = newPair(false, false);
    try pair.start();
    defer pair.stop();
    try finishHandshake(&pair);
    const server = pair.accepted.?;
    // A client that sends although the server did not offer the extension.
    try applyAsPeer(pair.conn, unequal, &datagramParameter(65535));
    pair.server.test_capture_enabled = true;
    try pair.conn.sendDatagram("uninvited");
    const deadline = nowMs() + support.exchange_timeout_ms;
    while (nowMs() < deadline and !server.closed and server.dgram_inbox.items.len == 0) try pair.poll();
    try testing.expectEqual(@as(usize, 0), server.dgram_inbox.items.len);
    try testing.expect(server.closed);
    try testing.expectEqual(@as(u64, 0x0a), try sentCloseCode(&pair.server, server));
}

const reset_token = [_]u8{0x7e} ** 16;

fn bareConnection(conn: *Connection, allocator: *std.mem.Allocator, role: @FieldType(Connection, "role")) void {
    conn.init(allocator, role, -1, @FieldType(Connection, "peer").ipv4(127, 0, 0, 1, 4433));
    conn.peer_initial_scid.len = 4;
}

test "the server's reset token belongs to its first connection ID" {
    var allocator = testing.allocator;
    var conn: Connection = undefined;
    bareConnection(&conn, &allocator, .Client);
    defer conn.deinit();
    const reset = [_]u8{0x40} ++ [_]u8{0x11} ** 24 ++ reset_token;
    try testing.expect(!conn.looksLikeStatelessReset(&reset));
    var params = unequal;
    params.stateless_reset_token = reset_token;
    try applyAsPeer(&conn, params, "");
    try testing.expect(conn.looksLikeStatelessReset(&reset));
    // Retiring sequence number 0 retires its token (RFC 9000 §10.3.1).
    try conn.onNewConnectionId(1, 1, "\x01\x02\x03\x04", [_]u8{0x22} ** 16);
    try testing.expect(!conn.looksLikeStatelessReset(&reset));
}

test "a server refuses parameters that only a server may send" {
    var allocator = testing.allocator;
    var cid = [_]u8{ 1, 2, 3, 4 };
    var address = [_]u8{0} ** 41;
    var cases = [_]tp.TransportParams{unequal} ** 4;
    cases[0].stateless_reset_token = reset_token;
    cases[1].original_destination_connection_id = &cid;
    cases[2].retry_source_connection_id = &cid;
    cases[3].preferred_address_raw = &address;
    for (cases, 0..) |params, i| {
        errdefer std.debug.print("case {d}\n", .{i});
        var conn: Connection = undefined;
        bareConnection(&conn, &allocator, .Server);
        defer conn.deinit();
        // The endpoint closes with TRANSPORT_PARAMETER_ERROR for this error.
        try testing.expectError(error.InvalidTransportParams, applyAsPeer(&conn, params, ""));
        try testing.expect(!conn.transport_params_applied);
        try testing.expectEqual(@as(usize, 0), conn.reset_tokens.items.len);
    }
}
