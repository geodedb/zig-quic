// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 CodePros
//
//! Shared fixtures for tests of the limits a peer sets: apply transport
//! parameters as if the peer had sent them, and read the frames that a
//! connection put on the wire.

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

pub const bidi_local: u64 = 64 * 1024;
pub const bidi_remote: u64 = 16 * 1024;
pub const uni: u64 = 4 * 1024;
pub const unequal = tp.TransportParams{
    .initial_max_data = 1 << 20,
    .initial_max_stream_data_bidi_local = bidi_local,
    .initial_max_stream_data_bidi_remote = bidi_remote,
    .initial_max_stream_data_uni = uni,
    .initial_max_streams_bidi = 10,
    .initial_max_streams_uni = 10,
};

pub fn newPair(client_datagram: bool, server_datagram: bool) Pair {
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

pub fn finishHandshake(pair: *Pair) !void {
    const deadline = nowMs() + support.exchange_timeout_ms;
    while (nowMs() < deadline) {
        try pair.poll();
        if (pair.accepted != null and pair.conn.handshake_done_seen) return;
    }
    return error.HandshakeTimeout;
}

/// Apply `params`, followed by the already encoded `extra`, as if the peer of
/// `conn` had sent them in the handshake.
pub fn applyAsPeer(conn: *Connection, params: tp.TransportParams, extra: []const u8) !void {
    // The connection IDs that RFC 9000 §7.3 requires.
    var scid = conn.peer_initial_scid;
    var original = conn.original_dcid;
    var retry = conn.peer_initial_dcid;
    var p = params;
    p.initial_source_connection_id = scid.bytes[0..scid.len];
    if (conn.role == .Client) {
        p.original_destination_connection_id = original.bytes[0..original.len];
        if (conn.retry_received) p.retry_source_connection_id = retry.bytes[0..retry.len];
    }
    const head = try p.encode(testing.allocator);
    defer testing.allocator.free(head);
    const encoded = try std.mem.concat(testing.allocator, u8, &.{ head, extra });
    defer testing.allocator.free(encoded);
    conn.transport_params_applied = false;
    try conn.applyPeerTransportParameters(encoded);
}

/// max_datagram_frame_size (0x20, RFC 9221 §3) as a four-byte varint.
pub fn datagramParameter(size: u30) [6]u8 {
    var out = [_]u8{ 0x20, 4, 0, 0, 0, 0 };
    std.mem.writeInt(u32, out[2..6], @as(u32, 0x8000_0000) | size, .big);
    return out;
}

/// Make `receiver` hold its peer to `limit` on stream `id`, as an endpoint
/// that advertised this limit does.
pub fn enforceStreamLimit(receiver: *Connection, id: u64, limit: u64) !void {
    const rx = try receiver.ensureStreamRx(id);
    rx.local_max_stream_data = limit;
    rx.last_sent_max_stream_data = limit;
    rx.initial_window_size = limit;
}

/// The same for the whole connection. Otherwise `receiver` answers DATA_BLOCKED
/// with the larger limit it really has.
pub fn enforceConnectionLimit(receiver: *Connection, limit: u64) void {
    receiver.local_max_data = limit;
    receiver.last_sent_max_data = limit;
}

/// Send `frames` from `conn` in one 1-RTT packet.
pub fn sendFrames(conn: *Connection, frames: []const frame.Frame) !void {
    var buf: [128]u8 = undefined;
    var w: std.Io.Writer = .fixed(&buf);
    for (frames) |f| _ = try f.write(&w);
    const io = std.Io.Threaded.global_single_threaded.io();
    conn.mu.lockUncancelable(io);
    defer conn.mu.unlock(io);
    conn.sendControlFrames(buf[0..w.end]);
}

/// What one sent frame said about a stream, or about a DATAGRAM.
pub const Sent = struct {
    kind: std.meta.Tag(frame.Frame),
    stream_id: u64 = 0,
    /// The new limit of MAX_STREAM_DATA, or the length of the data.
    value: u64 = 0,
};

/// Take the 1-RTT packets that `ep` captured for `conn` and add their STREAM,
/// RESET_STREAM, STOP_SENDING, MAX_STREAM_DATA, STREAM_DATA_BLOCKED and
/// DATAGRAM frames to `out`. No packet may exceed the path MTU. Set `ep.test_capture_enabled` first.
pub fn takeSent(ep: anytype, conn: *Connection, out: *std.ArrayList(Sent)) !void {
    const keys = conn.app_tx_keys orelse return error.MissingKeys;
    while (ep.capturePop()) |sent| {
        defer testing.allocator.free(sent.bytes);
        if (sent.bytes[0] & 0x80 != 0) continue;
        try testing.expect(sent.bytes.len <= conn.path_mtu);
        const dec = try packet.decodeShortProtected(
            testing.allocator,
            sent.bytes,
            conn.shortHeaderDcid().len,
            .{ .key = keys.key, .iv = keys.iv, .hp = keys.hp },
            conn.pn_app_tx - 1,
        );
        defer testing.allocator.free(dec.payload);
        var off: usize = 0;
        while (off < dec.payload.len) {
            const got = try frame.decodeOne(dec.payload[off..]);
            off += got.n;
            const item: Sent = switch (got.f) {
                .stream => |f| .{ .kind = .stream, .stream_id = f.stream_id, .value = f.data.len },
                .reset_stream => |f| .{ .kind = .reset_stream, .stream_id = f.stream_id },
                .stop_sending => |f| .{ .kind = .stop_sending, .stream_id = f.stream_id },
                .max_stream_data => |f| .{ .kind = .max_stream_data, .stream_id = f.stream_id, .value = f.max },
                .stream_data_blocked => |f| .{ .kind = .stream_data_blocked, .stream_id = f.stream_id },
                .datagram => |f| .{ .kind = .datagram, .value = f.data.len },
                else => continue,
            };
            try out.append(testing.allocator, item);
        }
    }
}

/// The last sent frame of `kind` that named stream `id`.
pub fn findSent(sent: []const Sent, kind: std.meta.Tag(frame.Frame), id: u64) ?Sent {
    var i = sent.len;
    while (i > 0) {
        i -= 1;
        if (sent[i].kind == kind and sent[i].stream_id == id) return sent[i];
    }
    return null;
}

/// Fail if a sent frame named one of the streams `ids`.
pub fn expectUnnamed(sent: []const Sent, ids: []const u64) !void {
    for (sent) |item| {
        if (item.kind == .datagram) continue;
        if (std.mem.indexOfScalar(u64, ids, item.stream_id) == null) continue;
        std.debug.print("{s} names stream {d}\n", .{ @tagName(item.kind), item.stream_id });
        return error.HeldStreamNamed;
    }
}

/// Finish the handshake of a client whose server allows the streams in
/// `params`. The server enforces this and repeats it in its HANDSHAKE_DONE
/// packet, so streams that the client opened beyond it stay held.
pub fn finishWithStreamLimits(pair: *Pair, params: tp.TransportParams) !void {
    // The first parameters applied stay; the handshake's own are ignored.
    try applyAsPeer(pair.conn, params, "");
    var limited = false;
    const deadline = nowMs() + support.exchange_timeout_ms;
    while (nowMs() < deadline) {
        try pair.poll();
        if (pair.conn.handshake_done_seen) return;
        if (limited) continue;
        const server = pair.accepted orelse continue;
        try testing.expect(!server.handshake_done_sent);
        limited = true;
        server.local_max_streams_bidi = params.initial_max_streams_bidi orelse 0;
        server.local_max_streams_uni = params.initial_max_streams_uni orelse 0;
    }
    return error.HandshakeTimeout;
}
