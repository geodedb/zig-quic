// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 CodePros
//
//! With defer_accept_until_stream the application first sees a connection when
//! the peer opens a stream. One that ends before that belongs to nobody but
//! the endpoint, which must free it. One that the application holds, or can
//! still accept, stays.

const std = @import("std");
const testing = std.testing;
const support = @import("peer_auth_support.zig");

const a = testing.allocator;
const Endpoint = support.api.QuicEndpoint;
const Connection = support.api.Connection;

/// Ways to end a connection before its first stream.
const Ending = enum {
    bad_finished,
    missing_certificate,
    ack_of_unsent_packet,
    close_in_handshake,
    close_before_stream,

    /// The frames of the Handshake packet that a client sends for it.
    fn handshakeFrames(self: Ending) ?[]const u8 {
        return switch (self) {
            .bad_finished => &(.{ 0x06, 0, 36, 20, 0, 0, 32 } ++ .{0} ** 32),
            .ack_of_unsent_packet => &.{ 0x02, 0x43, 0xe8, 0, 0, 0 }, // packet 1000
            .close_in_handshake => &.{ 0x1c, 0, 0, 0 },
            .missing_certificate, .close_before_stream => null,
        };
    }
};

const Setup = struct {
    id: support.Identity,
    anchors: [1][]const u8,
    server_config: support.cfg.QuicConfig,
    client_config: support.cfg.QuicConfig,

    fn init(self: *Setup, require_client_cert: bool) !void {
        self.id = try support.Identity.create();
        self.anchors = .{self.id.ca};
        self.server_config = .{
            .alpn = &support.alpn,
            .inline_server_cert_der = self.id.cert,
            .inline_server_priv_p256 = self.id.key,
            .defer_accept_until_stream = true,
            .require_client_cert = require_client_cert,
            .inline_client_ca_der = &self.anchors,
        };
        self.client_config = .{ .alpn = &support.alpn, .inline_ca_chain_der = &self.anchors };
    }

    fn deinit(self: *Setup) void {
        self.id.deinit();
    }
};

fn connect(client: *Endpoint, server: *Endpoint) !*Connection {
    var buf: [32]u8 = undefined;
    const addr = try std.fmt.bufPrint(&buf, "127.0.0.1:{d}", .{support.api.getPort(server)});
    return support.api.connect(client, addr, support.server_name);
}

fn pollBoth(client: *Endpoint, server: *Endpoint) !void {
    _ = try server.pollWithStats(1);
    _ = try client.pollWithStats(1);
}

/// One connection of a new client that ends in the way of `ending`.
fn endOne(setup: *const Setup, server: *Endpoint, ending: Ending) !void {
    var client = try Endpoint.init(a, "127.0.0.1:0", &setup.client_config);
    defer client.deinit();
    var fault: support.SendFault = undefined;
    fault.install(&client, 0);
    defer fault.remove();
    // The client's own flight must not come first.
    fault.hold_handshake = ending.handshakeFrames() != null;
    const conn = try connect(&client, server);

    const deadline = support.nowMs() + support.exchange_timeout_ms;
    var seen = false;
    var sent = false;
    while (support.nowMs() < deadline) {
        try pollBoth(&client, server);
        seen = seen or server.conns.count() > 0;
        if (seen and server.conns.count() == 0) return;
        if (sent) continue;
        if (ending.handshakeFrames()) |frames| {
            if (conn.hs_tx_keys == null or conn.hs_rx_keys == null) continue;
            var pkt: std.ArrayList(u8) = .empty;
            defer pkt.deinit(a);
            try support.appendHandshakePacket(&pkt, conn, frames);
            try testing.expectEqual(pkt.items.len, try fault.inner.send(conn.peer, pkt.items));
            sent = true;
        } else if (ending == .close_before_stream and conn.handshake_done_seen) {
            support.sendAppFrames(conn, &.{ 0x1c, 0, 0, 0 });
            sent = true;
        }
    }
    return error.ConnectionDidNotEnd;
}

const warm_up_rounds = 4;
const measured_rounds = 12;

fn expectFreed(ending: Ending) !void {
    try support.skipUnsupported();
    var setup: Setup = undefined;
    try setup.init(ending == .missing_certificate);
    defer setup.deinit();
    var counter = testing.FailingAllocator.init(a, .{});
    var server = try Endpoint.init(counter.allocator(), "127.0.0.1:0", &setup.server_config);
    defer server.deinit();
    var before: usize = 0;
    for (0..warm_up_rounds + measured_rounds) |round| {
        if (round == warm_up_rounds) before = counter.allocated_bytes - counter.freed_bytes;
        try endOne(&setup, &server, ending);
        try testing.expectEqual(@as(?*Connection, null), server.popAccepted());
        try testing.expectEqual(@as(usize, 0), server.retired.items.len);
    }
    try testing.expect(counter.allocated_bytes - counter.freed_bytes <= before);
}

test "a connection with a bad Finished is freed" {
    try expectFreed(.bad_finished);
}

test "a connection without the required client certificate is freed" {
    try expectFreed(.missing_certificate);
}

test "a connection that acknowledges an unsent packet is freed" {
    try expectFreed(.ack_of_unsent_packet);
}

test "a connection that the peer closes in the handshake is freed" {
    try expectFreed(.close_in_handshake);
}

test "a connection that the peer closes before its first stream is freed" {
    try expectFreed(.close_before_stream);
}

/// Complete a handshake, send one byte on a stream, and close.
fn streamThenClose(setup: *const Setup, server: *Endpoint, accept_first: bool) !*Connection {
    var client = try Endpoint.init(a, "127.0.0.1:0", &setup.client_config);
    defer client.deinit();
    const conn = try connect(&client, server);
    const deadline = support.nowMs() + support.exchange_timeout_ms;
    while (support.nowMs() < deadline and !conn.handshake_done_seen) try pollBoth(&client, server);
    const stream = try support.api.openStream(conn, true);
    try testing.expectEqual(@as(usize, 1), try support.api.writeStream(conn, stream, "x", false));
    while (support.nowMs() < deadline and server.accepted.items.len == 0) try pollBoth(&client, server);
    var accepted: ?*Connection = if (accept_first) server.popAccepted() orelse return error.NotAccepted else null;
    support.sendAppFrames(conn, &.{ 0x1c, 0, 0, 0 });
    while (support.nowMs() < deadline and server.conns.count() > 0) try pollBoth(&client, server);
    // Cleaning up must not happen later either.
    for (0..5) |_| try pollBoth(&client, server);
    if (accepted == null) accepted = server.popAccepted();
    return accepted orelse error.NotAccepted;
}

test "a closed connection that the application holds, or can still accept, stays valid" {
    try support.skipUnsupported();
    var setup: Setup = undefined;
    try setup.init(false);
    defer setup.deinit();
    for ([_]bool{ true, false }) |accept_first| {
        var server = try Endpoint.init(a, "127.0.0.1:0", &setup.server_config);
        defer server.deinit();
        const conn = try streamThenClose(&setup, &server, accept_first);
        try testing.expect(conn.closed);
        try testing.expect(conn.peer_finished_verified);
        const stream = try support.api.acceptStream(conn);
        var buf: [4]u8 = undefined;
        try testing.expectEqual(@as(usize, 1), try support.api.readStream(conn, stream, &buf));
        try testing.expectEqualStrings("x", buf[0..1]);
        support.api.destroy(&server, conn);
        try testing.expectEqual(@as(usize, 0), server.retired.items.len);
    }
}
