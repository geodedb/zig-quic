// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 CodePros
//
//! A server sends at most three times the bytes it received until it has
//! validated the client's address (RFC 9000 §8.1). The tests run real endpoints
//! over loopback and count bytes in the transport, not in the connection.

const std = @import("std");
const testing = std.testing;
const frame = @import("quic_frame");
const ks = @import("quic_tls");
const packet = @import("quic_packet");
const support = @import("peer_auth_support.zig");

const Endpoint = @FieldType(support.Pair, "server");
const Transport = @FieldType(Endpoint, "transport");
const Connection = support.api.Connection;
const SockAddr = @FieldType(Connection, "peer");
const a = testing.allocator;

/// Certificates of about 8 KB and 15 KB.
const names_8k = 170;
const names_15k = 320;
/// More probes than any budget allows.
const probe_rounds = 20;

/// Counts the bytes that pass an endpoint's transport.
const Meter = struct {
    ep: *Endpoint,
    inner: Transport,
    received: usize = 0,
    sent: usize = 0,
    datagrams: usize = 0,
    smallest: usize = std.math.maxInt(usize),
    /// Full datagrams that begin with an Initial packet. An ACK is smaller.
    hellos: usize = 0,
    /// Datagrams sent beyond three times the bytes received.
    excess: usize = 0,
    /// A Handshake packet arrived, which validates the client's address.
    validated: bool = false,
    /// Lose the datagram with this number.
    drop: ?usize = null,

    fn install(self: *Meter, ep: *Endpoint) void {
        self.* = .{ .ep = ep, .inner = ep.transport, .drop = self.drop };
        ep.transport.context = @ptrCast(self);
        ep.transport.sendFn = send;
        ep.transport.sendBatchFn = null;
        ep.transport.recvFn = recv;
        ep.transport.recvBatchFn = null;
        ep.transport.pollFn = poll;
        ep.transport.getLocalAddrFn = localAddr;
    }

    fn from(raw: *anyopaque) *Meter {
        return @ptrCast(@alignCast(raw));
    }

    fn arrived(self: *Meter, data: []const u8) void {
        self.received += data.len;
        if (data.len > 0 and hasHandshake(data)) self.validated = true;
    }

    /// Whether `data` begins with a Handshake packet, or has a packet behind
    /// its Initial packets. A client's padding is inside its Initial packets.
    fn hasHandshake(data: []const u8) bool {
        var rest = data;
        while (rest.len > 0) {
            if (rest[0] & 0xf0 == 0xe0) return true;
            if (rest[0] & 0xf0 != 0xc0) return false;
            const first = support.SendFault.firstPacket(rest) catch return false;
            rest = rest[first.len..];
        }
        return false;
    }

    fn send(raw: *anyopaque, peer: SockAddr, data: []const u8) anyerror!usize {
        const self = from(raw);
        const index = self.datagrams;
        self.datagrams += 1;
        self.sent += data.len;
        self.smallest = @min(self.smallest, data.len);
        if (data.len >= 1200 and data[0] & 0xf0 == 0xc0) self.hellos += 1;
        if (!self.validated and self.sent > 3 * self.received) self.excess += 1;
        if (self.drop == index) return data.len;
        return self.inner.send(peer, data);
    }

    fn recv(raw: *anyopaque, buf: []u8) anyerror!RecvResult {
        const self = from(raw);
        const result = try self.inner.recv(buf);
        self.arrived(buf[0..result.n]);
        return result;
    }

    fn poll(raw: *anyopaque, timeout_ms: i32) anyerror!void {
        return from(raw).inner.poll(timeout_ms);
    }

    fn localAddr(raw: *anyopaque) anyerror!SockAddr {
        return from(raw).inner.getLocalAddr();
    }

    const RecvResult = @typeInfo(@typeInfo(@typeInfo(@FieldType(Transport, "recvFn")).pointer.child).@"fn".return_type.?).error_union.payload;
};

const Run = struct {
    anchors: [1][]const u8 = undefined,
    pair: support.Pair = undefined,
    client: Meter = undefined,
    server: Meter = undefined,

    const Drop = struct { client: ?usize = null, server: ?usize = null };

    fn start(self: *Run, id: *const support.Identity, drop: Drop) !void {
        self.* = .{};
        self.anchors = .{id.ca};
        self.pair = .{
            .server_cfg = .{
                .alpn = &support.alpn,
                .inline_server_cert_der = id.cert,
                .inline_server_priv_p256 = id.key,
                .exempt_localhost = false,
                .enable_retry = false,
            },
            .client_cfg = .{ .alpn = &support.alpn, .exempt_localhost = false, .inline_ca_chain_der = &self.anchors },
        };
        self.pair.server = try Endpoint.init(a, "127.0.0.1:0", &self.pair.server_cfg);
        errdefer self.pair.server.deinit();
        self.pair.client = try Endpoint.init(a, "127.0.0.1:0", &self.pair.client_cfg);
        errdefer self.pair.client.deinit();
        self.client.drop = drop.client;
        self.server.drop = drop.server;
        self.client.install(&self.pair.client);
        errdefer self.pair.client.transport = self.client.inner;
        self.server.install(&self.pair.server);
        errdefer self.pair.server.transport = self.server.inner;
        var buf: [32]u8 = undefined;
        const addr = try std.fmt.bufPrint(&buf, "127.0.0.1:{d}", .{support.api.getPort(&self.pair.server)});
        self.pair.conn = try support.api.connect(&self.pair.client, addr, support.server_name);
    }

    fn stop(self: *Run) void {
        self.pair.client.transport = self.client.inner;
        self.pair.server.transport = self.server.inner;
        self.pair.stop();
    }

    /// The server's connection, after it answered the ClientHello. The client
    /// stays silent: it is not polled.
    fn accept(self: *Run) !*Connection {
        const deadline = support.nowMs() + support.exchange_timeout_ms;
        while (support.nowMs() < deadline) {
            try self.pair.pollServer();
            if (self.pair.accepted) |s| if (s.crypto_tx_off_handshake > 0) return s;
        }
        return error.ServerDidNotAccept;
    }

    fn complete(self: *Run) !void {
        const deadline = support.nowMs() + support.exchange_timeout_ms;
        while (support.nowMs() < deadline) {
            if (self.pair.accepted) |s| {
                if (s.peer_finished_verified and s.handshake_done_sent and self.pair.conn.handshake_done_seen) return;
            }
            try self.pair.poll();
        }
        std.debug.print("server received {d} and sent {d} bytes, validated {}\n", .{ self.server.received, self.server.sent, self.server.validated });
        return error.HandshakeStalled;
    }

    /// Hand the server a datagram from the client.
    fn inject(self: *Run, datagram: []const u8) void {
        self.server.arrived(datagram);
        self.pair.server.testInject(self.pair.accepted.?.peer, datagram);
    }
};

fn wide(n: usize) !support.Identity {
    var names: std.ArrayList(u8) = .empty;
    defer names.deinit(a);
    try names.appendSlice(a, "DNS:localhost");
    for (0..n) |i| try names.print(a, ",DNS:{d}.a-rather-long-host-name.example.com", .{i});
    return support.Identity.createNamed(names.items);
}

/// The Initial keys that the client `c` or its server sends with.
fn initialKeys(c: *const Connection, sender: enum { client, server }) packet.InitialKeys {
    const dcid = c.peer_initial_dcid.bytes[0..c.peer_initial_dcid.len];
    const secrets = ks.deriveClientServerInitial(ks.deriveInitialSecret(false, dcid));
    const k = ks.deriveKeyIvHp(if (sender == .client) secrets.client else secrets.server);
    return .{ .key = k.key, .iv = k.iv, .hp = k.hp };
}

/// Append an Initial packet from `conn` with a PING. It is padded to `size`
/// bytes in all, as far as its own overhead allows.
fn appendPing(out: *std.ArrayList(u8), conn: *Connection, keys: packet.InitialKeys, pn: u32, size: usize) !void {
    var payload: [1200]u8 = @splat(0);
    payload[0] = @intFromEnum(frame.FrameType.PING);
    // First byte, version, two connection IDs with lengths, token length,
    // a 2-byte length, a 2-byte packet number and the AEAD tag.
    const dcid = if (conn.role == .Client) conn.peer_initial_dcid else conn.peer_initial_scid;
    const overhead = 1 + 4 + 1 + dcid.len + 1 + conn.our_scid.len + 1 + 2 + 2 + 16;
    const pkt = try packet.encodeInitialProtected(a, conn.version, dcid.bytes[0..dcid.len], conn.our_scid.bytes[0..conn.our_scid.len], &.{}, pn, 2, payload[0 .. size - overhead], keys);
    defer a.free(pkt);
    try out.appendSlice(a, pkt);
}

test "a silent client draws at most three times its bytes, probes included" {
    try support.skipUnsupported();
    for ([_]usize{ names_8k, names_15k }) |names| {
        const id = try wide(names);
        defer id.deinit();
        try testing.expect(id.cert.len > @as(usize, if (names == names_8k) 7000 else 12000));
        var r: Run = undefined;
        try r.start(&id, .{});
        defer r.stop();
        const s = try r.accept();
        const io = std.Io.Threaded.global_single_threaded.io();
        const wait_until = support.nowMs() + 2500; // two probe timeouts
        while (support.nowMs() < wait_until) try r.pair.pollServer();
        for (0..probe_rounds) |_| {
            s.endpoint_rx_serial_mu.lockUncancelable(io);
            defer s.endpoint_rx_serial_mu.unlock(io);
            try r.pair.server.sendPtoProbe(s, .PtoInitial);
            try r.pair.server.sendPtoProbe(s, .PtoHandshake);
        }
        try testing.expect(!r.server.validated and !s.address_validated);
        try testing.expect(r.server.sent > 0);
        try testing.expectEqual(@as(usize, 0), r.server.excess);
        // The connection counted what the transport saw.
        try testing.expectEqual(r.server.sent, s.bytes_tx_unvalidated);
        try testing.expectEqual(r.server.received, s.bytes_rx_unvalidated);
    }
}

test "a flight that the limit held back is resumed and the handshake completes" {
    try support.skipUnsupported();
    for ([_]usize{ names_8k, names_15k }) |names| {
        const id = try wide(names);
        defer id.deinit();
        var r: Run = undefined;
        try r.start(&id, .{});
        defer r.stop();
        const s = try r.accept();
        // The limit holds back most of the flight.
        try testing.expect(!s.address_validated and r.server.sent < id.cert.len);
        try r.complete();
        try testing.expectEqual(@as(usize, 0), r.server.excess);
        try testing.expect(r.server.sent > names * 40);
    }
}

test "every client datagram brings credit for more of the flight" {
    try support.skipUnsupported();
    const id = try wide(names_15k);
    defer id.deinit();
    var r: Run = undefined;
    try r.start(&id, .{});
    defer r.stop();
    const s = try r.accept();
    const c = r.pair.conn;
    // Only Initial packets, so the address is never validated.
    var sent = r.server.sent;
    for (0..3) |round| {
        var datagram: std.ArrayList(u8) = .empty;
        defer datagram.deinit(a);
        try appendPing(&datagram, c, initialKeys(c, .client), @intCast(100 + round), 1200);
        try testing.expectEqual(@as(usize, 1200), datagram.items.len);
        r.inject(datagram.items);
        // Two full datagrams at least, whatever the ACK took.
        try testing.expect(r.server.sent > sent + 2000);
        sent = r.server.sent;
    }
    try testing.expect(!s.address_validated);
    try testing.expectEqual(@as(usize, 0), r.server.excess);
    try testing.expectEqual(r.server.sent, s.bytes_tx_unvalidated);
    c.pn_initial_tx = 200;
    try r.complete();
    try testing.expectEqual(@as(usize, 0), r.server.excess);
}

test "new credit goes to a lost ServerHello before the rest of the flight" {
    try support.skipUnsupported();
    const id = try wide(names_15k);
    defer id.deinit();
    var r: Run = undefined;
    try r.start(&id, .{ .server = 1 });
    defer r.stop();
    const s = try r.accept();
    try testing.expectEqual(@as(usize, 1), r.server.hellos);
    // Without ServerHello the client cannot read a Handshake packet. It sends
    // Initial packets that ask for an answer and do not acknowledge it.
    var datagram: std.ArrayList(u8) = .empty;
    defer datagram.deinit(a);
    try appendPing(&datagram, r.pair.conn, initialKeys(r.pair.conn, .client), 100, 1200);
    r.inject(datagram.items);
    try testing.expectEqual(@as(usize, 2), r.server.hellos);
    try testing.expect(!s.address_validated);
    try testing.expectEqual(@as(usize, 0), r.server.excess);
    r.pair.conn.pn_initial_tx = 200;
    try r.complete();
    try testing.expectEqual(@as(usize, 0), r.server.excess);
}

test "a probe that would pass the limit by one byte is not sent" {
    try support.skipUnsupported();
    const id = try wide(names_8k);
    defer id.deinit();
    var r: Run = undefined;
    try r.start(&id, .{});
    defer r.stop();
    const s = try r.accept();
    const io = std.Io.Threaded.global_single_threaded.io();
    s.endpoint_rx_serial_mu.lockUncancelable(io);
    defer s.endpoint_rx_serial_mu.unlock(io);
    const Kind = @typeInfo(@TypeOf(Endpoint.sendPtoProbe)).@"fn".params[2].type.?;
    for ([_]Kind{ .PtoInitial, .PtoHandshake }) |kind| {
        // With enough credit the probe goes out, and shows how small its datagrams are.
        s.bytes_tx_unvalidated = 0;
        var before = r.server.sent;
        r.server.smallest = std.math.maxInt(usize);
        try r.pair.server.sendPtoProbe(s, kind);
        try testing.expect(r.server.sent > before);
        s.bytes_tx_unvalidated = 3 * s.bytes_rx_unvalidated - r.server.smallest + 1;
        const numbers = .{ s.pn_initial_tx, s.pn_handshake_tx };
        before = r.server.sent;
        try r.pair.server.sendPtoProbe(s, kind);
        try testing.expectEqual(before, r.server.sent);
        try testing.expectEqual(numbers, .{ s.pn_initial_tx, s.pn_handshake_tx });
        // The timer does not run while it could send nothing.
        try testing.expect(s.handshakePtoDeadlineNs(if (kind == .PtoInitial) .Initial else .Handshake, 0) == null);
    }
}

test "the handshake completes when any one datagram is lost at the limit" {
    try support.skipUnsupported();
    const id = try wide(names_8k);
    defer id.deinit();
    for ([_]bool{ true, false }) |from_client| {
        var i: usize = 0;
        while (true) : (i += 1) {
            var r: Run = undefined;
            try r.start(&id, if (from_client) .{ .client = i } else .{ .server = i });
            defer r.stop();
            r.complete() catch |err| {
                std.debug.print("lost {s} datagram {d}\n", .{ if (from_client) "client" else "server", i });
                return err;
            };
            try testing.expectEqual(@as(usize, 0), r.server.excess);
            if ((if (from_client) &r.client else &r.server).datagrams <= i) break;
        }
        try testing.expect(i > 2);
    }
}

test "many Initial packets in one datagram draw one ACK" {
    try support.skipUnsupported();
    const id = try support.Identity.create();
    defer id.deinit();
    var r: Run = undefined;
    try r.start(&id, .{});
    defer r.stop();
    const s = try r.accept();
    const c = r.pair.conn;

    // To the client, which pads each ACK to 1200 bytes. It has not read the
    // server's flight, so it still has its Initial keys.
    var to_client: std.ArrayList(u8) = .empty;
    defer to_client.deinit(a);
    for (0..20) |i| try appendPing(&to_client, s, initialKeys(c, .server), @intCast(100 + i), 65);
    var before = r.client.datagrams;
    r.pair.client.testInject(c.peer, to_client.items);
    try testing.expectEqual(before + 1, r.client.datagrams);
    try testing.expectEqual(@as(u64, 119), c.pn_initial.max);

    // To the server. The last packet is damaged: the ACK for the others still
    // goes out.
    var to_server: std.ArrayList(u8) = .empty;
    defer to_server.deinit(a);
    for (0..20) |i| try appendPing(&to_server, c, initialKeys(c, .client), @intCast(100 + i), 65);
    to_server.items[to_server.items.len - 1] ^= 1;
    const counted = s.bytes_rx_unvalidated;
    before = r.server.datagrams;
    r.inject(to_server.items);
    try testing.expectEqual(before + 1, r.server.datagrams);
    try testing.expectEqual(@as(u64, 118), s.pn_initial.max);
    // The whole datagram counts as received, once.
    try testing.expectEqual(counted + to_server.items.len, s.bytes_rx_unvalidated);
}

test "a packet of an unknown version behind another packet draws no Version Negotiation" {
    try support.skipUnsupported();
    const id = try support.Identity.create();
    defer id.deinit();
    var r: Run = undefined;
    try r.start(&id, .{});
    defer r.stop();
    const s = try r.accept();
    const c = r.pair.conn;
    try testing.expectEqual(@as(usize, 8), c.peer_initial_dcid.len);
    var datagram: std.ArrayList(u8) = .empty;
    defer datagram.deinit(a);
    try appendPing(&datagram, c, initialKeys(c, .client), 100, 1200);
    try appendEmptyPacket(&datagram, 0xc0, 0x0a0a0a0a, std.mem.readInt(u64, c.peer_initial_dcid.bytes[0..8], .big));
    r.inject(datagram.items);
    // The connection counted all that went out.
    try testing.expectEqual(r.server.sent, s.bytes_tx_unvalidated);
}

test "Version Negotiation packets draw nothing from a server" {
    try support.skipUnsupported();
    const id = try support.Identity.create();
    defer id.deinit();
    var r: Run = undefined;
    try r.start(&id, .{});
    defer r.stop();
    const s = try r.accept();
    r.pair.server.cfg.compatible_vn = true;
    const dcid = r.pair.conn.peer_initial_dcid;
    const vn = try packet.encodeVersionNegotiation(a, dcid.bytes[0..dcid.len], "12345678", &.{packet.QUIC_V2});
    defer a.free(vn);
    try testing.expectEqual(@as(usize, 27), vn.len);
    const before = .{ r.server.sent, s.pn_initial_tx, s.version };
    for (0..20) |_| r.inject(vn);
    try testing.expectEqual(before, .{ r.server.sent, s.pn_initial_tx, s.version });
    try testing.expectEqual(@as(usize, 0), r.server.excess);
}

test "a client ignores Version Negotiation after any other packet" {
    try support.skipUnsupported();
    const id = try support.Identity.create();
    defer id.deinit();
    var r: Run = undefined;
    try r.start(&id, .{});
    defer r.stop();
    const s = try r.accept();
    const c = r.pair.conn;
    r.pair.client.cfg.compatible_vn = true;
    const vn = try packet.encodeVersionNegotiation(a, c.our_scid.bytes[0..c.our_scid.len], "12345678", &.{packet.QUIC_V2});
    defer a.free(vn);
    var ping: std.ArrayList(u8) = .empty;
    defer ping.deinit(a);
    try appendPing(&ping, s, initialKeys(c, .server), 100, 65);
    r.pair.client.testInject(c.peer, ping.items);
    try testing.expect(c.pn_initial.have_any);
    const sent = r.client.sent;
    r.pair.client.testInject(c.peer, vn);
    try testing.expectEqual(packet.QUIC_V1, c.version);
    try testing.expectEqual(sent, r.client.sent);
    try r.complete();
    r.pair.client.testInject(c.peer, vn);
    try testing.expectEqual(packet.QUIC_V1, c.version);
}

/// A long header packet of 17 bytes with nothing in it.
fn appendEmptyPacket(out: *std.ArrayList(u8), first: u8, version: u32, dcid: u64) !void {
    var bytes: [17]u8 = @splat(0);
    bytes[0] = first;
    std.mem.writeInt(u32, bytes[1..5], version, .big);
    bytes[5] = 8;
    std.mem.writeInt(u64, bytes[6..14], dcid, .big);
    // No source connection ID, no token, Length 0.
    try out.appendSlice(a, &bytes);
}

/// A server alone, for datagrams that belong to no connection.
const Lone = struct {
    ep: Endpoint,
    meter: Meter,

    fn start(self: *Lone, enable_retry: bool) !void {
        const cfg: support.api.QuicConfig = .{ .alpn = &support.alpn, .exempt_localhost = false, .enable_retry = enable_retry, .inline_server_cert_der = &.{0} };
        self.ep = try Endpoint.init(a, "127.0.0.1:0", &cfg);
        self.meter.drop = null;
        self.meter.install(&self.ep);
    }

    fn stop(self: *Lone) void {
        self.ep.transport = self.meter.inner;
        self.ep.deinit();
    }

    fn inject(self: *Lone, datagram: []const u8) void {
        self.meter.arrived(datagram);
        self.ep.testInject(SockAddr.ipv4(127, 0, 0, 1, 9), datagram);
    }
};

test "a datagram draws at most one stateless reply" {
    const unknown_version = 0x0a0a0a0a;
    for ([_]u32{ packet.QUIC_V1, unknown_version }) |version| for ([_]bool{ false, true }) |same_id| {
        errdefer std.debug.print("version {x}, one connection ID: {}\n", .{ version, same_id });
        var s: Lone = undefined;
        try s.start(true);
        defer s.stop();
        var datagram: std.ArrayList(u8) = .empty;
        defer datagram.deinit(a);
        for (0..71) |i| try appendEmptyPacket(&datagram, 0xc0, version, if (same_id) 1 else i);
        try testing.expectEqual(@as(usize, 1207), datagram.items.len);
        s.inject(datagram.items);
        try testing.expectEqual(@as(usize, 1), s.meter.datagrams);
        try testing.expectEqual(@as(usize, 0), s.meter.excess);
        try testing.expectEqual(@as(usize, 0), s.ep.conns.count());
    };
}

test "an Initial packet in a small datagram draws no Retry behind another packet" {
    var s: Lone = undefined;
    try s.start(true);
    defer s.stop();
    var datagram: std.ArrayList(u8) = .empty;
    defer datagram.deinit(a);
    try appendEmptyPacket(&datagram, 0xe0, packet.QUIC_V1, 1);
    _ = datagram.pop(); // a Handshake packet has no token length
    try appendEmptyPacket(&datagram, 0xc0, packet.QUIC_V1, 1);
    s.inject(datagram.items);
    try testing.expectEqual(@as(usize, 0), s.meter.datagrams);
}

test "packets for another connection ID than the first in the datagram are ignored" {
    var s: Lone = undefined;
    try s.start(false);
    defer s.stop();
    var datagram: std.ArrayList(u8) = .empty;
    defer datagram.deinit(a);
    for (0..71) |i| try appendEmptyPacket(&datagram, 0xc0, packet.QUIC_V1, i);
    s.inject(datagram.items);
    // One connection has two entries.
    try testing.expectEqual(@as(usize, 2), s.ep.conns.count());
}
