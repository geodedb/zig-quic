// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 CodePros
//
//! A server follows its peer to a new address only when a packet from there
//! has authenticated, carries more than path probes, and has the highest
//! packet number so far (RFC 9000 §9.1 to §9.3). Until the new address is
//! validated the server sends it at most three times what it received.
//!
//! The tests run real endpoints over loopback. After the handshake they hand
//! the server datagrams with chosen source addresses, without polling, so the
//! result does not depend on the speed of the host.

const std = @import("std");
const testing = std.testing;
const support = @import("peer_auth_support.zig");
const frame = @import("quic_frame");
const packet = @import("quic_packet");

const a = testing.allocator;
const api = support.api;
const Endpoint = api.QuicEndpoint;
const Connection = api.Connection;
const SockAddr = @FieldType(Connection, "peer");

const ping = [_]u8{0x01};

fn address(port: u16) SockAddr {
    return SockAddr.ipv4(127, 0, 0, 2, port);
}

fn hash(bytes: []const u8) u64 {
    return std.hash.Wyhash.hash(0, bytes);
}

fn addressHash(addr: SockAddr) u64 {
    return hash(std.mem.asBytes(&addr.storage)[0..addr.len]);
}

/// A client and a server with a confirmed handshake and nothing in transit.
const Setup = struct {
    id: support.Identity,
    anchors: [1][]const u8,
    pair: support.Pair,
    server: *Endpoint,
    /// The server's connection.
    conn: *Connection,
    home: SockAddr,

    const Options = struct { disable_active_migration: bool = false, enable_retry: bool = true };

    fn init(self: *Setup, options: Options) !void {
        self.id = try support.Identity.create();
        errdefer self.id.deinit();
        self.anchors = .{self.id.ca};
        self.pair = .{
            .server_cfg = .{
                .alpn = &support.alpn,
                .inline_server_cert_der = self.id.cert,
                .inline_server_priv_p256 = self.id.key,
                .exempt_localhost = false,
                .disable_active_migration = options.disable_active_migration,
                .enable_retry = options.enable_retry,
                // Makes the server record when it last heard from the peer.
                .dead_conn_reap_ms = std.time.ms_per_hour,
            },
            .client_cfg = .{ .alpn = &support.alpn, .inline_ca_chain_der = &self.anchors },
        };
        try self.pair.start();
        errdefer self.pair.stop();
        const deadline = support.nowMs() + support.exchange_timeout_ms;
        while (!self.pair.conn.handshake_done_seen) {
            if (support.nowMs() > deadline) return error.HandshakeTimeout;
            try self.pair.poll();
        }
        // Let the acknowledgments and new connection IDs arrive.
        for (0..10) |_| try self.pair.poll();
        self.server = &self.pair.server;
        self.conn = self.pair.accepted orelse return error.NotAccepted;
        self.home = self.conn.peer;
        try testing.expect(self.conn.address_validated);
        self.server.test_capture_enabled = true;
    }

    fn deinit(self: *Setup) void {
        self.server.captureClear();
        self.pair.stop();
        self.id.deinit();
    }

    /// The client's next 1-RTT packet. The caller owns it.
    fn clientPacket(self: *Setup, frames: []const u8) ![]u8 {
        return self.clientPacketTo(self.pair.conn.shortHeaderDcid(), frames);
    }

    fn clientPacketTo(self: *Setup, dcid: []const u8, frames: []const u8) ![]u8 {
        const c = self.pair.conn;
        const pn = c.pn_app_tx;
        c.pn_app_tx += 1;
        return packet.encodeShortProtected(a, dcid, pn, 2, frames, c.app_tx_keys.?, c.tx_key_phase);
    }

    fn deliver(self: *Setup, from: SockAddr, frames: []const u8) !usize {
        const pkt = try self.clientPacket(frames);
        defer a.free(pkt);
        self.server.testInject(from, pkt);
        return pkt.len;
    }

    /// Connect `client` too, and return the server's connection.
    fn acceptFrom(self: *Setup, client: *Endpoint) !*Connection {
        var buf: [32]u8 = undefined;
        const addr = try std.fmt.bufPrint(&buf, "127.0.0.1:{d}", .{api.getPort(self.server)});
        const c = try api.connect(client, addr, support.server_name);
        const deadline = support.nowMs() + support.exchange_timeout_ms;
        while (!c.handshake_done_seen) {
            if (support.nowMs() > deadline) return error.HandshakeTimeout;
            try self.pair.pollServer();
            _ = try client.pollWithStats(1);
        }
        return self.server.popAccepted() orelse error.NotAccepted;
    }

    fn at(self: *const Setup, addr: SockAddr) bool {
        return SockAddr.eq(&self.conn.peer, &addr);
    }

    /// Bytes that the server sent to `addr` since the last call.
    fn takeSentTo(self: *Setup, addr: SockAddr) usize {
        var sent: usize = 0;
        for (self.server.captures.items) |item| {
            if (SockAddr.eq(&item.peer, &addr)) sent += item.bytes.len;
        }
        self.server.captureClear();
        return sent;
    }

    /// Number of peer addresses in the connection map.
    fn mappedAddresses(self: *const Setup) !usize {
        var seen: std.AutoHashMap(u64, void) = .init(a);
        defer seen.deinit();
        var it = self.server.conns.keyIterator();
        while (it.next()) |key| try seen.put(key.peer_hash, {});
        return seen.count();
    }

    fn answerChallenge(self: *Setup, from: SockAddr) !void {
        _ = try self.deliver(from, &pathResponse(self.conn.path_challenge_data));
    }
};

fn pathResponse(data: [8]u8) [9]u8 {
    return .{0x1b} ++ data;
}

/// A 0-RTT packet, which the server skips, with `short` behind it.
fn coalesced(dcid: []const u8, short: []const u8) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(a);
    try out.appendSlice(a, &.{ 0xd0, 0, 0, 0, 1, @intCast(dcid.len) });
    try out.appendSlice(a, dcid);
    try out.appendSlice(a, &([_]u8{ 0, 20 } ++ .{0} ** 20)); // no SCID, length 20
    try out.appendSlice(a, short);
    return out.toOwnedSlice(a);
}

/// What a packet that does not count must leave as it is.
const Snapshot = struct {
    address_validated: bool,
    pending: bool,
    entries: u32,
    rx_credit: u64,
    last_rx_ns: i64,
    ecn: @FieldType(Connection, "ecn_app"),
    largest_received: u64,
    packets_sent: u64,

    fn of(s: *const Setup) Snapshot {
        return .{
            .address_validated = s.conn.address_validated,
            .pending = s.conn.path_validation_pending,
            .entries = s.server.conns.count(),
            .rx_credit = s.conn.bytes_rx_unvalidated,
            .last_rx_ns = s.conn.idle.last_rx_ns.load(.monotonic),
            .ecn = s.conn.ecn_app,
            .largest_received = s.conn.pn_app.max,
            .packets_sent = s.conn.pn_app_tx,
        };
    }
};

fn expectUnchanged(s: *Setup, before: Snapshot, peer: SockAddr) !void {
    try testing.expect(s.at(peer));
    try testing.expectEqual(before, Snapshot.of(s));
    try testing.expectEqual(@as(usize, 0), s.server.captureLen());
}

test "a packet from a new address that does not authenticate changes nothing" {
    try support.skipUnsupported();
    var s: Setup = undefined;
    try s.init(.{});
    defer s.deinit();
    // The usual address is in the route cache.
    _ = try s.deliver(s.home, &ping);
    s.server.captureClear();
    const before = Snapshot.of(&s);

    const pkt = try s.clientPacket(&ping);
    defer a.free(pkt);
    pkt[pkt.len - 1] ^= 1;
    const ce_mark = 3;
    s.server.testInjectWithEcn(address(4001), pkt, ce_mark);
    try expectUnchanged(&s, before, s.home);

    const behind = try coalesced(s.pair.conn.shortHeaderDcid(), pkt);
    defer a.free(behind);
    s.server.testInjectWithEcn(address(4002), behind, ce_mark);
    try expectUnchanged(&s, before, s.home);
}

test "a stateless reset counts only from the peer's address" {
    try support.skipUnsupported();
    var s: Setup = undefined;
    try s.init(.{});
    defer s.deinit();
    const token = [_]u8{0x5a} ** 16;
    try s.conn.reset_tokens.append(a, .{ .sequence = 900, .token = token });
    const dcid = s.pair.conn.shortHeaderDcid();
    var reset: [64]u8 = .{0x33} ** 64;
    reset[0] = 0x40;
    @memcpy(reset[1..][0..dcid.len], dcid);
    @memcpy(reset[reset.len - 16 ..], &token);

    s.server.testInject(address(4001), &reset);
    try testing.expect(!s.conn.closed);
    s.server.testInject(s.home, &reset);
    try testing.expect(s.conn.closed);
}

test "an authenticated packet moves the connection and starts validation" {
    try support.skipUnsupported();
    var s: Setup = undefined;
    try s.init(.{});
    defer s.deinit();

    const len = try s.deliver(address(4001), &ping);
    try testing.expect(s.at(address(4001)));
    try testing.expect(!s.conn.address_validated);
    try testing.expect(s.conn.path_validation_pending);
    // Exactly this packet counts for the new address.
    try testing.expectEqual(@as(u64, len), s.conn.bytes_rx_unvalidated);
    try testing.expect(s.takeSentTo(address(4001)) > 0);

    try s.answerChallenge(address(4001));
    try testing.expect(s.conn.address_validated);
    try testing.expect(!s.conn.path_validation_pending);
}

test "an authenticated packet behind another in its datagram moves the connection" {
    try support.skipUnsupported();
    var s: Setup = undefined;
    try s.init(.{});
    defer s.deinit();
    const pkt = try s.clientPacket(&ping);
    defer a.free(pkt);
    const datagram = try coalesced(s.pair.conn.shortHeaderDcid(), pkt);
    defer a.free(datagram);
    s.server.testInject(address(4001), datagram);
    try testing.expect(s.at(address(4001)));
    try testing.expect(s.conn.path_validation_pending);
}

test "a duplicate or reordered packet does not move the connection" {
    try support.skipUnsupported();
    var s: Setup = undefined;
    try s.init(.{});
    defer s.deinit();
    const late = try s.clientPacket(&ping);
    defer a.free(late);
    const newest = try s.clientPacket(&ping);
    defer a.free(newest);
    s.server.testInject(s.home, newest);
    const entries = s.server.conns.count();
    s.server.captureClear();

    for ([_][]const u8{ newest, late }) |pkt| {
        s.server.testInject(address(4001), pkt);
        try testing.expect(s.at(s.home));
        try testing.expect(s.conn.address_validated);
        try testing.expect(!s.conn.path_validation_pending);
        try testing.expectEqual(entries, s.server.conns.count());
        try testing.expectEqual(@as(usize, 0), s.takeSentTo(address(4001)));
    }
}

test "a probing packet is answered where it came from and does not move the connection" {
    try support.skipUnsupported();
    var s: Setup = undefined;
    try s.init(.{});
    defer s.deinit();
    const entries = s.server.conns.count();
    const data = "pathdata".*;
    // PATH_CHALLENGE and PADDING are probing frames (RFC 9000 §9.1).
    _ = try s.deliver(address(4001), &(.{0x1a} ++ data ++ .{ 0, 0, 0 }));
    try testing.expect(s.at(s.home));
    try testing.expect(s.conn.address_validated);
    try testing.expectEqual(entries, s.server.conns.count());

    var answered = false;
    for (s.server.captures.items) |item| {
        if (!SockAddr.eq(&item.peer, &address(4001))) continue;
        const opened = try packet.decodeShortProtected(a, item.bytes, s.conn.shortHeaderDcid().len, s.conn.app_tx_keys.?, s.conn.pn_app_tx - 1);
        defer a.free(opened.payload);
        const first = try frame.decodeOne(opened.payload);
        // Everything else goes to the address in use.
        try testing.expect(first.f == .path_response);
        try testing.expectEqual(data, first.f.path_response);
        answered = true;
    }
    try testing.expect(answered);

    // The same frame with a non-probing one behind it does move it.
    _ = try s.deliver(address(4001), &(.{0x1a} ++ data ++ ping));
    try testing.expect(s.at(address(4001)));
}

test "a packet gets one PATH_RESPONSE, for its last PATH_CHALLENGE" {
    try support.skipUnsupported();
    var s: Setup = undefined;
    try s.init(.{});
    defer s.deinit();
    const count = 120;
    var frames: [count * 9]u8 = undefined;
    for (0..count) |i| frames[i * 9 ..][0..9].* = .{0x1a} ++ .{@as(u8, @intCast(i))} ** 8;
    for ([_]SockAddr{ address(4001), s.home }) |from| {
        s.server.captureClear();
        const len = try s.deliver(from, &frames);
        var responses: usize = 0;
        for (s.server.captures.items) |item| {
            if (!SockAddr.eq(&item.peer, &from)) continue;
            const opened = try packet.decodeShortProtected(a, item.bytes, s.conn.shortHeaderDcid().len, s.conn.app_tx_keys.?, s.conn.pn_app_tx - 1);
            defer a.free(opened.payload);
            const first = try frame.decodeOne(opened.payload);
            if (first.f != .path_response) continue;
            try testing.expectEqual([_]u8{count - 1} ** 8, first.f.path_response);
            try testing.expect(item.bytes.len <= 3 * len);
            responses += 1;
        }
        try testing.expectEqual(@as(usize, 1), responses);
    }
}

test "PATH_RESPONSE counts for the limit of an address that is not validated" {
    try support.skipUnsupported();
    var s: Setup = undefined;
    try s.init(.{});
    defer s.deinit();
    _ = try s.deliver(address(4001), &ping);
    const challenge = .{0x1a} ++ "pathdata".*;
    const before = s.conn.bytes_tx_unvalidated;
    s.server.captureClear();
    _ = try s.deliver(address(4001), &challenge);
    try testing.expect(s.takeSentTo(address(4001)) > 0);
    try testing.expect(s.conn.bytes_tx_unvalidated > before);

    s.conn.bytes_tx_unvalidated = 1 << 20;
    const pn = s.conn.pn_app_tx;
    const pkt = try s.clientPacket(&challenge);
    defer a.free(pkt);
    s.server.testInject(address(4001), pkt);
    for (s.server.captures.items) |item| {
        const opened = try packet.decodeShortProtected(a, item.bytes, s.conn.shortHeaderDcid().len, s.conn.app_tx_keys.?, pn);
        defer a.free(opened.payload);
        try testing.expect((try frame.decodeOne(opened.payload)).f != .path_response);
    }
}

test "frames behind CONNECTION_CLOSE are not processed" {
    try support.skipUnsupported();
    var s: Setup = undefined;
    try s.init(.{});
    defer s.deinit();
    s.server.captureClear();
    _ = try s.deliver(s.home, &(.{ 0x1c, 0, 0, 0, 0x1a } ++ "pathdata".* ++ .{ 0x08, 0, 'x' }));
    try testing.expect(s.conn.closed);
    try testing.expectEqual(@as(usize, 0), s.server.captureLen());
    try testing.expectError(error.ConnectionClosed, s.conn.acceptStream());
}

test "many source ports leave a bounded number of map entries" {
    try support.skipUnsupported();
    var s: Setup = undefined;
    try s.init(.{});
    defer s.deinit();
    const entries = s.server.conns.count();
    for (0..1000) |i| {
        const from = address(@intCast(10_000 + i));
        _ = try s.deliver(from, &ping);
        try testing.expect(s.at(from));
        // The entries of the validated address and one for the current one.
        try testing.expectEqual(entries + 1, s.server.conns.count());
        try testing.expectEqual(@as(usize, 2), try s.mappedAddresses());
        s.server.captureClear();
    }
    // Validation ends the use of the old address.
    try s.answerChallenge(address(10_999));
    try testing.expect(s.conn.address_validated);
    try testing.expectEqual(@as(usize, 1), try s.mappedAddresses());
    // The old address is now a new one like any other.
    _ = try s.deliver(s.home, &ping);
    try testing.expect(s.at(s.home));
    try testing.expect(!s.conn.address_validated);
    try testing.expectEqual(@as(usize, 2), try s.mappedAddresses());
}

test "a packet from the last validated address moves the connection back" {
    try support.skipUnsupported();
    var s: Setup = undefined;
    try s.init(.{});
    defer s.deinit();
    _ = try s.deliver(address(4001), &ping);
    _ = try s.deliver(address(4002), &ping);
    try testing.expect(s.at(address(4002)));
    _ = try s.deliver(s.home, &ping);
    try testing.expect(s.at(s.home));
    try testing.expect(s.conn.address_validated);
    try testing.expect(!s.conn.path_validation_pending);
    try testing.expectEqual(@as(usize, 1), try s.mappedAddresses());
    _ = try s.deliver(s.home, &ping);
    try testing.expect(s.at(s.home));
}

test "PATH_RESPONSE counts only for the challenge of the current path" {
    try support.skipUnsupported();
    var s: Setup = undefined;
    try s.init(.{});
    defer s.deinit();
    _ = try s.deliver(address(4001), &ping);
    const first = s.conn.path_challenge_data;
    _ = try s.deliver(address(4002), &ping);
    const second = s.conn.path_challenge_data;
    try testing.expect(!std.mem.eql(u8, &first, &second));

    var wrong = second;
    wrong[7] ^= 1;
    for ([_][8]u8{ first, wrong, .{0} ** 8 }) |data| {
        _ = try s.deliver(address(4002), &pathResponse(data));
        try testing.expect(!s.conn.address_validated);
        try testing.expect(s.conn.path_validation_pending);
    }
    // It counts from any address (RFC 9000 §8.2.3).
    _ = try s.deliver(address(4003), &pathResponse(second));
    try testing.expect(s.at(address(4002)));
    try testing.expect(s.conn.address_validated);
}

test "a moved connection is found by the connection ID that the peer uses" {
    try support.skipUnsupported();
    var s: Setup = undefined;
    try s.init(.{});
    defer s.deinit();
    const used = s.pair.conn.shortHeaderDcid();
    const other = for (&s.conn.local_cids) |*local| {
        const cid = local.cid.bytes[0..local.cid.len];
        if (local.in_use and !std.mem.eql(u8, cid, used)) break cid;
    } else return error.NoOtherConnectionId;

    const pkt = try s.clientPacketTo(other, &ping);
    defer a.free(pkt);
    s.server.testInject(address(4001), pkt);
    try testing.expect(s.at(address(4001)));
    const found = s.server.conns.get(.{ .peer_hash = addressHash(address(4001)), .dcid_hash = hash(other) });
    try testing.expect(found == s.conn);
}

test "a connection leaves no map entry behind, wherever it moved before" {
    try support.skipUnsupported();
    // Ports to send from, 0 for the first address. The connection ID changes
    // with each address, as it should (RFC 9000 §9.5).
    const routes = [_][]const u16{ &.{}, &.{4001}, &.{ 4001, 4002 }, &.{ 4001, 0 }, &.{ 4001, 4002, 0, 4003 } };
    for (routes) |route| for ([_]bool{ false, true }) |validate| for ([_]bool{ false, true }) |close| {
        var s: Setup = undefined;
        try s.init(.{});
        defer s.deinit();
        var used: usize = 0;
        for (route) |port| {
            const from = if (port == 0) s.home else address(port);
            used += 1;
            while (!s.conn.local_cids[used].in_use) used += 1;
            const pkt = try s.clientPacketTo(s.conn.local_cids[used].cid.bytes[0..8], &ping);
            defer a.free(pkt);
            s.server.testInject(from, pkt);
            try testing.expect(s.at(from));
            if (validate and !s.conn.address_validated) try s.answerChallenge(from);
        }
        if (close) {
            s.conn.markClosed();
            s.server.forceExpireAllTimers();
            try testing.expectEqual(@as(usize, 0), s.server.conns.count());
        }
        const io = std.Io.Threaded.global_single_threaded.io();
        s.server.mu.lockUncancelable(io);
        api.destroy(s.server, s.conn);
        s.server.mu.unlock(io);
        try testing.expectEqual(@as(usize, 0), s.server.conns.count());
        try testing.expectEqual(@as(usize, 0), s.server.local_cids.count());
    };
}

test "disable_active_migration refuses a new address" {
    try support.skipUnsupported();
    var s: Setup = undefined;
    try s.init(.{ .disable_active_migration = true });
    defer s.deinit();
    s.server.captureClear();
    const before = Snapshot.of(&s);
    _ = try s.deliver(address(4001), &ping);
    try expectUnchanged(&s, before, s.home);
    _ = try s.deliver(s.home, &ping);
    try testing.expect(s.conn.pn_app.max > before.largest_received);
}

test "a client discards packets from an unknown server address" {
    try support.skipUnsupported();
    var s: Setup = undefined;
    try s.init(.{});
    defer s.deinit();
    const client = s.pair.conn;
    const known = client.peer;
    const largest = client.pn_app.max;
    const pkt = try packet.encodeShortProtected(a, s.conn.shortHeaderDcid(), s.conn.pn_app_tx, 2, &ping, s.conn.app_tx_keys.?, s.conn.tx_key_phase);
    defer a.free(pkt);
    s.pair.client.testInject(address(4001), pkt);
    try testing.expect(SockAddr.eq(&known, &client.peer));
    try testing.expectEqual(largest, client.pn_app.max);
    s.pair.client.testInject(known, pkt);
    try testing.expect(client.pn_app.max > largest);
}

/// Gives the client another address in the eyes of the server, as a NAT does
/// that lost its mapping. What the server sends to the old one is lost.
const Nat = struct {
    ep: *Endpoint,
    inner: Transport,
    client: SockAddr,
    mapped: SockAddr,
    /// Bytes from and to the client on the new mapping.
    received: usize = 0,
    sent: usize = 0,

    const Transport = @FieldType(Endpoint, "transport");
    const RecvResult = @typeInfo(@typeInfo(@typeInfo(@FieldType(Transport, "recvFn")).pointer.child).@"fn".return_type.?).error_union.payload;

    fn install(self: *Nat, ep: *Endpoint, client: SockAddr, mapped: SockAddr) void {
        self.* = .{ .ep = ep, .inner = ep.transport, .client = client, .mapped = mapped };
        ep.transport.context = @ptrCast(self);
        ep.transport.sendFn = send;
        ep.transport.sendBatchFn = null;
        ep.transport.recvFn = recv;
        ep.transport.recvBatchFn = null;
        ep.transport.pollFn = poll;
        ep.transport.getLocalAddrFn = localAddr;
    }

    fn remove(self: *Nat) void {
        self.ep.transport = self.inner;
    }

    fn from(raw: *anyopaque) *Nat {
        return @ptrCast(@alignCast(raw));
    }

    fn send(raw: *anyopaque, peer: SockAddr, data: []const u8) anyerror!usize {
        const self = from(raw);
        if (!SockAddr.eq(&peer, &self.mapped)) return data.len;
        self.sent += data.len;
        return self.inner.send(self.client, data);
    }

    fn recv(raw: *anyopaque, buf: []u8) anyerror!RecvResult {
        const self = from(raw);
        var result = try self.inner.recv(buf);
        self.received += result.n;
        result.peer = self.mapped;
        return result;
    }

    fn poll(raw: *anyopaque, timeout_ms: i32) anyerror!void {
        return from(raw).inner.poll(timeout_ms);
    }

    fn localAddr(raw: *anyopaque) anyerror!SockAddr {
        return from(raw).inner.getLocalAddr();
    }
};

test "a client whose port changes keeps its connection" {
    try support.skipUnsupported();
    var s: Setup = undefined;
    try s.init(.{});
    defer s.deinit();
    var nat: Nat = undefined;
    nat.install(s.server, s.home, address(4001));
    defer nat.remove();

    const stream = try api.openStream(s.pair.conn, true);
    try testing.expectEqual(@as(usize, 5), try api.writeStream(s.pair.conn, stream, "hello", true));
    var buf: [16]u8 = undefined;
    var got: usize = 0;
    var asked: ?api.QuicStreamId = null;
    var answered = false;
    const deadline = support.nowMs() + support.exchange_timeout_ms;
    while (got == 0 or !s.conn.address_validated) {
        if (support.nowMs() > deadline) return error.ExchangeTimeout;
        try s.pair.poll();
        if (!s.conn.address_validated) try testing.expect(nat.sent <= 3 * nat.received);
        if (asked == null) {
            const accepted = api.acceptStream(s.conn) catch continue;
            const n = api.readStream(s.conn, accepted, &buf) catch continue;
            try testing.expectEqualStrings("hello", buf[0..n]);
            asked = accepted;
        }
        if (!answered) {
            const n = api.writeStream(s.conn, asked.?, "world", true) catch |err| switch (err) {
                // No room below the limit until the address is validated.
                error.WouldBlock => continue,
                else => return err,
            };
            try testing.expectEqual(@as(usize, 5), n);
            answered = true;
        }
        got = api.readStream(s.pair.conn, stream, &buf) catch 0;
    }
    try testing.expectEqualStrings("world", buf[0..got]);
    try testing.expect(s.at(address(4001)));
    try testing.expectEqual(@as(usize, 1), try s.mappedAddresses());
}

/// Delivers every fourth packet, each from an address of its own.
const Worker = struct {
    server: *Endpoint,
    packets: []const []u8,
    first: usize,

    fn run(self: Worker) void {
        var i = self.first;
        while (i < self.packets.len) : (i += 4) {
            self.server.testInject(address(@intCast(20_000 + i)), self.packets[i]);
            _ = self.server.pollWithStats(0) catch |err| std.debug.panic("poll: {}", .{err});
        }
    }
};

test "several workers can move one connection" {
    try support.skipUnsupported();
    var s: Setup = undefined;
    try s.init(.{});
    defer s.deinit();
    const entries = s.server.conns.count();
    var packets: [200][]u8 = undefined;
    var made: usize = 0;
    defer for (packets[0..made]) |pkt| a.free(pkt);
    for (&packets) |*pkt| {
        pkt.* = try s.clientPacket(&ping);
        made += 1;
    }
    var threads: [4]std.Thread = undefined;
    var started: usize = 0;
    {
        defer for (threads[0..started]) |thread| thread.join();
        for (&threads, 0..) |*thread, first| {
            thread.* = try std.Thread.spawn(.{}, Worker.run, .{Worker{ .server = s.server, .packets = &packets, .first = first }});
            started += 1;
        }
    }
    // The highest packet number wins, whatever the order.
    try testing.expect(s.at(address(20_000 + packets.len - 1)));
    try testing.expect(s.server.conns.count() <= entries + 1);
}

// Validation of the new address (RFC 9000 §8.2, §9.3.2) and the congestion
// state (§9.4). forceExpireAllTimers stands for the passage of time.

/// The data of the PATH_CHALLENGE frames sent to `addr` since the last call.
fn takeChallenges(s: *Setup, addr: SockAddr, out: *std.ArrayList([8]u8)) !void {
    for (s.server.captures.items) |item| {
        if (!SockAddr.eq(&item.peer, &addr) or item.bytes[0] & 0x80 != 0) continue;
        const opened = try packet.decodeShortProtected(a, item.bytes, s.conn.shortHeaderDcid().len, s.conn.app_tx_keys.?, s.conn.pn_app_tx - 1);
        defer a.free(opened.payload);
        const first = try frame.decodeOne(opened.payload);
        if (first.f == .path_challenge) try out.append(a, first.f.path_challenge);
    }
    s.server.captureClear();
}

test "a lost PATH_CHALLENGE is sent again and either one can be answered" {
    try support.skipUnsupported();
    var s: Setup = undefined;
    try s.init(.{});
    defer s.deinit();
    var challenges: std.ArrayList([8]u8) = .empty;
    defer challenges.deinit(a);
    // Large enough that three times its bytes hold both challenges.
    _ = try s.deliver(address(4001), &(ping ++ [_]u8{0} ** 100));
    try takeChallenges(&s, address(4001), &challenges);
    try testing.expectEqual(@as(usize, 1), challenges.items.len);
    s.server.forceExpireAllTimers();
    try takeChallenges(&s, address(4001), &challenges);
    try testing.expectEqual(@as(usize, 2), challenges.items.len);
    // Each one has its own data (§8.2.1).
    try testing.expect(!std.mem.eql(u8, &challenges.items[0], &challenges.items[1]));

    _ = try s.deliver(address(4001), &pathResponse(challenges.items[0]));
    try testing.expect(s.conn.address_validated);
    // That ends it.
    s.server.captureClear();
    s.server.forceExpireAllTimers();
    try takeChallenges(&s, address(4001), &challenges);
    try testing.expectEqual(@as(usize, 2), challenges.items.len);
    try testing.expect(s.at(address(4001)));
}

test "validation that fails returns to the last validated address" {
    try support.skipUnsupported();
    var s: Setup = undefined;
    try s.init(.{});
    defer s.deinit();
    const cwnd = s.conn.rec.cc.cwnd;
    _ = try s.deliver(address(4001), &ping);
    for (0..2) |_| {
        s.server.forceExpireAllTimers();
        try testing.expect(s.at(address(4001)));
        try testing.expect(s.conn.path_validation_pending);
    }
    const last = s.conn.path_challenge_data;
    s.server.forceExpireAllTimers();
    try testing.expect(s.at(s.home));
    try testing.expect(s.conn.address_validated);
    try testing.expect(!s.conn.path_validation_pending);
    try testing.expect(!s.conn.closed);
    try testing.expectEqual(@as(usize, 1), try s.mappedAddresses());
    // The state of the old path was kept for it.
    try testing.expectEqual(cwnd, s.conn.rec.cc.cwnd);

    // An answer that comes too late changes nothing.
    _ = try s.deliver(s.home, &pathResponse(last));
    try testing.expect(s.at(s.home));
    // The peer can still move.
    _ = try s.deliver(address(4001), &ping);
    try testing.expect(s.at(address(4001)));
    try testing.expect(s.conn.path_validation_pending);
}

test "validation that fails without a validated address ends the connection silently" {
    try support.skipUnsupported();
    var s: Setup = undefined;
    try s.init(.{});
    defer s.deinit();
    s.conn.address_validated = false;
    _ = try s.deliver(address(4001), &ping);
    for (0..2) |_| s.server.forceExpireAllTimers();
    const sent = s.conn.pn_app_tx;
    // The application holds the connection, so it is closed but not freed.
    s.server.forceExpireAllTimers();
    try testing.expect(s.conn.closed);
    try testing.expectEqual(sent, s.conn.pn_app_tx);
}

test "a PATH_CHALLENGE that the limit refuses is not an attempt, and validation still ends" {
    try support.skipUnsupported();
    var s: Setup = undefined;
    try s.init(.{});
    defer s.deinit();
    var challenges: std.ArrayList([8]u8) = .empty;
    defer challenges.deinit(a);
    _ = try s.deliver(address(4001), &ping);
    try takeChallenges(&s, address(4001), &challenges);
    try testing.expectEqual(@as(u8, 1), s.conn.path_validation_attempts);

    s.conn.bytes_tx_unvalidated = 4 * s.conn.bytes_rx_unvalidated + 3;
    try testing.expect(s.conn.overAmplification());
    s.server.forceExpireAllTimers();
    try testing.expectEqual(@as(usize, 0), s.takeSentTo(address(4001)));
    try testing.expectEqual(@as(u8, 1), s.conn.path_validation_attempts);
    try testing.expect(s.conn.path_validation_pending);
    // The first challenge was sent and can still be answered.
    try testing.expectEqual(challenges.items[0], s.conn.path_challenge_data);

    s.server.forceExpireAllTimers();
    s.server.forceExpireAllTimers();
    try testing.expect(s.at(s.home));
    try testing.expect(s.conn.address_validated);
}

test "polling alone ends validation after its time limit" {
    try support.skipUnsupported();
    var s: Setup = undefined;
    try s.init(.{});
    defer s.deinit();
    // The RTT that a busy host measured could make the PTO many seconds.
    s.conn.rec.rtt = .{};
    const start = support.nowMs();
    _ = try s.deliver(address(4001), &ping);
    while (s.at(address(4001))) {
        if (support.nowMs() - start > support.exchange_timeout_ms) return error.ValidationDidNotEnd;
        try s.pair.pollServer();
    }
    try testing.expect(s.at(s.home));
    // Three times the PTO of a path without RTT samples (§8.2.4), less the
    // resolution of the two clocks. A slow host only makes it longer.
    try testing.expect(support.nowMs() - start >= 3 * 999 - 20);
}

test "a validated address with another IP starts with new congestion and RTT state" {
    try support.skipUnsupported();
    var s: Setup = undefined;
    try s.init(.{});
    defer s.deinit();
    const rec = &s.conn.rec;
    const usual_cwnd = 10 * rec.cc.mds;
    rec.cc.cwnd = 77 * rec.cc.mds;
    try testing.expect(rec.rtt.have_sample);
    // Sent on the old path, acknowledged on the new one.
    const old_pn = 1 << 40;
    try rec.onPacketSent(.Application, old_pn, 1000, true, 1);

    // Only the port changes: the state stays (§9.4).
    const port_only = SockAddr.ipv4(127, 0, 0, 1, 4001);
    _ = try s.deliver(port_only, &ping);
    try s.answerChallenge(port_only);
    try testing.expect(s.conn.address_validated);
    try testing.expectEqual(77 * rec.cc.mds, rec.cc.cwnd);
    try testing.expect(rec.rtt.have_sample);

    // address() is another IP. The state changes with the validation.
    _ = try s.deliver(address(4001), &ping);
    try testing.expectEqual(77 * rec.cc.mds, rec.cc.cwnd);
    try s.answerChallenge(address(4001));
    try testing.expect(s.conn.address_validated);
    try testing.expectEqual(usual_cwnd, rec.cc.cwnd);
    try testing.expectEqual(usual_cwnd, rec.cwndSnapshot());
    try testing.expect(!rec.rtt.have_sample);

    const now: u64 = @intCast(std.Io.Clock.real.now(testing.io).nanoseconds);
    const in_flight = rec.cc.bytes_in_flight;
    _ = rec.onAckReceived(.Application, &.{old_pn}, 0, now);
    // It leaves the flight, with the packets that are now declared lost.
    try testing.expect(rec.cc.bytes_in_flight <= in_flight - 1000);
    try testing.expectEqual(usual_cwnd, rec.cc.cwnd);
    try testing.expect(!rec.rtt.have_sample);
    // A packet of the new path counts.
    try rec.onPacketSent(.Application, old_pn + 1, 1000, true, now);
    _ = rec.onAckReceived(.Application, &.{old_pn + 1}, 0, now + std.time.ns_per_ms);
    try testing.expectEqual(usual_cwnd + 1000, rec.cc.cwnd);
    try testing.expect(rec.rtt.have_sample);
}

// Packets that are copies, and the path that the connection leaves.

test "a client that connects to an IPv4-mapped address hears the server" {
    try support.skipUnsupported();
    if (@import("builtin").os.tag != .linux) return error.SkipZigTest;
    const id = try support.Identity.create();
    defer id.deinit();
    const anchors = [1][]const u8{id.ca};
    var pair = support.Pair{
        .server_cfg = .{ .alpn = &support.alpn, .inline_server_cert_der = id.cert, .inline_server_priv_p256 = id.key },
        .client_cfg = .{ .alpn = &support.alpn, .inline_ca_chain_der = &anchors },
    };
    pair.server = try Endpoint.init(a, "127.0.0.1:0", &pair.server_cfg);
    defer pair.server.deinit();
    pair.client = try Endpoint.init(a, "[::]:0", &pair.client_cfg);
    defer pair.client.deinit();
    var buf: [48]u8 = undefined;
    const addr = try std.fmt.bufPrint(&buf, "[::ffff:127.0.0.1]:{d}", .{api.getPort(&pair.server)});
    pair.conn = try api.connect(&pair.client, addr, support.server_name);
    const deadline = support.nowMs() + support.exchange_timeout_ms;
    // HANDSHAKE_DONE comes in a 1-RTT packet.
    while (!pair.conn.handshake_done_seen) {
        if (support.nowMs() > deadline) return error.HandshakeTimeout;
        try pair.poll();
    }
}

test "the path that the connection leaves is probed too, and the peer can take it back" {
    try support.skipUnsupported();
    var s: Setup = undefined;
    try s.init(.{});
    defer s.deinit();
    var probes: std.ArrayList([8]u8) = .empty;
    defer probes.deinit(a);
    s.server.captureClear();
    // A copy of the client's packet arrives first, from elsewhere.
    const pkt = try s.clientPacket(&ping);
    defer a.free(pkt);
    s.server.testInject(address(4001), pkt);
    s.server.testInject(s.home, pkt);
    try testing.expect(s.at(address(4001)));

    // RFC 9000 §9.3.3: a challenge for the old path, with its own data.
    for (s.server.captures.items) |item| {
        if (!SockAddr.eq(&item.peer, &s.home)) continue;
        const opened = try packet.decodeShortProtected(a, item.bytes, s.conn.shortHeaderDcid().len, s.conn.app_tx_keys.?, s.conn.pn_app_tx - 1);
        defer a.free(opened.payload);
        const first = try frame.decodeOne(opened.payload);
        if (first.f == .path_challenge) try probes.append(a, first.f.path_challenge);
    }
    try testing.expectEqual(@as(usize, 1), probes.items.len);
    const probe = probes.items[0];
    try testing.expect(!std.mem.eql(u8, &probe, &s.conn.path_challenge_data));
    // Its answer says nothing about the new path.
    _ = try s.deliver(address(4001), &pathResponse(probe));
    try testing.expect(!s.conn.address_validated);
    // With another frame it says that the client still is there.
    _ = try s.deliver(s.home, &(pathResponse(probe) ++ ping));
    try testing.expect(s.at(s.home));
    try testing.expect(s.conn.address_validated);
    try testing.expect(!s.conn.path_validation_pending);
}

test "a PATH_CHALLENGE on the path in use gets a non-probing answer" {
    try support.skipUnsupported();
    var s: Setup = undefined;
    try s.init(.{});
    defer s.deinit();
    const client = &s.pair.client;
    client.test_capture_enabled = true;
    defer client.captureClear();
    const pn = s.conn.pn_app_tx;
    s.conn.pn_app_tx += 1;
    const pkt = try packet.encodeShortProtected(a, s.conn.shortHeaderDcid(), pn, 2, &(.{0x1a} ++ "pathdata".*), s.conn.app_tx_keys.?, s.conn.tx_key_phase);
    defer a.free(pkt);
    client.captureClear();
    client.testInject(s.pair.conn.peer, pkt);
    const c = s.pair.conn;
    for (client.captures.items) |item| {
        const opened = try packet.decodeShortProtected(a, item.bytes, c.shortHeaderDcid().len, c.app_tx_keys.?, c.pn_app_tx - 1);
        defer a.free(opened.payload);
        const first = try frame.decodeOne(opened.payload);
        if (first.f != .path_response) continue;
        const next = try frame.decodeOne(opened.payload[first.n..]);
        return testing.expect(next.f == .ping);
    }
    return error.NoPathResponse;
}

test "a duplicate counts neither for ECN nor for the limit nor as a sign of life" {
    try support.skipUnsupported();
    var s: Setup = undefined;
    try s.init(.{});
    defer s.deinit();
    const ce = 0x03;
    s.conn.address_validated = false;
    const pkt = try s.clientPacket(&ping);
    defer a.free(pkt);
    const later = try s.clientPacket(&ping);
    defer a.free(later);
    const marks = s.conn.ecn_app.ce;
    const credit = s.conn.bytes_rx_unvalidated;
    s.server.testInjectWithEcn(s.home, later, ce);
    // Reordered, not a duplicate.
    s.server.testInjectWithEcn(s.home, pkt, ce);
    try testing.expectEqual(marks + 2, s.conn.ecn_app.ce);
    try testing.expectEqual(credit + pkt.len + later.len, s.conn.bytes_rx_unvalidated);

    s.conn.idle.last_rx_ns.store(1, .monotonic);
    for ([_]SockAddr{ s.home, address(4001) }) |from| {
        s.server.testInjectWithEcn(from, pkt, ce);
        s.server.testInjectWithEcn(from, later, ce);
    }
    try testing.expectEqual(marks + 2, s.conn.ecn_app.ce);
    try testing.expectEqual(credit + pkt.len + later.len, s.conn.bytes_rx_unvalidated);
    try testing.expectEqual(@as(i64, 1), s.conn.idle.last_rx_ns.load(.monotonic));
}

test "a Handshake packet that does not authenticate has no ECN count" {
    try support.skipUnsupported();
    var s: Setup = undefined;
    try s.init(.{});
    defer s.deinit();
    const scid = s.conn.our_scid.bytes[0..s.conn.our_scid.len];
    var pkt: std.ArrayList(u8) = .empty;
    defer pkt.deinit(a);
    try pkt.appendSlice(a, &.{ 0xe0, 0, 0, 0, 1, @intCast(scid.len) });
    try pkt.appendSlice(a, scid);
    try pkt.appendSlice(a, &(.{ 0, 40 } ++ .{0x5a} ** 40));
    const failures = s.conn.aead_rx_invalid_count;
    // The keys are gone after the handshake; any will do.
    const keys = s.conn.app_rx_keys.?;
    s.conn.hs_rx_keys = .{ .key = keys.key, .iv = keys.iv, .hp = keys.hp };
    defer s.conn.hs_rx_keys = null;
    s.server.testInjectWithEcn(s.home, pkt.items, 0x03);
    // It reached the connection and was refused there.
    try testing.expectEqual(failures + 1, s.conn.aead_rx_invalid_count);
    try testing.expectEqual(@as(u64, 0), s.conn.ecn_handshake.ce);
}

test "an address closes older connections only when it is validated" {
    try support.skipUnsupported();
    var s: Setup = undefined;
    try s.init(.{});
    defer s.deinit();
    // Another client, with an address of its own.
    var client = try Endpoint.init(a, "127.0.0.1:0", &s.pair.client_cfg);
    defer client.deinit();
    const older = try s.acceptFrom(&client);

    // As if it had been there before this one: a younger one stays open.
    older.idle.created_ns = s.conn.idle.created_ns - 1;
    // It has had its sweep; the one of this connection is to come.
    older.stale_swept = true;
    s.conn.stale_swept = false;
    _ = try s.deliver(older.peer, &ping);
    try testing.expect(s.at(older.peer));
    try testing.expect(!s.conn.address_validated);
    s.server.last_sweep_ns.store(0, .release);
    try s.pair.pollServer();
    try testing.expect(!older.closed);
    // The sweep waits for the address.
    try s.answerChallenge(older.peer);
    try testing.expect(s.conn.address_validated);
    s.server.last_sweep_ns.store(0, .release);
    try s.pair.pollServer();
    try testing.expect(older.closed);
}

test "an older connection that moves to the address of a younger one leaves both open" {
    try support.skipUnsupported();
    var s: Setup = undefined;
    try s.init(.{});
    defer s.deinit();
    var client = try Endpoint.init(a, "127.0.0.1:0", &s.pair.client_cfg);
    defer client.deinit();
    const younger = try s.acceptFrom(&client);
    try testing.expect(younger.idle.created_ns > s.conn.idle.created_ns);

    _ = try s.deliver(younger.peer, &ping);
    try s.answerChallenge(younger.peer);
    try testing.expect(s.at(younger.peer));
    try testing.expect(s.conn.address_validated);
    // The younger one has had its sweep; the one of this connection is to come.
    younger.stale_swept = true;
    s.conn.stale_swept = false;
    for (0..2) |_| {
        s.server.last_sweep_ns.store(0, .release);
        try s.pair.pollServer();
    }
    try testing.expect(s.conn.stale_swept);
    try testing.expect(!s.conn.closed);
    try testing.expect(!younger.closed);
}

test "a packet is processed once" {
    try support.skipUnsupported();
    var s: Setup = undefined;
    try s.init(.{});
    defer s.deinit();
    const challenge = .{0x1a} ++ "pathdata".*;
    const pkt = try s.clientPacket(&challenge);
    defer a.free(pkt);
    const unseen = try s.clientPacket(&challenge);
    defer a.free(unseen);
    const later = try s.clientPacket(&challenge);
    defer a.free(later);
    // Reordered packets are new.
    for ([_][]const u8{ later, pkt }) |new| {
        s.server.captureClear();
        s.server.testInject(s.home, new);
        try testing.expect(s.server.captureLen() > 0);
    }
    s.server.captureClear();
    const sent = s.conn.pn_app_tx;
    for ([_]SockAddr{ s.home, address(4001) }) |from| {
        s.server.testInject(from, pkt);
        s.server.testInject(from, later);
    }
    // No answer, and no ACK either.
    try testing.expectEqual(@as(usize, 0), s.server.captureLen());
    try testing.expectEqual(sent, s.conn.pn_app_tx);

    // Too old to tell whether it is a duplicate (RFC 9000 §12.3).
    s.pair.conn.pn_app_tx += 300;
    _ = try s.deliver(s.home, &ping);
    s.server.captureClear();
    s.server.testInject(s.home, unseen);
    try testing.expectEqual(@as(usize, 0), s.server.captureLen());
}

test "a long RTT does not extend validation without bound" {
    try support.skipUnsupported();
    var s: Setup = undefined;
    try s.init(.{});
    defer s.deinit();
    s.conn.rec.rtt.smoothed_rtt_ns = std.time.ns_per_hour;
    _ = try s.deliver(address(4001), &ping);
    try testing.expect(s.conn.path_validation_pending);
    // The deadline is one PTO after the start and the limit three.
    const two_ptos = s.conn.path_validation_limit_ns - s.conn.path_validation_deadline_ns;
    try testing.expectEqual(@as(u64, 2 * 6 * std.time.ns_per_s), two_ptos);
}

test "a connection that only claims an address is not closed for a new one there" {
    try support.skipUnsupported();
    var s: Setup = undefined;
    try s.init(.{});
    defer s.deinit();
    var client = try Endpoint.init(a, "127.0.0.1:0", &s.pair.client_cfg);
    defer client.deinit();
    const newer = try s.acceptFrom(&client);
    s.conn.stale_swept = true;
    // A packet of this connection arrives from the address of the other one.
    _ = try s.deliver(newer.peer, &ping);
    try testing.expect(s.at(newer.peer));
    try testing.expect(!s.conn.address_validated);
    newer.stale_swept = false;
    s.server.closeStaleConnectionsForPeer(newer);
    try testing.expect(!s.conn.closed);
    _ = try s.deliver(s.home, &ping);
    try testing.expect(s.at(s.home));
    try testing.expect(s.conn.address_validated);
}

test "a connection that a restarted client left behind is closed" {
    try support.skipUnsupported();
    var s: Setup = undefined;
    try s.init(.{});
    defer s.deinit();
    var client = try Endpoint.init(a, "127.0.0.1:0", &s.pair.client_cfg);
    const left = s.acceptFrom(&client) catch |err| {
        client.deinit();
        return err;
    };
    // It was established long enough ago to have had its own sweep.
    left.stale_swept = true;
    // The client is gone, without a word, and comes back with the same port.
    const port = api.getPort(&client);
    client.deinit();
    var buf: [32]u8 = undefined;
    client = try Endpoint.init(a, try std.fmt.bufPrint(&buf, "127.0.0.1:{d}", .{port}), &s.pair.client_cfg);
    defer client.deinit();
    const newer = try s.acceptFrom(&client);
    try testing.expect(newer != left);
    try testing.expect(SockAddr.eq(&newer.peer, &left.peer));
    s.server.last_sweep_ns.store(0, .release);
    try s.pair.pollServer();
    try testing.expect(left.closed);
    try testing.expect(!newer.closed);
    try testing.expect(!s.conn.closed);
}

/// Whether the server has an open connection at `peer` other than `except`.
fn hasOtherAt(server: *Endpoint, peer: SockAddr, except: ?*const Connection) bool {
    var it = server.conns.valueIterator();
    while (it.next()) |c| {
        if (c.* != except and !c.*.closed and SockAddr.eq(&c.*.peer, &peer)) return true;
    }
    return false;
}

test "a connection whose client restarted during the handshake is closed" {
    try support.skipUnsupported();
    var s: Setup = undefined;
    // A Retry would validate the address before the connection exists.
    try s.init(.{ .enable_retry = false });
    defer s.deinit();
    var client = try Endpoint.init(a, "127.0.0.1:0", &s.pair.client_cfg);
    const port = api.getPort(&client);
    const peer = SockAddr.ipv4(127, 0, 0, 1, port);
    {
        defer client.deinit();
        var buf: [32]u8 = undefined;
        const addr = try std.fmt.bufPrint(&buf, "127.0.0.1:{d}", .{api.getPort(s.server)});
        _ = try api.connect(&client, addr, support.server_name);
        const deadline = support.nowMs() + support.exchange_timeout_ms;
        // The client never reads the server's answer.
        while (!hasOtherAt(s.server, peer, null)) {
            if (support.nowMs() > deadline) return error.NoConnection;
            _ = try client.pollWithStats(1);
            try s.pair.pollServer();
        }
    }
    // Leave the accept queue to the next connection.
    const half_open = s.server.popAccepted() orelse return error.NotAccepted;
    try testing.expect(!half_open.address_validated);
    var buf: [32]u8 = undefined;
    client = try Endpoint.init(a, try std.fmt.bufPrint(&buf, "127.0.0.1:{d}", .{port}), &s.pair.client_cfg);
    defer client.deinit();
    const newer = try s.acceptFrom(&client);
    try testing.expect(newer != half_open and newer.address_validated);
    try testing.expect(SockAddr.eq(&newer.peer, &peer));
    s.server.closeStaleConnectionsForPeer(newer);
    try testing.expect(!hasOtherAt(s.server, peer, newer));
    try testing.expect(!newer.closed);
}

test "a Handshake packet validates only the address that it came from" {
    try support.skipUnsupported();
    var s: Setup = undefined;
    try s.init(.{});
    defer s.deinit();
    // As if the server still had the keys.
    const rx = s.conn.app_rx_keys.?;
    s.conn.hs_rx_keys = .{ .key = rx.key, .iv = rx.iv, .hp = rx.hp };
    defer s.conn.hs_rx_keys = null;
    _ = try s.deliver(address(4001), &ping);
    try testing.expect(!s.conn.address_validated);
    const pn: u32 = @intCast(s.conn.pn_handshake.max + 1);
    const pkt = try packet.encodeHandshakeProtected(a, 1, s.conn.our_scid.bytes[0..s.conn.our_scid.len], &.{}, pn, 2, &(ping ** 8), s.conn.hs_rx_keys.?);
    defer a.free(pkt);
    s.server.testInject(s.home, pkt);
    // It authenticated.
    try testing.expectEqual(@as(u64, pn), s.conn.pn_handshake.max);
    try testing.expect(!s.conn.address_validated);
}

/// 2001:db8::`last`, port 4001. The host needs no route to it.
fn address6(last: u8) SockAddr {
    var out: SockAddr = .{};
    const bytes = std.mem.asBytes(&out.storage);
    @memset(bytes, 0);
    var sin6: std.posix.sockaddr.in6 = .{
        .port = std.mem.nativeToBig(u16, 4001),
        .flowinfo = 0,
        .addr = .{ 0x20, 0x01, 0x0d, 0xb8 } ++ .{0} ** 11 ++ .{last},
        .scope_id = 0,
    };
    out.len = @intCast(@sizeOf(std.posix.sockaddr.in6));
    @memcpy(bytes[0..@sizeOf(std.posix.sockaddr.in6)], std.mem.asBytes(&sin6));
    return out;
}

/// Stands for a network that takes every datagram.
fn discard(_: *anyopaque, _: SockAddr, data: []const u8) anyerror!usize {
    return data.len;
}

test "a connection moves between IPv6 addresses" {
    try support.skipUnsupported();
    var s: Setup = undefined;
    s.id = try support.Identity.create();
    defer s.id.deinit();
    s.anchors = .{s.id.ca};
    s.pair = .{
        .server_cfg = .{ .alpn = &support.alpn, .inline_server_cert_der = s.id.cert, .inline_server_priv_p256 = s.id.key, .exempt_localhost = false },
        .client_cfg = .{ .alpn = &support.alpn, .inline_ca_chain_der = &s.anchors },
    };
    s.pair.server = Endpoint.init(a, "[::1]:0", &s.pair.server_cfg) catch return error.SkipZigTest; // a host without IPv6
    defer s.pair.server.deinit();
    s.pair.client = try Endpoint.init(a, "[::1]:0", &s.pair.client_cfg);
    defer s.pair.client.deinit();
    var buf: [48]u8 = undefined;
    s.pair.conn = try api.connect(&s.pair.client, try std.fmt.bufPrint(&buf, "[::1]:{d}", .{api.getPort(&s.pair.server)}), support.server_name);
    const deadline = support.nowMs() + support.exchange_timeout_ms;
    while (!s.pair.conn.handshake_done_seen) {
        if (support.nowMs() > deadline) return error.HandshakeTimeout;
        try s.pair.poll();
    }
    for (0..10) |_| try s.pair.poll();
    s.server = &s.pair.server;
    s.conn = s.pair.accepted orelse return error.NotAccepted;
    s.home = s.conn.peer;
    s.server.test_capture_enabled = true;
    defer s.server.captureClear();
    s.server.transport.sendFn = discard;
    s.server.transport.sendBatchFn = null;

    // The addresses differ in the last byte only.
    for ([_]u8{ 1, 2 }) |last| {
        const len = try s.deliver(address6(last), &ping);
        try testing.expect(s.at(address6(last)));
        try testing.expect(!s.conn.address_validated);
        try testing.expectEqual(@as(u64, len), s.conn.bytes_rx_unvalidated);
        try testing.expect(s.takeSentTo(address6(last)) <= 3 * len);
        try s.answerChallenge(address6(last));
        try testing.expect(s.conn.address_validated);
        s.server.captureClear();
    }
    try testing.expectEqual(@as(usize, 1), try s.mappedAddresses());
}

test "acknowledgments, probes and a close count each byte once after a move" {
    try support.skipUnsupported();
    var s: Setup = undefined;
    try s.init(.{});
    defer s.deinit();
    const c = s.conn;
    var received: u64 = 0;
    var sent: u64 = 0;
    // A large packet gives credit for all that follows.
    var padded = [_]u8{0} ** 1100;
    padded[0] = ping[0];
    for ([_][]const u8{ &padded, &ping, &ping, &ping }) |frames| {
        received += try s.deliver(address(4001), frames);
        sent += s.takeSentTo(address(4001));
        try testing.expectEqual(received, c.bytes_rx_unvalidated);
        try testing.expectEqual(sent, c.bytes_tx_unvalidated);
    }
    const acknowledged = sent;
    s.server.forceExpireAllTimers();
    _ = try s.server.pollWithStats(0);
    sent += s.takeSentTo(address(4001));
    try testing.expect(sent > acknowledged);
    try testing.expectEqual(sent, c.bytes_tx_unvalidated);

    const before_close = sent;
    try api.closeConnection(c, 0);
    sent += s.takeSentTo(address(4001));
    try testing.expect(sent > before_close);
    try testing.expect(!c.address_validated);
    try testing.expectEqual(sent, c.bytes_tx_unvalidated);
    try testing.expect(sent <= 3 * received);
}
