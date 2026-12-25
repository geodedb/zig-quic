// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 CodePros
//
//! A send that fails must not lose handshake data. TLS hands every message out
//! once, so the endpoint has to keep it and send it again by itself: a client
//! whose ClientHello was acknowledged only sends PINGs.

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

const failures = [_]anyerror{ error.SendFailed, error.WouldBlock };

/// An endpoint's transport that refuses chosen datagrams and keeps the rest.
const Link = struct {
    ep: *Endpoint = undefined,
    inner: Transport = undefined,
    /// Refuse the datagram with this number, and the first one as well.
    fail_at: ?usize = null,
    fail_first: bool = false,
    /// Refuse every datagram from this one on.
    fail_from: ?usize = null,
    failure: anyerror = error.SendFailed,
    /// Lose the datagram with this number.
    lose_at: ?usize = null,
    /// Do not wait in a poll. Count the polls that would have waited for less
    /// than they were asked to.
    count_polls: ?i32 = null,
    short_polls: usize = 0,
    attempts: usize = 0,
    failed: usize = 0,
    delivered: std.ArrayList([]u8) = .empty,
    /// Source connection IDs of refused datagrams, which tell a server's
    /// connections apart.
    refused: std.AutoArrayHashMapUnmanaged([8]u8, void) = .empty,

    fn install(self: *Link, ep: *Endpoint) void {
        self.ep = ep;
        self.inner = ep.transport;
        ep.transport.context = @ptrCast(self);
        ep.transport.sendFn = send;
        ep.transport.sendBatchFn = null;
        ep.transport.recvFn = recv;
        ep.transport.recvBatchFn = null;
        ep.transport.pollFn = poll;
        ep.transport.getLocalAddrFn = localAddr;
    }

    fn remove(self: *Link) void {
        self.ep.transport = self.inner;
        for (self.delivered.items) |d| a.free(d);
        self.delivered.deinit(a);
        self.refused.deinit(a);
    }

    fn from(raw: *anyopaque) *Link {
        return @ptrCast(@alignCast(raw));
    }

    fn send(raw: *anyopaque, peer: SockAddr, data: []const u8) anyerror!usize {
        const self = from(raw);
        const index = self.attempts;
        self.attempts += 1;
        const refused = self.fail_at == index or (self.fail_first and index == 0) or
            index >= self.fail_from orelse std.math.maxInt(usize);
        if (refused) {
            self.failed += 1;
            const scid_at = if (data[0] & 0x80 != 0) 7 + @as(usize, data[5]) else data.len;
            if (scid_at + 8 <= data.len) try self.refused.put(a, data[scid_at..][0..8].*, {});
            return self.failure;
        }
        const copy = try a.dupe(u8, data);
        errdefer a.free(copy);
        try self.delivered.append(a, copy);
        if (self.lose_at == index) return data.len;
        return self.inner.send(peer, data);
    }

    fn recv(raw: *anyopaque, buf: []u8) anyerror!RecvResult {
        return from(raw).inner.recv(buf);
    }

    fn poll(raw: *anyopaque, timeout_ms: i32) anyerror!void {
        const self = from(raw);
        const asked = self.count_polls orelse return self.inner.poll(timeout_ms);
        if (timeout_ms >= 0 and timeout_ms < asked) self.short_polls += 1;
    }

    fn localAddr(raw: *anyopaque) anyerror!SockAddr {
        return from(raw).inner.getLocalAddr();
    }

    const RecvResult = @typeInfo(@typeInfo(@typeInfo(@FieldType(Transport, "recvFn")).pointer.child).@"fn".return_type.?).error_union.payload;
};

const Setup = struct {
    server_id: *const support.Identity,
    client_id: ?*const support.Identity = null,
    exempt_localhost: bool = true,
    server: Link = .{},
    client: Link = .{},
    client_alpn: []const []const u8 = &support.alpn,
};

const Run = struct {
    anchors: [1][]const u8 = undefined,
    pair: support.Pair = undefined,
    server: Link = .{},
    client: Link = .{},

    fn start(self: *Run, s: Setup) !void {
        self.* = .{ .server = s.server, .client = s.client };
        self.anchors = .{s.server_id.ca};
        self.pair = .{
            .server_cfg = .{
                .alpn = &support.alpn,
                .inline_server_cert_der = s.server_id.cert,
                .inline_server_priv_p256 = s.server_id.key,
                .exempt_localhost = s.exempt_localhost,
                .enable_retry = false,
            },
            .client_cfg = .{ .alpn = s.client_alpn, .exempt_localhost = s.exempt_localhost, .inline_ca_chain_der = &self.anchors },
        };
        if (s.client_id) |id| {
            self.pair.server_cfg.require_client_cert = true;
            self.pair.server_cfg.inline_client_ca_der = &self.anchors;
            self.pair.client_cfg.inline_client_cert_der = id.cert;
            self.pair.client_cfg.inline_client_priv_key = id.key;
        }
        self.pair.server = try Endpoint.init(a, "127.0.0.1:0", &self.pair.server_cfg);
        errdefer self.pair.server.deinit();
        self.pair.client = try Endpoint.init(a, "127.0.0.1:0", &self.pair.client_cfg);
        errdefer self.pair.client.deinit();
        self.client.install(&self.pair.client);
        errdefer self.client.remove();
        self.server.install(&self.pair.server);
        errdefer self.server.remove();
        var buf: [32]u8 = undefined;
        const addr = try std.fmt.bufPrint(&buf, "127.0.0.1:{d}", .{support.api.getPort(&self.pair.server)});
        self.pair.conn = try support.api.connect(&self.pair.client, addr, support.server_name);
    }

    fn stop(self: *Run) void {
        self.client.remove();
        self.server.remove();
        self.pair.stop();
    }

    fn complete(self: *Run) !void {
        const deadline = support.nowMs() + support.exchange_timeout_ms;
        while (support.nowMs() < deadline) {
            if (self.pair.accepted) |s| {
                if (s.peer_finished_verified and s.handshake_done_sent and self.pair.conn.handshake_done_seen) return;
            }
            try self.pair.poll();
        }
        return error.HandshakeStalled;
    }

    /// Poll the server alone until the client could read its whole flight.
    fn deliverFlight(self: *Run) !Coverage {
        const deadline = support.nowMs() + support.exchange_timeout_ms;
        while (support.nowMs() < deadline) {
            try self.pair.pollServer();
            const s = self.pair.accepted orelse continue;
            if (s.crypto_tx_off_handshake == 0) continue;
            const got = try self.coverage();
            if (got.initial == s.crypto_tx_off_initial and got.handshake == s.crypto_tx_off_handshake) return got;
        }
        return error.FlightNotDelivered;
    }

    /// What the server's delivered datagrams carry.
    fn coverage(self: *Run) !Coverage {
        const s = self.pair.accepted.?;
        const c = self.pair.conn;
        const dcid = c.peer_initial_dcid.bytes[0..c.peer_initial_dcid.len];
        const k = ks.deriveKeyIvHp(ks.deriveClientServerInitial(ks.deriveInitialSecret(false, dcid)).server);
        var initial: Stream = .{};
        var handshake: Stream = .{};
        for (self.server.delivered.items) |datagram| {
            var rest: []const u8 = datagram;
            if (rest[0] & 0xf0 == 0xc0) {
                const first = try support.SendFault.firstPacket(rest);
                const decoded = try packet.decodeInitialProtected(a, first, .{ .key = k.key, .iv = k.iv, .hp = k.hp });
                defer a.free(decoded.payload);
                try initial.read(decoded.payload);
                rest = rest[first.len..];
            }
            if (rest.len == 0 or rest[0] & 0xf0 != 0xe0) continue;
            var plain: [2048]u8 = undefined;
            try handshake.read(try openHandshake(rest, s.hs_tx_keys.?, &plain));
        }
        return .{
            .initial = initial.contiguous(),
            .handshake = handshake.contiguous(),
            .repeated = initial.repeated + handshake.repeated,
            .first_message = if (initial.seen[0]) initial.bytes[0] else null,
        };
    }
};

/// Decrypt the Handshake packet that fills `bytes` (RFC 9001 §5). The library
/// has no public decoder for one. All packet numbers here fit two bytes.
fn openHandshake(bytes: []const u8, keys: packet.InitialKeys, out: []u8) ![]const u8 {
    const Gcm = std.crypto.aead.aes_gcm.Aes128Gcm;
    var header: [64]u8 = undefined;
    var pn_at: usize = 5; // first byte and version
    pn_at += 1 + @as(usize, bytes[pn_at]); // destination connection ID
    pn_at += 1 + @as(usize, bytes[pn_at]); // source connection ID
    pn_at += @as(usize, 1) << @intCast(bytes[pn_at] >> 6); // length
    var mask: [16]u8 = undefined;
    std.crypto.core.aes.Aes128.initEnc(keys.hp).encrypt(&mask, bytes[pn_at + 4 ..][0..16]);
    const body = pn_at + 2;
    @memcpy(header[0..body], bytes[0..body]);
    header[0] ^= mask[0] & 0x0f;
    header[pn_at] ^= mask[1];
    header[pn_at + 1] ^= mask[2];
    try testing.expectEqual(@as(u8, 1), header[0] & 3); // two bytes
    var nonce = keys.iv;
    nonce[10] ^= header[pn_at];
    nonce[11] ^= header[pn_at + 1];
    const len = bytes.len - body - Gcm.tag_length;
    try Gcm.decrypt(out[0..len], bytes[body..][0..len], bytes[body + len ..][0..Gcm.tag_length].*, header[0..body], nonce, keys.key);
    return out[0..len];
}

const Coverage = struct { initial: usize, handshake: usize, repeated: usize, first_message: ?u8 };

const Stream = struct {
    seen: [32 * 1024]bool = @splat(false),
    bytes: [32 * 1024]u8 = undefined,
    repeated: usize = 0,

    fn read(self: *Stream, payload: []const u8) !void {
        var off: usize = 0;
        while (off < payload.len) {
            if (payload[off] == 0) { // PADDING
                off += 1;
                continue;
            }
            const parsed = try frame.parse(payload[off..]);
            off += parsed.n;
            if (parsed.frame != .crypto) continue;
            const data = parsed.frame.crypto.data;
            for (data, @as(usize, @intCast(parsed.frame.crypto.offset))..) |byte, i| {
                if (self.seen[i]) self.repeated += 1;
                self.seen[i] = true;
                self.bytes[i] = byte;
            }
        }
    }

    fn contiguous(self: *const Stream) usize {
        return std.mem.indexOfScalar(bool, &self.seen, false) orelse self.seen.len;
    }
};

fn wide(n: usize) !support.Identity {
    var names: std.ArrayList(u8) = .empty;
    defer names.deinit(a);
    try names.appendSlice(a, "DNS:localhost");
    for (0..n) |i| try names.print(a, ",DNS:{d}.a-rather-long-host-name.example.com", .{i});
    return support.Identity.createNamed(names.items);
}

test "the server sends each datagram of its flight again after a failed send" {
    try support.skipUnsupported();
    const id = try wide(100); // five or more Handshake packets
    defer id.deinit();
    var exact: usize = 0;
    for (failures) |failure| for ([_]bool{ false, true }) |fail_ack| {
        // Datagram 0 is the ACK of the ClientHello.
        var i: usize = 1;
        while (true) : (i += 1) {
            errdefer std.debug.print("{s} for datagram {d}, ACK failed: {}\n", .{ @errorName(failure), i, fail_ack });
            var r: Run = undefined;
            try r.start(.{ .server_id = &id, .server = .{ .fail_at = i, .fail_first = fail_ack, .failure = failure } });
            defer r.stop();
            // The client does not help: it reads nothing until the end.
            const got = try r.deliverFlight();
            const s = r.pair.accepted.?;
            const past_end = r.server.failed == @intFromBool(fail_ack);
            // A probe timeout repeats data. It fires only on a stalled host.
            if (s.pto_initial_count + s.pto_handshake_count == 0) {
                exact += 1;
                try testing.expectEqual(@as(usize, 0), got.repeated);
            }
            try testing.expectEqual(@as(?anyerror, null), s.last_handshake_error);
            try r.complete();
            if (past_end) break;
        }
        try testing.expect(i > 5);
    };
    try testing.expect(exact > 0);
}

test "a failed send of a flight that the amplification limit also holds back is made up for" {
    try support.skipUnsupported();
    const id = try wide(170); // 8 KB
    defer id.deinit();
    for (failures) |failure| for ([_]bool{ false, true }) |fail_ack| {
        for (1..12) |i| {
            errdefer std.debug.print("{s} for datagram {d}, ACK failed: {}\n", .{ @errorName(failure), i, fail_ack });
            var r: Run = undefined;
            try r.start(.{ .server_id = &id, .exempt_localhost = false, .server = .{ .fail_at = i, .fail_first = fail_ack, .failure = failure } });
            defer r.stop();
            try r.complete();
        }
    };
}

test "the client sends each datagram of its flight again after a failed send" {
    try support.skipUnsupported();
    const id = try wide(25); // a client's flight has to fit one 2 KiB packet
    defer id.deinit();
    for (failures) |failure| {
        // Datagram 0 is the ClientHello, whose failure connect() reports.
        var i: usize = 1;
        while (true) : (i += 1) {
            errdefer std.debug.print("{s} for datagram {d}\n", .{ @errorName(failure), i });
            var r: Run = undefined;
            try r.start(.{ .server_id = &id, .client_id = &id, .client = .{ .fail_at = i, .failure = failure } });
            defer r.stop();
            try r.complete();
            if (r.client.failed == 0) break;
        }
        try testing.expect(i > 2);
    }
}

test "a HelloRetryRequest is sent again after a failed send" {
    try support.skipUnsupported();
    const id = try support.Identity.create();
    defer id.deinit();
    for (failures) |failure| for ([_]bool{ false, true }) |fail_ack| {
        var r: Run = undefined;
        try r.start(.{ .server_id = &id, .server = .{ .fail_at = 1, .fail_first = fail_ack, .failure = failure } });
        defer r.stop();
        // The server reads a ClientHello whose key shares are all for groups
        // that it does not know (RFC 8446 §4.1.4).
        const hello = r.pair.conn.crypto_retx_initial.?;
        try replaceKeyShareGroups(hello);
        const datagram = try clientInitial(r.pair.conn, hello);
        defer a.free(datagram);
        discardPending(&r);
        r.pair.server.testInject(r.pair.conn.peer, datagram);
        const deadline = support.nowMs() + support.exchange_timeout_ms;
        while (true) {
            try testing.expect(support.nowMs() < deadline);
            try r.pair.pollServer();
            if (r.pair.accepted == null) continue;
            const got = try r.coverage();
            if (got.initial == 0) continue;
            // server_hello, which a HelloRetryRequest also is.
            try testing.expectEqual(@as(?u8, 2), got.first_message);
            try testing.expectEqual(got.initial, r.pair.accepted.?.crypto_tx_off_initial);
            break;
        }
        try testing.expect(r.server.failed > 0);
        try testing.expect(r.pair.accepted.?.hs_tx_keys == null);
        // The second ClientHello is next. Until then nothing is tried again.
        try testing.expectEqual(@as(u32, 0), r.pair.server.pending_hs_send_count.load(.acquire));
        try testing.expect(!r.pair.accepted.?.hs_send_deferred.load(.acquire));
    };
}

/// Read and drop the genuine ClientHello that waits in the server's socket.
fn discardPending(r: *Run) void {
    var buf: [2048]u8 = undefined;
    r.server.inner.poll(1000) catch return;
    _ = r.server.inner.recv(&buf) catch return;
}

fn clientInitial(c: *const Connection, hello: []const u8) ![]u8 {
    const dcid = c.peer_initial_dcid.bytes[0..c.peer_initial_dcid.len];
    const k = ks.deriveKeyIvHp(ks.deriveClientServerInitial(ks.deriveInitialSecret(false, dcid)).client);
    var payload: std.ArrayList(u8) = .empty;
    defer payload.deinit(a);
    try support.appendCrypto(&payload, 0, hello);
    if (payload.items.len < 1200) try payload.appendNTimes(a, 0, 1200 - payload.items.len);
    return packet.encodeInitialProtected(a, c.version, dcid, c.our_scid.bytes[0..c.our_scid.len], &.{}, 50, 2, payload.items, .{ .key = k.key, .iv = k.iv, .hp = k.hp });
}

/// Give every entry of the key_share extension an unknown group.
fn replaceKeyShareGroups(hello: []u8) !void {
    const u16At = struct {
        fn read(bytes: []const u8, off: usize) usize {
            return std.mem.readInt(u16, bytes[off..][0..2], .big);
        }
    }.read;
    var off: usize = 4 + 2 + 32; // header, legacy_version, random
    off += 1 + @as(usize, hello[off]); // session ID
    off += 2 + u16At(hello, off); // cipher suites
    off += 1 + @as(usize, hello[off]); // compression methods
    off += 2;
    while (off + 4 <= hello.len) {
        const kind = u16At(hello, off);
        const len = u16At(hello, off + 2);
        off += 4;
        if (kind == 51) {
            var entry = off + 2;
            while (entry < off + len) : (entry += 4 + u16At(hello, entry + 2)) {
                std.mem.writeInt(u16, hello[entry..][0..2], 0x7a7a, .big);
            }
            return;
        }
        off += len;
    }
    return error.NoKeyShare;
}

/// How often a timer let `conn` try again.
fn timersExpired(conn: *const Connection) usize {
    return conn.pto_initial_count + conn.pto_handshake_count + conn.pto_app_count + conn.hs_send_timeouts.load(.acquire);
}

test "after a lasting socket error only a timer tries again" {
    try support.skipUnsupported();
    const id = try wide(100);
    defer id.deinit();
    // The ACK goes out or fails, and then every datagram fails.
    for ([_]usize{ 0, 1, 2, 3 }) |from| {
        errdefer std.debug.print("every send fails from datagram {d}\n", .{from});
        var r: Run = undefined;
        try r.start(.{ .server_id = &id, .server = .{ .fail_from = from } });
        defer r.stop();
        const deadline = support.nowMs() + support.exchange_timeout_ms;
        while (r.pair.accepted == null or r.pair.accepted.?.crypto_tx_off_handshake == 0) {
            try testing.expect(support.nowMs() < deadline);
            try r.pair.pollServer();
        }
        const s = r.pair.accepted.?;
        const before = r.server.failed;
        const timers = timersExpired(s);
        for (0..50) |_| try r.pair.pollServer();
        // A probe is two datagrams at most.
        try testing.expect(r.server.failed - before <= 2 * (timersExpired(s) - timers));
        // The timer does try, although the client is silent.
        while (r.server.failed == before) {
            try testing.expect(support.nowMs() < deadline);
            try r.pair.pollServer();
        }
        r.server.fail_from = null;
        const got = try r.deliverFlight();
        try testing.expect(got.handshake > 0);
        try testing.expectEqual(@as(?anyerror, null), s.last_handshake_error);
        try r.complete();
    }
}

test "a lasting socket error at the end of the handshake is made up for by a timer" {
    try support.skipUnsupported();
    const id = try support.Identity.create();
    defer id.deinit();
    for ([_]bool{ true, false }) |client_fails| {
        errdefer std.debug.print("client fails: {}\n", .{client_fails});
        var r: Run = undefined;
        try r.start(.{ .server_id = &id });
        defer r.stop();
        const deadline = support.nowMs() + support.exchange_timeout_ms;
        while (r.pair.accepted == null or r.pair.accepted.?.crypto_tx_off_handshake == 0) {
            try testing.expect(support.nowMs() < deadline);
            try r.pair.pollServer();
        }
        const s = r.pair.accepted.?;
        const c = r.pair.conn;
        const link = if (client_fails) &r.client else &r.server;
        const conn = if (client_fails) c else s;
        // Now the client sends its Finished and the server HANDSHAKE_DONE.
        link.fail_from = 0;
        while (!(if (client_fails) c.pending_hs_messages != null else s.peer_finished_verified)) {
            try testing.expect(support.nowMs() < deadline);
            try r.pair.poll();
        }
        const before = link.failed;
        const timers = timersExpired(conn);
        for (0..50) |_| try r.pair.poll();
        // One poll follows the first failure, and each packet of the peer may
        // draw an ACK that fails as well.
        try testing.expect(link.failed - before <= 10 + 4 * (timersExpired(conn) - timers));
        try testing.expect(!conn.closed);
        link.fail_from = null;
        try r.complete();
    }
}

test "every connection that waits for the socket gets its turn" {
    try support.skipUnsupported();
    const id = try support.Identity.create();
    defer id.deinit();
    var r: Run = undefined;
    try r.start(.{ .server_id = &id, .server = .{ .fail_from = 0, .failure = error.WouldBlock } });
    defer r.stop();
    const c = r.pair.conn;
    // More than one poll serves (UdpBatchCap).
    const count = 100;
    discardPending(&r);
    const original = c.peer_initial_dcid;
    defer c.peer_initial_dcid = original;
    for (0..count) |i| {
        std.mem.writeInt(u64, c.peer_initial_dcid.bytes[0..8], i, .big);
        const datagram = try clientInitial(c, c.crypto_retx_initial.?);
        defer a.free(datagram);
        r.pair.server.testInject(c.peer, datagram);
    }
    try testing.expectEqual(@as(usize, count), r.pair.server.pending_hs_send_set.count());
    r.server.refused.clearRetainingCapacity();
    for (0..2) |_| try r.pair.pollServer();
    try testing.expectEqual(@as(usize, count), r.server.refused.count());
}

/// Milliseconds until the timer for held back handshake output, if it runs.
fn sendTimerDelayMs(ep: *const Endpoint) ?i64 {
    for (ep.timers.items) |t| {
        if (t.kind != .HandshakeSend) continue;
        const now: i64 = @intCast(@divTrunc(@import("compat").nanoTimestamp(), std.time.ns_per_ms));
        return t.deadline_ms - now;
    }
    return null;
}

/// Poll the server alone until it has accepted the client and made its flight.
fn acceptAlone(r: *Run) !*Connection {
    const deadline = support.nowMs() + support.exchange_timeout_ms;
    while (r.pair.accepted == null or r.pair.accepted.?.crypto_tx_off_handshake == 0) {
        try testing.expect(support.nowMs() < deadline);
        try r.pair.pollServer();
    }
    return r.pair.accepted.?;
}

test "the wait after a socket error grows with expired timers, up to a few seconds" {
    try support.skipUnsupported();
    const id = try support.Identity.create();
    defer id.deinit();
    var r: Run = undefined;
    try r.start(.{ .server_id = &id, .server = .{ .fail_from = 0 } });
    defer r.stop();
    const io = std.Io.Threaded.global_single_threaded.io();
    const s = try acceptAlone(&r);
    // Several failures before one timer count once.
    for (0..6) |_| {
        s.endpoint_rx_serial_mu.lockUncancelable(io);
        defer s.endpoint_rx_serial_mu.unlock(io);
        s.deferHandshakeSend();
    }
    try r.pair.pollServer();
    r.pair.server.forceExpireAllTimers();
    try r.pair.pollServer();
    const base_ms: i64 = @intCast(s.rec.rtt.computePtoNsWithBackoff(0, s.rec.timer_granularity_ns) / std.time.ns_per_ms);
    try r.pair.pollServer();
    try testing.expect(sendTimerDelayMs(&r.pair.server).? <= 2 * base_ms + 1);
    for (0..12) |_| {
        r.pair.server.forceExpireAllTimers();
        for (0..2) |_| try r.pair.pollServer();
    }
    const delay = sendTimerDelayMs(&r.pair.server).?;
    try testing.expect(delay <= 5000);
    r.server.fail_from = null;
    try r.complete();
}

test "a datagram too large for the socket ends the connection" {
    try support.skipUnsupported();
    const id = try support.Identity.create();
    defer id.deinit();
    for ([_]bool{ true, false }) |client_fails| {
        errdefer std.debug.print("client fails: {}\n", .{client_fails});
        var r: Run = undefined;
        try r.start(.{ .server_id = &id, .server = .{ .fail_from = if (client_fails) null else 0, .failure = error.WouldBlock } });
        defer r.stop();
        const s = try acceptAlone(&r);
        const link = if (client_fails) &r.client else &r.server;
        const conn = if (client_fails) r.pair.conn else s;
        link.failure = error.MessageTooBig;
        link.fail_from = 0;
        const deadline = support.nowMs() + support.exchange_timeout_ms;
        while (!conn.closed) {
            try testing.expect(support.nowMs() < deadline);
            if (client_fails) try r.pair.pollClient() else try r.pair.pollServer();
        }
        try testing.expectEqual(@as(?anyerror, error.MessageTooBig), conn.last_handshake_error);
    }
}

test "the UDP transport reports a datagram that is too large" {
    try support.skipUnsupported();
    const id = try support.Identity.create();
    defer id.deinit();
    var r: Run = undefined;
    try r.start(.{ .server_id = &id });
    defer r.stop();
    const oversized = try a.alloc(u8, 70_000);
    defer a.free(oversized);
    @memset(oversized, 0);
    try testing.expectError(error.MessageTooBig, r.server.inner.send(r.pair.conn.peer, oversized));
}

test "a long poll does not delay output that waits for the socket" {
    try support.skipUnsupported();
    const id = try support.Identity.create();
    defer id.deinit();
    var r: Run = undefined;
    try r.start(.{ .server_id = &id, .server = .{ .fail_from = 0, .failure = error.WouldBlock } });
    defer r.stop();
    _ = try acceptAlone(&r);
    r.server.fail_from = null;
    const began = support.nowMs();
    try r.pair.server.poll(10_000);
    try testing.expect(support.nowMs() - began < 5000);
    try testing.expect(r.server.delivered.items.len > 0);
}

/// Makes a ClientHello of two datagrams.
const long_alpn = blk: {
    var protos: [40][]const u8 = @splat("an-application-protocol-name-of-some-length");
    protos[0] = support.alpn[0];
    break :blk protos;
};

/// How many of `count` polls end early although nothing arrives. The connection
/// sweep, which wakes a poll once per second, is always further away.
fn shortPolls(r: *Run, count: usize) !usize {
    const wait_ms = 500;
    r.server.count_polls = wait_ms;
    defer r.server.count_polls = null;
    r.server.short_polls = 0;
    for (0..count) |_| {
        r.pair.server.last_sweep_ns.store(support.nowMs() * std.time.ns_per_ms, .release);
        _ = try r.pair.server.pollWithStats(wait_ms);
    }
    return r.server.short_polls;
}

test "a server that waits for the rest of a ClientHello sleeps until it arrives" {
    try support.skipUnsupported();
    const id = try support.Identity.create();
    defer id.deinit();
    var r: Run = undefined;
    try r.start(.{ .server_id = &id, .client = .{ .lose_at = 1 }, .client_alpn = &long_alpn });
    defer r.stop();
    const deadline = support.nowMs() + support.exchange_timeout_ms;
    const ep = &r.pair.server;
    while (ep.conns.count() == 0) {
        try testing.expect(support.nowMs() < deadline);
        try r.pair.pollServer();
    }
    try testing.expectEqual(@as(u32, 0), ep.pending_hs_send_count.load(.acquire));
    try testing.expectEqual(@as(usize, 0), try shortPolls(&r, 20));

    // The probe timeout of the client brings the rest.
    try r.complete();
    try testing.expectEqual(@as(usize, 1200), r.client.delivered.items[1].len);
}

test "many partial ClientHellos neither wake the server nor delay a connection that waits for the socket" {
    try support.skipUnsupported();
    const id = try support.Identity.create();
    defer id.deinit();
    var r: Run = undefined;
    try r.start(.{ .server_id = &id, .client = .{ .lose_at = 1 }, .client_alpn = &long_alpn });
    defer r.stop();
    const ep = &r.pair.server;
    const part = r.client.delivered.items[0];
    // More than one drain of the retry set takes.
    const count = 200;
    for (0..count) |i| ep.testInject(SockAddr.ipv4(127, 0, 0, 1, @intCast(20_000 + i)), part);
    // Each connection is listed under two connection IDs.
    try testing.expectEqual(@as(usize, 2 * count), ep.conns.count());
    try testing.expectEqual(@as(u32, 0), ep.pending_hs_send_count.load(.acquire));
    // The first polls arm the timers of the new connections, 64 in each, and
    // do not sleep while some are left.
    try testing.expectEqual(@as(usize, 4), try shortPolls(&r, 4));
    try testing.expectEqual(@as(u32, 0), ep.pto_dirty_count.load(.acquire));
    try testing.expectEqual(@as(usize, 0), try shortPolls(&r, 20));

    // One of them gets the rest while the socket is full.
    r.server.fail_from = r.server.attempts;
    r.server.failure = error.WouldBlock;
    const peer = SockAddr.ipv4(127, 0, 0, 1, 20_000 + count / 2);
    ep.testInject(peer, r.client.delivered.items[1]);
    try testing.expectEqual(@as(u32, 1), ep.pending_hs_send_count.load(.acquire));
    // Each poll wakes early for it, and each one tries.
    const before = r.server.failed;
    try testing.expectEqual(@as(usize, 5), try shortPolls(&r, 5));
    try testing.expectEqual(before + 5, r.server.failed);
    // Once the output is out, nothing waits any more.
    r.server.fail_from = null;
    _ = try shortPolls(&r, 1);
    try testing.expectEqual(@as(u32, 0), ep.pending_hs_send_count.load(.acquire));
}
