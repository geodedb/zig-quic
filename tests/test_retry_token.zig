// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 CodePros
//
//! Address validation tokens (RFC 9000 §8.1). A server accepts a Retry token
//! only from the address and port, and for the connection ID, that it was
//! issued for, before it expires, and for one connection.

const std = @import("std");
const testing = std.testing;
const compat = @import("compat");
const frame = @import("quic_frame");
const packet = @import("quic_packet");
const support = @import("peer_auth_support.zig");
const test_certs = @import("test_certs");
const token_mod = @import("quic_token");

const Endpoint = @FieldType(support.Pair, "server");
const Transport = @FieldType(Endpoint, "transport");
const Connection = support.api.Connection;
const SockAddr = @FieldType(Connection, "peer");
const a = testing.allocator;

const secret = "a-token-secret-shared-by-servers";
const invalid_token: u64 = 0x0b;
const client_scid = [_]u8{ 0xc1, 0xc2, 0xc3, 0xc4 };
const odcid = [_]u8{ 0xd1, 0xd2, 0xd3, 0xd4, 0xd5, 0xd6, 0xd7, 0xd8 };

const now: u64 = 1_000_000;
const lifetime: u64 = 60_000;
const ip = [_]u8{ 192, 0, 2, 1 };
const bound_to: token_mod.RetryBinding = .{ .ip = &ip, .port = 4433, .retry_scid = "retry-id" };

test "a Retry token is valid only for what it is bound to, until it expires" {
    const token = try token_mod.encodeRetry(a, bound_to, &odcid, secret, now, lifetime);
    defer a.free(token);
    const valid = token_mod.checkRetry(token, bound_to, secret, now + lifetime).valid;
    try testing.expectEqualSlices(u8, &odcid, valid.original_dcid);
    try testing.expectEqual(now + lifetime, valid.expiry_ms);
    try testing.expect(token_mod.checkRetry(token, bound_to, secret, now + lifetime + 1) == .refused);

    var other = bound_to;
    other.ip = &.{ 192, 0, 2, 2 };
    try testing.expect(token_mod.checkRetry(token, other, secret, now) == .refused);
    other.ip = &(ip ++ [_]u8{0} ** 12);
    try testing.expect(token_mod.checkRetry(token, other, secret, now) == .refused);
    other = bound_to;
    other.port += 1;
    try testing.expect(token_mod.checkRetry(token, other, secret, now) == .refused);
    for ([_][]const u8{ "retry-ie", "retry-i", "" }) |scid| {
        other = bound_to;
        other.retry_scid = scid;
        try testing.expect(token_mod.checkRetry(token, other, secret, now) == .refused);
    }
}

test "a token that was changed or cut short, or has another secret, is not recognized" {
    const token = try token_mod.encodeRetry(a, bound_to, &odcid, secret, now, lifetime);
    defer a.free(token);
    try testing.expect(token_mod.checkRetry(token, bound_to, "another secret", now) == .not_retry);
    for (0..token.len) |i| {
        try testing.expect(token_mod.checkRetry(token[0..i], bound_to, secret, now) == .not_retry);
        token[i] ^= 1;
        try testing.expect(token_mod.checkRetry(token, bound_to, secret, now) == .not_retry);
        token[i] ^= 1;
    }
    try testing.expect(token_mod.checkRetry(token, bound_to, secret, now) == .valid);
}

test "a token of one kind is never accepted as the other" {
    const retry = try token_mod.encodeRetry(a, bound_to, &odcid, secret, now, lifetime);
    defer a.free(retry);
    try testing.expect(!token_mod.verifyNewToken(retry, &ip, secret, now));

    const new = try token_mod.encodeNewToken(a, &ip, secret, now, lifetime);
    defer a.free(new);
    try testing.expect(token_mod.verifyNewToken(new, &ip, secret, now + lifetime));
    try testing.expect(!token_mod.verifyNewToken(new, &ip, secret, now + lifetime + 1));
    try testing.expect(!token_mod.verifyNewToken(new, &.{ 192, 0, 2, 2 }, secret, now));
    // Not even for the values that a NEW_TOKEN token has in those fields.
    for ([_]token_mod.RetryBinding{ bound_to, .{ .ip = &ip, .port = 0, .retry_scid = "" } }) |binding| {
        try testing.expect(token_mod.checkRetry(new, binding, secret, now) == .not_retry);
    }
}

test "a token of the previous release is not recognized" {
    // Expiry (8), address and original DCID behind their lengths, HMAC.
    var old: [8 + 1 + 4 + 1 + 8 + 32]u8 = undefined;
    std.mem.writeInt(u64, old[0..8], now + lifetime, .big);
    old[8] = ip.len;
    old[9..13].* = ip;
    old[13] = odcid.len;
    old[14..22].* = odcid;
    std.crypto.auth.hmac.sha2.HmacSha256.create(old[22..], old[0..22], secret);
    try testing.expect(token_mod.checkRetry(&old, bound_to, secret, now) == .not_retry);
    try testing.expect(!token_mod.verifyNewToken(&old, &ip, secret, now));
}

test "the HMAC covers a label, so another layout is never taken for a token" {
    // The previous release authenticated the bytes of its token alone.
    const HmacSha256 = std.crypto.auth.hmac.sha2.HmacSha256;
    const retry = try token_mod.encodeRetry(a, bound_to, &odcid, secret, now, lifetime);
    defer a.free(retry);
    const new = try token_mod.encodeNewToken(a, &ip, secret, now, lifetime);
    defer a.free(new);
    for ([_][]u8{ retry, new }) |token| {
        const signed = token[0 .. token.len - 32];
        var unlabelled: [32]u8 = undefined;
        HmacSha256.create(&unlabelled, signed, secret);
        try testing.expect(!std.mem.eql(u8, &unlabelled, token[signed.len..]));
        @memcpy(token[signed.len..], &unlabelled);
    }
    try testing.expect(token_mod.checkRetry(retry, bound_to, secret, now) == .not_retry);
    try testing.expect(!token_mod.verifyNewToken(new, &ip, secret, now));
}

test "a token issued in the future is refused, apart from a small clock difference" {
    const tolerance_ms = 5_000;
    for ([_]u64{ tolerance_ms, tolerance_ms + 1 }) |ahead| {
        const retry = try token_mod.encodeRetry(a, bound_to, &odcid, secret, now + ahead, lifetime);
        defer a.free(retry);
        const new = try token_mod.encodeNewToken(a, &ip, secret, now + ahead, lifetime);
        defer a.free(new);
        const accepted = ahead == tolerance_ms;
        try testing.expectEqual(accepted, token_mod.checkRetry(retry, bound_to, secret, now) == .valid);
        try testing.expectEqual(accepted, token_mod.verifyNewToken(new, &ip, secret, now));
    }
}

fn cacheId(n: u64) token_mod.RetryTokenCache.Id {
    var digest: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(std.mem.asBytes(&n), &digest, .{});
    return digest[0..16].*;
}

test "the cache admits a token once, until it is released or has expired" {
    var cache: token_mod.RetryTokenCache = .{};
    try testing.expect(cache.claim(cacheId(1), now + 10, now));
    try testing.expect(!cache.claim(cacheId(1), now + 10, now + 10));
    try testing.expect(cache.claim(cacheId(2), now + 10, now));
    cache.release(cacheId(1));
    try testing.expect(cache.claim(cacheId(1), now + 10, now));
    try testing.expect(!cache.claim(cacheId(2), now + 10, now));
}

test "a full cache admits every new token and forgets those that expire first" {
    const cache = try a.create(token_mod.RetryTokenCache);
    defer a.destroy(cache);
    cache.* = .{};
    const total = 4 * token_mod.RetryTokenCache.capacity;
    for (0..total) |i| try testing.expect(cache.claim(cacheId(i), now + i, now));
    // The last ones are still known, whichever sets they share.
    for (total - 64..total) |i| try testing.expect(!cache.claim(cacheId(i), now + i, now));
}

test "threads that claim one token at the same time admit it once" {
    const Claimer = struct {
        fn run(cache: *token_mod.RetryTokenCache, admitted: *std.atomic.Value(usize)) void {
            for (0..1000) |i| {
                if (cache.claim(cacheId(i), now + 10, now)) _ = admitted.fetchAdd(1, .monotonic);
            }
        }
    };
    const cache = try a.create(token_mod.RetryTokenCache);
    defer a.destroy(cache);
    cache.* = .{};
    var admitted: std.atomic.Value(usize) = .init(0);
    var threads: [4]std.Thread = undefined;
    var started: usize = 0;
    errdefer for (threads[0..started]) |t| t.join();
    for (&threads) |*t| {
        t.* = try std.Thread.spawn(.{}, Claimer.run, .{ cache, &admitted });
        started += 1;
    }
    for (threads) |t| t.join();
    started = 0;
    try testing.expectEqual(1000, admitted.load(.monotonic));
}

/// A server that gets its datagrams from the test. What it sends goes to a
/// closed loopback port, and is captured.
const Server = struct {
    ep: Endpoint,
    version: u32 = packet.QUIC_V1,

    fn start() !Server {
        var config = support.cfg.QuicConfig{
            .alpn = &support.alpn,
            .inline_server_cert_der = test_certs.server_cert_der,
            .inline_server_priv_p256 = test_certs.server_key_der,
            .enable_retry = true,
            .token_secret = secret,
        };
        var ep = try Endpoint.init(a, "127.0.0.1:0", &config);
        ep.test_capture_enabled = true;
        return .{ .ep = ep };
    }

    fn stop(self: *Server) void {
        self.ep.deinit();
    }

    /// Deliver a client's Initial packet with a PING frame.
    fn deliver(self: *Server, peer: SockAddr, dcid: []const u8, token: []const u8, pn: u32) !void {
        self.ep.captureClear();
        const payload = [_]u8{0x01} ++ [_]u8{0} ** 1200;
        const keys = packet.initialAeadKeys(self.version == packet.QUIC_V2, false, dcid).tx;
        const bytes = try packet.encodeInitialProtected(a, self.version, dcid, &client_scid, token, pn, 4, &payload, keys);
        defer a.free(bytes);
        self.ep.testInject(peer, bytes);
    }

    fn requestRetry(self: *Server, peer: SockAddr) !Retry {
        try self.deliver(peer, &odcid, "", 0);
        return self.takeRetry(&odcid);
    }

    fn takeRetry(self: *Server, original: []const u8) !Retry {
        const sent = self.ep.capturePop() orelse return error.NothingSent;
        defer a.free(sent.bytes);
        if (!packet.verifyRetry(original, sent.bytes)) return error.NotARetry;
        var out: Retry = .{};
        const scid_at = 7 + sent.bytes[5];
        @memcpy(&out.scid, sent.bytes[scid_at..][0..out.scid.len]);
        const token = sent.bytes[scid_at + out.scid.len .. sent.bytes.len - 16];
        out.token_len = token.len;
        @memcpy(out.token_buf[0..token.len], token);
        return out;
    }

    fn connection(self: *Server) ?*Connection {
        var it = self.ep.conns.valueIterator();
        return if (it.next()) |c| c.* else null;
    }

    /// The server created no connection, and closed the attempt instead of
    /// letting the client time out (RFC 9000 §8.1.2).
    fn expectRefused(self: *Server, dcid: []const u8) !void {
        try testing.expect(self.connection() == null);
        const sent = self.ep.capturePop() orelse return error.NothingSent;
        defer a.free(sent.bytes);
        try testing.expectEqual(self.version, std.mem.readInt(u32, sent.bytes[1..5], .big));
        const keys = packet.initialAeadKeys(self.version == packet.QUIC_V2, false, dcid).rx;
        const decoded = try packet.decodeInitialProtected(a, sent.bytes, keys);
        defer a.free(decoded.payload);
        const parsed = try frame.parse(decoded.payload);
        try testing.expectEqual(invalid_token, parsed.frame.connection_close.error_code);
    }
};

const Retry = struct {
    scid: [8]u8 = undefined,
    token_buf: [256]u8 = undefined,
    token_len: usize = 0,

    fn token(self: *const Retry) []const u8 {
        return self.token_buf[0..self.token_len];
    }
};

fn client(port: u16) SockAddr {
    return SockAddr.ipv4(127, 0, 0, 1, port);
}

test "a Retry token admits its connection attempt, however often the client sends it" {
    var s = try Server.start();
    defer s.stop();
    const retry = try s.requestRetry(client(1));
    try s.deliver(client(1), &retry.scid, retry.token(), 1);
    const conn = s.connection() orelse return error.NotAccepted;
    try testing.expect(conn.address_validated);
    try testing.expectEqualSlices(u8, &odcid, conn.original_dcid.bytes[0..conn.original_dcid.len]);
    try testing.expectEqualSlices(u8, &retry.scid, conn.our_scid.bytes[0..conn.our_scid.len]);

    for (2..6) |pn| {
        try s.deliver(client(1), &retry.scid, retry.token(), @intCast(pn));
        try testing.expect(s.connection() == conn);
        try testing.expect(conn.pn_initial.max == pn);
    }
    try testing.expectEqual(1, s.ep.accepted.items.len);
}

test "a Retry token is refused for another port" {
    var s = try Server.start();
    defer s.stop();
    const retry = try s.requestRetry(client(1));
    try s.deliver(client(2), &retry.scid, retry.token(), 1);
    try s.expectRefused(&retry.scid);
}

test "a Retry token is refused for another destination connection ID" {
    var s = try Server.start();
    defer s.stop();
    const retry = try s.requestRetry(client(1));
    const other = [_]u8{0xee} ** 8;
    try s.deliver(client(1), &other, retry.token(), 1);
    try s.expectRefused(&other);
}

test "a Retry token is refused after its lifetime" {
    var s = try Server.start();
    defer s.stop();
    s.ep.cfg.token_expiry_ms = 0;
    const retry = try s.requestRetry(client(1));
    compat.threadSleep(5 * std.time.ns_per_ms);
    try s.deliver(client(1), &retry.scid, retry.token(), 1);
    try s.expectRefused(&retry.scid);
}

test "a Retry token is refused once its connection is gone" {
    var s = try Server.start();
    defer s.stop();
    const retry = try s.requestRetry(client(1));
    try s.deliver(client(1), &retry.scid, retry.token(), 1);
    s.ep.destroyConnections(&.{s.connection() orelse return error.NotAccepted});
    try s.deliver(client(1), &retry.scid, retry.token(), 2);
    try s.expectRefused(&retry.scid);
}

test "a Retry token stays usable when the server had no room for the connection" {
    var s = try Server.start();
    defer s.stop();
    const retry = try s.requestRetry(client(1));
    var others: [2]*Connection = undefined;
    for (&others, 2..) |*c, port| {
        const other = try s.requestRetry(client(@intCast(port)));
        try s.deliver(client(@intCast(port)), &other.scid, other.token(), 1);
        c.* = s.ep.accepted.items[s.ep.accepted.items.len - 1];
    }
    s.ep.cfg.max_connections = 1;
    try s.deliver(client(1), &retry.scid, retry.token(), 1);
    try testing.expectEqual(2, s.ep.accepted.items.len);
    s.ep.destroyConnections(&others);

    // The same when there is no memory for the connection.
    var no_memory = std.testing.FailingAllocator.init(a, .{ .fail_index = 0 });
    s.ep.allocator = no_memory.allocator();
    try s.deliver(client(1), &retry.scid, retry.token(), 2);
    s.ep.allocator = a;
    try testing.expect(no_memory.has_induced_failure);
    try testing.expect(s.connection() == null);
    try s.deliver(client(1), &retry.scid, retry.token(), 3);
    try testing.expect(s.connection() != null);
}

test "a server without a record of used tokens accepts none" {
    var s = try Server.start();
    defer s.stop();
    const retry = try s.requestRetry(client(1));
    const cache = s.ep.retry_token_cache;
    s.ep.retry_token_cache = null;
    defer s.ep.retry_token_cache = cache;
    try s.deliver(client(1), &retry.scid, retry.token(), 1);
    try s.expectRefused(&retry.scid);
}

/// Whether an endpoint starts with `configured` as its token secret, in both
/// ways to create one.
fn expectStart(role: @FieldType(Endpoint, "role"), configured: []const u8, starts: bool) !void {
    var config = support.cfg.QuicConfig{ .alpn = &support.alpn, .token_secret = configured };
    if (role == .Server) {
        config.inline_server_cert_der = test_certs.server_cert_der;
        config.inline_server_priv_p256 = test_certs.server_key_der;
    }
    var udp = try Endpoint.init(a, "127.0.0.1:0", &.{ .alpn = &support.alpn });
    defer udp.deinit();
    // It only borrows the transport, so it must not close it.
    var borrowed = udp.transport;
    borrowed.closeFn = struct {
        fn keep(_: *anyopaque) void {}
    }.keep;
    var allocator = a;
    const results = [_]anyerror!Endpoint{
        Endpoint.init(a, "127.0.0.1:0", &config),
        Endpoint.initWithTransport(&allocator, borrowed, &config, role),
    };
    var started: usize = 0;
    for (results) |result| {
        var ep = result catch |err| {
            try testing.expectEqual(error.TokenSecretTooShort, err);
            continue;
        };
        defer ep.deinit();
        try testing.expectEqual(role, ep.role);
        started += 1;
    }
    try testing.expectEqual(if (starts) results.len else 0, started);
}

test "a server does not start with a token secret shorter than 32 bytes, a client ignores it" {
    for ([_][]const u8{ "", secret[0..31], secret }) |configured| {
        try expectStart(.Server, configured, configured.len >= 32);
        try expectStart(.Client, configured, true);
    }
}

fn client6(address: [16]u8, port: u16) SockAddr {
    var out: SockAddr = .{};
    const sin6: std.posix.sockaddr.in6 = .{ .port = std.mem.nativeToBig(u16, port), .flowinfo = 0, .addr = address, .scope_id = 0 };
    out.storage = std.mem.zeroes(@TypeOf(out.storage));
    out.len = @sizeOf(std.posix.sockaddr.in6);
    @memcpy(std.mem.asBytes(&out.storage)[0..out.len], std.mem.asBytes(&sin6));
    return out;
}

/// A token issued to `peer` admits `same`, and nobody in `others`.
fn expectBound(version: u32, peer: SockAddr, same: SockAddr, others: []const SockAddr) !void {
    var s = try Server.start();
    defer s.stop();
    s.version = version;
    const retry = try s.requestRetry(peer);
    for (others) |other| {
        try s.deliver(other, &retry.scid, retry.token(), 1);
        try s.expectRefused(&retry.scid);
    }
    try s.deliver(same, &retry.scid, retry.token(), 2);
    const conn = s.connection() orelse return error.NotAccepted;
    try testing.expect(conn.address_validated);
    try testing.expectEqual(version, conn.version);
    try testing.expectEqual(2, conn.pn_initial.max);
}

test "a Retry token is bound to IPv4, IPv6 and IPv4-mapped clients in QUIC v1 and v2" {
    const v6 = [_]u8{ 0x20, 0x01, 0x0d, 0xb8 } ++ [_]u8{0} ** 11 ++ [_]u8{1};
    var other_v6 = v6;
    other_v6[15] = 2;
    // ::ffff:127.0.0.1 is the client 127.0.0.1 seen by a dual-stack socket.
    const mapped = [_]u8{0} ** 10 ++ [_]u8{ 0xff, 0xff, 127, 0, 0, 1 };
    var other_mapped = mapped;
    other_mapped[15] = 2;
    for ([_]u32{ packet.QUIC_V1, packet.QUIC_V2 }) |version| {
        try expectBound(version, client(1), client(1), &.{ client(2), client6(v6, 1) });
        try expectBound(version, client6(v6, 1), client6(v6, 1), &.{ client6(v6, 2), client6(other_v6, 1) });
        const not_mapped = [_]SockAddr{ client6(mapped, 2), client6(other_mapped, 1), client(2) };
        try expectBound(version, client6(mapped, 1), client6(mapped, 1), &not_mapped);
        try expectBound(version, client6(mapped, 1), client(1), &not_mapped);
        try expectBound(version, client(1), client6(mapped, 1), &not_mapped);
    }
}

test "a token that the server cannot validate counts as no token" {
    var s = try Server.start();
    defer s.stop();
    const retry = try s.requestRetry(client(1));
    var changed = retry;
    changed.token_buf[changed.token_len - 1] ^= 1;
    const new = try token_mod.encodeNewToken(a, client(1).getIpBytes(), secret, @intCast(compat.milliTimestamp()), lifetime);
    defer a.free(new);
    for ([_][]const u8{ "from another server", changed.token(), new }) |token| {
        try s.deliver(client(1), &retry.scid, token, 1);
        try testing.expect(s.connection() == null);
        _ = try s.takeRetry(&retry.scid);
    }
    // Without Retry, the connection goes on, with its address not validated.
    s.ep.cfg.enable_retry = false;
    s.ep.cfg.exempt_localhost = false;
    try s.deliver(client(1), &odcid, changed.token(), 1);
    const conn = s.connection() orelse return error.NotAccepted;
    try testing.expect(!conn.address_validated);
}

/// Sends every datagram of an endpoint twice, or loses the first ones that
/// carry an Initial packet.
const Link = struct {
    ep: *Endpoint,
    inner: Transport,
    copies: usize = 1,
    lose_initials: usize = 0,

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

    fn from(raw: *anyopaque) *Link {
        return @ptrCast(@alignCast(raw));
    }

    fn send(raw: *anyopaque, peer: SockAddr, data: []const u8) anyerror!usize {
        const self = from(raw);
        if (self.lose_initials > 0 and data[0] & 0xf0 == 0xc0) {
            self.lose_initials -= 1;
            return data.len;
        }
        for (1..self.copies) |_| _ = try self.inner.send(peer, data);
        return self.inner.send(peer, data);
    }

    fn recv(raw: *anyopaque, buf: []u8) anyerror!Received {
        return from(raw).inner.recv(buf);
    }

    fn poll(raw: *anyopaque, timeout_ms: i32) anyerror!void {
        return from(raw).inner.poll(timeout_ms);
    }

    fn localAddr(raw: *anyopaque) anyerror!SockAddr {
        return from(raw).inner.getLocalAddr();
    }

    const Received = @typeInfo(@typeInfo(@typeInfo(@FieldType(Transport, "recvFn")).pointer.child).@"fn".return_type.?).error_union.payload;
};

test "a handshake with Retry survives repeated packets and a lost server flight" {
    try support.skipUnsupported();
    const id = try support.Identity.create();
    defer id.deinit();
    const anchors = [_][]const u8{id.ca};
    // The ClientHello takes several packets, each of which carries the token.
    var protos: [40][]const u8 = @splat("an-application-protocol-name-of-some-length");
    protos[0] = support.alpn[0];
    var pair = support.Pair{
        .server_cfg = .{ .alpn = &support.alpn, .inline_server_cert_der = id.cert, .inline_server_priv_p256 = id.key, .enable_retry = true },
        .client_cfg = .{ .alpn = &protos, .inline_ca_chain_der = &anchors },
    };
    try pair.start();
    defer pair.stop();
    var client_link: Link = .{ .ep = undefined, .inner = undefined, .copies = 2 };
    client_link.install(&pair.client);
    defer pair.client.transport = client_link.inner;
    var server_link: Link = .{ .ep = undefined, .inner = undefined, .lose_initials = 2 };
    server_link.install(&pair.server);
    defer pair.server.transport = server_link.inner;

    const began = support.nowMs();
    while (!pair.conn.handshake_done_seen) {
        if (support.nowMs() - began > support.exchange_timeout_ms) return error.HandshakeStalled;
        try pair.poll();
    }
    try testing.expect(pair.conn.retry_received);
    try testing.expectEqual(0, server_link.lose_initials);
    try testing.expect(pair.server.popAccepted() == null);
}
