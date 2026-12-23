// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 CodePros
//
//! Size of the datagrams that carry a handshake (RFC 9000 §8.1, §14.1). Real
//! endpoints run over loopback. A recorder checks every datagram they send.

const std = @import("std");
const testing = std.testing;
const frame = @import("quic_frame");
const handshake = @import("handshake_integration");
const ks = @import("quic_tls");
const packet = @import("quic_packet");
const support = @import("peer_auth_support.zig");

const Endpoint = @FieldType(support.Pair, "server");
const Transport = @FieldType(Endpoint, "transport");
const Connection = support.api.Connection;
const SockAddr = @FieldType(Connection, "peer");
const a = testing.allocator;

/// The size that every path carries. It is also the smallest datagram for an
/// Initial packet of a client and for an ack-eliciting one of a server.
const datagram_size = 1200;
/// Each lost datagram costs a probe timeout, and the host may be slow.
const timeout_ms = 3 * support.exchange_timeout_ms;

/// What an Initial packet holds.
const Initial = struct { ack_eliciting: bool = false, padding: usize = 0 };

/// The destination connection IDs of the client's Initial packets. The Initial
/// keys come from the first one, and after a Retry from the second.
const Dcids = struct {
    list: std.ArrayList([]u8) = .empty,

    fn deinit(self: *Dcids) void {
        for (self.list.items) |id| a.free(id);
        self.list.deinit(a);
    }

    fn note(self: *Dcids, datagram: []const u8) !void {
        const copy = try a.dupe(u8, datagram[6..][0..datagram[5]]);
        errdefer a.free(copy);
        try self.list.append(a, copy);
    }

    fn open(self: *const Dcids, bytes: []const u8, from_client: bool) !Initial {
        for (self.list.items) |id| {
            const pair = ks.deriveClientServerInitial(ks.deriveInitialSecret(false, id));
            const k = ks.deriveKeyIvHp(if (from_client) pair.client else pair.server);
            const decoded = packet.decodeInitialProtected(a, bytes, .{ .key = k.key, .iv = k.iv, .hp = k.hp }) catch continue;
            defer a.free(decoded.payload);
            return read(decoded.payload);
        }
        return error.InitialNotDecrypted;
    }

    fn read(payload: []const u8) !Initial {
        var out: Initial = .{};
        var off: usize = 0;
        while (off < payload.len) {
            if (payload[off] == 0) {
                out.padding += 1;
                off += 1;
                continue;
            }
            const parsed = try frame.parse(payload[off..]);
            off += parsed.n;
            switch (parsed.frame) {
                .ack, .connection_close => {},
                else => out.ack_eliciting = true,
            }
        }
        return out;
    }
};

const Recorder = struct {
    ep: *Endpoint = undefined,
    inner: Transport = undefined,
    dcids: *Dcids = undefined,
    from_client: bool = true,
    drop: ?usize = null,
    count: usize = 0,
    /// Bytes sent and received, without Retry, which no connection counts.
    sent: usize = 0,
    /// `arrived` has the total after each datagram: an endpoint reads several
    /// before it handles the first one.
    received: usize = 0,
    arrived: std.ArrayList(usize) = .empty,
    /// Datagrams checked against the limit while the address was not validated.
    limited: usize = 0,
    handshakes: usize = 0,
    trace: std.ArrayList(u8) = .empty,
    /// The first violation. A failed send would be repeated instead.
    problem: ?anyerror = null,

    fn install(self: *Recorder, ep: *Endpoint) void {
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

    fn from(raw: *anyopaque) *Recorder {
        return @ptrCast(@alignCast(raw));
    }

    fn send(raw: *anyopaque, peer: SockAddr, data: []const u8) anyerror!usize {
        const self = from(raw);
        const lost = self.drop == self.count;
        self.count += 1;
        self.check(data) catch |err| {
            if (self.problem == null) self.problem = err;
        };
        try self.trace.print(a, " {d}{s}", .{ data.len, if (lost) "!" else "" });
        return if (lost) data.len else self.inner.send(peer, data);
    }

    fn check(self: *Recorder, data: []const u8) !void {
        if (data[0] & 0x80 == 0) return; // 1-RTT
        const kind: u2 = @truncate(data[0] >> 4);
        if (kind == 3) return; // Retry
        self.handshakes += 1;
        if (data.len > datagram_size) return error.DatagramTooLarge;
        if (kind == 0) try self.checkInitial(data);
        if (!self.from_client) try self.checkLimit(data.len);
    }

    fn checkInitial(self: *Recorder, data: []const u8) !void {
        if (self.from_client) try self.dcids.note(data);
        const first = try support.SendFault.firstPacket(data);
        const initial = try self.dcids.open(first, self.from_client);
        if (first.len < data.len and initial.padding > 0) return error.PaddingBeforeLastPacket;
        if ((self.from_client or initial.ack_eliciting) and data.len < datagram_size) return error.DatagramTooSmall;
    }

    /// The connection must have counted each byte once, and this datagram must
    /// keep the total within three times what arrived.
    fn checkLimit(self: *Recorder, len: usize) !void {
        defer self.sent += len;
        var it = self.ep.conns.valueIterator();
        const s = (it.next() orelse return error.NoConnection).*;
        if (s.address_validated) return;
        self.limited += 1;
        if (s.bytes_tx_unvalidated != self.sent) return error.SentBytesMiscounted;
        const handled: usize = @intCast(s.bytes_rx_unvalidated);
        if (std.mem.indexOfScalar(usize, self.arrived.items, handled) == null) return error.ReceivedBytesMiscounted;
        if (self.sent + len > 3 * handled) return error.LimitExceeded;
    }

    fn recv(raw: *anyopaque, buf: []u8) anyerror!RecvResult {
        const self = from(raw);
        const got = try self.inner.recv(buf);
        self.received += got.n;
        try self.arrived.append(a, self.received);
        return got;
    }

    fn poll(raw: *anyopaque, wait_ms: i32) anyerror!void {
        return from(raw).inner.poll(wait_ms);
    }

    fn localAddr(raw: *anyopaque) anyerror!SockAddr {
        return from(raw).inner.getLocalAddr();
    }

    const RecvResult = @typeInfo(@typeInfo(@typeInfo(@FieldType(Transport, "recvFn")).pointer.child).@"fn".return_type.?).error_union.payload;
};

const Setup = struct {
    server_id: *const support.Identity,
    client_id: ?*const support.Identity = null,
    alpn: []const []const u8 = &support.alpn,
    retry: bool = false,
    client_drop: ?usize = null,
    server_drop: ?usize = null,
};

const Run = struct {
    server_ca: [1][]const u8 = undefined,
    client_ca: [1][]const u8 = undefined,
    pair: support.Pair = undefined,
    client: Recorder = .{},
    server: Recorder = .{ .from_client = false },
    dcids: Dcids = .{},

    fn start(self: *Run, s: Setup) !void {
        self.* = .{};
        self.server_ca = .{s.server_id.ca};
        self.pair = .{
            .server_cfg = .{
                .alpn = &support.alpn,
                .inline_server_cert_der = s.server_id.cert,
                .inline_server_priv_p256 = s.server_id.key,
                .exempt_localhost = false,
                .enable_retry = s.retry,
            },
            .client_cfg = .{ .alpn = s.alpn, .exempt_localhost = false, .inline_ca_chain_der = &self.server_ca },
        };
        if (s.client_id) |id| {
            self.client_ca = .{id.ca};
            self.pair.server_cfg.require_client_cert = true;
            self.pair.server_cfg.inline_client_ca_der = &self.client_ca;
            self.pair.client_cfg.inline_client_cert_der = id.cert;
            self.pair.client_cfg.inline_client_priv_key = id.key;
        }
        self.client.drop = s.client_drop;
        self.server.drop = s.server_drop;
        self.client.dcids = &self.dcids;
        self.server.dcids = &self.dcids;
        self.pair.server = try Endpoint.init(a, "127.0.0.1:0", &self.pair.server_cfg);
        errdefer self.pair.server.deinit();
        self.pair.client = try Endpoint.init(a, "127.0.0.1:0", &self.pair.client_cfg);
        errdefer self.pair.client.deinit();
        self.client.install(&self.pair.client);
        self.server.install(&self.pair.server);
        errdefer self.release();
        var buf: [32]u8 = undefined;
        const addr = try std.fmt.bufPrint(&buf, "127.0.0.1:{d}", .{support.api.getPort(&self.pair.server)});
        self.pair.conn = try support.api.connect(&self.pair.client, addr, support.server_name);
    }

    fn release(self: *Run) void {
        self.pair.client.transport = self.client.inner;
        self.pair.server.transport = self.server.inner;
        self.client.trace.deinit(a);
        self.server.trace.deinit(a);
        self.client.arrived.deinit(a);
        self.server.arrived.deinit(a);
        self.dcids.deinit();
    }

    fn stop(self: *Run) void {
        self.release();
        self.pair.stop();
    }

    fn confirmed(self: *const Run) bool {
        const s = self.pair.accepted orelse return false;
        return s.peer_finished_verified and s.handshake_done_sent and self.pair.conn.handshake_done_seen;
    }

    fn complete(self: *Run) !void {
        errdefer std.debug.print("client sent:{s}\nserver sent:{s}\n", .{ self.client.trace.items, self.server.trace.items });
        const deadline = support.nowMs() + timeout_ms;
        while (!self.confirmed()) {
            if (support.nowMs() > deadline) return error.HandshakeStalled;
            try self.pair.poll();
        }
        if (self.client.problem) |err| return err;
        if (self.server.problem) |err| return err;
        try testing.expect(self.client.handshakes > 1 and self.server.handshakes > 1);
        // With Retry the address counts as validated from the start.
        try testing.expectEqual(!self.pair.server_cfg.enable_retry, self.server.limited > 0);
    }
};

fn expectSizes(s: Setup) !void {
    var r: Run = undefined;
    try r.start(s);
    defer r.stop();
    try r.complete();
}

fn wide(n: usize) !support.Identity {
    var names: std.ArrayList(u8) = .empty;
    defer names.deinit(a);
    try names.appendSlice(a, "DNS:localhost");
    for (0..n) |i| try names.print(a, ",DNS:{d}.a-rather-long-host-name.example.com", .{i});
    return support.Identity.createNamed(names.items);
}

/// Makes a ClientHello of about 1900 bytes.
const long_alpn = blk: {
    var protos: [40][]const u8 = @splat("an-application-protocol-name-of-some-length");
    protos[0] = support.alpn[0];
    break :blk protos;
};

test "no datagram of a short handshake is too large or too small" {
    try support.skipUnsupported();
    const id = try support.Identity.create();
    defer id.deinit();
    for ([_]bool{ false, true }) |retry| {
        try expectSizes(.{ .server_id = &id, .retry = retry });
        try expectSizes(.{ .server_id = &id, .client_id = &id, .retry = retry });
    }
}

test "a ClientHello longer than one packet goes out in several datagrams" {
    try support.skipUnsupported();
    const id = try support.Identity.create();
    defer id.deinit();
    for ([_]bool{ false, true }) |retry| try expectSizes(.{ .server_id = &id, .alpn = &long_alpn, .retry = retry });
}

test "certificates of several packets go out in several datagrams" {
    try support.skipUnsupported();
    const server_id = try wide(150);
    defer server_id.deinit();
    const client_id = try wide(80);
    defer client_id.deinit();
    for ([_]bool{ false, true }) |retry| {
        try expectSizes(.{ .server_id = &server_id, .retry = retry });
        try expectSizes(.{ .server_id = &server_id, .client_id = &client_id, .alpn = &long_alpn, .retry = retry });
    }
}

test "no datagram that is sent again is too large or too small" {
    try support.skipUnsupported();
    const server_id = try wide(60);
    defer server_id.deinit();
    const client_id = try wide(60);
    defer client_id.deinit();
    for (0..6) |i| {
        const base: Setup = .{ .server_id = &server_id, .client_id = &client_id, .alpn = &long_alpn, .retry = i % 2 == 1 };
        var s = base;
        s.client_drop = i;
        try expectSizes(s);
        s = base;
        s.server_drop = i;
        try expectSizes(s);
    }
}

/// Refuses one Handshake packet of a client's flight, as a full socket buffer
/// does. An ACK is smaller than any part of this flight.
const RefuseOne = struct {
    inner_ctx: *anyopaque,
    inner_fn: *const fn (ctx: *anyopaque, c: *Connection, data: []const u8) anyerror!usize,
    index: usize,
    seen: usize = 0,

    fn send(raw: *anyopaque, c: *Connection, data: []const u8) anyerror!usize {
        const self: *RefuseOne = @ptrCast(@alignCast(raw));
        if (data[0] & 0xf0 == 0xe0 and data.len > 200) {
            self.seen += 1;
            if (self.seen == self.index + 1) return error.WouldBlock;
        }
        return self.inner_fn(self.inner_ctx, c, data);
    }
};

test "a client's flight goes on with the datagram that the socket refused" {
    try support.skipUnsupported();
    const id = try wide(60); // three packets
    defer id.deinit();
    for (0..3) |index| {
        var r: Run = undefined;
        try r.start(.{ .server_id = &id, .client_id = &id });
        defer r.stop();
        const conn = r.pair.conn;
        var refuse: RefuseOne = .{ .inner_ctx = conn.sender_ctx.?, .inner_fn = conn.sender_fn.?, .index = index };
        conn.setSender(@ptrCast(&refuse), RefuseOne.send);
        defer conn.setSender(refuse.inner_ctx, refuse.inner_fn);
        try r.complete();
        // Three packets, one of them tried twice. A slow host may add probes.
        try testing.expect(refuse.seen >= 4);
        // TLS has written each byte to the stream once.
        const s = r.pair.accepted.?;
        try testing.expectEqual(s.crypto_rx_off_handshake, conn.crypto_tx_off_handshake);
    }
}

/// Collects what a server sends in place of its own flight.
const Flight = struct {
    var recorder: *Recorder = undefined;
    var initials: usize = 0;
    var coalesced: usize = 0;

    fn send(_: SockAddr, data: []const u8) anyerror!usize {
        try testing.expect(data.len <= datagram_size);
        if (data[0] & 0x30 == 0) {
            try recorder.checkInitial(data);
            initials += 1;
            if ((try support.SendFault.firstPacket(data)).len < data.len) coalesced += 1;
        }
        return data.len;
    }
};

test "a ServerHello of any size leaves room for the Handshake packet behind it or goes alone" {
    try support.skipUnsupported();
    const id = try support.Identity.create();
    defer id.deinit();
    var r: Run = undefined;
    try r.start(.{ .server_id = &id, .retry = true });
    defer r.stop();
    const deadline = support.nowMs() + timeout_ms;
    while (r.pair.accepted == null or r.pair.accepted.?.crypto_tx_off_handshake == 0) {
        try testing.expect(support.nowMs() < deadline);
        try r.pair.pollServer();
        if (r.pair.accepted == null) try r.pair.pollClient(); // answers the Retry
    }
    const s = r.pair.accepted.?;
    Flight.recorder = &r.server;
    var ctx: handshake.HandshakeContext = .{ .conn = s, .allocator = s.allocator, .send_fn = Flight.send, .peer = s.peer, .cfg = &r.pair.server_cfg };
    for ([_]usize{ 0, 1, 2000 }) |handshake_len| {
        var hello_len: usize = 1;
        while (hello_len < 2400) : (hello_len += 7) {
            s.resetCryptoRecovery();
            for ([_]*?[]u8{ &s.crypto_retx_initial, &s.crypto_retx_handshake }) |kept| {
                if (kept.*) |old| s.allocator.free(old);
                kept.* = null;
            }
            for ([_]usize{ hello_len, handshake_len }, 0..) |len, space| {
                const data = try s.allocator.alloc(u8, len);
                @memset(data, 1);
                if (space == 0) s.adoptFlight(.Initial, data) else s.adoptFlight(.Handshake, data);
            }
            Flight.initials = 0;
            Flight.coalesced = 0;
            handshake.sendServerHello(&ctx) catch |err| return err;
            handshake.sendHandshakePackets(&ctx) catch |err| return err;
            errdefer std.debug.print("ServerHello {d}, Handshake {d}\n", .{ hello_len, handshake_len });
            try testing.expect(!s.hasUnsentFlight());
            // An ordinary ServerHello never travels alone.
            if (hello_len < 200) try testing.expectEqual(@as(usize, 1), Flight.coalesced);
            try testing.expect(Flight.initials <= hello_len / 1000 + 1);
        }
    }
}
