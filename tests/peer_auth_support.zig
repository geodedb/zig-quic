// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 CodePros
//
//! Shared fixtures for the peer authentication tests: a loopback endpoint
//! pair, certificates made for one run, and handshake flights that differ
//! from a real one but still carry a valid Finished.

const std = @import("std");
const builtin = @import("builtin");
const testing = std.testing;
pub const api = @import("quic_api");
pub const cfg = @import("quic_config");
const endpoint_mod = @import("quic_endpoint");
const key_schedule = @import("quic_tls");
const frame = @import("quic_frame");
const packet = @import("quic_packet");
const build_options = @import("quic_build_options");

pub const alpn = [_][]const u8{"h3"};
pub const server_name = "localhost";
/// Upper bound for one loopback exchange; generous because CI hosts are busy.
pub const exchange_timeout_ms: i64 = 20_000;
const Sha256 = std.crypto.hash.sha2.Sha256;
const Connection = api.Connection;
const SockAddr = @FieldType(Connection, "peer");

pub fn nowMs() i64 {
    const ns = std.Io.Clock.awake.now(std.Io.Threaded.global_single_threaded.io()).nanoseconds;
    return @intCast(@divFloor(ns, std.time.ns_per_ms));
}

pub fn skipUnsupported() !void {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    // Loopback handshakes do not complete under the FIPS key-share policy.
    if (build_options.fips) return error.SkipZigTest;
}

pub const Pair = struct {
    server_cfg: cfg.QuicConfig,
    client_cfg: cfg.QuicConfig,
    server: endpoint_mod.Endpoint = undefined,
    client: endpoint_mod.Endpoint = undefined,
    conn: *Connection = undefined,
    accepted: ?*Connection = null,

    pub fn start(self: *Pair) !void {
        self.server = try endpoint_mod.Endpoint.init(testing.allocator, "127.0.0.1:0", &self.server_cfg);
        errdefer self.server.deinit();
        self.client = try endpoint_mod.Endpoint.init(testing.allocator, "127.0.0.1:0", &self.client_cfg);
        errdefer self.client.deinit();
        var buf: [32]u8 = undefined;
        const addr = try std.fmt.bufPrint(&buf, "127.0.0.1:{d}", .{api.getPort(&self.server)});
        self.conn = try api.connect(&self.client, addr, server_name);
    }

    pub fn stop(self: *Pair) void {
        self.client.deinit();
        self.server.deinit();
    }

    pub fn pollServer(self: *Pair) !void {
        _ = try self.server.pollWithStats(1);
        if (self.accepted == null) self.accepted = self.server.popAccepted();
    }

    pub fn pollClient(self: *Pair) !void {
        _ = try self.client.pollWithStats(1);
    }

    pub fn poll(self: *Pair) !void {
        try self.pollServer();
        try self.pollClient();
    }
};

/// A CA and a P-256 leaf issued by it, valid for both roles, created per run.
pub const Identity = struct {
    ca: []u8,
    cert: []u8,
    key: []u8,

    pub fn create() !Identity {
        return createNamed("DNS:localhost");
    }

    /// An identity whose leaf carries `names` as subjectAltName.
    pub fn createNamed(names: []const u8) !Identity {
        const san = try std.mem.concat(testing.allocator, u8, &.{ "subjectAltName=", names });
        defer testing.allocator.free(san);
        var tmp = testing.tmpDir(.{});
        defer tmp.cleanup();
        try openssl(tmp.dir, &.{ "openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-keyout", "ca.key", "-out", "ca.pem", "-subj", "/CN=QUIC test CA", "-days", "1", "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign,cRLSign" });
        try openssl(tmp.dir, &.{ "openssl", "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", "key.pem" });
        try openssl(tmp.dir, &.{ "openssl", "req", "-new", "-key", "key.pem", "-out", "leaf.csr", "-subj", "/CN=localhost", "-addext", san, "-addext", "extendedKeyUsage=serverAuth,clientAuth", "-addext", "basicConstraints=critical,CA:FALSE" });
        try openssl(tmp.dir, &.{ "openssl", "x509", "-req", "-in", "leaf.csr", "-CA", "ca.pem", "-CAkey", "ca.key", "-CAcreateserial", "-copy_extensions", "copy", "-days", "1", "-out", "cert.pem" });
        const ca = try load(tmp.dir, "ca.pem", api.pem.parseCertificate);
        errdefer testing.allocator.free(ca);
        const cert = try load(tmp.dir, "cert.pem", api.pem.parseCertificate);
        errdefer testing.allocator.free(cert);
        return .{ .ca = ca, .cert = cert, .key = try load(tmp.dir, "key.pem", api.pem.parsePrivateKey) };
    }

    pub fn deinit(self: Identity) void {
        testing.allocator.free(self.ca);
        testing.allocator.free(self.cert);
        testing.allocator.free(self.key);
    }

    fn openssl(dir: std.Io.Dir, args: []const []const u8) !void {
        const result = try std.process.run(testing.allocator, testing.io, .{ .argv = args, .cwd = .{ .dir = dir } });
        defer testing.allocator.free(result.stdout);
        defer testing.allocator.free(result.stderr);
        if (result.term != .exited or result.term.exited != 0) return error.CertificateGenerationFailed;
    }

    fn load(dir: std.Io.Dir, path: []const u8, comptime parse: anytype) ![]u8 {
        // readFile returned a truncated file here once it exceeded 8 KiB.
        const pem = try dir.readFileAlloc(testing.io, path, testing.allocator, .limited(64 * 1024));
        defer testing.allocator.free(pem);
        return parse(testing.allocator, pem);
    }
};

/// TLS handshake message types used by the tests (RFC 8446 §4).
pub const msg = struct {
    pub const certificate: u8 = 11;
    pub const certificate_verify: u8 = 15;
    pub const finished: u8 = 20;
};

/// The first message of `kind` in `flight`, header included.
pub fn message(flight: []const u8, kind: u8) ![]const u8 {
    var off: usize = 0;
    while (off + 4 <= flight.len) {
        const len = 4 + @as(usize, std.mem.readInt(u24, flight[off + 1 ..][0..3], .big));
        if (off + len > flight.len) return error.TruncatedFlight;
        if (flight[off] == kind) return flight[off..][0..len];
        off += len;
    }
    return error.MessageNotFound;
}

/// A Certificate message (RFC 8446 §4.4.2) that carries `der` alone.
pub fn appendCertificate(out: *std.ArrayList(u8), der: []const u8) !void {
    const a = testing.allocator;
    const entry = 3 + der.len + 2;
    var len: [3]u8 = undefined;
    try out.append(a, msg.certificate);
    std.mem.writeInt(u24, &len, @intCast(1 + 3 + entry), .big);
    try out.appendSlice(a, &len);
    try out.append(a, 0); // certificate_request_context
    std.mem.writeInt(u24, &len, @intCast(entry), .big);
    try out.appendSlice(a, &len);
    std.mem.writeInt(u24, &len, @intCast(der.len), .big);
    try out.appendSlice(a, &len);
    try out.appendSlice(a, der);
    try out.appendSlice(a, &.{ 0, 0 }); // extensions
}

/// Append the Finished that `signer` would send after `transcript`. The
/// sender of a flight always knows this secret, so a hostile peer can finish
/// any sequence of messages that it chose itself.
pub fn appendFinished(out: *std.ArrayList(u8), signer: *Connection, transcript: []const []const u8) !void {
    var hash = Sha256.init(.{});
    for (transcript) |part| hash.update(part);
    hash.update(out.items);
    var digest: [32]u8 = undefined;
    hash.final(&digest);
    const transcript_hash = key_schedule.Secret.fromSlice(.sha256, &digest);
    const secret = &signer.tls_context.?.secrets.slot(.Handshake, .send).value;
    const verify_data = key_schedule.deriveFinishedVerifyDataHash(.sha256, secret, &transcript_hash);
    try out.appendSlice(testing.allocator, &.{ msg.finished, 0, 0, 32 });
    try out.appendSlice(testing.allocator, verify_data.slice());
}

/// The messages of one handshake, copied before the endpoints release them.
pub const Transcript = struct {
    client_hello: []u8 = &.{},
    server_hello: []u8 = &.{},
    server_flight: []u8 = &.{},

    pub fn deinit(self: *Transcript) void {
        testing.allocator.free(self.client_hello);
        testing.allocator.free(self.server_hello);
        testing.allocator.free(self.server_flight);
    }

    /// Run the server until it has built its flight, and do not let the client
    /// read that flight: its connection still waits for ServerHello.
    pub fn capture(pair: *Pair) !Transcript {
        var self = Transcript{};
        errdefer self.deinit();
        const deadline = nowMs() + exchange_timeout_ms;
        while (nowMs() < deadline) {
            try pair.pollServer();
            const s = pair.accepted orelse {
                // Sends the ClientHello; nothing has been answered yet.
                try pair.pollClient();
                continue;
            };
            const hello = s.crypto_retx_initial orelse continue;
            const flight = s.crypto_retx_handshake orelse continue;
            self.client_hello = try testing.allocator.dupe(u8, pair.conn.crypto_retx_initial orelse return error.MissingClientHello);
            self.server_hello = try testing.allocator.dupe(u8, hello);
            self.server_flight = try testing.allocator.dupe(u8, flight);
            return self;
        }
        return error.ServerFlightTimeout;
    }
};

/// Refuses the packets of one kind that a connection sends, until opened.
pub const SendGate = struct {
    conn: *Connection,
    kind: Kind,
    refusal: anyerror,
    inner_ctx: *anyopaque,
    inner_fn: *const fn (ctx: *anyopaque, c: *Connection, data: []const u8) anyerror!usize,
    open: bool = false,
    refused: usize = 0,

    pub const Kind = enum { handshake, short_header };

    pub fn install(self: *SendGate, conn: *Connection, kind: Kind, refusal: anyerror) !void {
        self.* = .{
            .conn = conn,
            .kind = kind,
            .refusal = refusal,
            .inner_ctx = conn.sender_ctx orelse return error.NoEndpointSender,
            .inner_fn = conn.sender_fn orelse return error.NoEndpointSender,
        };
        conn.setSender(@ptrCast(self), send);
    }

    pub fn remove(self: *SendGate) void {
        self.conn.setSender(self.inner_ctx, self.inner_fn);
    }

    fn matches(self: *const SendGate, data: []const u8) bool {
        return data.len > 0 and switch (self.kind) {
            // Long header, QUIC v1 Handshake type.
            .handshake => data[0] & 0xf0 == 0xe0,
            .short_header => data[0] & 0x80 == 0,
        };
    }

    fn send(raw: *anyopaque, c: *Connection, data: []const u8) anyerror!usize {
        const self: *SendGate = @ptrCast(@alignCast(raw));
        if (!self.open and self.matches(data)) {
            self.refused += 1;
            return self.refusal;
        }
        return self.inner_fn(self.inner_ctx, c, data);
    }
};

/// Check that the endpoint sent `conn`'s Handshake CONNECTION_CLOSE with
/// `code`. Set `ep.test_capture_enabled` before the failure.
pub fn expectHandshakeClose(ep: *endpoint_mod.Endpoint, conn: *Connection, code: u64) !void {
    const a = testing.allocator;
    var close_buf: [32]u8 = undefined;
    var w: std.Io.Writer = .fixed(&close_buf);
    _ = try (frame.Frame{ .connection_close = .{ .error_code = code } }).write(&w);
    // The close is the last Handshake packet of the connection.
    const expected = try packet.encodeHandshakeProtected(
        a,
        conn.version,
        conn.peer_initial_scid.bytes[0..conn.peer_initial_scid.len],
        conn.our_scid.bytes[0..conn.our_scid.len],
        @intCast(conn.pn_handshake_tx - 1),
        2,
        close_buf[0..w.end],
        conn.hs_tx_keys orelse return error.MissingHandshakeKeys,
    );
    defer a.free(expected);
    var found = false;
    while (ep.capturePop()) |sent| {
        defer a.free(sent.bytes);
        if (std.mem.eql(u8, expected, sent.bytes)) found = true;
    }
    try testing.expect(found);
}

/// Length of the Handshake packet at the start of `bytes`
/// (RFC 9000 §17.2.4).
pub fn handshakePacketLen(bytes: []const u8) !usize {
    var r: std.Io.Reader = .fixed(bytes);
    r.toss(5); // first byte and version
    r.toss(try r.takeByte()); // destination connection ID
    r.toss(try r.takeByte()); // source connection ID
    const len = try SendFault.takeVarint(&r);
    return r.seek + @as(usize, @intCast(len));
}

pub const OpenedHandshake = struct { packet_number: u64, payload: []u8 };

/// Remove the protection of one Handshake packet (RFC 9001 §5.3, §5.4). The
/// caller owns the payload. Packet numbers must fit the encoded length.
pub fn openHandshakePacket(bytes: []const u8, keys: packet.InitialKeys) !OpenedHandshake {
    var r: std.Io.Reader = .fixed(bytes);
    r.toss(5);
    r.toss(try r.takeByte());
    r.toss(try r.takeByte());
    _ = try SendFault.takeVarint(&r);
    const pn_at = r.seek;
    const copy = try testing.allocator.dupe(u8, bytes);
    defer testing.allocator.free(copy);
    var mask: [16]u8 = undefined;
    std.crypto.core.aes.Aes128.initEnc(keys.hp).encrypt(&mask, bytes[pn_at + 4 ..][0..16]);
    copy[0] ^= mask[0] & 0x0f;
    const pn_len: usize = (copy[0] & 3) + 1;
    var pn: u64 = 0;
    for (copy[pn_at..][0..pn_len], mask[1..][0..pn_len]) |*byte, m| {
        byte.* ^= m;
        pn = pn << 8 | byte.*;
    }
    const Aead = std.crypto.aead.aes_gcm.Aes128Gcm;
    var nonce = keys.iv;
    for (0..8) |i| nonce[4 + i] ^= @truncate(pn >> @intCast(56 - 8 * i));
    const sealed = copy[pn_at + pn_len ..];
    const payload = try testing.allocator.alloc(u8, sealed.len - Aead.tag_length);
    errdefer testing.allocator.free(payload);
    try Aead.decrypt(payload, sealed[0..payload.len], sealed[payload.len..][0..Aead.tag_length].*, copy[0 .. pn_at + pn_len], nonce, keys.key);
    return .{ .packet_number = pn, .payload = payload };
}

/// Append a CRYPTO frame.
pub fn appendCrypto(out: *std.ArrayList(u8), offset: u64, data: []const u8) !void {
    var header: [32]u8 = undefined;
    var w: std.Io.Writer = .fixed(&header);
    _ = try (frame.Frame{ .crypto = .{ .offset = offset, .data = &.{} } }).write(&w);
    // Replace the zero length, which is the last byte, by a 2-byte one.
    try out.appendSlice(testing.allocator, header[0 .. w.end - 1]);
    var len: [2]u8 = undefined;
    std.mem.writeInt(u16, &len, @intCast(0x4000 | data.len), .big);
    try out.appendSlice(testing.allocator, &len);
    try out.appendSlice(testing.allocator, data);
}

/// Append a Handshake packet from `conn` with the frames in `payload`.
pub fn appendHandshakePacket(out: *std.ArrayList(u8), conn: *Connection, payload: []const u8) !void {
    const pkt = try packet.encodeHandshakeProtected(
        testing.allocator,
        conn.version,
        conn.peer_initial_scid.bytes[0..conn.peer_initial_scid.len],
        conn.our_scid.bytes[0..conn.our_scid.len],
        @intCast(conn.pn_handshake_tx),
        2,
        payload,
        conn.hs_tx_keys orelse return error.MissingHandshakeKeys,
    );
    defer testing.allocator.free(pkt);
    conn.pn_handshake_tx += 1;
    try out.appendSlice(testing.allocator, pkt);
}

/// Send `payload` from `conn` in a 1-RTT packet.
pub fn sendAppFrames(conn: *Connection, payload: []const u8) void {
    const io = std.Io.Threaded.global_single_threaded.io();
    conn.mu.lockUncancelable(io);
    defer conn.mu.unlock(io);
    conn.sendControlFrames(payload);
}

/// The code of the 1-RTT CONNECTION_CLOSE that the endpoint sent for `conn`.
/// Set `ep.test_capture_enabled` before the failure.
pub fn sentAppCloseCode(ep: *endpoint_mod.Endpoint, conn: *Connection) !?u64 {
    const a = testing.allocator;
    var code: ?u64 = null;
    while (ep.capturePop()) |sent| {
        defer a.free(sent.bytes);
        if (sent.bytes[0] & 0x80 != 0) continue;
        const decoded = packet.decodeShortProtected(a, sent.bytes, conn.shortHeaderDcid().len, conn.app_tx_keys.?, conn.pn_app_tx - 1) catch continue;
        defer a.free(decoded.payload);
        const first = try frame.decodeOne(decoded.payload);
        if (first.f == .connection_close) code = first.f.connection_close.error_code;
    }
    return code;
}

/// Makes the server's next Initial or Handshake datagrams fail, as a full UDP
/// socket buffer does. Everything else passes.
pub const SendFault = struct {
    ep: *endpoint_mod.Endpoint,
    inner: Transport,
    /// Datagrams that still have to fail.
    remaining: usize = 0,
    failed: usize = 0,
    /// Delay every Handshake packet, including those behind an Initial packet
    /// in the same datagram, until releaseHandshake.
    hold_handshake: bool = false,
    held: std.ArrayList(Held) = .empty,

    const Held = struct { peer: SockAddr, data: []u8 };

    const Transport = @FieldType(endpoint_mod.Endpoint, "transport");

    pub fn install(self: *SendFault, ep: *endpoint_mod.Endpoint, count: usize) void {
        self.* = .{ .ep = ep, .inner = ep.transport, .remaining = count };
        ep.transport.context = @ptrCast(self);
        ep.transport.sendFn = send;
        ep.transport.sendBatchFn = null;
        ep.transport.recvFn = recv;
        ep.transport.recvBatchFn = null;
        ep.transport.pollFn = poll;
        ep.transport.getLocalAddrFn = localAddr;
    }

    pub fn remove(self: *SendFault) void {
        self.ep.transport = self.inner;
        for (self.held.items) |held| testing.allocator.free(held.data);
        self.held.deinit(testing.allocator);
    }

    fn hold(self: *SendFault, peer: SockAddr, data: []const u8) !void {
        const copy = try testing.allocator.dupe(u8, data);
        errdefer testing.allocator.free(copy);
        try self.held.append(testing.allocator, .{ .peer = peer, .data = copy });
    }

    pub fn releaseHandshake(self: *SendFault) !void {
        self.hold_handshake = false;
        for (self.held.items) |held| {
            if (try self.inner.send(held.peer, held.data) != held.data.len) return error.ShortWrite;
        }
    }

    fn from(raw: *anyopaque) *SendFault {
        return @ptrCast(@alignCast(raw));
    }

    fn send(raw: *anyopaque, peer: SockAddr, data: []const u8) anyerror!usize {
        const self = from(raw);
        // QUIC v1 long header type: 0 is Initial, 2 is Handshake.
        const long = data.len > 0 and data[0] & 0x80 != 0;
        const kind = if (long) (data[0] >> 4) & 3 else 1;
        if (self.hold_handshake and (kind == 0 or kind == 2)) {
            const initial = if (kind == 0) try firstPacket(data) else data[0..0];
            if (initial.len > 0 and try self.inner.send(peer, initial) != initial.len) return error.ShortWrite;
            if (initial.len < data.len) try self.hold(peer, data[initial.len..]);
            return data.len;
        }
        if (self.remaining > 0 and (kind == 0 or kind == 2)) {
            self.remaining -= 1;
            self.failed += 1;
            return error.WouldBlock;
        }
        return self.inner.send(peer, data);
    }

    /// The Initial packet at the start of `datagram` (RFC 9000 §17.2.2).
    pub fn firstPacket(datagram: []const u8) ![]const u8 {
        var r: std.Io.Reader = .fixed(datagram);
        r.toss(5); // first byte and version
        r.toss(try r.takeByte()); // destination connection ID
        r.toss(try r.takeByte()); // source connection ID
        r.toss(@intCast(try takeVarint(&r))); // token
        const len = try takeVarint(&r);
        return datagram[0..@intCast(r.seek + len)];
    }

    fn takeVarint(r: *std.Io.Reader) !u64 {
        const first = try r.takeByte();
        var value: u64 = first & 0x3f;
        const more = (@as(usize, 1) << @intCast(first >> 6)) - 1;
        for (0..more) |_| value = value << 8 | try r.takeByte();
        return value;
    }

    fn recv(raw: *anyopaque, buf: []u8) anyerror!RecvResult {
        return from(raw).inner.recv(buf);
    }

    fn poll(raw: *anyopaque, timeout_ms: i32) anyerror!void {
        return from(raw).inner.poll(timeout_ms);
    }

    fn localAddr(raw: *anyopaque) anyerror!SockAddr {
        return from(raw).inner.getLocalAddr();
    }

    const RecvResult = @typeInfo(@typeInfo(@typeInfo(@FieldType(Transport, "recvFn")).pointer.child).@"fn".return_type.?).error_union.payload;
};
