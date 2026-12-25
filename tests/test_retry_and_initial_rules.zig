// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 CodePros
//
//! Which Retry and Initial packets change a connection. The keys of both come
//! from public values (RFC 9001 §5.2, §5.8), so a packet that does not belong
//! to the handshake must leave it as it is. Real endpoints over loopback.

const std = @import("std");
const testing = std.testing;
const packet = @import("quic_packet");
const tp = @import("quic_transport_params");
const handshake_integration = @import("handshake_integration");
const support = @import("peer_auth_support.zig");

const Connection = support.api.Connection;
const Pair = support.Pair;
const nowMs = support.nowMs;
const a = testing.allocator;
const io = std.Io.Threaded.global_single_threaded.io();

/// Upper bound for one step; generous because the host may be loaded.
const wait_ms: i64 = 60_000;

const Fixture = struct {
    id: support.Identity,
    anchors: [1][]const u8 = undefined,
    pair: Pair = undefined,

    fn start(self: *Fixture, id: support.Identity, retry: bool) !void {
        self.* = .{ .id = id };
        self.anchors = .{id.ca};
        self.pair = .{
            .server_cfg = .{
                .alpn = &support.alpn,
                .inline_server_cert_der = id.cert,
                .inline_server_priv_p256 = id.key,
                .enable_retry = retry,
                .enable_pacing = false,
            },
            .client_cfg = .{ .alpn = &support.alpn, .inline_ca_chain_der = &self.anchors, .enable_pacing = false },
        };
        try self.pair.start();
    }

    fn confirmed(self: *const Fixture) bool {
        const s = self.pair.accepted orelse return false;
        return s.peer_finished_verified and s.handshake_done_sent and self.pair.conn.handshake_done_seen;
    }

    fn complete(self: *Fixture) !void {
        const deadline = nowMs() + wait_ms;
        while (!self.confirmed()) {
            if (nowMs() > deadline) return error.HandshakeStalled;
            try self.pair.poll();
        }
        try testing.expect(!self.pair.conn.closed and !self.pair.accepted.?.closed);
    }

    /// The server's connection, with its whole flight sent and not read.
    fn serverFlight(self: *Fixture) !*Connection {
        const deadline = nowMs() + wait_ms;
        while (nowMs() < deadline) {
            try self.pair.pollServer();
            const s = self.pair.accepted orelse {
                try self.pair.pollClient();
                continue;
            };
            if (s.crypto_retx_handshake != null) return s;
        }
        return error.ServerFlightNotSent;
    }

    /// Let the client read until it has accepted the ServerHello.
    fn clientKeys(self: *Fixture) !void {
        const deadline = nowMs() + wait_ms;
        while (self.pair.conn.hs_rx_keys == null) {
            if (nowMs() > deadline) return error.NoServerHello;
            try self.pair.pollClient();
        }
    }

    /// Give the client a Retry whose integrity tag is valid.
    fn injectRetry(self: *Fixture, scid: []const u8, token: []const u8) !void {
        return self.injectRetryVersion(self.pair.conn.version, scid, token);
    }

    fn injectRetryVersion(self: *Fixture, version: u32, scid: []const u8, token: []const u8) !void {
        const c = self.pair.conn;
        const bytes = try packet.encodeRetry(a, version, c.our_scid.bytes[0..c.our_scid.len], scid, c.original_dcid.bytes[0..c.original_dcid.len], token);
        defer a.free(bytes);
        self.pair.client.testInject(c.peer, bytes);
    }
};

const other_cid = [_]u8{ 0x52, 0x45, 0x54, 0x52, 0x59, 0x2d, 0x43, 0x49 };

/// What a Retry changes in the client.
const ClientState = struct {
    applied: u32,
    retry_received: bool,
    token_len: usize,
    dcid: [8]u8,
    packets: [3]u64,
    crypto: [4]u64,
    keys: [6]bool,
    phase: @FieldType(@typeInfo(@typeInfo(@FieldType(Connection, "tls_context")).optional.child).pointer.child, "phase"),
    finished: bool,
    hello: ?[*]const u8,

    fn of(c: *const Connection) ClientState {
        return .{
            .applied = c.retry_apply_count,
            .retry_received = c.retry_received,
            .token_len = c.initial_token.items.len,
            .dcid = c.peer_initial_dcid.bytes[0..8].*,
            .packets = .{ c.pn_initial_tx, c.pn_handshake_tx, c.pn_app_tx },
            .crypto = .{ c.crypto_tx_off_initial, c.crypto_rx_off_initial, c.crypto_tx_off_handshake, c.crypto_rx_off_handshake },
            .keys = .{ c.initial_tx_keys != null, c.initial_rx_keys != null, c.hs_tx_keys != null, c.hs_rx_keys != null, c.app_tx_keys != null, c.app_rx_keys != null },
            .phase = c.tls_context.?.phase,
            .finished = c.peer_finished_verified,
            .hello = if (c.crypto_retx_initial) |h| h.ptr else null,
        };
    }
};

/// How much the client has processed when the Retry arrives.
const Stage = enum { initial_packet, server_hello, handshake_flight };

fn lateRetry(id: support.Identity, stage: Stage) !void {
    errdefer std.debug.print("after {s}\n", .{@tagName(stage)});
    var f: Fixture = undefined;
    try f.start(id, false);
    defer f.pair.stop();
    const c = f.pair.conn;
    var fault: support.SendFault = undefined;
    fault.install(&f.pair.server, 0);
    defer fault.remove();
    fault.hold_handshake = true;
    _ = try f.serverFlight();
    if (stage == .initial_packet) {
        // What the server has sent still waits in the client's socket.
        try injectInitial(&f, .client, &([_]u8{0x01} ++ [_]u8{0} ** 1100), 0, null);
        try testing.expect(c.pn_initial.have_any);
    }
    if (stage == .handshake_flight) try fault.releaseHandshake();
    const deadline = nowMs() + wait_ms;
    while (switch (stage) {
        .initial_packet => false,
        .server_hello => c.hs_rx_keys == null,
        // The server does not run, so HANDSHAKE_DONE is not sent yet.
        .handshake_flight => !c.peer_finished_verified,
    }) {
        try testing.expect(nowMs() < deadline);
        try f.pair.pollClient();
    }
    const before = ClientState.of(c);
    try f.injectRetry(&other_cid, "late token");
    try testing.expectEqual(before, ClientState.of(c));
    try testing.expectEqual(@as(u32, 1), c.retry_reject_post_handshake);
    if (stage != .handshake_flight) try fault.releaseHandshake();
    try f.complete();
}

const ping = [_]u8{0x01} ++ [_]u8{0} ** 1100;

/// Give one endpoint an Initial packet as an observer of the client's first
/// packet can build it. `scid` replaces the sender's connection ID.
fn injectInitial(f: *Fixture, to: Side, payload: []const u8, pn: u32, scid: ?[]const u8) !void {
    return injectProtected(f, to, payload, pn, scid, f.pair.conn.version, true);
}

const Side = enum { client, server };

/// `readable` tells whether the packet decrypts.
fn injectProtected(f: *Fixture, to: Side, payload: []const u8, pn: u32, scid: ?[]const u8, version: u32, readable: bool) !void {
    const c = f.pair.conn;
    const odcid = c.original_dcid.bytes[0..c.original_dcid.len];
    const client_scid = c.our_scid.bytes[0..c.our_scid.len];
    const server_scid: []const u8 = if (f.pair.accepted) |s| s.our_scid.bytes[0..s.our_scid.len] else &other_cid;
    const both = packet.initialAeadKeys(version == packet.QUIC_V2, to == .client, odcid);
    const keys = if (readable) both.tx else both.rx;
    const bytes = try packet.encodeInitialProtected(a, version, if (to == .client) client_scid else odcid, scid orelse if (to == .client) server_scid else client_scid, "", pn, 4, payload, keys);
    defer a.free(bytes);
    if (to == .client) f.pair.client.testInject(c.peer, bytes) else {
        const from = if (f.pair.accepted) |s| s.peer else @FieldType(Connection, "peer").ipv4(127, 0, 0, 1, support.api.getPort(&f.pair.client));
        f.pair.server.testInject(from, bytes);
    }
}

test "a Retry after a packet from the server changes nothing" {
    try support.skipUnsupported();
    const id = try support.Identity.create();
    defer id.deinit();
    for (std.enums.values(Stage)) |stage| try lateRetry(id, stage);
}

test "the first Retry is used, also when it was lost once, and later ones are not" {
    try support.skipUnsupported();
    const id = try support.Identity.create();
    defer id.deinit();
    for ([_]bool{ false, true }) |lost| {
        errdefer std.debug.print("lost: {}\n", .{lost});
        var f: Fixture = undefined;
        try f.start(id, true);
        defer f.pair.stop();
        const c = f.pair.conn;
        if (lost) {
            // The server answers, and the answer never reaches the client.
            var lossy: DropAll = undefined;
            lossy.install(&f.pair.server);
            defer lossy.remove();
            const deadline = nowMs() + wait_ms;
            while (lossy.dropped == 0) {
                try testing.expect(nowMs() < deadline);
                try f.pair.pollServer();
            }
        }
        try testing.expect(!c.retry_received);
        const deadline = nowMs() + wait_ms;
        while (!c.retry_received) {
            try testing.expect(nowMs() < deadline);
            try f.pair.poll();
        }
        const before = ClientState.of(c);
        try f.injectRetry(&other_cid, "second token");
        try testing.expectEqual(before, ClientState.of(c));
        try f.complete();
        try testing.expectEqual(@as(u32, 1), c.retry_apply_count);
        try testing.expect(f.pair.accepted.?.retry_sent);
    }
}

/// Loses every datagram that an endpoint sends.
const DropAll = struct {
    ep: *@FieldType(Pair, "server"),
    fault: support.SendFault = undefined,
    dropped: usize = 0,

    fn install(self: *DropAll, ep: *@FieldType(Pair, "server")) void {
        self.* = .{ .ep = ep };
        self.fault.install(ep, 0);
        ep.transport.context = @ptrCast(&self.fault);
        ep.transport.sendFn = send;
    }

    fn remove(self: *DropAll) void {
        self.fault.remove();
    }

    fn send(raw: *anyopaque, _: @FieldType(Connection, "peer"), data: []const u8) anyerror!usize {
        const fault: *support.SendFault = @ptrCast(@alignCast(raw));
        const self: *DropAll = @alignCast(@fieldParentPtr("fault", fault));
        self.dropped += 1;
        return data.len;
    }
};

test "without memory a Retry has no effect and the handshake continues" {
    try support.skipUnsupported();
    const id = try support.Identity.create();
    defer id.deinit();
    var refused: usize = 0;
    var applied_without_memory: usize = 0;
    var index: usize = 0;
    while (true) : (index += 1) {
        errdefer std.debug.print("allocation {d}\n", .{index});
        var f: Fixture = undefined;
        try f.start(id, false);
        defer f.pair.stop();
        const c = f.pair.conn;
        const bytes = try packet.encodeRetry(a, c.version, c.our_scid.bytes[0..c.our_scid.len], &other_cid, c.original_dcid.bytes[0..c.original_dcid.len], "token");
        defer a.free(bytes);
        const before = ClientState.of(c);

        // The connection uses the endpoint's allocator through a pointer.
        var failing = testing.FailingAllocator.init(a, .{ .fail_index = index });
        f.pair.client.allocator = failing.allocator();
        f.pair.client.testInject(c.peer, bytes);
        f.pair.client.allocator = a;

        if (c.retry_received) {
            try testing.expectEqualStrings("token", c.initial_token.items);
            try testing.expectEqualSlices(u8, &other_cid, c.peer_initial_dcid.bytes[0..c.peer_initial_dcid.len]);
            try testing.expect(c.crypto_retx_initial.?.len > 0);
            try testing.expectEqual(c.crypto_tx_off_initial, c.crypto_retx_initial.?.len);
            if (!failing.has_induced_failure) break;
            applied_without_memory += 1;
        } else {
            refused += 1;
            try testing.expect(failing.has_induced_failure);
            try testing.expectEqual(before, ClientState.of(c));
            // The TLS context still matches the ClientHello the server has.
            try f.complete();
        }
    }
    try testing.expect(refused > 3);
    try testing.expect(applied_without_memory > 0);
}

/// Gives the client a packet on another thread.
const Injector = struct {
    f: *Fixture,
    kind: enum { retry, close } = .retry,
    done: std.atomic.Value(bool) = .init(false),
    result: anyerror!void = {},

    fn run(self: *Injector) void {
        self.result = switch (self.kind) {
            .retry => self.f.injectRetry(&other_cid, "token"),
            .close => injectInitial(self.f, .client, &refused_close, 0, null),
        };
        self.done.store(true, .release);
    }

    /// Run it while this thread holds Connection.mu, and check that it waits.
    fn runLocked(self: *Injector) !void {
        const c = self.f.pair.conn;
        const before = ClientState.of(c);
        c.mu.lockUncancelable(io);
        const thread = std.Thread.spawn(.{}, run, .{self}) catch |err| {
            c.mu.unlock(io);
            return err;
        };
        defer thread.join();
        defer c.mu.unlock(io);
        const deadline = nowMs() + wait_ms;
        while (!self.done.load(.acquire) and c.mu.state.load(.acquire) != .contended) {
            if (nowMs() > deadline) return error.NeverWaited;
            try std.Io.sleep(io, .fromMilliseconds(1), .awake);
        }
        if (self.done.load(.acquire)) return error.DidNotWait;
        // Whoever waits for Connection.mu must have tls_context_mu already,
        // if it needs that one too (see Connection.mu).
        if (self.kind == .retry) try testing.expect(c.tls_context_mu.state.load(.acquire) != .unlocked);
        try testing.expect(!c.closed and c.peer_close_code == null);
        // A close comes in an authentic packet, whose keys are kept already.
        if (self.kind == .retry) try testing.expectEqual(before, ClientState.of(c));
    }
};

test "a Retry changes the send keys only under the connection lock" {
    try support.skipUnsupported();
    const id = try support.Identity.create();
    defer id.deinit();
    var f: Fixture = undefined;
    try f.start(id, false);
    defer f.pair.stop();
    const c = f.pair.conn;
    // Stand in for keys that an application thread has just checked.
    c.app_tx_keys = .{ .key = @splat(1), .iv = @splat(2), .hp = @splat(3) };
    var injector: Injector = .{ .f = &f };
    try injector.runLocked();
    try injector.result;
    try testing.expect(c.retry_received);
    try testing.expect(c.app_tx_keys == null);
}

/// An application thread that opens streams and writes until it is stopped.
const Writer = struct {
    conn: *Connection,
    stop: std.atomic.Value(bool) = .init(false),
    written: std.atomic.Value(usize) = .init(0),
    attempts: std.atomic.Value(usize) = .init(0),
    result: anyerror!void = {},

    fn run(self: *Writer) void {
        self.result = self.write();
    }

    fn write(self: *Writer) !void {
        const id = try self.conn.openStream(true);
        while (!self.stop.load(.acquire)) {
            _ = self.attempts.fetchAdd(1, .release);
            const n = self.conn.writeStream(id, "data", false) catch |err| switch (err) {
                error.KeysNotReady, error.WouldBlock, error.FlowControlBlocked => 0,
                else => return err,
            };
            _ = self.written.fetchAdd(n, .release);
            if (n == 0) std.Thread.yield() catch {};
        }
    }
};

test "an application thread can write while a Retry is processed" {
    try support.skipUnsupported();
    const id = try support.Identity.create();
    defer id.deinit();
    var f: Fixture = undefined;
    try f.start(id, true);
    defer f.pair.stop();
    var writer: Writer = .{ .conn = f.pair.conn };
    const thread = try std.Thread.spawn(.{}, Writer.run, .{&writer});
    defer thread.join();
    defer writer.stop.store(true, .release);
    const deadline = nowMs() + wait_ms;
    while (writer.attempts.load(.acquire) == 0) {
        try testing.expect(nowMs() < deadline);
        std.Thread.yield() catch {};
    }
    try f.complete();
    try testing.expect(f.pair.conn.retry_received);
    while (writer.written.load(.acquire) == 0) {
        try testing.expect(nowMs() < deadline);
        try f.pair.poll();
    }
}

/// Frames that must not appear in an Initial packet, or not like this.
const bad_frames = [_]struct { name: []const u8, bytes: []const u8 }{
    .{ .name = "unknown type", .bytes = &.{0x21} },
    .{ .name = "truncated CRYPTO", .bytes = &.{ 0x06, 0x00, 0x20, 0x01 } },
    .{ .name = "truncated ACK", .bytes = &.{ 0x02, 0x00 } },
    .{ .name = "ACK of a packet that was not sent", .bytes = &.{ 0x02, 0x3f, 0x00, 0x00, 0x00 } },
    .{ .name = "ACK range below zero", .bytes = &.{ 0x02, 0x00, 0x00, 0x00, 0x05 } },
    .{ .name = "STREAM", .bytes = &.{ 0x0a, 0x00, 0x01, 0x78 } },
    .{ .name = "MAX_DATA", .bytes = &.{ 0x10, 0x01 } },
    .{ .name = "HANDSHAKE_DONE", .bytes = &.{0x1e} },
    .{ .name = "application CONNECTION_CLOSE", .bytes = &.{ 0x1d, 0x00, 0x00 } },
};

/// What a dropped Initial packet must leave alone.
const RxState = struct {
    received: @FieldType(Connection, "pn_initial"),
    eliciting: u64,
    sent: [3]u64,
    crypto: u64,
    buffered: usize,
    probes: u32,
    scid: @FieldType(Connection, "peer_initial_scid"),
    closed: bool,

    fn of(c: *const Connection) RxState {
        return .{
            .received = c.pn_initial,
            .eliciting = c.last_ack_eliciting_rx_initial_ns,
            .sent = .{ c.pn_initial_tx, c.pn_handshake_tx, c.pn_app_tx },
            .crypto = c.crypto_rx_off_initial,
            .buffered = c.crypto_buffer_initial.fragments.items.len,
            .probes = c.pto_initial_count,
            .scid = c.peer_initial_scid,
            .closed = c.closed,
        };
    }
};

test "an Initial packet with a frame that is not allowed is dropped whole" {
    try support.skipUnsupported();
    const id = try support.Identity.create();
    defer id.deinit();
    for ([_]enum { client, client_with_keys, server }{ .client, .client_with_keys, .server }) |target| for (bad_frames) |bad| {
        errdefer std.debug.print("{s}: {s}\n", .{ @tagName(target), bad.name });
        const role: support.api.Role = if (target == .server) .Server else .Client;
        var f: Fixture = undefined;
        try f.start(id, false);
        defer f.pair.stop();
        var fault: support.SendFault = undefined;
        fault.install(&f.pair.server, 0);
        defer fault.remove();
        fault.hold_handshake = true;
        const s = try f.serverFlight();
        const conn = if (role == .Client) f.pair.conn else s;
        if (target == .client_with_keys) try f.clientKeys();
        try testing.expectEqual(target != .client, conn.hs_rx_keys != null);

        // Before the bad frame: PADDING, a PING, which would be acknowledged,
        // and CRYPTO data behind a gap, which would be buffered.
        var payload: std.ArrayList(u8) = .empty;
        defer payload.deinit(a);
        try payload.appendNTimes(a, 0, 1100);
        try payload.append(a, 0x01);
        try support.appendCrypto(&payload, 5000, "data");
        try payload.appendSlice(a, bad.bytes);
        // More than one packet number ahead, so that it would be the largest.
        const before = RxState.of(conn);
        try injectInitial(&f, if (role == .Client) .client else .server, payload.items, 40, null);
        try testing.expectEqualDeep(before, RxState.of(conn));
        try fault.releaseHandshake();
        try f.complete();
    };
}

test "a malformed packet in front of the ClientHello does not disturb the handshake" {
    try support.skipUnsupported();
    const id = try support.Identity.create();
    defer id.deinit();
    var f: Fixture = undefined;
    try f.start(id, false);
    defer f.pair.stop();
    try injectInitial(&f, .server, &([_]u8{0} ** 1100 ++ [_]u8{0x3f}), 0, null);
    try f.complete();
}

/// PADDING and the transport's CONNECTION_CLOSE with CONNECTION_REFUSED.
const refused_close = [_]u8{0} ** 1100 ++ [_]u8{ 0x1c, 0x02, 0x00, 0x00 };

test "a server ignores a CONNECTION_CLOSE in an Initial packet" {
    try support.skipUnsupported();
    const id = try support.Identity.create();
    defer id.deinit();
    var f: Fixture = undefined;
    try f.start(id, false);
    defer f.pair.stop();
    const s = try f.serverFlight();
    try injectInitial(&f, .server, &refused_close, 40, null);
    try testing.expectEqual(@as(u64, 40), s.pn_initial.max); // the packet is valid
    try testing.expect(!s.closed);
    try f.complete();
}

test "a client obeys a CONNECTION_CLOSE in an Initial packet until it has Handshake keys" {
    try support.skipUnsupported();
    const id = try support.Identity.create();
    defer id.deinit();
    for ([_]bool{ false, true }) |has_keys| {
        errdefer std.debug.print("Handshake keys: {}\n", .{has_keys});
        var f: Fixture = undefined;
        try f.start(id, false);
        defer f.pair.stop();
        const c = f.pair.conn;
        var fault: support.SendFault = undefined;
        fault.install(&f.pair.server, 0);
        defer fault.remove();
        fault.hold_handshake = true;
        _ = try f.serverFlight();
        if (has_keys) try f.clientKeys();
        try testing.expect(!c.initial_keys_dropped);
        try injectInitial(&f, .client, &refused_close, 40, null);
        if (has_keys) {
            try testing.expectEqual(@as(u64, 40), c.pn_initial.max); // the packet is valid
            try testing.expect(!c.closed);
            try testing.expectEqual(@as(?u64, null), c.peer_close_code);
            try fault.releaseHandshake();
            try f.complete();
        } else {
            try testing.expect(c.closed);
            try testing.expectEqual(@as(?u64, 0x02), c.peer_close_code);
            // The ServerHello that arrives now changes nothing.
            for (0..20) |_| try f.pair.pollClient();
            try testing.expect(c.hs_rx_keys == null);
        }
    }
}

test "the server's connection ID comes from the packet with the ServerHello" {
    try support.skipUnsupported();
    const id = try support.Identity.create();
    defer id.deinit();
    for ([_]enum { unreadable, valid }{ .unreadable, .valid }) |kind| {
        errdefer std.debug.print("{s}\n", .{@tagName(kind)});
        var f: Fixture = undefined;
        try f.start(id, false);
        defer f.pair.stop();
        const c = f.pair.conn;
        const s = try f.serverFlight();
        if (kind == .valid) {
            try injectInitial(&f, .client, &ping, 0, &other_cid);
            try testing.expect(c.pn_initial.have_any);
        } else {
            // The right header, protected with keys of the wrong direction.
            const odcid = c.original_dcid.bytes[0..c.original_dcid.len];
            const bytes = try packet.encodeInitialProtected(a, c.version, c.our_scid.bytes[0..c.our_scid.len], &other_cid, "", 0, 4, &ping, packet.initialAeadKeys(false, true, odcid).rx);
            defer a.free(bytes);
            f.pair.client.testInject(c.peer, bytes);
            try testing.expect(!c.peer_initial_scid_set);
        }
        // Read the ServerHello alone. From then on the connection ID is fixed.
        try f.clientKeys();
        const server_scid = s.our_scid.bytes[0..s.our_scid.len];
        try testing.expectEqualSlices(u8, server_scid, c.peer_initial_scid.bytes[0..c.peer_initial_scid.len]);
        try injectInitial(&f, .client, &ping, 50, &other_cid);
        try testing.expectEqualSlices(u8, server_scid, c.peer_initial_scid.bytes[0..c.peer_initial_scid.len]);
        try f.complete();
    }
}

/// Check that no two Initial packets of the server share a packet number.
/// Attempts that failed count as well.
fn expectDistinctNumbers(f: *Fixture) !void {
    const odcid = f.pair.conn.original_dcid.bytes[0..f.pair.conn.original_dcid.len];
    const keys = packet.initialAeadKeys(false, true, odcid).tx;
    var seen: std.AutoHashMapUnmanaged(u64, []u8) = .empty;
    defer {
        var it = seen.valueIterator();
        while (it.next()) |bytes| a.free(bytes.*);
        seen.deinit(a);
    }
    while (f.pair.server.capturePop()) |sent| {
        defer a.free(sent.bytes);
        if (sent.bytes[0] & 0xf0 != 0xc0) continue;
        const bytes = try support.SendFault.firstPacket(sent.bytes);
        const decoded = try packet.decodeInitialProtected(a, bytes, keys);
        defer a.free(decoded.payload);
        const entry = try seen.getOrPut(a, decoded.packet_number);
        if (entry.found_existing) {
            errdefer std.debug.print("Initial packet number {d} used twice\n", .{decoded.packet_number});
            try testing.expectEqualSlices(u8, entry.value_ptr.*, bytes);
        } else entry.value_ptr.* = try a.dupe(u8, bytes);
    }
    try testing.expect(seen.count() >= 2);
}

test "no packet takes the number of an Initial packet that waits to be sent" {
    try support.skipUnsupported();
    const id = try support.Identity.create();
    defer id.deinit();
    var f: Fixture = undefined;
    try f.start(id, false);
    defer f.pair.stop();
    const c = f.pair.conn;
    f.pair.server.test_capture_enabled = true;
    var fault: support.SendFault = undefined;
    // The socket takes nothing: a poll tries again before it returns.
    fault.install(&f.pair.server, std.math.maxInt(usize));
    defer fault.remove();
    const deadline = nowMs() + wait_ms;
    while (f.pair.accepted == null or f.pair.accepted.?.pending_initial_packet == null) {
        try testing.expect(nowMs() < deadline);
        try f.pair.pollServer();
    }
    const s = f.pair.accepted.?;
    const waiting = s.pending_initial_packet orelse return error.NothingWaits;
    const number = s.pn_initial_tx;

    // The client repeats its ClientHello. The server's socket is still full.
    var hello: std.ArrayList(u8) = .empty;
    defer hello.deinit(a);
    try support.appendCrypto(&hello, 0, c.crypto_retx_initial.?);
    try hello.appendNTimes(a, 0, 1150 -| hello.items.len);
    try injectInitial(&f, .server, hello.items, 1, null);
    try testing.expectEqual(waiting.ptr, s.pending_initial_packet.?.ptr);
    try testing.expectEqual(number, s.pn_initial_tx);

    // Now it has room: the packet goes out, then the ACK that waited for it.
    fault.remaining = 0;
    try injectInitial(&f, .server, hello.items, 2, null);
    try testing.expect(s.pending_initial_packet == null);
    try testing.expectEqual(number + 2, s.pn_initial_tx);
    try f.complete();
    try expectDistinctNumbers(&f);
}

/// Apply `params` to `conn` as its peer's transport parameters.
fn applyParams(conn: *Connection, params: tp.TransportParams) !void {
    const encoded = try params.encode(a);
    defer a.free(encoded);
    conn.transport_params_applied = false;
    return conn.applyPeerTransportParameters(encoded);
}

test "every connection ID parameter is required and compared" {
    try support.skipUnsupported();
    const id = try support.Identity.create();
    defer id.deinit();
    const ids = [_][]const u8{ "initial_source_connection_id", "original_destination_connection_id", "retry_source_connection_id" };
    for ([_]bool{ false, true }) |retry| {
        var f: Fixture = undefined;
        try f.start(id, retry);
        defer f.pair.stop();
        try f.complete();
        const c = f.pair.conn;
        const s = f.pair.accepted.?;
        try testing.expectEqual(retry, c.retry_received);
        for ([_]*Connection{ c, s }) |conn| {
            // What the peer has sent. The handshake above has accepted it.
            var arena = std.heap.ArenaAllocator.init(a);
            defer arena.deinit();
            const peer = if (conn == c) s else c;
            const sent = try tp.TransportParams.decode(arena.allocator(), peer.getLocalTransportParams().?);
            try applyParams(conn, sent);
            inline for (ids, 0..) |name, i| {
                errdefer std.debug.print("{s}, retry: {}, {s}\n", .{ @tagName(conn.role), retry, name });
                const allowed = i == 0 or (conn == c and (i == 1 or retry));
                const value = @field(sent, name);
                try testing.expectEqual(allowed, value != null);

                var params = sent;
                @field(params, name) = null;
                if (allowed) try testing.expectError(error.InvalidTransportParams, applyParams(conn, params));

                // Another value, or one where none belongs.
                var other = [_]u8{0x5a} ** 8;
                @field(params, name) = &other;
                try testing.expectError(if (allowed) error.TransportParameterCidMismatch else error.InvalidTransportParams, applyParams(conn, params));
                @field(params, name) = other[0..0];
                try testing.expectError(if (allowed) error.TransportParameterCidMismatch else error.InvalidTransportParams, applyParams(conn, params));
                try testing.expect(!conn.transport_params_applied);
            }
        }
    }
}

test "a client with an empty connection ID sends it as a parameter" {
    var allocator = a;
    var conn: Connection = undefined;
    conn.init(&allocator, .Client, -1, @FieldType(Connection, "peer").ipv4(127, 0, 0, 1, 4433));
    defer conn.deinit();
    conn.our_scid = .{};
    const cfg: @FieldType(Pair, "client_cfg") = .{ .alpn = &support.alpn };
    try handshake_integration.setupClientTransportParams(&conn, &cfg, a);
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    const sent = try tp.TransportParams.decode(arena.allocator(), conn.getLocalTransportParams().?);
    try testing.expectEqual(@as(?usize, 0), if (sent.initial_source_connection_id) |cid| cid.len else null);
}

test "a repeated parameter is refused" {
    const value = [_]u8{0x01} ** 64;
    // Every known parameter, max_datagram_frame_size and two unknown ones.
    for ([_]u6{ 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10, 0x20, 0x1b, 0x3a }) |id| {
        errdefer std.debug.print("parameter 0x{x}\n", .{id});
        const len: u6 = switch (id) {
            0x02 => 16, // stateless_reset_token
            0x0c => 0, // disable_active_migration
            0x0d => 41, // preferred_address
            else => 1,
        };
        var one: [66]u8 = undefined;
        one[0] = id;
        one[1] = len;
        @memcpy(one[2..], &value);
        const param = one[0 .. 2 + @as(usize, len)];
        // Not next to each other, with a parameter in between.
        const between: []const u8 = if (id == 0x04) &.{ 0x05, 0x01, 0x01 } else &.{ 0x04, 0x01, 0x01 };
        const once = try std.mem.concat(a, u8, &.{ param, between });
        defer a.free(once);
        const twice = try std.mem.concat(a, u8, &.{ once, param });
        defer a.free(twice);
        var arena = std.heap.ArenaAllocator.init(a);
        defer arena.deinit();
        _ = try tp.TransportParams.decode(arena.allocator(), once);
        try testing.expectError(error.Duplicate, tp.TransportParams.decode(arena.allocator(), twice));

        // The handshake ends with TRANSPORT_PARAMETER_ERROR for this error.
        var allocator = a;
        var conn: Connection = undefined;
        conn.init(&allocator, .Server, -1, @FieldType(Connection, "peer").ipv4(127, 0, 0, 1, 4433));
        defer conn.deinit();
        try testing.expectError(error.MalformedTransportParams, conn.applyPeerTransportParameters(twice));
    }
}

/// Counts the datagrams of a connection that has no endpoint.
const Counter = struct {
    sent: usize = 0,

    fn send(raw: *anyopaque, _: *Connection, bytes: []const u8) anyerror!usize {
        const self: *Counter = @ptrCast(@alignCast(raw));
        self.sent += 1;
        return bytes.len;
    }
};

fn expectWithinWindow(conn: *const Connection) !void {
    try testing.expect(conn.rec.bytesInFlightSnapshot() <= conn.rec.cwndSnapshot());
}

test "a resend that an ACK causes stays within the congestion window" {
    const packets = 16;
    const chunk = 1000;
    var allocator = a;
    var conn: Connection = undefined;
    conn.init(&allocator, .Server, -1, @FieldType(Connection, "peer").ipv4(127, 0, 0, 1, 4433));
    defer conn.deinit();
    conn.address_validated = true;
    conn.hs_tx_keys = .{ .key = @splat(1), .iv = @splat(2), .hp = @splat(3) };
    var counter: Counter = .{};
    conn.setSender(@ptrCast(&counter), Counter.send);

    // A flight of 16 packets, of which only the last one arrives.
    const data = [_]u8{0x11} ** (packets * chunk);
    conn.adoptFlight(.Handshake, try a.dupe(u8, &data));
    conn.rec.setInitialCongestionWindowPackets(packets);
    // All at the same time: a test that stalls between them would show
    // persistent congestion, which leaves no room to resend.
    const sent_ns: u64 = @intCast(@import("compat").nanoTimestamp());
    for (0..packets) |pn| {
        try conn.rec.onPacketSent(.Handshake, pn, 1200, true, sent_ns);
        conn.noteCryptoSent(.Handshake, pn, pn * chunk, chunk);
    }
    conn.pn_handshake_tx = packets;
    try conn.onAckReceivedSpace(.Handshake, packets - 1, 0, &.{}, null);
    try testing.expect(counter.sent > 0);
    try expectWithinWindow(&conn);

    // Each further ACK makes room for more, until the whole flight arrived.
    // The packets go out in order, so every ACK covers one more of them.
    var next: u64 = packets;
    while (next < conn.pn_handshake_tx) : (next += 1) {
        try testing.expect(next < 4 * packets);
        try conn.onAckReceivedSpace(.Handshake, next, next - packets, &.{}, null);
        try expectWithinWindow(&conn);
    }
    const acked = conn.crypto_recovery.handshake.acked.items;
    try testing.expectEqual(@as(usize, 1), acked.len);
    try testing.expectEqual(@as(u64, 0), acked[0].start);
    try testing.expectEqual(@as(u64, data.len), acked[0].end);
}

test "a Retry with the client's own destination ID or another version is ignored" {
    try support.skipUnsupported();
    const id = try support.Identity.create();
    defer id.deinit();
    var f: Fixture = undefined;
    try f.start(id, true);
    defer f.pair.stop();
    const c = f.pair.conn;
    const before = ClientState.of(c);
    try f.injectRetry(c.original_dcid.bytes[0..c.original_dcid.len], "token");
    try testing.expectEqual(before, ClientState.of(c));
    try f.injectRetryVersion(packet.QUIC_V2, &other_cid, "token");
    try testing.expectEqual(before, ClientState.of(c));
    try testing.expectEqual(packet.QUIC_V1, c.version);
    try testing.expectEqual(@as(u32, 2), c.retry_reject_invalid);
    // The genuine one still counts.
    try f.complete();
    try testing.expectEqual(@as(u32, 1), c.retry_apply_count);
}

test "Initial keys come only from an authentic packet of the connection's version" {
    try support.skipUnsupported();
    const id = try support.Identity.create();
    defer id.deinit();
    var f: Fixture = undefined;
    try f.start(id, false);
    defer f.pair.stop();
    const c = f.pair.conn;
    const cases = [_]struct { version: u32, readable: bool }{
        .{ .version = packet.QUIC_V1, .readable = false },
        .{ .version = packet.QUIC_V2, .readable = true },
    };
    for (cases) |case| {
        errdefer std.debug.print("version 0x{x}\n", .{case.version});
        try injectProtected(&f, .client, &ping, 0, null, case.version, case.readable);
        try testing.expect(c.initial_rx_keys == null and c.initial_tx_keys == null);
        try testing.expect(!c.pn_initial.have_any);
    }
    try f.complete();
}

test "a client whose TLS refuses the ServerHello ends with an error" {
    try support.skipUnsupported();
    const id = try support.Identity.create();
    defer id.deinit();
    for ([_]bool{ false, true }) |buffered| {
        errdefer std.debug.print("buffered: {}\n", .{buffered});
        var f: Fixture = undefined;
        try f.start(id, false);
        defer f.pair.stop();
        const c = f.pair.conn;
        // A ServerHello whose body is shorter than its fixed fields.
        const hello = [_]u8{ 0x02, 0x00, 0x00, 0x04, 0x03, 0x03, 0x00, 0x00 };
        var payload: std.ArrayList(u8) = .empty;
        defer payload.deinit(a);
        if (buffered) {
            try support.appendCrypto(&payload, 1, hello[1..]);
            try support.appendCrypto(&payload, 0, hello[0..1]);
        } else try support.appendCrypto(&payload, 0, &hello);
        try payload.appendNTimes(a, 0, 1100);
        try testing.expect(support.api.handshakeError(c) == null);
        try injectInitial(&f, .client, payload.items, 0, null);
        try testing.expect(support.api.isDrained(c));
        try testing.expect(support.api.handshakeError(c) != null);
        try testing.expect(!c.pn_initial.have_any);
    }
}

test "a connection closes on an Initial packet only under the connection lock" {
    try support.skipUnsupported();
    const id = try support.Identity.create();
    defer id.deinit();
    var f: Fixture = undefined;
    try f.start(id, false);
    defer f.pair.stop();
    var injector: Injector = .{ .f = &f, .kind = .close };
    try injector.runLocked();
    try injector.result;
    try testing.expect(support.api.isDrained(f.pair.conn));
    try testing.expectEqual(@as(?u64, 0x02), support.api.peerCloseCode(f.pair.conn));
}

test "a server takes the client's connection ID and version from the ClientHello it accepts" {
    try support.skipUnsupported();
    const id = try support.Identity.create();
    defer id.deinit();
    const malformed = [_]u8{0x1e} ++ [_]u8{0} ** 1100; // HANDSHAKE_DONE
    const cases = [_]struct { name: []const u8, payload: []const u8, version: u32 = packet.QUIC_V1, readable: bool = true }{
        .{ .name = "does not decrypt", .payload = &ping, .readable = false },
        .{ .name = "malformed", .payload = &malformed },
        .{ .name = "malformed, version 2", .payload = &malformed, .version = packet.QUIC_V2 },
        .{ .name = "PING", .payload = &ping },
        .{ .name = "PING, version 2", .payload = &ping, .version = packet.QUIC_V2 },
    };
    for (cases) |case| {
        errdefer std.debug.print("{s}\n", .{case.name});
        var f: Fixture = undefined;
        try f.start(id, false);
        defer f.pair.stop();
        const c = f.pair.conn;
        // Before the server has read the ClientHello.
        try injectProtected(&f, .server, case.payload, 40, &other_cid, case.version, case.readable);
        try f.complete();
        const s = f.pair.accepted.?;
        try testing.expectEqual(packet.QUIC_V1, s.version);
        try testing.expectEqualSlices(u8, c.our_scid.bytes[0..c.our_scid.len], s.peer_initial_scid.bytes[0..s.peer_initial_scid.len]);
    }
}

test "a server that has accepted the ClientHello ignores another source connection ID" {
    try support.skipUnsupported();
    const id = try support.Identity.create();
    defer id.deinit();
    var f: Fixture = undefined;
    try f.start(id, false);
    defer f.pair.stop();
    const s = try f.serverFlight();
    const before = s.pn_initial.max;
    try injectInitial(&f, .server, &ping, 40, &other_cid);
    try testing.expectEqual(before, s.pn_initial.max);
    // The same packet with the client's own ID counts.
    try injectInitial(&f, .server, &ping, 40, null);
    try testing.expectEqual(@as(u64, 40), s.pn_initial.max);
    try f.complete();
}

test "an endpoint whose Retry found no memory is freed" {
    try support.skipUnsupported();
    const id = try support.Identity.create();
    defer id.deinit();
    var index: usize = 0;
    while (true) : (index += 1) {
        errdefer std.debug.print("allocation {d}\n", .{index});
        var f: Fixture = undefined;
        try f.start(id, false);
        // Straight after the packet: no later step cleans up. The testing
        // allocator reports what leaks or is freed twice.
        defer f.pair.stop();
        const c = f.pair.conn;
        const bytes = try packet.encodeRetry(a, c.version, c.our_scid.bytes[0..c.our_scid.len], &other_cid, c.original_dcid.bytes[0..c.original_dcid.len], "token");
        defer a.free(bytes);
        var failing = testing.FailingAllocator.init(a, .{ .fail_index = index });
        f.pair.client.allocator = failing.allocator();
        f.pair.client.testInject(c.peer, bytes);
        f.pair.client.allocator = a;
        if (!failing.has_induced_failure) {
            try testing.expect(c.retry_received);
            break;
        }
    }
    try testing.expect(index > 3);
}
