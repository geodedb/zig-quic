// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 CodePros
//
//! Which Retry and Initial packets change a connection. The keys of both come
//! from public values (RFC 9001 §5.2, §5.8), so a packet that does not belong
//! to the handshake must leave it as it is. Real endpoints over loopback.

const std = @import("std");
const testing = std.testing;
const packet = @import("quic_packet");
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

    /// Give the client a Retry whose integrity tag is valid.
    fn injectRetry(self: *Fixture, scid: []const u8, token: []const u8) !void {
        const c = self.pair.conn;
        const bytes = try packet.encodeRetry(a, c.version, c.our_scid.bytes[0..c.our_scid.len], scid, c.original_dcid.bytes[0..c.original_dcid.len], token);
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

/// Give one endpoint an Initial packet as an observer of the client's first
/// packet can build it. `scid` replaces the sender's connection ID.
fn injectInitial(f: *Fixture, to: enum { client, server }, payload: []const u8, pn: u32, scid: ?[]const u8) !void {
    const c = f.pair.conn;
    const odcid = c.original_dcid.bytes[0..c.original_dcid.len];
    const client_scid = c.our_scid.bytes[0..c.our_scid.len];
    const server_scid: []const u8 = if (f.pair.accepted) |s| s.our_scid.bytes[0..s.our_scid.len] else &other_cid;
    const keys = packet.initialAeadKeys(false, to == .client, odcid).tx;
    const bytes = try packet.encodeInitialProtected(a, c.version, if (to == .client) client_scid else odcid, scid orelse if (to == .client) server_scid else client_scid, "", pn, 4, payload, keys);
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

/// Gives the client a Retry on another thread.
const Injector = struct {
    f: *Fixture,
    done: std.atomic.Value(bool) = .init(false),
    result: anyerror!void = {},

    fn run(self: *Injector) void {
        self.result = self.f.injectRetry(&other_cid, "token");
        self.done.store(true, .release);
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
    {
        c.mu.lockUncancelable(io);
        const thread = std.Thread.spawn(.{}, Injector.run, .{&injector}) catch |err| {
            c.mu.unlock(io);
            return err;
        };
        defer thread.join();
        defer c.mu.unlock(io);
        const deadline = nowMs() + wait_ms;
        while (!injector.done.load(.acquire) and c.mu.state.load(.acquire) != .contended) {
            try testing.expect(nowMs() < deadline);
            try std.Io.sleep(io, .fromMilliseconds(1), .awake);
        }
        try testing.expect(!injector.done.load(.acquire));
        try testing.expect(c.app_tx_keys != null);
        try testing.expect(!c.retry_received);
    }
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
