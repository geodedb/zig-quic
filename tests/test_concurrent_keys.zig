// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2024-2026 CodePros
//
//! Several threads use the 1-RTT keys of a connection while others install and
//! update them. Real endpoints over loopback UDP, each with several poll
//! workers. One test asks for the state of streams while they come and go.
//! Without the sanitizer the tests check that every packet opens. The
//! order of the memory accesses is checked only with it:
//!
//!     zig build test-concurrent-keys -Dsanitize-thread=true

const std = @import("std");
const testing = std.testing;
const api = @import("quic_api");
const cfg = @import("quic_config");
const endpoint_mod = @import("quic_endpoint");
const test_certs = @import("test_certs");
const compat = @import("compat");
const transport = @import("transport");
const support = @import("peer_auth_support.zig");

const io = std.Io.Threaded.global_single_threaded.io();
const test_alpn = [_][]const u8{"h3"};
const Flag = std.atomic.Value(bool);
const Count = std.atomic.Value(u64);

const poll_workers = 3;
const stream_writers = 2;
/// Generations of keys that each side sends and receives with.
const generations = 4;
/// Enough on a loaded machine and with the sanitizer; the tests end sooner.
const patience_ms = 60_000;
const births = 3;
const max_datagrams = 20;

fn nowMs() i64 {
    return @intCast(@divTrunc(compat.nanoTimestamp(), std.time.ns_per_ms));
}

fn pause(us: u64) void {
    const ts = std.os.linux.timespec{ .sec = 0, .nsec = @intCast(us * 1000) };
    _ = std.os.linux.nanosleep(&ts, null);
}

fn pollWorker(side: *Side) void {
    while (!side.done.load(.acquire)) {
        _ = side.ep.pollWithStats(1) catch |err| {
            std.debug.print("poll failed: {s}\n", .{@errorName(err)});
            side.failed.store(true, .release);
            return;
        };
    }
}

/// An endpoint and its poll workers.
const Side = struct {
    config: cfg.QuicConfig,
    ep: endpoint_mod.Endpoint = undefined,
    done: Flag = .init(false),
    failed: Flag = .init(false),
    threads: [poll_workers]std.Thread = undefined,
    started: usize = 0,

    fn start(self: *Side) !void {
        self.ep = try endpoint_mod.Endpoint.init(testing.allocator, "127.0.0.1:0", &self.config);
        errdefer self.stop();
        for (&self.threads) |*t| {
            t.* = try std.Thread.spawn(.{}, pollWorker, .{self});
            self.started += 1;
        }
    }

    fn stop(self: *Side) void {
        self.done.store(true, .release);
        for (self.threads[0..self.started]) |t| t.join();
        self.ep.deinit();
    }
};

fn serverConfig() cfg.QuicConfig {
    return .{
        .alpn = &test_alpn,
        .inline_server_cert_der = test_certs.server_cert_der,
        .inline_server_priv_p256 = test_certs.server_key_der,
        .allow_insecure = true,
        .enable_datagram = true,
        .enable_retry = false,
    };
}

fn clientConfig() cfg.QuicConfig {
    return .{ .alpn = &test_alpn, .allow_insecure = true, .enable_datagram = true };
}

/// Everything the application threads of one connection share. Their calls
/// fail while the connection is not ready or has no credit; the tests check
/// how much got out.
const App = struct {
    conn: *api.Connection,
    done: Flag = .init(false),
    /// Packets that the application got out, by stream and by datagram.
    stream_writes: Count = .init(0),
    datagrams: Count = .init(0),
    updates_asked: Count = .init(0),

    fn streamWriter(self: *App) void {
        var data: [900]u8 = @splat(0x5a);
        var sid: ?api.QuicStreamId = null;
        while (!self.done.load(.acquire)) {
            if (sid == null) sid = api.openStream(self.conn, false) catch null;
            const id = sid orelse {
                pause(50);
                continue;
            };
            const n = api.writeStream(self.conn, id, &data, false) catch 0;
            if (n > 0) _ = self.stream_writes.fetchAdd(1, .monotonic);
            pause(50);
        }
    }

    fn datagramWriter(self: *App) void {
        const data: [200]u8 = @splat(0xa5);
        // An endpoint with enable_datagram echoes each DATAGRAM frame
        // (handleDatagram), so between two of them one datagram goes back and
        // forth until a packet is lost. More would starve everything else.
        while (!self.done.load(.acquire) and self.datagrams.load(.monotonic) < max_datagrams) {
            if (api.sendDatagram(self.conn, &data)) |_| {
                _ = self.datagrams.fetchAdd(1, .monotonic);
                pause(20_000);
            } else |_| pause(50);
        }
    }

    fn reader(self: *App) void {
        var buf: [16 * 1024]u8 = undefined;
        var ids: [16]api.QuicStreamId = undefined;
        var n_ids: usize = 0;
        while (!self.done.load(.acquire)) {
            if (n_ids < ids.len) if (api.acceptStream(self.conn)) |id| {
                ids[n_ids] = id;
                n_ids += 1;
            } else |_| {};
            var got: usize = 0;
            for (ids[0..n_ids]) |id| got += api.readStream(self.conn, id, &buf) catch 0;
            while (api.recvDatagram(self.conn, &buf)) |n| got += n else |_| {}
            if (got == 0) pause(100);
        }
    }

    /// Brings the packet count to just below the threshold, so that the
    /// library's own send path starts the next key update.
    fn updateAsker(self: *App) void {
        while (!self.done.load(.acquire)) {
            self.conn.mu.lockUncancelable(io);
            if (!self.conn.tx_update_in_progress) {
                self.conn.tx_sent_packets_since_key = 511;
                _ = self.updates_asked.fetchAdd(1, .monotonic);
            }
            self.conn.mu.unlock(io);
            pause(1_000);
        }
    }
};

const Crew = struct {
    threads: [stream_writers + 3]std.Thread = undefined,
    len: usize = 0,

    fn add(self: *Crew, comptime f: anytype, app: *App) !void {
        self.threads[self.len] = try std.Thread.spawn(.{}, f, .{app});
        self.len += 1;
    }

    fn writers(self: *Crew, app: *App) !void {
        for (0..stream_writers) |_| try self.add(App.streamWriter, app);
        try self.add(App.datagramWriter, app);
        try self.add(App.reader, app);
    }

    fn join(self: *Crew) void {
        for (self.threads[0..self.len]) |t| t.join();
        self.len = 0;
    }
};

const Keys = struct { tx_gen: u64, rx_gen: u64, bad: u64, closed: bool };

fn keysOf(c: *api.Connection) Keys {
    c.endpoint_rx_serial_mu.lockUncancelable(io);
    defer c.endpoint_rx_serial_mu.unlock(io);
    c.mu.lockUncancelable(io);
    defer c.mu.unlock(io);
    return .{ .tx_gen = c.tx_key_gen, .rx_gen = c.rx_key_gen, .bad = c.aead_rx_invalid_count, .closed = c.closed };
}

fn confirmed(c: *api.Connection) bool {
    c.endpoint_rx_serial_mu.lockUncancelable(io);
    defer c.endpoint_rx_serial_mu.unlock(io);
    c.mu.lockUncancelable(io);
    defer c.mu.unlock(io);
    return c.hasConfirmedAppTxKeys();
}

fn waitConfirmed(c: *api.Connection) !void {
    const deadline = nowMs() + patience_ms;
    while (!confirmed(c)) {
        if (nowMs() > deadline) return error.HandshakeTimeout;
        pause(1_000);
    }
}

fn connectTo(client: *Side, server: *Side) !*api.Connection {
    var buf: [32]u8 = undefined;
    const target = try std.fmt.bufPrint(&buf, "127.0.0.1:{d}", .{api.getPort(&server.ep)});
    return api.connect(&client.ep, target, "localhost");
}

test "several threads write in both directions across key updates from both sides" {
    var server: Side = .{ .config = serverConfig() };
    try server.start();
    defer server.stop();
    var client: Side = .{ .config = clientConfig() };
    try client.start();
    defer client.stop();

    const cc = try connectTo(&client, &server);
    const sc = api.waitForAccepted(&server.ep, patience_ms) orelse return error.NotAccepted;
    try waitConfirmed(cc);
    try waitConfirmed(sc);

    var apps = [_]App{ .{ .conn = cc }, .{ .conn = sc } };
    var crews = [_]Crew{ .{}, .{} };
    {
        defer {
            for (&apps) |*a| a.done.store(true, .release);
            for (&crews) |*c| c.join();
        }
        for (&apps, &crews) |*a, *c| {
            try c.writers(a);
            try c.add(App.updateAsker, a);
        }
        const deadline = nowMs() + patience_ms;
        for (&apps) |*a| while (true) {
            const k = keysOf(a.conn);
            if (k.closed or k.bad != 0 or (k.tx_gen >= generations and k.rx_gen >= generations)) break;
            if (nowMs() > deadline) return error.NoKeyUpdates;
            pause(5_000);
        };
    }
    for (&apps, [_][]const u8{ "client", "server" }) |*a, name| {
        const k = keysOf(a.conn);
        errdefer std.debug.print("{s}: {}\n", .{ name, k });
        try testing.expect(k.tx_gen >= generations);
        try testing.expect(k.rx_gen >= generations);
        // A packet sealed with a key, IV, phase or number that do not belong
        // together does not open.
        try testing.expectEqual(@as(u64, 0), k.bad);
        try testing.expect(!k.closed);
    }
    try testing.expect(!client.failed.load(.acquire) and !server.failed.load(.acquire));
}

test "applications write from the moment the connection exists" {
    for (0..births) |round| {
        var server: Side = .{ .config = serverConfig() };
        try server.start();
        defer server.stop();
        var client: Side = .{ .config = clientConfig() };
        try client.start();
        defer client.stop();

        const cc = try connectTo(&client, &server);
        var c_app: App = .{ .conn = cc };
        var c_crew: Crew = .{};
        defer {
            c_app.done.store(true, .release);
            c_crew.join();
        }
        try c_crew.writers(&c_app);
        // The server's connection is in the accept queue from its first Initial.
        const sc = api.waitForAccepted(&server.ep, patience_ms) orelse return error.NotAccepted;
        var s_app: App = .{ .conn = sc };
        var s_crew: Crew = .{};
        defer {
            s_app.done.store(true, .release);
            s_crew.join();
        }
        try s_crew.writers(&s_app);
        try waitConfirmed(cc);
        try waitConfirmed(sc);
        const deadline = nowMs() + patience_ms;
        for ([_]*App{ &c_app, &s_app }) |app| {
            while (app.datagrams.load(.monotonic) == 0 or app.stream_writes.load(.monotonic) == 0) {
                if (nowMs() > deadline) return error.NothingSent;
                pause(1_000);
            }
        }
        for ([_]*api.Connection{ cc, sc }) |conn| {
            const k = keysOf(conn);
            errdefer std.debug.print("round {d}: {}\n", .{ round, k });
            try testing.expectEqual(@as(u64, 0), k.bad);
            try testing.expect(!k.closed);
        }
        try testing.expect(!client.failed.load(.acquire) and !server.failed.load(.acquire));
    }
}

/// Asks for the peer's certificate all the time, as an application may that
/// waits for the peer's identity.
const IdentityWatcher = struct {
    conn: *api.Connection,
    expected: []const u8,
    done: Flag = .init(false),
    seen: Flag = .init(false),
    /// It was another one, or disappeared again.
    wrong: Flag = .init(false),

    fn run(self: *IdentityWatcher) void {
        var view: transport.QuicConnection = .{ .allocator = testing.allocator, .quic_connection = self.conn, .inner = self.conn, .streams = .empty };
        while (!self.done.load(.acquire)) {
            if (view.getPeerCertificateDer()) |cert| {
                if (!std.mem.eql(u8, cert, self.expected)) self.wrong.store(true, .release);
                self.seen.store(true, .release);
            } else if (self.seen.load(.acquire)) self.wrong.store(true, .release);
            pause(20);
        }
    }

    fn wait(self: *IdentityWatcher) !void {
        const deadline = nowMs() + patience_ms;
        while (!self.seen.load(.acquire)) {
            if (nowMs() > deadline) return error.NoPeerCertificate;
            pause(1_000);
        }
    }
};

test "threads ask for the peer certificate while the handshake completes" {
    try support.skipUnsupported();
    const id = try support.Identity.create();
    defer id.deinit();
    const anchors = [_][]const u8{id.ca};
    for (0..births) |_| {
        var server: Side = .{ .config = .{
            .alpn = &test_alpn,
            .inline_server_cert_der = id.cert,
            .inline_server_priv_p256 = id.key,
            .require_client_cert = true,
            .inline_client_ca_der = &anchors,
        } };
        try server.start();
        defer server.stop();
        var client: Side = .{ .config = .{
            .alpn = &test_alpn,
            .inline_ca_chain_der = &anchors,
            .inline_client_cert_der = id.cert,
            .inline_client_priv_key = id.key,
        } };
        try client.start();
        defer client.stop();

        const cc = try connectTo(&client, &server);
        var c_watcher: IdentityWatcher = .{ .conn = cc, .expected = id.cert };
        const c_thread = try std.Thread.spawn(.{}, IdentityWatcher.run, .{&c_watcher});
        defer c_thread.join();
        defer c_watcher.done.store(true, .release);
        const sc = api.waitForAccepted(&server.ep, patience_ms) orelse return error.NotAccepted;
        var s_watcher: IdentityWatcher = .{ .conn = sc, .expected = id.cert };
        const s_thread = try std.Thread.spawn(.{}, IdentityWatcher.run, .{&s_watcher});
        defer s_thread.join();
        defer s_watcher.done.store(true, .release);

        try c_watcher.wait();
        try s_watcher.wait();
        try waitConfirmed(cc);
        try waitConfirmed(sc);
        try testing.expect(!c_watcher.wrong.load(.acquire) and !s_watcher.wrong.load(.acquire));
        try testing.expect(!client.failed.load(.acquire) and !server.failed.load(.acquire));
    }
}

/// Asks whether the handshake is complete, and then at once for the values
/// that it negotiated.
const CompletionWatcher = struct {
    conn: *api.Connection,
    done: Flag = .init(false),
    seen: Flag = .init(false),
    /// A value was missing or changed after the handshake was complete.
    wrong: Flag = .init(false),

    fn run(self: *CompletionWatcher) void {
        var params: ?[]const u8 = null;
        while (!self.done.load(.acquire)) : (pause(20)) {
            _ = api.isHandshakeConfirmed(self.conn);
            if (!api.handshakeComplete(self.conn)) {
                if (params != null) self.wrong.store(true, .release);
                continue;
            }
            const alpn = api.getNegotiatedAlpn(self.conn) orelse "";
            const now = api.getPeerTransportParams(self.conn) orelse "";
            const before = params orelse now;
            if (!std.mem.eql(u8, alpn, test_alpn[0]) or now.len == 0 or now.ptr != before.ptr or !std.mem.eql(u8, now, before))
                self.wrong.store(true, .release);
            params = now;
            self.seen.store(true, .release);
        }
    }

    fn wait(self: *CompletionWatcher) !void {
        const deadline = nowMs() + patience_ms;
        while (!self.seen.load(.acquire)) {
            if (nowMs() > deadline) return error.HandshakeTimeout;
            pause(1_000);
        }
    }
};

test "threads read the negotiated values as soon as the handshake is complete" {
    for (0..births) |_| {
        var server: Side = .{ .config = serverConfig() };
        try server.start();
        defer server.stop();
        var client: Side = .{ .config = clientConfig() };
        try client.start();
        defer client.stop();

        const cc = try connectTo(&client, &server);
        var c_watcher: CompletionWatcher = .{ .conn = cc };
        const c_thread = try std.Thread.spawn(.{}, CompletionWatcher.run, .{&c_watcher});
        defer c_thread.join();
        defer c_watcher.done.store(true, .release);
        const sc = api.waitForAccepted(&server.ep, patience_ms) orelse return error.NotAccepted;
        var s_watcher: CompletionWatcher = .{ .conn = sc };
        const s_thread = try std.Thread.spawn(.{}, CompletionWatcher.run, .{&s_watcher});
        defer s_thread.join();
        defer s_watcher.done.store(true, .release);

        try c_watcher.wait();
        try s_watcher.wait();
        try waitConfirmed(cc);
        try waitConfirmed(sc);
        try testing.expect(!c_watcher.wrong.load(.acquire) and !s_watcher.wrong.load(.acquire));
        try testing.expect(!client.failed.load(.acquire) and !server.failed.load(.acquire));
    }
}

/// Fewer than the server's limit, enough for its stream map to grow often.
const asked_streams = 400;
const request_len = 300;

/// The server's threads read the client's streams to the end, which retires
/// them, while others ask for the state of all of them.
const StreamWatch = struct {
    client: *api.Connection,
    server: *api.Connection,
    done: Flag = .init(false),
    opened: Count = .init(0),
    ended: Count = .init(0),
    /// Set before the client writes to the stream.
    written: [asked_streams]Flag = @splat(.init(false)),
    /// acceptStream returns a stream again when more data arrives. The thread
    /// that gets it first reads it.
    taken: [asked_streams]Flag = @splat(.init(false)),
    /// Set once the stream was reported as finished.
    reported: [asked_streams]Flag = @splat(.init(false)),
    finished_early: Flag = .init(false),
    unfinished_again: Flag = .init(false),
    strange_stream: Flag = .init(false),

    fn opener(self: *StreamWatch) void {
        const request: [request_len]u8 = @splat(0x5a);
        for (0..asked_streams) |_| {
            // Both calls fail while there is no credit; the test has a deadline.
            const id = while (!self.done.load(.acquire)) {
                break api.openStream(self.client, true) catch {
                    pause(100);
                    continue;
                };
            } else return;
            const num = id >> 2;
            if (num >= asked_streams) {
                self.strange_stream.store(true, .release);
                return;
            }
            self.written[num].store(true, .release);
            var sent: usize = 0;
            while (sent < request.len and !self.done.load(.acquire)) {
                const n = api.writeStream(self.client, id, request[sent..], true) catch 0;
                if (n == 0) pause(100);
                sent += n;
            }
            _ = self.opened.fetchAdd(1, .release);
        }
    }

    fn reader(self: *StreamWatch) void {
        var buf: [128]u8 = undefined;
        while (!self.done.load(.acquire)) {
            const id = api.acceptStream(self.server) catch {
                pause(100);
                continue;
            };
            const num = id >> 2;
            if (id & 3 != 0 or num >= asked_streams) {
                self.strange_stream.store(true, .release);
                return;
            }
            if (self.taken[num].swap(true, .acq_rel)) continue;
            var got: usize = 0;
            while (!self.done.load(.acquire)) {
                const n = api.readStream(self.server, id, &buf) catch 0;
                got += n;
                if (api.isStreamFinished(self.server, id)) {
                    self.reported[num].store(true, .release);
                    // All of it has arrived, so no read has to wait.
                    while (api.readStream(self.server, id, &buf)) |more| {
                        if (more == 0) break;
                        got += more;
                    } else |_| self.finished_early.store(true, .release);
                    if (got != request_len) self.finished_early.store(true, .release);
                    // The end of the other direction, so that the stream retires.
                    _ = api.writeStream(self.server, id, "bye", true) catch 0;
                    _ = self.ended.fetchAdd(1, .release);
                    break;
                }
                if (n == 0) pause(50);
            }
        }
    }

    fn asker(self: *StreamWatch) void {
        while (!self.done.load(.acquire)) : (pause(20)) {
            if (api.getFirstStream(self.server)) |id| {
                if (id & 3 != 0 or id >> 2 >= asked_streams) self.strange_stream.store(true, .release);
            }
            for (&self.written, &self.reported, 0..) |*written, *reported, num| {
                const was_reported = reported.load(.acquire);
                const finished = api.isStreamFinished(self.server, num << 2);
                if (finished and !written.load(.acquire)) self.finished_early.store(true, .release);
                if (!finished and was_reported) self.unfinished_again.store(true, .release);
            }
        }
    }

    fn waitFor(self: *StreamWatch, count: *Count, n: u64) !void {
        const deadline = nowMs() + patience_ms;
        while (count.load(.acquire) < n) {
            if (self.strange_stream.load(.acquire)) return error.StrangeStream;
            if (nowMs() > deadline) return error.StreamsNotDone;
            pause(1_000);
        }
    }
};

test "threads ask for the state of streams while others open, read and retire them" {
    var server: Side = .{ .config = serverConfig() };
    try server.start();
    defer server.stop();
    var client: Side = .{ .config = clientConfig() };
    try client.start();
    defer client.stop();

    const cc = try connectTo(&client, &server);
    const sc = api.waitForAccepted(&server.ep, patience_ms) orelse return error.NotAccepted;
    try waitConfirmed(cc);
    try waitConfirmed(sc);

    var watch: StreamWatch = .{ .client = cc, .server = sc };
    {
        var threads: [5]std.Thread = undefined;
        var n: usize = 0;
        defer {
            watch.done.store(true, .release);
            for (threads[0..n]) |t| t.join();
        }
        inline for (.{ StreamWatch.asker, StreamWatch.asker, StreamWatch.opener }) |f| {
            threads[n] = try std.Thread.spawn(.{}, f, .{&watch});
            n += 1;
        }
        // The map grows first, and then streams leave it while others come.
        try watch.waitFor(&watch.opened, asked_streams / 2);
        for (0..2) |_| {
            threads[n] = try std.Thread.spawn(.{}, StreamWatch.reader, .{&watch});
            n += 1;
        }
        try watch.waitFor(&watch.ended, asked_streams);
    }
    try testing.expect(!watch.finished_early.load(.acquire));
    try testing.expect(!watch.unfinished_again.load(.acquire));
    try testing.expect(!watch.strange_stream.load(.acquire));
    {
        sc.mu.lockUncancelable(io);
        defer sc.mu.unlock(io);
        try testing.expect(sc.streams_retired > 0);
    }
    try testing.expect(!client.failed.load(.acquire) and !server.failed.load(.acquire));
}
