// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2024-2026 CodePros
//
//! Several threads use the 1-RTT keys of a connection while others install and
//! update them. Real endpoints over loopback UDP, each with several poll
//! workers. One test asks for the state of streams while they come and go.
//! Without the sanitizer the tests check that every packet opens, unless it came
//! so late that its keys were gone. The order of the memory accesses is checked
//! only with it:
//!
//!     zig build test-concurrent-keys -Dsanitize-thread=true

const std = @import("std");
const testing = std.testing;
const api = @import("quic_api");
const cfg = @import("quic_config");
const endpoint_mod = @import("quic_endpoint");
const test_certs = @import("test_certs");
const compat = @import("compat");
const packet = @import("packet");
const transport = @import("transport");
const support = @import("peer_auth_support.zig");

const io = std.Io.Threaded.global_single_threaded.io();
const test_alpn = [_][]const u8{"h3"};
const Flag = std.atomic.Value(bool);
const Count = std.atomic.Value(u64);

const poll_workers = 3;
const stream_writers = 2;
/// Generations of keys that each side sends and receives with. The
/// sanitizer notices a missing mutex only if a writer runs during an update,
/// which is short, so it gets more of them.
const generations = if (sanitizer) 16 else 4;
const sanitizer = @import("builtin").sanitize_thread;
/// Loopback has no congestion window, so without a limit the writers fill the
/// socket buffers, and a round trip then takes longer than the test.
const max_in_flight = 16 * 1024;
/// Enough on a loaded machine and with the sanitizer; the tests end sooner.
const patience_ms = 60_000;
/// For the time between two key updates. Many round trips even on a loaded
/// machine, so without an update for so long the connection is stuck.
const max_update_gap_ms = 20_000;
const births = 3;
/// Between two datagrams of one side. Both sides send all the time, so that
/// DATAGRAM packets are under way during every key update. The sanitizer makes
/// everything slower; at the faster rate hardly any stream data gets out.
const datagram_pause_us = if (sanitizer) 15_000 else 2_000;
/// The stream writers use up max_in_flight, so datagrams may exceed it by
/// this: about 16 of them.
const datagram_reserve = 4 * 1024;

fn nowMs() i64 {
    return @intCast(@divTrunc(compat.nanoTimestamp(), std.time.ns_per_ms));
}

fn pause(us: u64) void {
    const ts = std.os.linux.timespec{ .sec = 0, .nsec = @intCast(us * 1000) };
    _ = std.os.linux.nanosleep(&ts, null);
}

fn pollWorker(side: *Side) void {
    polled_side = side;
    defer polled_side = null;
    while (!side.done.load(.acquire)) {
        const polled = side.ep.pollWithStats(1);
        side.judge.finish();
        _ = polled catch |err| {
            std.debug.print("poll failed: {s}\n", .{@errorName(err)});
            side.failed.store(true, .release);
            return;
        };
    }
}

const Transport = @FieldType(endpoint_mod.Endpoint, "transport");
const Address = @typeInfo(@TypeOf(Transport.send)).@"fn".params[1].type.?;
const RecvSlots = @typeInfo(@typeInfo(@typeInfo(@FieldType(Transport, "recvBatchFn")).optional.child).pointer.child).@"fn".params[1].type.?;

/// The side whose endpoint this thread polls.
threadlocal var polled_side: ?*Side = null;

/// Hands the endpoint one datagram at a time, so that each thread knows which
/// packet it has just processed, and looks at the connection after each.
fn recvOne(_: *anyopaque, slots: RecvSlots) anyerror!usize {
    const side = polled_side orelse return error.NotAPollWorker;
    side.judge.finish();
    return side.judge.receive(&side.inner, slots[0..1]);
}

/// The two watched sides, for the transport that sends. Its context is the
/// socket, not the side.
var watched: [2]std.atomic.Value(?*Side) = .{ .init(null), .init(null) };

fn sendAndNote(comptime index: u1) *const fn (*anyopaque, Address, []const u8) anyerror!usize {
    return struct {
        fn send(_: *anyopaque, peer: Address, data: []const u8) anyerror!usize {
            const side = watched[index].load(.acquire) orelse return error.NotWatched;
            if (data.len != 0 and data[0] & 0x80 == 0) {
                if (side.judge.conn.load(.acquire)) |c| side.sent.note(c);
            }
            return side.inner.send(peer, data);
        }
    }.send;
}

/// With which generation of keys a side really sent each packet number.
const SentGenerations = struct {
    first: [max_generations]std.atomic.Value(u64) = [1]std.atomic.Value(u64){.init(0)} ++ @as([max_generations - 1]std.atomic.Value(u64), @splat(.init(not_sent))),

    const not_sent = std.math.maxInt(u64);

    /// The caller sends a 1-RTT packet, so it holds the connection's mutex.
    fn note(self: *SentGenerations, c: *const api.Connection) void {
        if (c.tx_key_gen >= max_generations) return;
        const first = &self.first[c.tx_key_gen];
        if (first.load(.monotonic) == not_sent) first.store(c.tx_update_start_pn, .release);
    }

    fn of(self: *const SentGenerations, pn: u64) u64 {
        var gen: u64 = max_generations - 1;
        while (self.first[gen].load(.acquire) > pn) gen -= 1;
        return gen;
    }
};

/// Many more than a test can reach.
const max_generations = 4096;

/// Decides for each 1-RTT packet that the endpoint could not open whether that
/// is permitted: only if the keys with which the peer sent it were gone. The
/// endpoint keeps those of the previous generation for three PTOs (RFC 9001
/// §6.5) and none that are older.
const Judge = struct {
    /// Null until the connection is known.
    conn: std.atomic.Value(?*api.Connection) = .init(null),
    /// Only one thread at a time has a datagram. Then the keys are the same
    /// after a packet as when it was opened, and the verdict is exact.
    /// Without it, a packet can also become late while it is processed.
    exact: bool = false,
    gate: std.Io.Mutex = .init,
    late: Count = .init(0),
    wrong: Count = .init(0),
    /// What the peer sent. Set before the connection.
    sent: *const SentGenerations = undefined,

    /// Header, the longest connection ID, packet number and sample.
    const head_len = 1 + 20 + 4 + 16;
    const Pending = struct { head: [head_len]u8, len: usize, rejected_before: u64 };
    threadlocal var pending: ?Pending = null;
    threadlocal var gate_held = false;

    fn receive(self: *Judge, inner: *Transport, slots: RecvSlots) anyerror!usize {
        if (self.exact) {
            if (!self.gate.tryLock()) {
                // The other workers look after the timers meanwhile.
                pause(100);
                return error.WouldBlock;
            }
            gate_held = true;
        }
        errdefer self.finish();
        const n = try inner.recvBatch(slots);
        if (n == 0 or slots[0].n == 0 or slots[0].buf[0] & 0x80 != 0) return n;
        const c = self.conn.load(.acquire) orelse return n;
        var p: Pending = .{ .head = undefined, .len = @min(slots[0].n, head_len), .rejected_before = 0 };
        @memcpy(p.head[0..p.len], slots[0].buf[0..p.len]);
        c.endpoint_rx_serial_mu.lockUncancelable(io);
        p.rejected_before = c.aead_rx_invalid_count;
        c.endpoint_rx_serial_mu.unlock(io);
        pending = p;
        return n;
    }

    /// This thread has processed the datagram that it got.
    fn finish(self: *Judge) void {
        defer if (gate_held) {
            gate_held = false;
            self.gate.unlock(io);
        };
        const p = pending orelse return;
        pending = null;
        const c = self.conn.load(.acquire) orelse return;
        c.endpoint_rx_serial_mu.lockUncancelable(io);
        defer c.endpoint_rx_serial_mu.unlock(io);
        c.mu.lockUncancelable(io);
        defer c.mu.unlock(io);
        if (c.aead_rx_invalid_count == p.rejected_before) return;
        const keys = c.app_rx_keys orelse return;
        const peek = packet.peekShortHeader(p.head[0..p.len], c.expected_rx_dcid_len orelse 8, keys.hp, c.pn_app.max) catch return;
        const pn = peek.packet_number;
        const gen = self.sent.of(pn);
        const late = gen + 1 < c.rx_key_gen or (gen + 1 == c.rx_key_gen and c.rx_prev_keys == null);
        if (!self.exact) {
            // Another thread's packet may have been the rejected one. This one
            // was opened if its number is recorded, and says nothing if it is
            // older than the record and not late.
            if (!c.isNewPnApp(pn) and !late) return;
        }
        if (late) {
            _ = self.late.fetchAdd(1, .monotonic);
        } else self.report(c, pn, gen);
    }

    fn report(self: *Judge, c: *api.Connection, pn: u64, gen: u64) void {
        if (self.wrong.fetchAdd(1, .monotonic) != 0) return;
        std.debug.print("{s}: rejected packet {d}, sent with generation {d}: receive generation {d} from {d}, previous keys {}\n", .{ @tagName(c.role), pn, gen, c.rx_key_gen, c.rx_key_gen_start_pn, c.rx_prev_keys != null });
    }
};

/// An endpoint and its poll workers.
const Side = struct {
    config: cfg.QuicConfig,
    ep: endpoint_mod.Endpoint = undefined,
    /// The endpoint's own transport.
    inner: Transport = undefined,
    judge: Judge = .{},
    sent: SentGenerations = .{},
    /// Which of the two watched sides this is, if any.
    watch: ?u1 = null,
    done: Flag = .init(false),
    failed: Flag = .init(false),
    threads: [poll_workers]std.Thread = undefined,
    started: usize = 0,

    fn start(self: *Side) !void {
        self.ep = try endpoint_mod.Endpoint.init(testing.allocator, "127.0.0.1:0", &self.config);
        errdefer self.stop();
        self.inner = self.ep.transport;
        if (self.watch) |index| {
            watched[index].store(self, .release);
            self.ep.transport.recvBatchFn = recvOne;
            self.ep.transport.sendFn = switch (index) {
                inline else => |i| sendAndNote(i),
            };
            // Then each datagram goes through the function above.
            self.ep.transport.sendBatchFn = null;
        }
        for (&self.threads) |*t| {
            t.* = try std.Thread.spawn(.{}, pollWorker, .{self});
            self.started += 1;
        }
    }

    fn join(self: *Side) void {
        self.done.store(true, .release);
        for (self.threads[0..self.started]) |t| t.join();
        self.started = 0;
    }

    fn stop(self: *Side) void {
        self.join();
        self.ep.deinit();
        if (self.watch) |index| watched[index].store(null, .release);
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
    /// Streams that the peer opened and that gave data here.
    streams_read: Count = .init(0),
    /// The peer has more streams than writers.
    too_many_streams: Flag = .init(false),

    fn streamWriter(self: *App) void {
        var data: [900]u8 = @splat(0x5a);
        var sid: ?api.QuicStreamId = null;
        while (!self.done.load(.acquire)) {
            if (sid == null) sid = api.openStream(self.conn, false) catch null;
            const id = sid orelse {
                pause(50);
                continue;
            };
            if (self.conn.rec.bytesInFlightSnapshot() >= max_in_flight) {
                pause(200);
                continue;
            }
            const n = api.writeStream(self.conn, id, &data, false) catch 0;
            if (n > 0) _ = self.stream_writes.fetchAdd(1, .monotonic);
            pause(50);
        }
    }

    fn datagramWriter(self: *App) void {
        const data: [200]u8 = @splat(0xa5);
        while (!self.done.load(.acquire)) {
            if (self.conn.rec.bytesInFlightSnapshot() >= max_in_flight + datagram_reserve) {
                pause(200);
                continue;
            }
            if (api.sendDatagram(self.conn, &data)) |_| {
                _ = self.datagrams.fetchAdd(1, .monotonic);
                pause(datagram_pause_us);
            } else |_| pause(50);
        }
    }

    fn reader(self: *App) void {
        var buf: [16 * 1024]u8 = undefined;
        var ids: [stream_writers]api.QuicStreamId = undefined;
        var has_data: [stream_writers]bool = @splat(false);
        var n_ids: usize = 0;
        while (!self.done.load(.acquire)) {
            // It returns a stream again when more data arrives.
            while (api.acceptStream(self.conn)) |id| {
                if (std.mem.indexOfScalar(api.QuicStreamId, ids[0..n_ids], id) != null) continue;
                if (n_ids == ids.len) {
                    self.too_many_streams.store(true, .release);
                    return;
                }
                ids[n_ids] = id;
                n_ids += 1;
            } else |_| {}
            var got: usize = 0;
            for (ids[0..n_ids], has_data[0..n_ids]) |id, *seen| {
                const n = api.readStream(self.conn, id, &buf) catch 0;
                got += n;
                if (n > 0 and !seen.*) {
                    seen.* = true;
                    _ = self.streams_read.fetchAdd(1, .monotonic);
                }
            }
            while (api.recvDatagram(self.conn, &buf)) |n| got += n else |_| {}
            if (got == 0) pause(100);
        }
    }

    /// Every writer of the peer has a stream of its own; each was read.
    fn readAll(self: *const App) bool {
        return self.streams_read.load(.monotonic) == stream_writers;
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

/// For a test that ran out of time: whether packets still move, and what the
/// update waits for.
fn printUpdateState(c: *api.Connection) void {
    c.endpoint_rx_serial_mu.lockUncancelable(io);
    defer c.endpoint_rx_serial_mu.unlock(io);
    c.mu.lockUncancelable(io);
    defer c.mu.unlock(io);
    std.debug.print("{s}: send generation {d} from {d}, next {d}, largest acknowledged {?d}, update in progress {}, in flight {d}; receive generation {d} from {d}, largest {d}\n", .{
        @tagName(c.role), c.tx_key_gen, c.tx_update_start_pn, c.pn_app_tx, c.rec.spaces[2].largest_acked, c.tx_update_in_progress, c.rec.bytesInFlightSnapshot(), c.rx_key_gen, c.rx_key_gen_start_pn, c.pn_app.max,
    });
}

test "several threads write in both directions across key updates from both sides" {
    try writeAcrossKeyUpdates(false);
}

test "a packet across key updates is rejected only when its keys are gone" {
    try writeAcrossKeyUpdates(true);
}

fn writeAcrossKeyUpdates(exact: bool) !void {
    var server: Side = .{ .config = serverConfig(), .judge = .{ .exact = exact }, .watch = 0 };
    try server.start();
    defer server.stop();
    var client: Side = .{ .config = clientConfig(), .judge = .{ .exact = exact }, .watch = 1 };
    client.judge.sent = &server.sent;
    server.judge.sent = &client.sent;
    try client.start();
    defer client.stop();

    const cc = try connectTo(&client, &server);
    client.judge.conn.store(cc, .release);
    const sc = api.waitForAccepted(&server.ep, patience_ms) orelse return error.NotAccepted;
    server.judge.conn.store(sc, .release);
    try waitConfirmed(cc);
    try waitConfirmed(sc);

    var apps = [_]App{ .{ .conn = cc }, .{ .conn = sc } };
    var crews = [_]Crew{ .{}, .{} };
    const judges = [_]*Judge{ &client.judge, &server.judge };
    {
        defer {
            for (&apps) |*a| a.done.store(true, .release);
            for (&crews) |*c| c.join();
        }
        for (&apps, &crews) |*a, *c| {
            try c.writers(a);
            try c.add(App.updateAsker, a);
        }
        const start_ms = nowMs();
        var updated_ms = start_ms;
        var newest: u64 = 0;
        var longest_gap_ms: i64 = 0;
        while (true) : (pause(5_000)) {
            var reached: usize = 0;
            var failed = false;
            for (&apps, judges) |*a, judge| {
                const k = keysOf(a.conn);
                if (k.tx_gen >= generations and k.rx_gen >= generations and a.readAll()) reached += 1;
                if (k.closed or a.too_many_streams.load(.acquire) or judge.wrong.load(.monotonic) != 0) failed = true;
                if (k.tx_gen > newest) {
                    newest = k.tx_gen;
                    updated_ms = nowMs();
                }
            }
            const now = nowMs();
            longest_gap_ms = @max(longest_gap_ms, now - updated_ms);
            if (failed or reached == apps.len) break;
            const stuck = now - updated_ms > max_update_gap_ms;
            if (stuck or now - start_ms > patience_ms) {
                printUpdateState(cc);
                printUpdateState(sc);
                std.debug.print("generation {d} after {d} ms, longest time without a new one {d} ms\n", .{ newest, now - start_ms, longest_gap_ms });
                for (&apps) |*a| if (!a.readAll()) return error.StreamNotRead;
                return if (stuck) error.KeyUpdateStuck else error.NoKeyUpdates;
            }
        }
        // Not in a normal build: `zig build` calls a test that prints a "failed
        // command" although it passes.
        if (sanitizer) std.debug.print("generation {d} after {d} ms, longest time without a new one {d} ms\n", .{ newest, nowMs() - start_ms, longest_gap_ms });
    }
    // Every datagram that a worker has got is judged now.
    client.join();
    server.join();
    for (&apps, judges, [_][]const u8{ "client", "server" }) |*a, judge, name| {
        const k = keysOf(a.conn);
        errdefer std.debug.print("{s}: {}\n", .{ name, k });
        try testing.expect(!a.too_many_streams.load(.acquire));
        try testing.expect(a.readAll());
        try testing.expect(k.tx_gen >= generations);
        try testing.expect(k.rx_gen >= generations);
        // A packet sealed with a key, IV, phase or number that do not belong
        // together does not open, nor does one whose keys are gone.
        const late = judge.late.load(.monotonic);
        errdefer std.debug.print("{s}: {d} late packets\n", .{ name, late });
        try testing.expectEqual(@as(u64, 0), judge.wrong.load(.monotonic));
        if (exact) try testing.expectEqual(late, k.bad) else try testing.expect(k.bad <= late);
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
            while (app.datagrams.load(.monotonic) == 0 or app.stream_writes.load(.monotonic) == 0 or !app.readAll()) {
                try testing.expect(!app.too_many_streams.load(.acquire));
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
