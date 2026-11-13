// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2024-2026 CodePros
//
// Regression test (SONNY-6478): completed request/response streams on one
// long-lived connection.
//
// Geode runs every request on its own bidi stream of one connection. With
// quic v0.1.49, 64 small request/response exchanges on one connection grew
// the median latency from ~40 ms to ~150 ms, and with nothing in flight the
// server kept sending ~370 datagrams/s. Nothing ever retired a finished
// stream, so every per-read flow-control pass walked every stream the
// connection had ever seen, and the stream-count credit (RFC 9000 §4.6
// MAX_STREAMS) was never returned, so a connection could not open more than
// initial_max_streams_bidi streams in its lifetime.
//
// This test drives a real client and server endpoint over loopback through
// the public API, the way an application does: the client opens a stream,
// writes a request with FIN and reads the response to FIN; the server reads
// the request to FIN and answers with FIN. It never calls teardownStream.
// It runs more exchanges than the server's initial_max_streams_bidi (1000),
// then leaves the connection idle and asserts:
//   (a) no STREAM data is retransmitted (loopback, no loss) and nothing is
//       left tracked for retransmission once everything is acknowledged;
//   (b) the idle connection is quiet (no PTO/retransmission traffic);
//   (c) per-exchange latency does not grow with the number of completed
//       streams;
//   (d) stream state of completed streams is retired on both endpoints, and
//       the client can open more streams than the initial stream limit.

const std = @import("std");
const builtin = @import("builtin");
const testing = std.testing;
const api = @import("quic_api");
const cfg = @import("quic_config");
const endpoint_mod = @import("quic_endpoint");
const test_certs = @import("test_certs");
const build_options = @import("quic_build_options");

// The loopback handshake with the embedded Ed25519 test certificate does not
// complete under -Dfips; the stream lifecycle under test is crypto-agnostic.
const skip_under_fips = build_options.fips;

const test_alpn = [_][]const u8{"h3"};
const SERVER_SNI = "localhost";

const HANDSHAKE_TIMEOUT_MS: i64 = 5_000;
// Per-exchange ceiling. A healthy loopback exchange takes well under 10 ms
// even in a Debug build.
const EXCHANGE_TIMEOUT_MS: i64 = 5_000;
// Whole-run budget. A healthy Debug run takes a few seconds; the defect
// makes every exchange slower than the one before.
const RUN_BUDGET_MS: i64 = 60_000;
// More than the server's initial_max_streams_bidi (1000), so the run fails
// unless stream-count credit is returned as streams complete.
const EXCHANGES: usize = 1100;
const WINDOW: usize = 20;
const IDLE_MS: i64 = 2_000;
const REQUEST_BYTES: usize = 96;
const RESPONSE_BYTES: usize = 600;

var next_port = std.atomic.Value(u16).init(20500);

fn allocatePort() u16 {
    return next_port.fetchAdd(1, .seq_cst);
}

fn nowNs() i64 {
    var ts: std.os.linux.timespec = undefined;
    _ = std.os.linux.clock_gettime(.MONOTONIC, &ts);
    return @as(i64, ts.sec) * std.time.ns_per_s + @as(i64, ts.nsec);
}

fn nowMs() i64 {
    return @divTrunc(nowNs(), std.time.ns_per_ms);
}

const io = std.Io.Threaded.global_single_threaded.io();

const ConnSnapshot = struct {
    pn_app_tx: u64,
    stream_retx_packets: u64,
    retx_tracked: usize,
    streams_rx: usize,
    stream_txs: usize,
};

fn snapshot(conn: *api.Connection) ConnSnapshot {
    conn.mu.lockUncancelable(io);
    defer conn.mu.unlock(io);
    return .{
        .pn_app_tx = conn.pn_app_tx,
        .stream_retx_packets = conn.stream_retx_packets,
        .retx_tracked = if (conn.app_stream_retx_init) conn.app_stream_retx.count() else 0,
        .streams_rx = if (conn.streams_rx_init) conn.streams_rx.count() else 0,
        .stream_txs = if (conn.stream_txs_init) conn.stream_txs.count() else 0,
    };
}

const ServerStream = struct {
    sid: api.QuicStreamId,
    request_bytes: usize = 0,
    response_sent: usize = 0,
    request_done: bool = false,
};

const ServerCtx = struct {
    ep: *endpoint_mod.Endpoint,
    done: *std.atomic.Value(bool),
    conn_out: *std.atomic.Value(?*api.Connection),
    response: []const u8,
    allocator: std.mem.Allocator,
    completed: *std.atomic.Value(u64),
};

fn serverThread(ctx: ServerCtx) void {
    var conn: ?*api.Connection = null;
    var active: std.ArrayList(ServerStream) = .empty;
    defer active.deinit(ctx.allocator);
    var finished: std.AutoHashMapUnmanaged(api.QuicStreamId, void) = .empty;
    defer finished.deinit(ctx.allocator);
    var scratch: [4096]u8 = undefined;

    while (!ctx.done.load(.acquire)) {
        _ = ctx.ep.pollWithStats(1) catch {};
        if (conn == null) {
            if (api.tryAccept(ctx.ep)) |c| {
                conn = c;
                ctx.conn_out.store(c, .release);
            }
        }
        const c = conn orelse continue;

        while (api.hasIncomingStreams(c)) {
            const sid = api.acceptStream(c) catch break;
            if (finished.contains(sid)) continue;
            var known = false;
            for (active.items) |s| {
                if (s.sid == sid) known = true;
            }
            if (!known) active.append(ctx.allocator, .{ .sid = sid }) catch {};
        }

        var i: usize = 0;
        while (i < active.items.len) {
            const s = &active.items[i];
            while (!s.request_done) {
                const n = api.readStream(c, s.sid, &scratch) catch break;
                if (n == 0) {
                    if (api.isStreamFinished(c, s.sid)) s.request_done = true;
                    break;
                }
                s.request_bytes += n;
            }
            if (s.request_done) {
                while (s.response_sent < ctx.response.len) {
                    const rest = ctx.response[s.response_sent..];
                    const n = api.writeStream(c, s.sid, rest, true) catch break;
                    if (n == 0) break;
                    s.response_sent += n;
                }
                if (s.response_sent == ctx.response.len) {
                    finished.put(ctx.allocator, s.sid, {}) catch {};
                    _ = ctx.completed.fetchAdd(1, .release);
                    _ = active.swapRemove(i);
                    continue;
                }
            }
            i += 1;
        }
    }
}

fn median(values: []u64) u64 {
    std.mem.sort(u64, values, {}, std.sort.asc(u64));
    return values[values.len / 2];
}

/// Open a bidi stream, retrying while the peer's stream-count credit is
/// exhausted. Returns null if no credit arrives before the deadline.
fn openStreamWithCredit(ep: *endpoint_mod.Endpoint, conn: *api.Connection, deadline_ms: i64) ?api.QuicStreamId {
    while (nowMs() < deadline_ms) {
        const sid = api.openStream(conn, true) catch |err| switch (err) {
            error.OutOfStreams => {
                _ = ep.pollWithStats(1) catch {};
                continue;
            },
            else => return null,
        };
        return sid;
    }
    return null;
}

test "SONNY-6478 completed streams are retired, never resent, and stay fast on a long-lived connection" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    if (skip_under_fips) return error.SkipZigTest;

    const allocator = testing.allocator;

    const port = allocatePort();
    var bind_buf: [32]u8 = undefined;
    const bind_addr = try std.fmt.bufPrint(&bind_buf, "127.0.0.1:{d}", .{port});
    var server_cfg = cfg.QuicConfig{
        .alpn = &test_alpn,
        .inline_server_cert_der = test_certs.server_cert_der,
        .inline_server_priv_p256 = test_certs.server_key_der,
        .allow_insecure = true,
    };
    var server_ep = try endpoint_mod.Endpoint.init(allocator, bind_addr, &server_cfg);
    defer server_ep.deinit();

    const response = try allocator.alloc(u8, RESPONSE_BYTES);
    defer allocator.free(response);
    for (response, 0..) |*b, i| b.* = @truncate(i *% 7 +% 3);

    var server_done = std.atomic.Value(bool).init(false);
    var server_conn = std.atomic.Value(?*api.Connection).init(null);
    var completed = std.atomic.Value(u64).init(0);
    const srv_thread = try std.Thread.spawn(.{}, serverThread, .{ServerCtx{
        .ep = &server_ep,
        .done = &server_done,
        .conn_out = &server_conn,
        .response = response,
        .allocator = allocator,
        .completed = &completed,
    }});
    defer {
        server_done.store(true, .release);
        srv_thread.join();
    }

    var cli_cfg = cfg.QuicConfig{ .alpn = &test_alpn, .allow_insecure = true };
    var client_ep = try endpoint_mod.Endpoint.init(allocator, "127.0.0.1:0", &cli_cfg);
    defer client_ep.deinit();

    var target_buf: [32]u8 = undefined;
    const target = try std.fmt.bufPrint(&target_buf, "127.0.0.1:{d}", .{port});
    const conn = try api.connect(&client_ep, target, SERVER_SNI);

    const hs_deadline = nowMs() + HANDSHAKE_TIMEOUT_MS;
    while (nowMs() < hs_deadline and !api.isHandshakeConfirmed(conn)) {
        _ = client_ep.pollWithStats(1) catch {};
    }
    try testing.expect(api.isHandshakeConfirmed(conn));

    var request: [REQUEST_BYTES]u8 = undefined;
    for (&request, 0..) |*b, i| b.* = @truncate(i);

    const latencies = try allocator.alloc(u64, EXCHANGES);
    defer allocator.free(latencies);
    var recv_buf: [4096]u8 = undefined;
    var done_exchanges: usize = 0;
    var failure: ?[]const u8 = null;

    const run_deadline = nowMs() + RUN_BUDGET_MS;
    exchanges: for (0..EXCHANGES) |i| {
        if (nowMs() >= run_deadline) {
            failure = "run budget exceeded (exchanges keep getting slower)";
            break;
        }
        if (i % 100 == 0 and i > 0) {
            std.debug.print("  exchange {d}: last latency {d}us\n", .{ i, latencies[i - 1] / 1000 });
        }
        const t0 = nowNs();
        const deadline = @min(nowMs() + EXCHANGE_TIMEOUT_MS, run_deadline);
        const sid = openStreamWithCredit(&client_ep, conn, deadline) orelse {
            failure = "openStream: no stream-count credit (MAX_STREAMS) from the server";
            break;
        };
        var written: usize = 0;
        while (written < request.len) {
            if (nowMs() >= deadline) {
                failure = "request write timed out";
                break :exchanges;
            }
            const n = api.writeStream(conn, sid, request[written..], true) catch |err| {
                std.debug.print("writeStream({d}) failed: {s}\n", .{ sid, @errorName(err) });
                failure = "request write failed";
                break :exchanges;
            };
            if (n == 0) {
                _ = client_ep.pollWithStats(1) catch {};
                continue;
            }
            written += n;
        }
        var got: usize = 0;
        while (true) {
            if (nowMs() >= deadline) {
                failure = "response timed out";
                break :exchanges;
            }
            const n = api.readStream(conn, sid, &recv_buf) catch |err| switch (err) {
                error.WouldBlock => {
                    _ = client_ep.pollWithStats(1) catch {};
                    continue;
                },
                else => {
                    failure = "response read failed";
                    break :exchanges;
                },
            };
            if (n == 0) {
                if (api.isStreamFinished(conn, sid)) break;
                _ = client_ep.pollWithStats(1) catch {};
                continue;
            }
            if (!std.mem.eql(u8, recv_buf[0..n], response[got .. got + n])) {
                failure = "response content mismatch";
                break :exchanges;
            }
            got += n;
        }
        if (got != response.len) {
            failure = "short response";
            break;
        }
        latencies[i] = @intCast(nowNs() - t0);
        done_exchanges += 1;
    }

    // Idle: keep both endpoints polling (ACKs, timers) with nothing to send.
    const srv = server_conn.load(.acquire).?;
    const settle_deadline = nowMs() + 200;
    while (nowMs() < settle_deadline) _ = client_ep.pollWithStats(1) catch {};
    const cli_before = snapshot(conn);
    const srv_before = snapshot(srv);
    const idle_deadline = nowMs() + IDLE_MS;
    while (nowMs() < idle_deadline) _ = client_ep.pollWithStats(1) catch {};
    const cli_after = snapshot(conn);
    const srv_after = snapshot(srv);

    const idle_packets = (cli_after.pn_app_tx - cli_before.pn_app_tx) + (srv_after.pn_app_tx - srv_before.pn_app_tx);

    var first_med: u64 = 0;
    var last_med: u64 = 0;
    if (done_exchanges >= 2 * WINDOW) {
        var first: [WINDOW]u64 = undefined;
        var last: [WINDOW]u64 = undefined;
        @memcpy(&first, latencies[0..WINDOW]);
        @memcpy(&last, latencies[done_exchanges - WINDOW .. done_exchanges]);
        first_med = median(&first);
        last_med = median(&last);
    }

    std.debug.print(
        "\n  SONNY-6478: exchanges={d}/{d} failure={s}\n" ++
            "  latency median first{d}={d}us last{d}={d}us\n" ++
            "  idle {d}ms: packets sent client={d} server={d}\n" ++
            "  STREAM retransmissions: client={d} server={d}; still tracked: client={d} server={d}\n" ++
            "  stream state: client rx={d} tx={d}; server rx={d} tx={d}\n",
        .{
            done_exchanges,                             EXCHANGES,
            failure orelse "none",                      WINDOW,
            first_med / 1000,                           WINDOW,
            last_med / 1000,                            IDLE_MS,
            cli_after.pn_app_tx - cli_before.pn_app_tx, srv_after.pn_app_tx - srv_before.pn_app_tx,
            cli_after.stream_retx_packets,              srv_after.stream_retx_packets,
            cli_after.retx_tracked,                     srv_after.retx_tracked,
            cli_after.streams_rx,                       cli_after.stream_txs,
            srv_after.streams_rx,                       srv_after.stream_txs,
        },
    );

    // (d) more streams than initial_max_streams_bidi complete.
    try testing.expect(failure == null);
    try testing.expectEqual(EXCHANGES, done_exchanges);

    // (a) loopback, no loss: no STREAM data was retransmitted, and nothing
    // acknowledged is still tracked for retransmission.
    try testing.expectEqual(@as(usize, 0), cli_after.retx_tracked);
    try testing.expectEqual(@as(usize, 0), srv_after.retx_tracked);
    try testing.expectEqual(srv_before.stream_retx_packets, srv_after.stream_retx_packets);
    try testing.expectEqual(cli_before.stream_retx_packets, cli_after.stream_retx_packets);

    // (b) idle connection: at most a handful of ACK-only packets.
    try testing.expect(idle_packets <= 4);

    // (c) latency does not grow with the number of completed streams.
    // Generous for noisy CI runners: the defect grew it several-fold.
    try testing.expect(last_med <= 3 * first_med + 2 * std.time.ns_per_ms);

    // (d) completed streams are retired on both endpoints.
    try testing.expect(cli_after.streams_rx + cli_after.stream_txs <= 4);
    try testing.expect(srv_after.streams_rx + srv_after.stream_txs <= 4);

    _ = api.close(conn, 0, "done") catch {};
    _ = client_ep.pollWithStats(1) catch {};
}
