// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2024-2026 CodePros
//
// Regression test (SONNY-6475): a single stream carrying more than the
// receive window must keep flowing.
//
// Geode sent a 16 MiB request on one stream (quic v0.1.49). Once the
// receiver's initial stream window was used up the transfer crawled: about
// 168 s in ReleaseSafe, and it did not finish in 300 s in Debug.
//
// This test drives a real client and server endpoint over loopback through
// the public API: the client writes N MiB on one bidi stream with FIN, the
// server reads it all (verifying content) and answers "OK" with FIN. The
// throughput floor is far below a healthy Debug-build loopback transfer and
// far above the broken rate.

const std = @import("std");
const builtin = @import("builtin");
const testing = std.testing;
const testlog = @import("testlog");
const api = @import("quic_api");
const cfg = @import("quic_config");
const endpoint_mod = @import("quic_endpoint");
const test_certs = @import("test_certs");
const build_options = @import("quic_build_options");

// The loopback handshake with the embedded Ed25519 test certificate does not
// complete under -Dfips; flow control is crypto-agnostic.
const skip_under_fips = build_options.fips;

const test_alpn = [_][]const u8{"h3"};
const SERVER_SNI = "localhost";
const HANDSHAKE_TIMEOUT_MS: i64 = 5_000;
const MiB: usize = 1024 * 1024;
// Floor for a Debug build on a loaded CI runner. v0.1.49 managed about
// 0.1 MiB/s in ReleaseSafe.
const MIN_MIB_PER_S: f64 = 2.0;

var next_port = std.atomic.Value(u16).init(20700);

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

/// Linux UDP RcvbufErrors counter (datagrams dropped for a full receive
/// buffer), for the report.
fn udpRcvbufErrors() u64 {
    var buf: [4096]u8 = undefined;
    const fd = std.os.linux.open("/proc/net/snmp", .{ .ACCMODE = .RDONLY }, 0);
    if (@as(isize, @bitCast(fd)) < 0) return 0;
    defer _ = std.os.linux.close(@intCast(fd));
    const n = std.os.linux.read(@intCast(fd), &buf, buf.len);
    if (@as(isize, @bitCast(n)) <= 0) return 0;
    var lines = std.mem.splitScalar(u8, buf[0..n], '\n');
    var header: ?[]const u8 = null;
    while (lines.next()) |line| {
        if (!std.mem.startsWith(u8, line, "Udp: ")) continue;
        const h = header orelse {
            header = line;
            continue;
        };
        var names = std.mem.tokenizeScalar(u8, h, ' ');
        var vals = std.mem.tokenizeScalar(u8, line, ' ');
        while (names.next()) |name| {
            const v = vals.next() orelse break;
            if (std.mem.eql(u8, name, "RcvbufErrors")) return std.fmt.parseInt(u64, v, 10) catch 0;
        }
        return 0;
    }
    return 0;
}

fn patternByte(i: usize) u8 {
    return @truncate((i *% 131) ^ (i >> 13));
}

const ServerCtx = struct {
    ep: *endpoint_mod.Endpoint,
    done: *std.atomic.Value(bool),
    expected: usize,
    received: *std.atomic.Value(u64),
    corrupt: *std.atomic.Value(bool),
    finished: *std.atomic.Value(bool),
};

fn serverThread(ctx: ServerCtx) void {
    var conn: ?*api.Connection = null;
    var sid: ?api.QuicStreamId = null;
    var got: usize = 0;
    var responded = false;
    var scratch: [64 * 1024]u8 = undefined;

    while (!ctx.done.load(.acquire)) {
        _ = ctx.ep.pollWithStats(1) catch {};
        if (conn == null) conn = api.tryAccept(ctx.ep);
        const c = conn orelse continue;
        if (sid == null and api.hasIncomingStreams(c)) sid = api.acceptStream(c) catch null;
        const s = sid orelse continue;
        while (!responded) {
            const n = api.readStream(c, s, &scratch) catch break;
            if (n == 0) {
                if (api.isStreamFinished(c, s) and got == ctx.expected) {
                    _ = api.writeStream(c, s, "OK", true) catch break;
                    responded = true;
                    ctx.finished.store(true, .release);
                }
                break;
            }
            for (scratch[0..n], got..) |b, i| {
                if (b != patternByte(i)) ctx.corrupt.store(true, .release);
            }
            got += n;
            ctx.received.store(got, .release);
        }
    }
}

/// Polls the client endpoint, as an application's network thread does, so
/// ACKs and flow-control updates are processed while the writer writes.
fn clientPollThread(ep: *endpoint_mod.Endpoint, done: *std.atomic.Value(bool)) void {
    while (!done.load(.acquire)) _ = ep.pollWithStats(1) catch {};
}

fn sleepUs(us: u64) void {
    const ts = std.os.linux.timespec{ .sec = 0, .nsec = @intCast(us * 1000) };
    _ = std.os.linux.nanosleep(&ts, null);
}

fn transfer(size: usize) !void {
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

    var server_done = std.atomic.Value(bool).init(false);
    var received = std.atomic.Value(u64).init(0);
    var corrupt = std.atomic.Value(bool).init(false);
    var finished = std.atomic.Value(bool).init(false);
    const srv_thread = try std.Thread.spawn(.{}, serverThread, .{ServerCtx{
        .ep = &server_ep,
        .done = &server_done,
        .expected = size,
        .received = &received,
        .corrupt = &corrupt,
        .finished = &finished,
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

    const payload = try allocator.alloc(u8, size);
    defer allocator.free(payload);
    for (payload, 0..) |*b, i| b.* = patternByte(i);

    // Budget: the floor rate plus a fixed allowance for slow-start.
    const budget_ms: i64 = @intFromFloat(@as(f64, @floatFromInt(size / MiB)) / MIN_MIB_PER_S * 1000.0 + 2000.0);
    var client_done = std.atomic.Value(bool).init(false);
    const cli_thread = try std.Thread.spawn(.{}, clientPollThread, .{ &client_ep, &client_done });
    defer {
        client_done.store(true, .release);
        cli_thread.join();
    }

    const drops_before = udpRcvbufErrors();
    const t0 = nowNs();
    const deadline = nowMs() + budget_ms;
    const sid = try api.openStream(conn, true);
    var sent: usize = 0;
    var blocked_writes: usize = 0;
    var reply: [16]u8 = undefined;
    var reply_len: usize = 0;
    var reply_fin = false;
    while (nowMs() < deadline and !reply_fin) {
        if (sent < size) {
            const n = api.writeStream(conn, sid, payload[sent..], true) catch |err| switch (err) {
                error.FlowControlBlocked => 0,
                else => return err,
            };
            sent += n;
            if (n != 0) continue;
            blocked_writes += 1;
        }
        sleepUs(100);
        const r = api.readStream(conn, sid, reply[reply_len..]) catch |err| switch (err) {
            error.WouldBlock => continue,
            else => return err,
        };
        reply_len += r;
        if (r == 0 and api.isStreamFinished(conn, sid)) reply_fin = true;
    }
    const elapsed_ns: u64 = @intCast(nowNs() - t0);
    const secs = @as(f64, @floatFromInt(elapsed_ns)) / std.time.ns_per_s;
    const delivered = received.load(.acquire);
    const rate = @as(f64, @floatFromInt(delivered)) / @as(f64, MiB) / @max(secs, 1e-9);

    const drops = udpRcvbufErrors() -| drops_before;
    const retx = conn.stream_retx_packets;
    const ok = reply_fin and delivered == size and !corrupt.load(.acquire) and rate >= MIN_MIB_PER_S;
    const report_fmt = "\n  SONNY-6475: {d} MiB on one stream: sent={d} delivered={d} in {d:.2}s = {d:.2} MiB/s (floor {d:.1}), blocked writes={d}, reply_fin={}, host UDP rcvbuf drops={d}, client STREAM retransmissions={d}\n";
    const report_args = .{ size / MiB, sent, delivered, secs, rate, MIN_MIB_PER_S, blocked_writes, reply_fin, drops, retx };
    if (ok) testlog.print(report_fmt, report_args) else std.debug.print(report_fmt, report_args);

    try testing.expect(!corrupt.load(.acquire));
    try testing.expectEqual(@as(u64, size), delivered);
    try testing.expect(finished.load(.acquire));
    try testing.expect(reply_fin);
    try testing.expectEqualStrings("OK", reply[0..reply_len]);
    try testing.expect(rate >= MIN_MIB_PER_S);

    _ = api.close(conn, 0, "done") catch {};
}

test "SONNY-6475 16 MiB on one stream is not throttled by the receive window" {
    try transfer(16 * MiB);
}

test "SONNY-6475 64 MiB on one stream is not throttled by the receive window" {
    try transfer(64 * MiB);
}
