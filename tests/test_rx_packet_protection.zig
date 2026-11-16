// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2024-2026 CodePros
//
// Regression tests (SONNY-6649): 1-RTT packet protection on the receive
// path and packet number encoding on the send path. A real client and
// server endpoint talk over loopback UDP through a relay (udp_relay.zig)
// that drops, captures or adds datagrams on the client's path, as a network
// or an off-path attacker would. Nothing in the QUIC stack is replaced.

const std = @import("std");
const builtin = @import("builtin");
const testing = std.testing;
const testlog = @import("testlog");
const api = @import("quic_api");
const cfg = @import("quic_config");
const endpoint_mod = @import("quic_endpoint");
const test_certs = @import("test_certs");
const build_options = @import("quic_build_options");
const relay_mod = @import("udp_relay.zig");
const Relay = relay_mod.Relay;
const nowMs = relay_mod.nowMs;
const sleepUs = relay_mod.sleepUs;

// The loopback handshake with the embedded test certificate does not complete
// under -Dfips; packet protection and packet numbers are crypto-agnostic.
const skip_under_fips = build_options.fips;

const test_alpn = [_][]const u8{"h3"};
var next_port = std.atomic.Value(u16).init(23800);

const io = std.Io.Threaded.global_single_threaded.io();

/// A server endpoint polled on its own thread. It accepts one connection,
/// reads its first stream to the end and answers "OK" + FIN.
const Server = struct {
    ep: endpoint_mod.Endpoint,
    done: std.atomic.Value(bool) = .init(false),
    conn: std.atomic.Value(?*api.Connection) = .init(null),
    received: std.atomic.Value(u64) = .init(0),
    finished: std.atomic.Value(bool) = .init(false),
    thread: std.Thread = undefined,
    config: cfg.QuicConfig,

    fn start(self: *Server, port: u16) !void {
        var bind_buf: [32]u8 = undefined;
        const bind_addr = try std.fmt.bufPrint(&bind_buf, "127.0.0.1:{d}", .{port});
        self.config = .{
            .alpn = &test_alpn,
            .inline_server_cert_der = test_certs.server_cert_der,
            .inline_server_priv_p256 = test_certs.server_key_der,
            .allow_insecure = true,
        };
        self.ep = try endpoint_mod.Endpoint.init(testing.allocator, bind_addr, &self.config);
        errdefer self.ep.deinit();
        self.thread = try std.Thread.spawn(.{}, run, .{self});
    }

    fn stop(self: *Server) void {
        self.done.store(true, .release);
        self.thread.join();
        self.ep.deinit();
    }

    fn run(self: *Server) void {
        var conn: ?*api.Connection = null;
        var sid: ?api.QuicStreamId = null;
        var got: u64 = 0;
        var answered = false;
        var scratch: [64 * 1024]u8 = undefined;
        while (!self.done.load(.acquire)) {
            _ = self.ep.pollWithStats(1) catch {};
            if (conn == null) {
                conn = api.tryAccept(&self.ep);
                if (conn) |c| self.conn.store(c, .release);
            }
            const c = conn orelse continue;
            if (sid == null and api.hasIncomingStreams(c)) sid = api.acceptStream(c) catch null;
            const s = sid orelse continue;
            while (!self.finished.load(.acquire)) {
                const n = api.readStream(c, s, &scratch) catch break;
                if (n == 0) {
                    if (api.isStreamFinished(c, s)) self.finished.store(true, .release);
                    break;
                }
                got += n;
                self.received.store(got, .release);
            }
            if (self.finished.load(.acquire) and !answered) {
                _ = api.writeStream(c, s, "OK", true) catch continue;
                answered = true;
            }
        }
    }
};

fn serverHasAppKeys(sc: ?*api.Connection) bool {
    const c = sc orelse return false;
    c.mu.lockUncancelable(io);
    defer c.mu.unlock(io);
    return c.app_tx_keys != null;
}

/// Connects a client endpoint to `server` through `relay` and waits until
/// both ends have 1-RTT keys. Publishes the client's header protection key
/// to the client-to-server link.
fn connectThroughRelay(client_ep: *endpoint_mod.Endpoint, relay: *Relay, server: *Server) !*api.Connection {
    var target_buf: [32]u8 = undefined;
    const target = try std.fmt.bufPrint(&target_buf, "127.0.0.1:{d}", .{relay.front_port});
    const conn = try api.connect(client_ep, target, "localhost");
    const deadline = nowMs() + 5_000;
    while (nowMs() < deadline and !(api.isHandshakeConfirmed(conn) and serverHasAppKeys(server.conn.load(.acquire)))) _ = client_ep.pollWithStats(1) catch {};
    try testing.expect(api.isHandshakeConfirmed(conn));
    try testing.expect(serverHasAppKeys(server.conn.load(.acquire)));
    relay.up.publish(conn);
    return conn;
}

fn clientPollThread(ep: *endpoint_mod.Endpoint, done: *std.atomic.Value(bool)) void {
    while (!done.load(.acquire)) _ = ep.pollWithStats(1) catch {};
}

// ---------------------------------------------------------------------------
// The cost of an undecryptable packet (RFC 9001 §5.4, §6.3, §9.5).
// ---------------------------------------------------------------------------

const forged_count: u64 = 256;

test "SONNY-6649 an undecryptable 1-RTT packet costs one protection removal (RFC 9001 §5.4, §6.3)" {
    // A short header does not carry the DCID length, but a receiver knows
    // it: the DCID is one of the connection IDs it issued, and the lookup
    // that found the connection matched it. Header protection keys are not
    // updated with a key update (RFC 9001 §6), so after removing header
    // protection the key phase bit says which keys protect the packet: the
    // current keys, or the next or previous ones (§6.3, §6.5). One AEAD open
    // per packet. The receive path instead tried every DCID length 0..20
    // with the current, next and previous keys (and a "hybrid" of them),
    // then 21 more forced next-key attempts: about 85 header protection
    // removals and AEAD opens for every packet that fails, which anyone who
    // knows a connection ID and its peer's address can send.
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    if (skip_under_fips) return error.SkipZigTest;
    const port = next_port.fetchAdd(1, .seq_cst);
    var server: Server = undefined;
    server = .{ .ep = undefined, .config = undefined };
    try server.start(port);
    defer server.stop();
    var relay = try Relay.init(port);
    defer relay.deinit();
    const relay_thread = try std.Thread.spawn(.{}, Relay.run, .{&relay});
    defer {
        relay.done.store(true, .release);
        relay_thread.join();
    }

    var cli_cfg = cfg.QuicConfig{ .alpn = &test_alpn, .allow_insecure = true };
    var client_ep = try endpoint_mod.Endpoint.init(testing.allocator, "127.0.0.1:0", &cli_cfg);
    defer client_ep.deinit();
    const conn = try connectThroughRelay(&client_ep, &relay, &server);
    const sc = server.conn.load(.acquire).?;

    // Capture one of the client's 1-RTT datagrams as the forgeries' template.
    relay.up.capture.store(true, .release);
    const sid = try api.openStream(conn, true);
    _ = try api.writeStream(conn, sid, "ping", false);
    const cap_deadline = nowMs() + 2_000;
    while (nowMs() < cap_deadline and relay.up.capturedDatagram() == null) _ = client_ep.pollWithStats(1) catch {};
    const template = relay.up.capturedDatagram() orelse return error.NothingCaptured;
    // The client is not polled while the forgeries arrive, so every 1-RTT
    // packet the server receives meanwhile is one of them.
    sleepUs(100_000);

    sc.mu.lockUncancelable(io);
    const rx_gen_before = sc.rx_key_gen;
    sc.mu.unlock(io);
    const attempts_before = sc.rx_short_decrypt_attempts.load(.monotonic);
    const invalid_before = @atomicLoad(u64, &sc.aead_rx_invalid_count, .monotonic);

    var forged: [relay_mod.capture_capacity]u8 = undefined;
    for (0..forged_count) |i| {
        @memcpy(forged[0..template.len], template);
        // A wrong authentication tag; every other one also claims the other
        // key phase (flipping a protected header bit flips the plain bit).
        forged[template.len - 1] ^= 0x5a;
        if (i % 2 == 1) forged[0] ^= 0x04;
        relay.sendToServer(forged[0..template.len]);
    }
    const deadline = nowMs() + 5_000;
    while (nowMs() < deadline and @atomicLoad(u64, &sc.aead_rx_invalid_count, .monotonic) - invalid_before < forged_count) sleepUs(1_000);
    sleepUs(50_000);

    const attempts = sc.rx_short_decrypt_attempts.load(.monotonic) - attempts_before;
    const invalid = @atomicLoad(u64, &sc.aead_rx_invalid_count, .monotonic) - invalid_before;
    sc.mu.lockUncancelable(io);
    const rx_gen_after = sc.rx_key_gen;
    sc.mu.unlock(io);
    testlog.print("\n  SONNY-6649 forged packets={d}: rejected={d} protection removals={d} ({d} per packet) rx key gen {d} -> {d}\n", .{ forged_count, invalid, attempts, attempts / @max(invalid, 1), rx_gen_before, rx_gen_after });

    try testing.expectEqual(forged_count, invalid);
    try testing.expectEqual(forged_count, attempts);
    // A forged packet claiming the next key phase does not update the keys.
    try testing.expectEqual(rx_gen_before, rx_gen_after);

    // The connection still works.
    _ = try api.writeStream(conn, sid, "pong", true);
    const done_deadline = nowMs() + 5_000;
    while (nowMs() < done_deadline and !server.finished.load(.acquire)) _ = client_ep.pollWithStats(1) catch {};
    try testing.expect(server.finished.load(.acquire));
    try testing.expectEqual(@as(u64, 8), server.received.load(.acquire));
    _ = api.close(conn, 0, "done") catch {};
}

// ---------------------------------------------------------------------------
// Packet number length (RFC 9000 §17.1, Appendix A.2, A.3).
// ---------------------------------------------------------------------------

const blackout_from: u64 = 40_000;
const blackout_len: u64 = 33_000;

test "SONNY-6649 1-RTT packet numbers stay decodable after a long blackout (RFC 9000 §17.1, Appendix A)" {
    // RFC 9000 §17.1: "the sender MUST use a packet number size able to
    // represent more than twice as large a range as the difference between
    // the largest acknowledged packet number and the packet number being
    // sent." Every 1-RTT packet used a 2-byte packet number. The receiver
    // decodes it relative to the largest packet number it received
    // (Appendix A.3); once more than 2^15 packets in a row are lost, the
    // next one decodes 65536 too low, its AEAD nonce is wrong, and so is
    // every later packet's: the connection is dead. The client here sends
    // one small STREAM frame per packet; the relay drops its packets
    // [40000, 73000), after which they get through again.
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    if (skip_under_fips) return error.SkipZigTest;
    const port = next_port.fetchAdd(1, .seq_cst);
    var server: Server = undefined;
    server = .{ .ep = undefined, .config = undefined };
    try server.start(port);
    defer server.stop();
    var relay = try Relay.init(port);
    defer relay.deinit();
    relay.up.state.drop_from = blackout_from;
    relay.up.state.drop_until = blackout_from + blackout_len;
    relay.up.rule = relay_mod.dropPacketNumberRange;
    const relay_thread = try std.Thread.spawn(.{}, Relay.run, .{&relay});
    defer {
        relay.done.store(true, .release);
        relay_thread.join();
    }

    var cli_cfg = cfg.QuicConfig{ .alpn = &test_alpn, .allow_insecure = true };
    var client_ep = try endpoint_mod.Endpoint.init(testing.allocator, "127.0.0.1:0", &cli_cfg);
    defer client_ep.deinit();
    const conn = try connectThroughRelay(&client_ep, &relay, &server);
    const sc = server.conn.load(.acquire).?;

    var client_done = std.atomic.Value(bool).init(false);
    const cli_thread = try std.Thread.spawn(.{}, clientPollThread, .{ &client_ep, &client_done });
    defer {
        client_done.store(true, .release);
        cli_thread.join();
    }

    const sid = try api.openStream(conn, true);
    const chunk = "0123456789abcdef";
    var sent: u64 = 0;
    const target_pn = blackout_from + blackout_len + 2_000;
    const write_deadline = nowMs() + 120_000;
    while (nowMs() < write_deadline) {
        conn.mu.lockUncancelable(io);
        const pn_tx = conn.pn_app_tx;
        conn.mu.unlock(io);
        if (pn_tx >= target_pn) break;
        const n = api.writeStream(conn, sid, chunk, false) catch |err| switch (err) {
            error.FlowControlBlocked => 0,
            else => return err,
        };
        sent += n;
        if (n == 0) sleepUs(100);
    }
    while (true) {
        _ = api.writeStream(conn, sid, "", true) catch |err| switch (err) {
            error.FlowControlBlocked => {
                sleepUs(100);
                continue;
            },
            else => return err,
        };
        break;
    }

    const deadline = nowMs() + 60_000;
    while (nowMs() < deadline and !server.finished.load(.acquire)) sleepUs(1_000);

    sc.mu.lockUncancelable(io);
    const server_largest_rx = sc.pn_app.max;
    sc.mu.unlock(io);
    const invalid = @atomicLoad(u64, &sc.aead_rx_invalid_count, .monotonic);
    conn.mu.lockUncancelable(io);
    const pn_tx = conn.pn_app_tx;
    conn.mu.unlock(io);
    testlog.print("\n  SONNY-6649 blackout: dropped={d} client pn_tx={d} relay largest={d} server largest rx={d} undecryptable={d} delivered={d} of {d} finished={}\n", .{ relay.up.state.dropped, pn_tx, relay.up.state.max_pn, server_largest_rx, invalid, server.received.load(.acquire), sent, server.finished.load(.acquire) });

    try testing.expectEqual(@as(u32, blackout_len), relay.up.state.dropped);
    try testing.expect(server_largest_rx >= blackout_from + blackout_len);
    try testing.expectEqual(@as(u64, 0), invalid);
    try testing.expect(server.finished.load(.acquire));
    try testing.expectEqual(sent, server.received.load(.acquire));
    _ = api.close(conn, 0, "done") catch {};
}

// ---------------------------------------------------------------------------
// Key updates and handshake confirmation (RFC 9001 §4.1.2, §6.1).
// ---------------------------------------------------------------------------

const unconfirmed_packets: u64 = 700;

test "SONNY-6649 no key update before the handshake is confirmed (RFC 9001 §6.1)" {
    // RFC 9001 §6.1: "An endpoint MUST NOT initiate a key update prior to
    // having confirmed the handshake (Section 4.1.2)." A client confirms the
    // handshake when it receives HANDSHAKE_DONE (§4.1.2); before that it can
    // already send 1-RTT data. The client initiated a key update after 512
    // ack-eliciting packets whether or not the handshake was confirmed. Here
    // the relay drops every 1-RTT datagram from the server, HANDSHAKE_DONE
    // included, while the client sends 700 packets; then lets them through.
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    if (skip_under_fips) return error.SkipZigTest;
    const port = next_port.fetchAdd(1, .seq_cst);
    var server: Server = undefined;
    server = .{ .ep = undefined, .config = undefined };
    try server.start(port);
    defer server.stop();
    var relay = try Relay.init(port);
    defer relay.deinit();
    relay.down.block_short.store(true, .release);
    relay.up.rule = relay_mod.observeGenerations;
    const relay_thread = try std.Thread.spawn(.{}, Relay.run, .{&relay});
    defer {
        relay.done.store(true, .release);
        relay_thread.join();
    }

    var cli_cfg = cfg.QuicConfig{ .alpn = &test_alpn, .allow_insecure = true };
    var client_ep = try endpoint_mod.Endpoint.init(testing.allocator, "127.0.0.1:0", &cli_cfg);
    defer client_ep.deinit();
    var target_buf: [32]u8 = undefined;
    const target = try std.fmt.bufPrint(&target_buf, "127.0.0.1:{d}", .{relay.front_port});
    const conn = try api.connect(&client_ep, target, "localhost");
    // Handshake complete (the server's Finished verified, 1-RTT keys), but
    // not confirmed: HANDSHAKE_DONE travels in a 1-RTT packet.
    const hs_deadline = nowMs() + 5_000;
    while (nowMs() < hs_deadline and !(api.isHandshakeConfirmed(conn) and serverHasAppKeys(server.conn.load(.acquire)))) _ = client_ep.pollWithStats(1) catch {};
    try testing.expect(api.isHandshakeConfirmed(conn));
    relay.up.publish(conn);

    var client_done = std.atomic.Value(bool).init(false);
    const cli_thread = try std.Thread.spawn(.{}, clientPollThread, .{ &client_ep, &client_done });
    defer {
        client_done.store(true, .release);
        cli_thread.join();
    }

    const sid = try api.openStream(conn, true);
    var sent: u64 = 0;
    const write_deadline = nowMs() + 30_000;
    while (nowMs() < write_deadline) {
        conn.mu.lockUncancelable(io);
        const pn_tx = conn.pn_app_tx;
        conn.mu.unlock(io);
        if (pn_tx >= unconfirmed_packets) break;
        const n = api.writeStream(conn, sid, "0123456789abcdef", false) catch |err| switch (err) {
            error.FlowControlBlocked => 0,
            else => return err,
        };
        sent += n;
        if (n == 0) sleepUs(100);
    }
    sleepUs(100_000);
    conn.mu.lockUncancelable(io);
    const confirmed = conn.handshake_done_seen;
    const tx_gen = conn.tx_key_gen;
    conn.mu.unlock(io);
    const wire_gen = @atomicLoad(u32, &relay.up.state.max_gen, .acquire);
    const wire_pn = @atomicLoad(u64, &relay.up.state.max_pn, .acquire);
    testlog.print("\n  SONNY-6649 unconfirmed: client sent pn up to {d}, handshake_done_seen={} tx key gen={d} key gen on the wire={d}\n", .{ wire_pn, confirmed, tx_gen, wire_gen });
    try testing.expect(!confirmed);
    try testing.expect(wire_pn + 1 >= unconfirmed_packets);
    try testing.expectEqual(@as(u64, 0), tx_gen);
    try testing.expectEqual(@as(u32, 0), wire_gen);

    // Once HANDSHAKE_DONE gets through, the transfer completes.
    relay.down.block_short.store(false, .release);
    while (true) {
        _ = api.writeStream(conn, sid, "", true) catch |err| switch (err) {
            error.FlowControlBlocked => {
                sleepUs(100);
                continue;
            },
            else => return err,
        };
        break;
    }
    const deadline = nowMs() + 30_000;
    while (nowMs() < deadline and !server.finished.load(.acquire)) sleepUs(1_000);
    // HANDSHAKE_DONE is sent again once the server finds it lost (RFC 9000
    // §13.3), which takes an ACK for one of its later packets.
    var confirmed_after = false;
    const confirm_deadline = nowMs() + 5_000;
    while (nowMs() < confirm_deadline and !confirmed_after) {
        conn.mu.lockUncancelable(io);
        confirmed_after = conn.handshake_done_seen;
        conn.mu.unlock(io);
        if (!confirmed_after) sleepUs(1_000);
    }
    testlog.print("  SONNY-6649 unblocked: finished={} delivered={d} of {d} handshake_done_seen={}\n", .{ server.finished.load(.acquire), server.received.load(.acquire), sent, confirmed_after });
    try testing.expect(server.finished.load(.acquire));
    try testing.expectEqual(sent, server.received.load(.acquire));
    try testing.expect(confirmed_after);
    _ = api.close(conn, 0, "done") catch {};
}
