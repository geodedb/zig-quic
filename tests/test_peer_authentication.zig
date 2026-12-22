// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 CodePros
//
//! The peer's Finished proves only that the peer took part in this key
//! exchange. Its identity is proven by Certificate and CertificateVerify
//! (RFC 8446 §4.4). These tests run real endpoints over loopback UDP and
//! check that a handshake without that proof never completes.

const std = @import("std");
const builtin = @import("builtin");
const testing = std.testing;
const api = @import("quic_api");
const cfg = @import("quic_config");
const endpoint_mod = @import("quic_endpoint");
const handshake = @import("handshake_integration");
const key_schedule = @import("quic_tls");
const test_certs = @import("test_certs");
const build_options = @import("quic_build_options");

const alpn = [_][]const u8{"h3"};
const server_name = "localhost";
const Sha256 = std.crypto.hash.sha2.Sha256;

fn nowMs() i64 {
    const ns = std.Io.Clock.awake.now(std.Io.Threaded.global_single_threaded.io()).nanoseconds;
    return @intCast(@divFloor(ns, std.time.ns_per_ms));
}

fn skipUnsupported() !void {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    // Loopback handshakes do not complete under the FIPS key-share policy.
    if (build_options.fips) return error.SkipZigTest;
}

fn handshakeMessage(flight: []const u8, off: usize) []const u8 {
    const len = std.mem.readInt(u24, flight[off + 1 ..][0..3], .big);
    return flight[off..][0 .. 4 + @as(usize, len)];
}

const Pair = struct {
    server_cfg: cfg.QuicConfig,
    client_cfg: cfg.QuicConfig,
    server: endpoint_mod.Endpoint = undefined,
    client: endpoint_mod.Endpoint = undefined,
    conn: *api.Connection = undefined,
    accepted: ?*api.Connection = null,

    fn start(self: *Pair) !void {
        self.server = try endpoint_mod.Endpoint.init(testing.allocator, "127.0.0.1:0", &self.server_cfg);
        errdefer self.server.deinit();
        self.client = try endpoint_mod.Endpoint.init(testing.allocator, "127.0.0.1:0", &self.client_cfg);
        errdefer self.client.deinit();
        var buf: [32]u8 = undefined;
        const addr = try std.fmt.bufPrint(&buf, "127.0.0.1:{d}", .{api.getPort(&self.server)});
        self.conn = try api.connect(&self.client, addr, server_name);
    }

    fn stop(self: *Pair) void {
        self.client.deinit();
        self.server.deinit();
    }

    fn pollServer(self: *Pair) !void {
        _ = try self.server.pollWithStats(1);
        if (self.accepted == null) self.accepted = self.server.popAccepted();
    }

    fn poll(self: *Pair) !void {
        try self.pollServer();
        _ = try self.client.pollWithStats(1);
    }
};

test "client rejects a server flight without Certificate and CertificateVerify" {
    try skipUnsupported();
    var pair = Pair{
        .server_cfg = .{
            .alpn = &alpn,
            .inline_server_cert_der = test_certs.server_cert_der,
            .inline_server_priv_p256 = test_certs.server_key_der,
        },
        .client_cfg = .{ .alpn = &alpn, .inline_ca_chain_der = &.{test_certs.server_cert_der} },
    };
    try pair.start();
    defer pair.stop();

    // Let the server build its flight, but do not deliver it to the client.
    const deadline = nowMs() + 5_000;
    while (nowMs() < deadline) {
        try pair.pollServer();
        if (pair.accepted) |s| {
            if (s.crypto_retx_initial != null and s.crypto_retx_handshake != null) break;
        } else _ = try pair.client.pollWithStats(1);
    }
    const server_conn = pair.accepted orelse return error.ServerDidNotAccept;
    const server_hello = server_conn.crypto_retx_initial orelse return error.MissingServerHello;
    const flight = server_conn.crypto_retx_handshake orelse return error.MissingServerFlight;
    const client_hello = pair.conn.crypto_retx_initial orelse return error.MissingClientHello;

    // An attacker that runs the key exchange itself knows the server handshake
    // secret, so it can compute a valid Finished over ClientHello, ServerHello
    // and EncryptedExtensions without holding any certificate.
    const encrypted_extensions = handshakeMessage(flight, 0);
    try testing.expectEqual(@as(u8, 8), encrypted_extensions[0]);
    var transcript = Sha256.init(.{});
    transcript.update(client_hello);
    transcript.update(server_hello);
    transcript.update(encrypted_extensions);
    var digest: [32]u8 = undefined;
    transcript.final(&digest);
    const transcript_hash = key_schedule.Secret.fromSlice(.sha256, &digest);
    const secret = &server_conn.tls_context.?.secrets.slot(.Handshake, .send).value;
    const verify_data = key_schedule.deriveFinishedVerifyDataHash(.sha256, secret, &transcript_hash);

    var forged: std.ArrayList(u8) = .empty;
    defer forged.deinit(testing.allocator);
    try forged.appendSlice(testing.allocator, encrypted_extensions);
    try forged.appendSlice(testing.allocator, &.{ 20, 0, 0, 32 });
    try forged.appendSlice(testing.allocator, verify_data.slice());

    const conn = pair.conn;
    conn.peer_initial_scid = server_conn.our_scid;
    conn.peer_initial_scid_set = true;
    conn.expected_rx_dcid_len = null;
    handshake.setCurrentConnection(conn);
    defer handshake.clearCurrentConnection();
    _ = try conn.handleInitialCrypto(&pair.client.allocator, 0, server_hello);
    try testing.expectError(
        error.PeerNotAuthenticated,
        conn.handleHandshakeCrypto(&pair.client.allocator, 0, forged.items),
    );
    try testing.expect(!conn.peer_finished_verified);
    try testing.expect(!conn.hasConfirmedAppTxKeys());
}

/// A CA and a P-256 leaf issued by it, valid for both roles, created per run.
const Identity = struct {
    ca: []u8,
    cert: []u8,
    key: []u8,

    fn create() !Identity {
        var tmp = testing.tmpDir(.{});
        defer tmp.cleanup();
        try openssl(tmp.dir, &.{ "openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-keyout", "ca.key", "-out", "ca.pem", "-subj", "/CN=QUIC test CA", "-days", "1", "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign,cRLSign" });
        try openssl(tmp.dir, &.{ "openssl", "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", "key.pem" });
        try openssl(tmp.dir, &.{ "openssl", "req", "-new", "-key", "key.pem", "-out", "leaf.csr", "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost", "-addext", "extendedKeyUsage=serverAuth,clientAuth", "-addext", "basicConstraints=critical,CA:FALSE" });
        try openssl(tmp.dir, &.{ "openssl", "x509", "-req", "-in", "leaf.csr", "-CA", "ca.pem", "-CAkey", "ca.key", "-CAcreateserial", "-copy_extensions", "copy", "-days", "1", "-out", "cert.pem" });
        const ca = try load(tmp.dir, "ca.pem", api.pem.parseCertificate);
        errdefer testing.allocator.free(ca);
        const cert = try load(tmp.dir, "cert.pem", api.pem.parseCertificate);
        errdefer testing.allocator.free(cert);
        return .{ .ca = ca, .cert = cert, .key = try load(tmp.dir, "key.pem", api.pem.parsePrivateKey) };
    }

    fn deinit(self: Identity) void {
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
        var buf: [16 * 1024]u8 = undefined;
        const pem = try dir.readFile(testing.io, path, &buf);
        return parse(testing.allocator, pem);
    }
};

const MtlsResult = struct {
    client_error: ?anyerror,
    server_error: ?anyerror,
    server_accepted_peer: bool,
    server_closed: bool,
    client_confirmed: bool,
    client_closed: bool,
};

/// Run one handshake against a server that requires a client certificate.
fn runMtls(server: Identity, client_ca: []const u8, client: ?Identity) !MtlsResult {
    const client_anchors = [_][]const u8{client_ca};
    const server_anchors = [_][]const u8{server.ca};
    var pair = Pair{
        .server_cfg = .{
            .alpn = &alpn,
            .inline_server_cert_der = server.cert,
            .inline_server_priv_p256 = server.key,
            .require_client_cert = true,
            .inline_client_ca_der = &client_anchors,
        },
        .client_cfg = .{
            .alpn = &alpn,
            .inline_ca_chain_der = &server_anchors,
            .inline_client_cert_der = if (client) |c| c.cert else null,
            .inline_client_priv_key = if (client) |c| c.key else null,
        },
    };
    try pair.start();
    defer pair.stop();

    const deadline = nowMs() + 5_000;
    while (nowMs() < deadline) {
        try pair.poll();
        const s = pair.accepted orelse continue;
        if (pair.conn.handshake_done_seen or (s.closed and pair.conn.closed)) break;
    }
    const s = pair.accepted orelse return error.ServerDidNotAccept;
    return .{
        .client_error = pair.conn.last_handshake_error,
        .server_error = s.last_handshake_error,
        .server_accepted_peer = s.peer_finished_verified,
        .server_closed = s.closed,
        .client_confirmed = pair.conn.handshake_done_seen,
        .client_closed = pair.conn.closed,
    };
}

fn expectRefused(result: MtlsResult, reason: anyerror) !void {
    try testing.expectEqual(@as(?anyerror, null), result.client_error);
    try testing.expectEqual(@as(?anyerror, reason), result.server_error);
    try testing.expect(!result.server_accepted_peer);
    try testing.expect(!result.client_confirmed);
    try testing.expect(result.server_closed);
    // The client learns about the refusal instead of waiting for a timeout.
    try testing.expect(result.client_closed);
}

test "server requiring a client certificate refuses a client that sends none" {
    try skipUnsupported();
    const id = try Identity.create();
    defer id.deinit();
    try expectRefused(try runMtls(id, id.ca, null), error.PeerNotAuthenticated);
}

test "server requiring a client certificate refuses one from another CA" {
    try skipUnsupported();
    const id = try Identity.create();
    defer id.deinit();
    const other = try Identity.create();
    defer other.deinit();
    try expectRefused(try runMtls(id, other.ca, id), error.CertificateValidationFailed);
}

test "server requiring a client certificate accepts a client that proves one" {
    try skipUnsupported();
    const id = try Identity.create();
    defer id.deinit();
    const result = try runMtls(id, id.ca, id);
    try testing.expectEqual(@as(?anyerror, null), result.client_error);
    try testing.expectEqual(@as(?anyerror, null), result.server_error);
    try testing.expect(result.server_accepted_peer);
    try testing.expect(result.client_confirmed);
    try testing.expect(!result.server_closed);
}
