// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 CodePros
//
//! The CA, certificate and key files given to the transport API decide whom an
//! endpoint trusts. A file that cannot be used is an error; the process-wide
//! trust store never takes its place. The endpoints are real, over loopback.

const std = @import("std");
const testing = std.testing;
const support = @import("peer_auth_support.zig");
const transport = @import("transport");
const endpoint_mod = @import("quic_endpoint");
const test_certs = @import("test_certs");
const x509 = @import("quic_x509");

const a = testing.allocator;
const Identity = support.Identity;
const QuicConfig = support.cfg.QuicConfig;
const alpn = [_][]const u8{"quic-zig/1"};
const host = "127.0.0.1";
const names = "DNS:localhost,IP:127.0.0.1";

fn trustAll(_: []const u8) bool {
    return true;
}

/// PEM files of one test, by paths that are relative like a user's.
const Files = struct {
    tmp: testing.TmpDir,
    arena: std.heap.ArenaAllocator,

    fn init() Files {
        return .{ .tmp = testing.tmpDir(.{}), .arena = .init(a) };
    }

    fn deinit(self: *Files) void {
        self.arena.deinit();
        self.tmp.cleanup();
    }

    fn path(self: *Files, name: []const u8) ![]const u8 {
        return std.fmt.allocPrint(self.arena.allocator(), ".zig-cache/tmp/{s}/{s}", .{ &self.tmp.sub_path, name });
    }

    fn write(self: *Files, name: []const u8, text: []const u8) ![]const u8 {
        try self.tmp.dir.writeFile(testing.io, .{ .sub_path = name, .data = text });
        return self.path(name);
    }

    fn pem(self: *Files, name: []const u8, label: []const u8, ders: []const []const u8) ![]const u8 {
        const alloc = self.arena.allocator();
        var text: std.ArrayList(u8) = .empty;
        for (ders) |der| {
            const body = try alloc.alloc(u8, std.base64.standard.Encoder.calcSize(der.len));
            _ = std.base64.standard.Encoder.encode(body, der);
            try text.print(alloc, "-----BEGIN {s}-----\n{s}\n-----END {s}-----\n", .{ label, body, label });
        }
        return self.write(name, text.items);
    }

    fn certs(self: *Files, name: []const u8, ders: []const []const u8) ![]const u8 {
        return self.pem(name, "CERTIFICATE", ders);
    }

    fn key(self: *Files, name: []const u8, der: []const u8) ![]const u8 {
        return self.pem(name, "EC PRIVATE " ++ "KEY", &.{der});
    }

    /// Paths that hold no usable certificate.
    fn unusable(self: *Files, good: []const u8) ![8][]const u8 {
        const alloc = self.arena.allocator();
        _ = try self.certs("one.pem", &.{good});
        const whole = try self.tmp.dir.readFileAlloc(testing.io, "one.pem", alloc, .limited(1 << 16));
        const broken = try std.mem.concat(alloc, u8, &.{ whole, whole[0 .. whole.len / 2] });
        return .{
            try self.path("missing.pem"),
            try self.path(""), // a directory
            try self.write("empty.pem", ""),
            try self.write("text.pem", "no certificate\n"),
            try self.certs("not-x509.pem", &.{"no certificate"}),
            // Behind a good one: a certificate that is cut off, in the text or
            // in the marker, and a block of another kind.
            try self.write("cut.pem", broken),
            try self.write("marker.pem", try std.mem.concat(alloc, u8, &.{ whole, "-----BEGIN CERT" })),
            try self.write("kind.pem", try std.mem.concat(alloc, u8, &.{ whole, "-----BEGIN TRUSTED CERTIFICATE-----\n" })),
        };
    }
};

/// Poll both until the client's handshake is confirmed (true) or its
/// connection is closed (false).
fn completes(server: *endpoint_mod.Endpoint, client: *transport.QuicClient, accepted: ?*?*support.api.Connection) !bool {
    const conn = client.quic_connection.?;
    const deadline = support.nowMs() + support.exchange_timeout_ms;
    while (support.nowMs() < deadline) {
        _ = try server.pollWithStats(1);
        if (accepted) |slot| if (slot.* == null) {
            slot.* = server.popAccepted();
        };
        try client.poll(1);
        if (conn.closed) return false;
        if (conn.handshake_done_seen) return true;
    }
    return error.HandshakeUndecided;
}

test "connectEx trusts the CAs in its file, and only them" {
    try support.skipUnsupported();
    const id = try Identity.createNamed(names);
    defer id.deinit();
    const other = try Identity.createNamed(names);
    defer other.deinit();
    var files = Files.init();
    defer files.deinit();
    const server_cfg: QuicConfig = .{ .alpn = &alpn, .inline_server_cert_der = id.cert, .inline_server_priv_p256 = id.key };
    var server = try endpoint_mod.Endpoint.init(a, "127.0.0.1:0", &server_cfg);
    defer server.deinit();
    const port = support.api.getPort(&server);

    const good = [_][]const u8{ try files.certs("ca.pem", &.{id.ca}), try files.certs("two.pem", &.{ test_certs.server_cert_der, id.ca }) };
    for (good) |ca| {
        var client = transport.QuicClient.init(a);
        defer client.deinit();
        try client.connectEx(host, port, ca, null, null);
        try testing.expect(try completes(&server, &client, null));
    }
    // The process-wide store trusts every CA: this server too, without a file.
    x509.setTrustStore(.{ .isTrustedSpki = trustAll });
    defer x509.setTrustStore(null);
    const wrong = try files.certs("other.pem", &.{other.ca});
    for ([_]bool{ true, false }) |with_store| {
        if (!with_store) x509.setTrustStore(null);
        var client = transport.QuicClient.init(a);
        defer client.deinit();
        try client.connectEx(host, port, wrong, null, null);
        try testing.expect(!try completes(&server, &client, null));
    }
}

test "connectEx fails when a file cannot be used, whatever the process-wide store trusts" {
    try support.skipUnsupported();
    const id = try Identity.createNamed(names);
    defer id.deinit();
    var files = Files.init();
    defer files.deinit();
    const ca = try files.certs("ca.pem", &.{id.ca});
    const cert = try files.certs("cert.pem", &.{id.cert});
    const key = try files.key("key.pem", id.key);
    x509.setTrustStore(.{ .isTrustedSpki = trustAll });
    defer x509.setTrustStore(null);
    var client = transport.QuicClient.init(a);
    defer client.deinit();
    for (try files.unusable(id.ca)) |bad| {
        try testing.expectError(error.CertificateError, client.connectEx(host, 9, bad, null, null));
    }
    for ([_][]const u8{ try files.path("missing.pem"), try files.path(""), try files.write("none.pem", ""), try files.certs("odd.pem", &.{"no certificate"}) }) |bad| {
        try testing.expectError(error.CertificateError, client.connectEx(host, 9, ca, bad, key));
        if (!std.mem.endsWith(u8, bad, "odd.pem")) try testing.expectError(error.CertificateError, client.connectEx(host, 9, ca, cert, bad));
    }
    // A certificate needs its key, and a key its certificate.
    try testing.expectError(error.CertificateError, client.connectEx(host, 9, ca, cert, null));
    try testing.expectError(error.CertificateError, client.connectEx(host, 9, ca, null, key));
    try testing.expect(client.endpoint == null and client.quic_config == null);
    try client.connectEx(host, 9, ca, cert, key);
}

/// A listening QuicTransport that requires client certificates of `ca_path`.
fn listen(files: *Files, id: *const Identity, ca_path: ?[]const u8, required: bool) !transport.QuicTransport {
    var qt = try transport.QuicTransport.init(a, .{
        .address = host,
        .port = 0,
        .cert_path = try files.certs("server.pem", &.{id.cert}),
        .key_path = try files.key("server.key", id.key),
        .ca_path = ca_path,
        .require_client_cert = required,
    });
    errdefer qt.deinit();
    try qt.listen();
    return qt;
}

test "ca_path names the only CAs whose client certificates a transport accepts" {
    try support.skipUnsupported();
    const id = try Identity.createNamed(names);
    defer id.deinit();
    const other = try Identity.createNamed(names);
    defer other.deinit();
    var files = Files.init();
    defer files.deinit();
    const ca = try files.certs("ca.pem", &.{id.ca});
    var qt = try listen(&files, &id, ca, true);
    defer qt.deinit();
    const server = qt.endpoint.?;
    const port = support.api.getPort(server);
    {
        var client = transport.QuicClient.init(a);
        defer client.deinit();
        try client.connectEx(host, port, ca, try files.certs("c.pem", &.{id.cert}), try files.key("c.key", id.key));
        var accepted: ?*support.api.Connection = null;
        try testing.expect(try completes(server, &client, &accepted));
        const conn = accepted orelse return error.NotAccepted;
        var view: transport.QuicConnection = .{ .allocator = a, .quic_connection = conn, .inner = conn, .streams = .empty };
        try testing.expectEqualSlices(u8, id.cert, view.getPeerCertificateDer() orelse return error.NoPeerCertificate);
    }
    // The process-wide store trusts every CA, but ca_path names one.
    x509.setTrustStore(.{ .isTrustedSpki = trustAll });
    defer x509.setTrustStore(null);
    var client = transport.QuicClient.init(a);
    defer client.deinit();
    try client.connectEx(host, port, ca, try files.certs("o.pem", &.{other.cert}), try files.key("o.key", other.key));
    try testing.expect(!try completes(server, &client, null));
}

test "a transport does not listen with a ca_path that it cannot use" {
    try support.skipUnsupported();
    const id = try Identity.createNamed(names);
    defer id.deinit();
    var files = Files.init();
    defer files.deinit();
    for (try files.unusable(id.ca)) |bad| {
        try testing.expectError(error.CertificateError, listen(&files, &id, bad, true));
    }
    const ca = try files.certs("ca.pem", &.{id.ca});
    try testing.expectError(error.CaPathWithoutRequireClientCert, listen(&files, &id, ca, false));
}

test "a listening transport refuses to listen again" {
    try support.skipUnsupported();
    const id = try Identity.createNamed(names);
    defer id.deinit();
    var files = Files.init();
    defer files.deinit();
    var qt = try listen(&files, &id, null, false);
    defer qt.deinit();
    const ep = qt.endpoint;
    try testing.expectError(error.AlreadyListening, qt.listen());
    try testing.expectEqual(ep, qt.endpoint);
}

test "a transport that runs out of memory in listen frees everything once" {
    try support.skipUnsupported();
    const id = try Identity.createNamed(names);
    defer id.deinit();
    var files = Files.init();
    defer files.deinit();
    const config: transport.QuicTransport.Config = .{
        .address = host,
        .port = 0,
        .cert_path = try files.certs("server.pem", &.{id.cert}),
        .key_path = try files.key("server.key", id.key),
        .ca_path = try files.certs("ca.pem", &.{ id.ca, id.ca }),
        .require_client_cert = true,
    };
    for (0..10_000) |fail_index| {
        var failing = testing.FailingAllocator.init(a, .{ .fail_index = fail_index });
        var qt = try transport.QuicTransport.init(failing.allocator(), config);
        qt.listen() catch {};
        const induced = failing.has_induced_failure;
        failing.fail_index = std.math.maxInt(usize); // Endpoint.deinit needs memory itself
        qt.deinit();
        try testing.expectEqual(failing.allocations, failing.deallocations);
        if (!induced) break;
    } else return error.TestUnexpectedResult; // never got past every allocation
}

test "an endpoint refuses an empty list of trust anchors" {
    try support.skipUnsupported();
    const id = try Identity.createNamed(names);
    defer id.deinit();
    const anchors = [_][]const u8{id.ca};
    const none: []const []const u8 = &.{};
    const client: QuicConfig = .{ .alpn = &alpn };
    const server: QuicConfig = .{ .alpn = &alpn, .inline_server_cert_der = id.cert, .inline_server_priv_p256 = id.key, .require_client_cert = true };
    const Case = struct { base: QuicConfig, own: ?[]const []const u8 = null, expected: ?anyerror };
    for ([_]bool{ true, false }) |is_server| {
        const base = if (is_server) server else client;
        for ([_]Case{
            .{ .base = base, .expected = null },
            .{ .base = base, .own = &anchors, .expected = null },
            .{ .base = base, .own = none, .expected = error.EmptyTrustAnchors },
        }) |case| {
            var config = case.base;
            if (is_server) config.inline_client_ca_der = case.own else config.inline_ca_chain_der = case.own;
            if (case.expected) |expected| {
                try testing.expectError(expected, endpoint_mod.Endpoint.init(a, "127.0.0.1:0", &config));
            } else {
                var ep = try endpoint_mod.Endpoint.init(a, "127.0.0.1:0", &config);
                ep.deinit();
            }
        }
    }
}

/// `init` picks the role from the certificate, `initWithTransport` is told it.
fn initEndpoint(config: *const QuicConfig, role: ?endpoint_mod.EndpointRole) !void {
    var ep = try endpoint_mod.Endpoint.init(a, "127.0.0.1:0", if (role == null) config else &.{ .alpn = &alpn });
    defer ep.deinit();
    const given = role orelse return;
    var alloc = a;
    var other = try endpoint_mod.Endpoint.initWithTransport(&alloc, ep.transport, config, given);
    other.deinit();
}

test "an endpoint refuses a ca_path whose CAs it was not given" {
    try support.skipUnsupported();
    const id = try Identity.createNamed(names);
    defer id.deinit();
    const anchors = [_][]const u8{id.ca};
    const client: QuicConfig = .{ .alpn = &alpn, .ca_path = "ca.pem", .allow_insecure = false };
    const server: QuicConfig = .{ .alpn = &alpn, .ca_path = "ca.pem", .inline_server_cert_der = id.cert, .inline_server_priv_p256 = id.key, .require_client_cert = true };
    const roles = [_]struct { config: QuicConfig, role: endpoint_mod.EndpointRole }{
        .{ .config = client, .role = .Client },
        .{ .config = server, .role = .Server },
    };
    for (roles) |case| for ([_]?endpoint_mod.EndpointRole{ null, case.role }) |role| {
        try testing.expectError(error.CaPathNotLoaded, initEndpoint(&case.config, role));
        // The list of the other role does not help.
        var wrong = case.config;
        if (case.role == .Server) wrong.inline_ca_chain_der = &anchors else wrong.inline_client_ca_der = &anchors;
        try testing.expectError(error.CaPathNotLoaded, initEndpoint(&wrong, role));
        var right = case.config;
        if (case.role == .Server) right.inline_client_ca_der = &anchors else right.inline_ca_chain_der = &anchors;
        // Geode's client sets both.
        try initEndpoint(&right, role);
        // Like QuicTransport: this server would not authenticate its clients.
        if (case.role == .Server) {
            right.require_client_cert = false;
            try testing.expectError(error.CaPathWithoutRequireClientCert, initEndpoint(&right, role));
        }
    };
}
