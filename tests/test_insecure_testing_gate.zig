// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 CodePros
//
//! `allow_insecure` skips certificate validation. A build without
//! `-Dtls-insecure-testing=true`, such as this test's, must refuse it with a
//! clear error instead of ignoring it or ending the process.

const std = @import("std");
const testing = std.testing;
const api = @import("quic_api");
const cfg = @import("quic_config");
const endpoint = @import("quic_endpoint");
const handshake = @import("handshake_integration");
const transport = @import("transport");
const gate = @import("quic_insecure_testing");

const alpn = [_][]const u8{"h3"};

fn skipWhenPermitted() !void {
    if (gate.enabled) return error.SkipZigTest;
}

test "an endpoint refuses allow_insecure" {
    try skipWhenPermitted();
    const config: cfg.QuicConfig = .{ .alpn = &alpn, .allow_insecure = true };
    try testing.expectError(
        error.InsecureTestingNotEnabled,
        endpoint.Endpoint.init(testing.allocator, "127.0.0.1:0", &config),
    );
}

test "an endpoint with a custom transport refuses allow_insecure" {
    try skipWhenPermitted();
    const secure: cfg.QuicConfig = .{ .alpn = &alpn };
    var donor = try endpoint.Endpoint.init(testing.allocator, "127.0.0.1:0", &secure);
    defer donor.deinit();
    const config: cfg.QuicConfig = .{ .alpn = &alpn, .allow_insecure = true };
    var allocator = testing.allocator;
    try testing.expectError(
        error.InsecureTestingNotEnabled,
        endpoint.Endpoint.initWithTransport(&allocator, donor.transport, &config, .Client),
    );
}

test "a TLS context refuses allow_insecure" {
    try skipWhenPermitted();
    for ([_]@FieldType(api.Connection, "role"){ .Client, .Server }) |role| {
        try testing.expectError(
            error.InsecureTestingNotEnabled,
            handshake.createTlsContext(testing.allocator, role, &alpn, "", null, null, true, false, null, null, null),
        );
    }
}

test "the transport client reports the refusal" {
    try skipWhenPermitted();
    var client = transport.QuicClient.init(testing.allocator);
    defer client.deinit();
    try testing.expectError(error.InsecureTestingNotEnabled, client.connectInsecure("localhost", 4433, true));
}

test "a configuration that validates certificates is accepted" {
    const config: cfg.QuicConfig = .{ .alpn = &alpn };
    var client = try endpoint.Endpoint.init(testing.allocator, "127.0.0.1:0", &config);
    client.deinit();
}
