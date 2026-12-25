// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2024-2026 CodePros
//
// Regression tests (v0.1.51 follow-up, found by geode-client-zig on v0.1.50):
// a failed `api.connect` freed the connection but left it registered with
// the endpoint, so endpoint deinit freed it a second time. Any failed dial
// triggered it, e.g. an IPv6 address from an IPv4-bound endpoint.
//
// Real endpoints under std.testing.allocator: every failed dial must leave
// nothing behind (no use after free, no double free, no leak).

const std = @import("std");
const builtin = @import("builtin");
const testing = std.testing;
const api = @import("quic_api");
const cfg = @import("quic_config");
const endpoint_mod = @import("quic_endpoint");
const transport = @import("transport");
const test_certs = @import("test_certs");

const test_alpn = [_][]const u8{"h3"};

fn clientCfg() cfg.QuicConfig {
    return .{ .alpn = &test_alpn, .allow_insecure = true };
}

test "a dial to an IPv6 address from an IPv4 endpoint fails cleanly" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    var c = clientCfg();
    var ep = try endpoint_mod.Endpoint.init(testing.allocator, "127.0.0.1:0", &c);
    defer ep.deinit();
    if (api.connect(&ep, "[::1]:4433", "localhost")) |_| {
        return error.TestUnexpectedResult;
    } else |_| {}
    // The endpoint must still be usable and own nothing of the failed dial.
    _ = ep.pollWithStats(0) catch {};
}

test "dials to unusable addresses fail cleanly and the endpoint survives" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    var c = clientCfg();
    var ep = try endpoint_mod.Endpoint.init(testing.allocator, "127.0.0.1:0", &c);
    defer ep.deinit();
    const bad = [_][]const u8{
        "not-an-address",
        "127.0.0.1", // no port
        "127.0.0.1:99999", // port out of range
        "[::1]:443", // family mismatch
        "no-such-host.invalid:4433", // not in /etc/hosts
        "[fe80::1%eth0]:4433", // zone id
    };
    for (bad) |addr| {
        if (api.connect(&ep, addr, "localhost")) |conn| {
            // Some may be accepted at dial time; they must then be
            // destroyable without leaking.
            api.destroy(&ep, conn);
        } else |_| {}
    }
    // A good dial still works after the failures.
    const conn = try api.connect(&ep, "127.0.0.1:9", "localhost");
    api.destroy(&ep, conn);
}

test "a host name that is not in /etc/hosts, or a zone id, is a clear error" {
    // The resolver reads only /etc/hosts (no DNS) and cannot resolve IPv6
    // zone ids; both used to fail as the generic error.InvalidAddress, the
    // same error as a malformed address.
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    var c = clientCfg();
    var ep = try endpoint_mod.Endpoint.init(testing.allocator, "127.0.0.1:0", &c);
    defer ep.deinit();
    try testing.expectError(error.HostNotFound, api.connect(&ep, "no-such-host.invalid:4433", "localhost"));
    try testing.expectError(error.UnsupportedZoneId, api.connect(&ep, "[fe80::1%eth0]:4433", "localhost"));
    // Malformed input keeps its own error.
    try testing.expectError(error.InvalidAddress, api.connect(&ep, "127.0.0.1", "localhost"));
    try testing.expectError(error.InvalidAddress, api.connect(&ep, "bad host!:4433", "localhost"));
}

test "allocation failure at every point of endpoint setup and dial leaves nothing behind" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    var c = clientCfg();
    var fail_index: usize = 0;
    while (fail_index < 10_000) : (fail_index += 1) {
        var failing = std.testing.FailingAllocator.init(testing.allocator, .{ .fail_index = fail_index });
        const alloc = failing.allocator();
        var ep = endpoint_mod.Endpoint.init(alloc, "127.0.0.1:0", &c) catch continue;
        if (api.connect(&ep, "127.0.0.1:9", "localhost")) |conn| {
            api.destroy(&ep, conn);
        } else |_| {}
        ep.deinit();
        if (!failing.has_induced_failure) break;
    }
    // Reached an index past every allocation (a full successful run).
    try testing.expect(fail_index < 10_000);
}

/// The files that connectEx loads.
const Files = struct {
    tmp: testing.TmpDir,

    fn create() !Files {
        var self: Files = .{ .tmp = testing.tmpDir(.{}) };
        errdefer self.tmp.cleanup();
        inline for (.{
            .{ "ca", "CERTIFICATE", test_certs.server_cert_der },
            .{ "crt", "CERTIFICATE", test_certs.server_cert_der },
            .{ "key", "EC PRIVATE " ++ "KEY", test_certs.server_key_der },
        }) |file| {
            var body: [4096]u8 = undefined;
            var text: [4096]u8 = undefined;
            try self.tmp.dir.writeFile(testing.io, .{
                .sub_path = file[0],
                .data = try std.fmt.bufPrint(&text, "-----BEGIN {s}-----\n{s}\n-----END {s}-----\n", .{ file[1], std.base64.standard.Encoder.encode(&body, file[2]), file[1] }),
            });
        }
        return self;
    }

    fn path(self: *const Files, buf: []u8, name: []const u8) ![]const u8 {
        return std.fmt.bufPrint(buf, ".zig-cache/tmp/{s}/{s}", .{ &self.tmp.sub_path, name });
    }
};

/// The ways to connect a transport client.
const Dial = enum {
    connect,
    connect_insecure,
    connect_ex,

    fn run(self: Dial, files: *const Files, client: *transport.QuicClient, host: []const u8) !void {
        var paths: [3][64]u8 = undefined;
        return switch (self) {
            .connect => client.connect(host, 9),
            .connect_insecure => client.connectInsecure(host, 9, true),
            .connect_ex => client.connectEx(host, 9, try files.path(&paths[0], "ca"), try files.path(&paths[1], "crt"), try files.path(&paths[2], "key")),
        };
    }
};

/// The failed connect left nothing behind; a second one works.
fn expectReusable(dial: Dial, files: *const Files, client: *transport.QuicClient) !void {
    try testing.expect(client.endpoint == null);
    try testing.expect(client.quic_config == null);
    try testing.expect(client.quic_connection == null);
    try dial.run(files, client, "127.0.0.1");
    try testing.expect(client.quic_connection != null);
}

/// A host name that is not in /etc/hosts: the endpoint exists by then.
const unknown_host = "no-such-host.invalid";

test "a transport client whose dial fails can be freed" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    var files = try Files.create();
    defer files.tmp.cleanup();
    for (std.enums.values(Dial)) |dial| {
        var client = transport.QuicClient.init(testing.allocator);
        defer client.deinit();
        try testing.expectError(error.HostNotFound, dial.run(&files, &client, unknown_host));
    }
}

test "a transport client whose dial fails can connect again" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    var files = try Files.create();
    defer files.tmp.cleanup();
    for (std.enums.values(Dial)) |dial| {
        var client = transport.QuicClient.init(testing.allocator);
        defer client.deinit();
        try testing.expectError(error.HostNotFound, dial.run(&files, &client, unknown_host));
        try expectReusable(dial, &files, &client);
    }
}

test "a transport client that runs out of memory at any point can be freed" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    var files = try Files.create();
    defer files.tmp.cleanup();
    for (std.enums.values(Dial)) |dial| {
        // Some of these failures are in endpointInit, others before or after.
        for (0..10_000) |fail_index| {
            var failing = testing.FailingAllocator.init(testing.allocator, .{ .fail_index = fail_index });
            var client = transport.QuicClient.init(failing.allocator());
            dial.run(&files, &client, "127.0.0.1") catch {};
            const induced = failing.has_induced_failure;
            // The dial is under test. Endpoint.deinit needs memory itself.
            failing.fail_index = std.math.maxInt(usize);
            client.deinit();
            // Neither a leak nor a second free.
            try testing.expectEqual(failing.allocations, failing.deallocations);
            if (!induced) break;
        } else return error.TestUnexpectedResult; // never got past every allocation
    }
}

test "a transport client that runs out of memory at any point can connect again" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    var files = try Files.create();
    defer files.tmp.cleanup();
    for (std.enums.values(Dial)) |dial| {
        for (0..10_000) |fail_index| {
            var failing = testing.FailingAllocator.init(testing.allocator, .{ .fail_index = fail_index });
            var client = transport.QuicClient.init(failing.allocator());
            defer client.deinit();
            const first = dial.run(&files, &client, "127.0.0.1");
            failing.fail_index = std.math.maxInt(usize); // see above
            if (!failing.has_induced_failure) break;
            if (first) |_| {} else |_| try expectReusable(dial, &files, &client);
        } else return error.TestUnexpectedResult; // never got past every allocation
    }
}

test "a connected transport client refuses to connect again until it is freed" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    var files = try Files.create();
    defer files.tmp.cleanup();
    var client = transport.QuicClient.init(testing.allocator);
    defer client.deinit();
    for (std.enums.values(Dial)) |first| {
        try first.run(&files, &client, "127.0.0.1");
        const conn = client.quic_connection;
        for (std.enums.values(Dial)) |second| {
            try testing.expectError(error.AlreadyConnected, second.run(&files, &client, "127.0.0.1"));
        }
        try testing.expectEqual(conn, client.quic_connection);
        client.deinit();
    }
}
