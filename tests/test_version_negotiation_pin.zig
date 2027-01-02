// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 CodePros
//
//! Version Negotiation changes a connection only while it is pinned and its
//! receive state is owned, as Retry does (RFC 9000 §6.2).

const std = @import("std");
const api = @import("quic_api");
const pkt = @import("quic_packet");

const SockAddr = @FieldType(api.Connection, "peer");

/// Hands a Version Negotiation packet to the client's receive path.
const VnReceiver = struct {
    ep: *api.QuicEndpoint,
    peer: SockAddr,
    bytes: []const u8,
    done: std.atomic.Value(bool) = .init(false),

    fn run(self: *VnReceiver) void {
        self.ep.testInject(self.peer, self.bytes);
        self.done.store(true, .release);
    }
};

test "Version Negotiation pins the connection and waits for its owner without the endpoint lock" {
    var alloc = std.testing.allocator;
    const io = std.Io.Threaded.global_single_threaded.io();
    var cfg = api.QuicConfig{ .alpn = &[_][]const u8{"h3"}, .allow_insecure = true, .compatible_vn = true };
    const ep = try api.endpointInit(&alloc, "127.0.0.1:0", &cfg);
    defer api.endpointDeinit(ep);
    // Nothing has to answer: the packet is handed to the endpoint directly.
    var addr_buf: [64]u8 = undefined;
    const c = try ep.connectClient(try std.fmt.bufPrint(&addr_buf, "127.0.0.1:{d}", .{api.getPort(ep)}));
    c.initial_version = 0x0a0a0a0a;
    c.version = c.initial_version;
    const scid = c.our_scid.bytes[0..c.our_scid.len];
    const dcid = c.peer_initial_dcid.bytes[0..c.peer_initial_dcid.len];
    const bytes = try pkt.encodeVersionNegotiation(alloc, scid, dcid, &.{pkt.QUIC_V1});
    defer alloc.free(bytes);
    const sent_before = c.pn_initial_tx;

    var receiver: VnReceiver = .{ .ep = ep, .peer = c.peer, .bytes = bytes };
    {
        c.endpoint_rx_serial_mu.lockUncancelable(io);
        const thread = std.Thread.spawn(.{}, VnReceiver.run, .{&receiver}) catch |err| {
            c.endpoint_rx_serial_mu.unlock(io);
            return err;
        };
        defer thread.join();
        defer c.endpoint_rx_serial_mu.unlock(io);
        while (!receiver.done.load(.acquire) and c.endpoint_rx_serial_mu.state.load(.acquire) != .contended) {
            try std.Io.sleep(io, .fromMilliseconds(1), .awake);
        }
        try std.testing.expect(!receiver.done.load(.acquire));
        // A destroy waits for this pin before it frees the connection.
        try std.testing.expectEqual(@as(u32, 1), c.endpoint_rx_refs.load(.acquire));
        try std.testing.expectEqual(@as(u32, 0x0a0a0a0a), c.version);
        // The receive path takes Endpoint.mu while it holds the serial mutex.
        try std.testing.expect(ep.mu.tryLock());
        ep.mu.unlock(io);
    }
    try std.testing.expectEqual(pkt.QUIC_V1, c.version);
    try std.testing.expect(c.pn_initial_tx > sent_before);
    try std.testing.expectEqual(@as(u32, 0), c.endpoint_rx_refs.load(.acquire));

    // Only the first one counts (RFC 9000 §6.2).
    const sent_after = c.pn_initial_tx;
    c.version = c.initial_version;
    ep.testInject(c.peer, bytes);
    try std.testing.expectEqual(@as(u32, 0x0a0a0a0a), c.version);
    try std.testing.expectEqual(sent_after, c.pn_initial_tx);

    // A destroy that has begun refuses the pin, and the packet is dropped.
    c.version_negotiated = false;
    c.endpoint_destroying.store(true, .release);
    defer c.endpoint_destroying.store(false, .release);
    ep.testInject(c.peer, bytes);
    try std.testing.expectEqual(@as(u32, 0x0a0a0a0a), c.version);
}

test "several workers take one Version Negotiation packet once" {
    var alloc = std.testing.allocator;
    var cfg = api.QuicConfig{ .alpn = &[_][]const u8{"h3"}, .allow_insecure = true, .compatible_vn = true };
    for (0..20) |_| {
        const ep = try api.endpointInit(&alloc, "127.0.0.1:0", &cfg);
        defer api.endpointDeinit(ep);
        var addr_buf: [64]u8 = undefined;
        const c = try ep.connectClient(try std.fmt.bufPrint(&addr_buf, "127.0.0.1:{d}", .{api.getPort(ep)}));
        c.initial_version = 0x0a0a0a0a;
        c.version = c.initial_version;
        const bytes = try pkt.encodeVersionNegotiation(alloc, c.our_scid.bytes[0..c.our_scid.len], c.peer_initial_dcid.bytes[0..c.peer_initial_dcid.len], &.{pkt.QUIC_V1});
        defer alloc.free(bytes);

        // The first packet takes the ClientHello from TLS, which can need more
        // than one datagram (FIPS builds offer a post-quantum key share). Later
        // ones do not, so measure one of those.
        ep.testInject(c.peer, bytes);
        c.version = c.initial_version;
        c.version_negotiated = false;

        // What one packet makes the client send.
        const sent_before = c.pn_initial_tx;
        ep.testInject(c.peer, bytes);
        const one = c.pn_initial_tx - sent_before;
        try std.testing.expect(one > 0);
        c.version = c.initial_version;
        c.version_negotiated = false;
        const start = c.pn_initial_tx;

        var receivers: [4]VnReceiver = @splat(.{ .ep = ep, .peer = c.peer, .bytes = bytes });
        var threads: [receivers.len]std.Thread = undefined;
        var started: usize = 0;
        {
            defer for (threads[0..started]) |thread| thread.join();
            for (&threads, &receivers) |*thread, *receiver| {
                thread.* = try std.Thread.spawn(.{}, VnReceiver.run, .{receiver});
                started += 1;
            }
        }
        try std.testing.expectEqual(pkt.QUIC_V1, c.version);
        try std.testing.expectEqual(start + one, c.pn_initial_tx);
        try std.testing.expectEqual(@as(u32, 0), c.endpoint_rx_refs.load(.acquire));
    }
}
