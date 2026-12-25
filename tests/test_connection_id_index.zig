// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 CodePros
//
//! An endpoint finds the connection of a short-header packet by its
//! destination connection ID alone (RFC 9000 §5.2), in an index that has every
//! ID the connection issued and the peer has not retired.
//!
//! The connections are those of a real client endpoint. Nothing is sent to a
//! peer: the tests ask the endpoint which connection a packet belongs to.

const std = @import("std");
const testing = std.testing;
const support = @import("peer_auth_support.zig");

const a = testing.allocator;
const api = support.api;
const Endpoint = api.QuicEndpoint;
const Connection = api.Connection;
const SockAddr = @FieldType(Connection, "peer");
const Key = @FieldType(@FieldType(Endpoint, "conns").KV, "key");

const elsewhere = SockAddr.ipv4(127, 0, 0, 2, 4001);

fn io() std.Io {
    return std.Io.Threaded.global_single_threaded.io();
}

const Client = struct {
    cfg: support.cfg.QuicConfig = .{ .alpn = &support.alpn },
    ep: Endpoint = undefined,

    fn start(self: *Client) !void {
        self.ep = try Endpoint.init(a, "127.0.0.1:0", &self.cfg);
        self.ep.test_capture_enabled = true; // nothing leaves the endpoint
    }

    fn stop(self: *Client) void {
        self.ep.captureClear();
        self.ep.deinit();
    }

    /// A connection whose peer allows `ids` connection IDs, all issued.
    fn connect(self: *Client, ids: usize) !*Connection {
        const c = try self.ep.connectClient("127.0.0.1:9");
        c.mu.lockUncancelable(io());
        defer c.mu.unlock(io());
        c.active_connection_id_limit = ids;
        for (1..ids) |_| _ = try c.issueNewConnectionId();
        return c;
    }

    fn find(self: *Client, peer: SockAddr, dcid: []const u8) ?*Connection {
        var bytes = [_]u8{0} ** 64;
        bytes[0] = 0x40;
        @memcpy(bytes[1..][0..dcid.len], dcid);
        return self.ep.findConnectionByDcid(peer, &bytes);
    }
};

const Cid = [8]u8;

/// The connection IDs that `c` has issued and that are not retired.
fn activeIds(c: *const Connection, out: *[8]Cid) []const Cid {
    var n: usize = 0;
    for (&c.local_cids) |*local| if (local.in_use) {
        out[n] = local.cid.bytes[0..8].*;
        n += 1;
    };
    return out[0..n];
}

fn retire(c: *Connection, sequence: u64) void {
    c.mu.lockUncancelable(io());
    defer c.mu.unlock(io());
    c.onRetireConnectionId(sequence);
}

test "every issued connection ID leads to its connection, from any address" {
    try support.skipUnsupported();
    var client = Client{};
    try client.start();
    defer client.stop();
    var conns: [40]*Connection = undefined;
    // All of them have the same peer address.
    for (&conns, 0..) |*c, i| c.* = try client.connect(1 + i % 8);
    for (conns, 0..) |c, i| {
        var buf: [8]Cid = undefined;
        const ids = activeIds(c, &buf);
        try testing.expectEqual(1 + i % 8, ids.len);
        for (ids) |id| for ([_]SockAddr{ c.peer, elsewhere }) |peer| {
            try testing.expectEqual(c, client.find(peer, &id));
        };
    }
}

test "a retired connection ID leads nowhere, and the one that replaces it is found" {
    try support.skipUnsupported();
    var client = Client{};
    try client.start();
    defer client.stop();
    const c = try client.connect(3);
    var buf: [8]Cid = undefined;
    const ids = activeIds(c, &buf);
    for (ids, 0..) |id, sequence| {
        try testing.expectEqual(c, client.find(elsewhere, &id));
        retire(c, sequence);
        for ([_]SockAddr{ c.peer, elsewhere }) |peer| try testing.expectEqual(null, client.find(peer, &id));
        c.mu.lockUncancelable(io());
        defer c.mu.unlock(io());
        const next = c.next_cid_sequence;
        // Retiring the ID of the handshake does not lower the count.
        if (c.canIssueNewConnectionId()) try testing.expectEqual(next, try c.issueNewConnectionId());
    }
    var left_buf: [8]Cid = undefined;
    const left = activeIds(c, &left_buf);
    try testing.expectEqual(@as(usize, 2), left.len);
    for (left) |id| try testing.expectEqual(c, client.find(elsewhere, &id));
}

test "only the index decides where a short header goes, not the connection table" {
    try support.skipUnsupported();
    var client = Client{};
    try client.start();
    defer client.stop();
    const c = try client.connect(1);
    // A connection that is in the table, but whose ID nobody registered. A
    // search through the table would find it, for its address or any other.
    var allocator = a;
    var stranger: Connection = undefined;
    stranger.init(&allocator, .Client, -1, c.peer);
    defer stranger.deinit();
    const id = [_]u8{0x5a} ** 8;
    stranger.our_scid = .{ .len = 8, .bytes = id ++ .{0} ** 12 };
    var keys = client.ep.conns.keyIterator();
    const key = Key{ .peer_hash = keys.next().?.peer_hash, .dcid_hash = 1 };
    try client.ep.conns.put(key, &stranger);
    defer _ = client.ep.conns.remove(key);

    for ([_]SockAddr{ c.peer, elsewhere }) |peer| try testing.expectEqual(null, client.find(peer, &id));
}

test "a connection that is closed or destroyed leaves no connection ID behind" {
    try support.skipUnsupported();
    var client = Client{};
    try client.start();
    defer client.stop();
    const stays = try client.connect(8);
    for ([_]enum { destroyed, closed }{ .destroyed, .closed }) |how| {
        const c = try client.connect(4);
        var buf: [8]Cid = undefined;
        const ids = activeIds(c, &buf);
        try testing.expectEqual(@as(usize, 12), client.ep.local_cids.count());
        switch (how) {
            .destroyed => destroy(&client.ep, c),
            .closed => {
                c.markClosed();
                client.ep.forceExpireAllTimers(); // takes it out of the tables
                // It is still allocated, but it gets no new entry.
                c.mu.lockUncancelable(io());
                defer c.mu.unlock(io());
                c.onRetireConnectionId(1);
                _ = try c.issueNewConnectionId();
            },
        }
        for (ids) |id| try testing.expectEqual(null, client.find(elsewhere, &id));
        try testing.expectEqual(@as(usize, 8), client.ep.local_cids.count());
    }
    var buf: [8]Cid = undefined;
    for (activeIds(stays, &buf)) |id| try testing.expectEqual(stays, client.find(elsewhere, &id));
}

fn destroy(ep: *Endpoint, c: *Connection) void {
    ep.mu.lockUncancelable(io());
    defer ep.mu.unlock(io());
    api.destroy(ep, c);
}

test "a connection that is closed or destroyed takes its own entries from the table and visits no other" {
    try support.skipUnsupported();
    var client = Client{};
    try client.start();
    defer client.stop();
    const table = &client.ep.conns;
    // An entry whose connection is marked as every one that is being freed. A
    // pass over the whole table would remove it.
    var allocator = a;
    var stranger: Connection = undefined;
    stranger.init(&allocator, .Client, -1, elsewhere);
    defer stranger.deinit();
    stranger.endpoint_destroying.store(true, .release);
    const foreign = Key{ .peer_hash = 1, .dcid_hash = 1 };
    try table.put(foreign, &stranger);
    defer _ = table.remove(foreign);

    destroy(&client.ep, try client.connect(4));
    try testing.expectEqual(@as(usize, 1), table.count());

    // One entry that the endpoint did not make: only a search finds it.
    const c = try client.connect(4);
    const unknown = Key{ .peer_hash = 2, .dcid_hash = 2 };
    try table.put(unknown, c);
    c.markClosed();
    client.ep.forceExpireAllTimers();
    try testing.expectEqual(@as(usize, 2), table.count());
    try testing.expect(table.remove(unknown));
    try testing.expect(table.contains(foreign));
    destroy(&client.ep, c);
}

test "without memory for the index, no connection or connection ID is half registered" {
    try support.skipUnsupported();
    var client = Client{};
    try client.start();
    defer client.stop();
    const c = try client.connect(4);
    const index = &client.ep.local_cids;
    for (0..20) |_| _ = try client.connect(2);

    index.map.shrinkAndFree(a, index.map.count()); // the next entry needs memory
    index.allocator = testing.failing_allocator;
    defer index.allocator = a;
    const entries = index.count();
    const table = client.ep.conns.count();
    try testing.expectError(error.OutOfMemory, client.ep.connectClient("127.0.0.1:9"));
    try testing.expectEqual(table, client.ep.conns.count());
    try testing.expectEqual(entries, index.count());

    c.active_connection_id_limit = 5;
    const next = c.next_cid_sequence;
    for (0..3) |_| try testing.expectError(error.OutOfMemory, c.issueNewConnectionId());
    try testing.expectEqual(entries, index.count());
    var buf: [8]Cid = undefined;
    const ids = activeIds(c, &buf);
    try testing.expectEqual(@as(usize, 4), ids.len);
    for (ids) |id| try testing.expectEqual(c, client.find(c.peer, &id));

    index.allocator = a;
    try testing.expectEqual(next, try c.issueNewConnectionId());
    try testing.expectEqual(entries + 1, index.count());
}

test "a connection ID that is in use is not given to another connection" {
    try support.skipUnsupported();
    var client = Client{};
    try client.start();
    defer client.stop();
    const c = try client.connect(3);
    const index = &client.ep.local_cids;
    var allocator = a;
    var other: Connection = undefined;
    other.init(&allocator, .Client, -1, c.peer);
    defer other.deinit();
    other.our_scid = .{ .len = 8, .bytes = .{0x5a} ** 8 ++ .{0} ** 12 };
    other.installInitialLocalCid();
    other.local_cids[1] = c.local_cids[2];
    try testing.expectError(error.DuplicateConnectionId, other.registerLocalCids(index));
    try testing.expectEqual(@as(usize, 3), index.count());
    other.unregisterLocalCids();
    var buf: [8]Cid = undefined;
    for (activeIds(c, &buf)) |id| try testing.expectEqual(c, client.find(c.peer, &id));
}

test "a short header needs 21 bytes to be looked up" {
    try support.skipUnsupported();
    var client = Client{};
    try client.start();
    defer client.stop();
    const c = try client.connect(1);
    // The endpoint remembers the connection in its route cache right after the
    // lookup, before it reads anything else of the packet.
    var bytes = [_]u8{0x40} ++ [_]u8{0x5a} ** 20;
    @memcpy(bytes[1..9], c.our_scid.bytes[0..8]);
    client.ep.testInject(c.peer, bytes[0..20]);
    try testing.expect(!c.in_route_cache.load(.acquire));
    client.ep.testInject(c.peer, bytes[0..21]);
    try testing.expect(c.in_route_cache.load(.acquire));
}
