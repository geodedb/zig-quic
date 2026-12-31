// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 CodePros
//
//! Nothing may still use a connection when the endpoint frees it: neither a
//! poll worker, nor a side set that a poll works through.

const std = @import("std");
const builtin = @import("builtin");
const testing = std.testing;
const api = @import("quic_api");
const cfg = @import("config");
const packet = @import("quic_packet");
const incoming = @import("incoming");
const endpoint_types = @import("endpoint/types");
const test_certs = @import("test_certs");

const a = testing.allocator;
const Connection = api.Connection;
const SockAddr = @FieldType(Connection, "peer");
const client_config: cfg.QuicConfig = .{ .alpn = &.{"h3"} };

/// How long a test watches for a teardown that comes too early. A busy host
/// can only hide such a teardown, not make a correct one fail.
const watch_ms = 500;
/// Only stops a hang.
const start_timeout_ms = 60_000;

fn io() std.Io {
    return std.Io.Threaded.global_single_threaded.io();
}

fn sleepMs(ms: i64) void {
    io().sleep(.fromMilliseconds(ms), .awake) catch {};
}

/// Wait until `flag` is set; false if it is not set within `ms`.
fn waitFor(flag: *const std.atomic.Value(bool), ms: usize) bool {
    for (0..ms) |_| {
        if (flag.load(.acquire)) return true;
        sleepMs(1);
    }
    return flag.load(.acquire);
}

const FailedDial = struct {
    ep: *api.QuicEndpoint,
    refused: bool = false,
    done: std.atomic.Value(bool) = .init(false),

    fn run(self: *FailedDial) void {
        // The IPv4 socket cannot send to an IPv6 address.
        if (api.connect(self.ep, "[::1]:4433", "localhost")) |_| {} else |_| self.refused = true;
        self.done.store(true, .release);
    }
};

test "a failed connect waits for a poll that works through the PTO set" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    var ep = try api.QuicEndpoint.init(a, "127.0.0.1:0", &client_config);
    defer ep.deinit();
    var dial: FailedDial = .{ .ep = &ep };

    // A poll holds this lock from its copy of the PTO set to its last use.
    ep.pto_lifetime_mu.lockUncancelable(io());
    const thread = std.Thread.spawn(.{}, FailedDial.run, .{&dial}) catch |err| {
        ep.pto_lifetime_mu.unlock(io());
        return err;
    };
    for (0..start_timeout_ms) |_| {
        if (ep.pto_dirty_count.load(.acquire) > 0 or dial.done.load(.acquire)) break;
        sleepMs(1);
    }
    const too_early = waitFor(&dial.done, watch_ms);
    ep.pto_lifetime_mu.unlock(io());
    thread.join();

    try testing.expect(!too_early);
    try testing.expect(dial.refused);
    try testing.expectEqual(@as(usize, 0), ep.conns.count());
    try testing.expectEqual(@as(usize, 0), ep.pto_dirty_set.count());
}

const CancelledDestroy = struct {
    ep: *api.QuicEndpoint,
    conn: *Connection,
    task_io: std.Io,
    done: std.atomic.Value(bool) = .init(false),

    fn run(self: *CancelledDestroy) std.Io.Cancelable!void {
        {
            self.ep.pto_lifetime_mu.lockUncancelable(io());
            defer self.ep.pto_lifetime_mu.unlock(io());
            self.ep.mu.lockUncancelable(io());
            defer self.ep.mu.unlock(io());
            api.destroy(self.ep, self.conn);
        }
        self.done.store(true, .release);
        // The teardown must not have used the cancellation up.
        try self.task_io.checkCancel();
    }
};

const Task = std.Io.Future(std.Io.Cancelable!void);

const Canceller = struct {
    task: *Task,
    task_io: std.Io,
    cancelled: bool = false,

    fn run(self: *Canceller) void {
        self.task.cancel(self.task_io) catch {
            self.cancelled = true;
        };
    }
};

test "a cancelled task still waits for the poll workers before it frees a connection" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    var ep = try api.QuicEndpoint.init(a, "127.0.0.1:0", &client_config);
    defer ep.deinit();
    const conn = try api.connect(&ep, "127.0.0.1:9", "localhost");
    try testing.expect(conn.acquireEndpointRxRef()); // as a poll worker does

    var threaded: std.Io.Threaded = .init(a, .{});
    defer threaded.deinit();
    var destroy: CancelledDestroy = .{ .ep = &ep, .conn = conn, .task_io = threaded.io() };
    var task: Task = try threaded.io().concurrent(CancelledDestroy.run, .{&destroy});
    var canceller: Canceller = .{ .task = &task, .task_io = threaded.io() };
    const thread = try std.Thread.spawn(.{}, Canceller.run, .{&canceller});

    const too_early = waitFor(&destroy.done, watch_ms);
    if (!too_early) conn.releaseEndpointRxRef(); // otherwise it is freed already
    thread.join();

    try testing.expect(!too_early);
    try testing.expect(destroy.done.load(.acquire));
    try testing.expect(canceller.cancelled);
}

/// Connections for which the endpoint's callbacks were installed. That puts
/// a connection into the endpoint's PTO set.
var installed: usize = 0;

const Callbacks = struct {
    fn send(_: SockAddr, data: []const u8) anyerror!usize {
        return data.len;
    }
    fn schedule(_: *Connection, _: endpoint_types.TimerKind, _: u32) anyerror!u64 {
        return 1;
    }
    fn probe(_: *Connection) anyerror!void {}
    fn setup(_: *Connection) void {
        installed += 1;
    }
};

/// Create a server connection for one Initial packet; false if it was dropped.
fn createWith(allocator: std.mem.Allocator) !bool {
    var alloc = allocator;
    var conns = std.AutoHashMap(endpoint_types.Key, *Connection).init(allocator);
    defer conns.deinit();
    var cids = @typeInfo(@FieldType(incoming.RxContext, "local_cids")).pointer.child.init(allocator);
    defer cids.deinit();
    var accepted: std.ArrayList(*Connection) = .empty;
    defer accepted.deinit(allocator);
    var secret: [32]u8 = @splat(0);
    const config: cfg.QuicConfig = .{
        .alpn = &.{"h3"},
        .enable_retry = false,
        .inline_server_cert_der = test_certs.server_cert_der,
        .inline_server_priv_p256 = test_certs.server_key_der,
    };
    var open_count: std.atomic.Value(u32) = .init(0);
    var ctx: incoming.RxContext = .{
        .allocator = &alloc,
        .conns = &conns,
        .local_cids = &cids,
        .accepted = &accepted,
        .cfg = &config,
        .send_fn = Callbacks.send,
        .schedule_timer_fn = Callbacks.schedule,
        .send_initial_probe_fn = Callbacks.probe,
        .setup_sender_fn = Callbacks.setup,
        .test_capture_enabled = false,
        .endpoint_role = .Server,
        .generated_token_secret = &secret,
        .open_count = &open_count,
    };
    installed = 0;
    const peer = SockAddr.ipv4(127, 0, 0, 1, 4433);
    const header: incoming.InitialHeader = .{ .dcid = "original", .scid = "client", .offset = 0 };
    switch (incoming.prepareInitialConnection(&ctx, peer, header, "", packet.QUIC_V1, true)) {
        .ready => |conn| {
            try testing.expectEqual(@as(usize, 1), installed);
            try testing.expectEqual(@as(u32, 1), open_count.load(.acquire));
            conn.deinit();
            try testing.expectEqual(@as(u32, 0), open_count.load(.acquire));
            allocator.destroy(conn);
            return true;
        },
        .unauthenticated => return error.TestUnexpectedResult,
        .consumed => {
            // The connection is freed, so no set may hold it.
            try testing.expectEqual(@as(usize, 0), conns.count());
            try testing.expectEqual(@as(usize, 0), cids.count());
            try testing.expectEqual(@as(usize, 0), accepted.items.len);
            try testing.expectEqual(@as(usize, 0), installed);
            // Nor may it keep its place.
            try testing.expectEqual(@as(u32, 0), open_count.load(.acquire));
            return false;
        },
    }
}

test "a server connection that runs out of memory leaves no entry in the endpoint" {
    var dropped: usize = 0;
    for (0..10_000) |fail_index| {
        var failing = testing.FailingAllocator.init(a, .{ .fail_index = fail_index });
        if (!try createWith(failing.allocator())) dropped += 1;
        if (!failing.has_induced_failure) break;
    } else return error.TestUnexpectedResult; // never got past every allocation
    try testing.expect(dropped > 0);
}
