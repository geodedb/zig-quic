const std = @import("std");
const compat = @import("compat");
const testlog = @import("testlog");
const api = @import("quic_api");
const conn_mod = @import("quic_conn");

const Endpoint = api.QuicEndpoint;
const Transport = @TypeOf(@as(Endpoint, undefined).transport);
const SockAddr = conn_mod.SockAddr;
const RecvFnType = @TypeOf(@as(Transport, undefined).recvFn);
const RecvFnPtrInfo = @typeInfo(RecvFnType);
const RecvFnActualType = RecvFnPtrInfo.pointer.child;
const RecvFnTypeInfo = @typeInfo(RecvFnActualType);
const RecvFnReturnType = RecvFnTypeInfo.@"fn".return_type.?;
const RecvResult = @typeInfo(RecvFnReturnType).error_union.payload;
const SendBatchFn = @typeInfo(@TypeOf(@as(Transport, undefined).sendBatchFn)).optional.child;
const SendBatchItems = @typeInfo(@typeInfo(SendBatchFn).pointer.child).@"fn".params[1].type.?;

const NoopTransport = struct {
    fn sendFn(_: *anyopaque, _: SockAddr, data: []const u8) !usize {
        return data.len;
    }

    fn recvFn(_: *anyopaque, _: []u8) !RecvResult {
        return error.WouldBlock;
    }

    fn pollFn(_: *anyopaque, _: i32) !void {}

    fn closeFn(_: *anyopaque) void {}

    fn getLocalAddrFn(_: *anyopaque) !SockAddr {
        return error.Unsupported;
    }

    pub fn init() Transport {
        return .{
            .sendFn = sendFn,
            .recvFn = recvFn,
            .pollFn = pollFn,
            .closeFn = closeFn,
            .getLocalAddrFn = getLocalAddrFn,
            .context = undefined,
        };
    }
};

const PacedBatchTransport = struct {
    partial: bool = false,
    blocked: bool = false,
    calls: usize = 0,
    send_calls: usize = 0,
    use_native: bool = true,
    first_batch: enum { normal, zero, would_block } = .normal,
    block_after_first_send: bool = false,
    short_first_send: bool = false,
    unblock_after_failed_send: bool = false,
    expected_peer: ?SockAddr = null,
    exhaust_retry_on: ?*Endpoint = null,
    retry_allocator: ?std.mem.Allocator = null,
    delivered: [3]usize = .{ 0, 0, 0 },

    fn record(self: *@This(), peer: SockAddr, data: []const u8) !void {
        if (self.expected_peer) |expected| try std.testing.expectEqualDeep(expected, peer);
        if (data.len != 1 or data[0] < 'A' or data[0] > 'C') return error.UnexpectedPacedPayload;
        self.delivered[data[0] - 'A'] += 1;
    }

    fn send(ctx: *anyopaque, peer: SockAddr, data: []const u8) !usize {
        const self: *@This() = @ptrCast(@alignCast(ctx));
        self.send_calls += 1;
        if (self.blocked) {
            if (self.unblock_after_failed_send) self.blocked = false;
            return error.WouldBlock;
        }
        if (self.short_first_send and self.send_calls == 1) {
            self.blocked = true;
            return 0;
        }
        try self.record(peer, data);
        if (self.block_after_first_send and self.send_calls == 1) self.blocked = true;
        return data.len;
    }

    fn sendBatch(ctx: *anyopaque, items: SendBatchItems) !usize {
        const self: *@This() = @ptrCast(@alignCast(ctx));
        self.calls += 1;
        if (self.blocked) return error.WouldBlock;
        if (self.calls == 1 and self.first_batch != .normal) {
            self.blocked = true;
            if (self.first_batch == .would_block) return error.WouldBlock;
            return 0;
        }
        if (self.partial and self.calls == 1) {
            try std.testing.expectEqual(@as(usize, 3), items.len);
            try self.record(items[0].peer, items[0].data);
            if (self.exhaust_retry_on) |ep| {
                // Concurrent scheduling may consume the slots vacated by the
                // expired timers. Reproduce that pressure before refusing any
                // further allocation needed to retain the accepted suffix.
                const capacity = ep.timers.capacity;
                while (ep.timers.items.len < capacity) _ = try ep.scheduleTimer(60_000);
                ep.allocator = self.retry_allocator.?;
            }
            self.blocked = true;
            return 1;
        }
        for (items) |item| try self.record(item.peer, item.data);
        return items.len;
    }

    fn transport(self: *@This()) Transport {
        return .{
            .sendFn = send,
            .sendBatchFn = if (self.use_native) sendBatch else null,
            .recvFn = NoopTransport.recvFn,
            .pollFn = NoopTransport.pollFn,
            .closeFn = NoopTransport.closeFn,
            .getLocalAddrFn = NoopTransport.getLocalAddrFn,
            .context = self,
        };
    }
};

fn pacedBatchRetainsAcceptedPayloads(partial: bool) !void {
    var allocator = std.testing.allocator;
    var backend = PacedBatchTransport{ .partial = partial };
    const cfg = api.QuicConfig{ .alpn = &.{"h3"}, .enable_pacing = true };
    var ep = try Endpoint.initWithTransport(&allocator, backend.transport(), &cfg, .Client);
    defer ep.deinit();
    const conn = try ep.connectClient("127.0.0.1:4433");
    conn.address_validated = true;
    conn.rec.cc.cwnd = 12_000;
    conn.rec.cc.bytes_in_flight = 7_200;
    conn.rec.rtt.smoothed_rtt_ns = 100 * std.time.ns_per_ms;
    conn.rec.refreshAtomicMirrors();

    // Exercise the production sender callback and timer heap. Seed recovery
    // state to force pacing, without sleeps or a real socket filling race.
    for ([_][]const u8{ "A", "B", "C" }) |payload| {
        try std.testing.expectEqual(@as(usize, 1), try conn.send(payload));
    }
    try std.testing.expectEqual(@as(usize, 3), ep.timers.items.len);
    try std.testing.expectEqual([3]usize{ 0, 0, 0 }, backend.delivered);
    ep.forceExpireAllTimers();
    if (partial) {
        try std.testing.expectEqual([3]usize{ 1, 0, 0 }, backend.delivered);
        var pending: usize = 0;
        for (ep.timers.items) |timer| {
            if (timer.paced and timer.conn == conn and timer.payload != null) pending += 1;
        }
        if (pending != 2) {
            std.debug.print("Paced partial send lost accepted payloads: sent=1/3, retained={d}/2\n", .{pending});
            return error.PacedSuffixNotRetained;
        }
        backend.blocked = false;
        ep.forceExpireAllTimers();
    }
    try std.testing.expectEqual([3]usize{ 1, 1, 1 }, backend.delivered);
    try std.testing.expectEqual(@as(usize, 0), ep.timers.items.len);
}

test "paced timers deliver a complete batch exactly once" {
    try pacedBatchRetainsAcceptedPayloads(false);
}

test "paced timers retain the unsent suffix after partial batch send and WouldBlock" {
    try pacedBatchRetainsAcceptedPayloads(true);
}

test "paced timer bursts retain unique payloads across batch and expiry boundaries" {
    const payload_count = 73;
    const BurstTransport = struct {
        blocked: bool = false,
        batches: usize = 0,
        delivered: [payload_count]usize = @splat(0),
        expected_peer: ?SockAddr = null,

        fn record(self: *@This(), peer: SockAddr, bytes: []const u8) !void {
            try std.testing.expectEqualDeep(self.expected_peer.?, peer);
            try std.testing.expectEqual(@as(usize, 1), bytes.len);
            try std.testing.expect(bytes[0] < payload_count);
            self.delivered[bytes[0]] += 1;
        }

        fn send(ctx: *anyopaque, peer: SockAddr, bytes: []const u8) !usize {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            if (self.blocked) return error.WouldBlock;
            try self.record(peer, bytes);
            return bytes.len;
        }

        fn sendBatch(ctx: *anyopaque, items: SendBatchItems) !usize {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            self.batches += 1;
            if (self.blocked) return error.WouldBlock;
            if (self.batches == 1) {
                try std.testing.expect(items.len > 1);
                try self.record(items[0].peer, items[0].data);
                self.blocked = true;
                return 1;
            }
            for (items) |item| try self.record(item.peer, item.data);
            return items.len;
        }

        fn transport(self: *@This()) Transport {
            return .{
                .sendFn = send,
                .sendBatchFn = sendBatch,
                .recvFn = NoopTransport.recvFn,
                .pollFn = NoopTransport.pollFn,
                .closeFn = NoopTransport.closeFn,
                .getLocalAddrFn = NoopTransport.getLocalAddrFn,
                .context = self,
            };
        }
    };

    var allocator = std.testing.allocator;
    var backend = BurstTransport{};
    const cfg = api.QuicConfig{ .alpn = &.{"h3"}, .enable_pacing = true };
    var ep = try Endpoint.initWithTransport(&allocator, backend.transport(), &cfg, .Client);
    defer ep.deinit();
    const conn = try ep.connectClient("127.0.0.1:4433");
    backend.expected_peer = conn.peer;
    conn.address_validated = true;
    conn.rec.cc.cwnd = 12_000;
    conn.rec.cc.bytes_in_flight = 7_200;
    conn.rec.rtt.smoothed_rtt_ns = 100 * std.time.ns_per_ms;
    conn.rec.refreshAtomicMirrors();

    // More than one native batch and more than one expired-timer collection.
    for (0..payload_count) |i| {
        const payload = [_]u8{@intCast(i)};
        try std.testing.expectEqual(@as(usize, 1), try conn.send(&payload));
    }
    try std.testing.expectEqual(@as(usize, payload_count), ep.timers.items.len);
    var original_ids: [payload_count]u64 = @splat(0);
    for (ep.timers.items) |timer| original_ids[timer.payload.?[0]] = timer.id;

    ep.forceExpireAllTimers();
    var delivered_total: usize = 0;
    for (backend.delivered) |count| delivered_total += count;
    try std.testing.expectEqual(@as(usize, 1), delivered_total);
    try std.testing.expectEqual(@as(usize, payload_count - 1), ep.timers.items.len);
    var accounted = backend.delivered;
    for (ep.timers.items) |timer| {
        try std.testing.expect(timer.paced and timer.conn == conn);
        const payload = timer.payload.?;
        try std.testing.expectEqual(@as(usize, 1), payload.len);
        try std.testing.expect(payload[0] < payload_count);
        try std.testing.expectEqual(original_ids[payload[0]], timer.id);
        accounted[payload[0]] += 1;
    }
    try std.testing.expectEqual([_]usize{1} ** payload_count, accounted);

    backend.blocked = false;
    ep.forceExpireAllTimers();
    ep.forceExpireAllTimers();
    try std.testing.expectEqual([_]usize{1} ** payload_count, backend.delivered);
    try std.testing.expectEqual(@as(usize, 0), ep.timers.items.len);
}

fn initPacedFixture(ep: *Endpoint, backend: *PacedBatchTransport) !*conn_mod.Connection {
    var allocator = std.testing.allocator;
    const cfg = api.QuicConfig{ .alpn = &.{"h3"}, .enable_pacing = true };
    ep.* = try Endpoint.initWithTransport(&allocator, backend.transport(), &cfg, .Client);
    errdefer ep.deinit();
    const conn = try ep.connectClient("127.0.0.1:4433");
    backend.expected_peer = conn.peer;
    conn.address_validated = true;
    conn.rec.cc.cwnd = 12_000;
    conn.rec.cc.bytes_in_flight = 7_200;
    conn.rec.rtt.smoothed_rtt_ns = 100 * std.time.ns_per_ms;
    conn.rec.refreshAtomicMirrors();
    for ([_][]const u8{ "A", "B", "C" }) |payload| {
        try std.testing.expectEqual(@as(usize, 1), try conn.send(payload));
    }
    return conn;
}

fn pacedFaultRetainsPayloads(backend: *PacedBatchTransport, expected_first: [3]usize) !void {
    var ep: Endpoint = undefined;
    _ = try initPacedFixture(&ep, backend);
    defer ep.deinit();
    ep.forceExpireAllTimers();
    try std.testing.expectEqual(expected_first, backend.delivered);
    try std.testing.expectEqual(@as(usize, 3) - expected_first[0], ep.timers.items.len);
    // A blocked force-expiration returns after a bounded send attempt per
    // payload instead of repeatedly retrying the retained suffix.
    try std.testing.expect(backend.calls <= 1);
    try std.testing.expect(backend.send_calls <= 3);
    backend.blocked = false;
    ep.forceExpireAllTimers();
    try std.testing.expectEqual([3]usize{ 1, 1, 1 }, backend.delivered);
    try std.testing.expectEqual(@as(usize, 0), ep.timers.items.len);
    if (!backend.use_native) try std.testing.expectEqual(@as(usize, 0), backend.calls);
}

test "paced timers retain a zero native batch until transport becomes writable" {
    var backend = PacedBatchTransport{ .first_batch = .zero };
    try pacedFaultRetainsPayloads(&backend, .{ 0, 0, 0 });
}

test "paced timers retain native and fallback WouldBlock failures" {
    var backend = PacedBatchTransport{ .first_batch = .would_block };
    try pacedFaultRetainsPayloads(&backend, .{ 0, 0, 0 });
}

test "paced single-send fallback does not duplicate its successful prefix" {
    var backend = PacedBatchTransport{ .use_native = false, .block_after_first_send = true };
    try pacedFaultRetainsPayloads(&backend, .{ 1, 0, 0 });
}

test "paced single-send fallback retains a short datagram" {
    var backend = PacedBatchTransport{ .use_native = false, .short_first_send = true };
    try pacedFaultRetainsPayloads(&backend, .{ 0, 0, 0 });
}

test "canceling a retained paced timer releases its payload and prevents delivery" {
    var ep: Endpoint = undefined;
    var backend = PacedBatchTransport{ .partial = true };
    _ = try initPacedFixture(&ep, &backend);
    defer ep.deinit();
    var cancel_id: u64 = 0;
    for (ep.timers.items) |timer| {
        if (std.mem.eql(u8, timer.payload.?, "B")) cancel_id = timer.id;
    }
    try std.testing.expect(cancel_id != 0);
    ep.forceExpireAllTimers();
    try std.testing.expect(ep.cancelTimer(cancel_id));
    try std.testing.expect(!ep.cancelTimer(cancel_id));
    backend.blocked = false;
    ep.forceExpireAllTimers();
    try std.testing.expectEqual([3]usize{ 1, 0, 1 }, backend.delivered);
    try std.testing.expectEqual(@as(usize, 0), ep.timers.items.len);
}

test "connection timer cleanup releases every retained paced payload" {
    var ep: Endpoint = undefined;
    var backend = PacedBatchTransport{ .partial = true };
    const conn = try initPacedFixture(&ep, &backend);
    defer ep.deinit();
    ep.forceExpireAllTimers();
    ep.removeTimersForConnection(conn);
    backend.blocked = false;
    ep.forceExpireAllTimers();
    try std.testing.expectEqual([3]usize{ 1, 0, 0 }, backend.delivered);
    try std.testing.expectEqual(@as(usize, 0), ep.timers.items.len);
}

test "retained paced payloads keep their scheduled destination after peer changes" {
    var ep: Endpoint = undefined;
    var backend = PacedBatchTransport{ .partial = true };
    const conn = try initPacedFixture(&ep, &backend);
    defer ep.deinit();
    ep.forceExpireAllTimers();
    const other = try ep.connectClient("127.0.0.1:4434");
    conn.peer = other.peer;
    backend.blocked = false;
    ep.forceExpireAllTimers();
    try std.testing.expectEqual([3]usize{ 1, 1, 1 }, backend.delivered);
}

test "closed connections do not send retained paced payloads" {
    var ep: Endpoint = undefined;
    var backend = PacedBatchTransport{ .partial = true };
    const conn = try initPacedFixture(&ep, &backend);
    defer ep.deinit();
    ep.forceExpireAllTimers();
    conn.markClosed();
    backend.blocked = false;
    ep.forceExpireAllTimers();
    try std.testing.expectEqual([3]usize{ 1, 0, 0 }, backend.delivered);
    try std.testing.expectEqual(@as(usize, 0), ep.timers.items.len);
}

test "paced retention allocation failure closes and wakes the affected connection" {
    var ep: Endpoint = undefined;
    var backend = PacedBatchTransport{ .partial = true };
    const conn = try initPacedFixture(&ep, &backend);
    defer ep.deinit();
    const allocator = ep.allocator;
    defer ep.allocator = allocator;
    var failing = std.testing.FailingAllocator.init(allocator, .{ .fail_index = 0, .resize_fail_index = 0 });
    backend.exhaust_retry_on = &ep;
    backend.retry_allocator = failing.allocator();
    // The socket becomes writable immediately after the failed retry. No
    // later payload may be sent once retention failure closes the connection.
    backend.unblock_after_failed_send = true;
    const generation = conn.tx_credit_generation.load(.acquire);
    ep.forceExpireAllTimers();
    try std.testing.expect(failing.has_induced_failure);
    try std.testing.expect(conn.closed);
    try std.testing.expect(conn.tx_credit_generation.load(.acquire) > generation);
    try std.testing.expectEqual([3]usize{ 1, 0, 0 }, backend.delivered);
    for (ep.timers.items) |timer| try std.testing.expect(timer.payload == null);
}

// Basic timing tests for endpoint timers.

test "endpoint_timer_fire" {
    var gpa = std.heap.page_allocator;
    const cfg = api.QuicConfig{ .alpn = &[_][]const u8{"h3"} };
    const ep = try api.endpointInit(&gpa, "127.0.0.1:0", &cfg);
    defer api.endpointDeinit(ep);

    _ = try api.scheduleTimer(ep, 20);
    const t0 = compat.milliTimestamp();
    try api.poll(ep, 200);
    const dt = compat.milliTimestamp() - t0;

    // Should have waited at least a few milliseconds, but much less than the full poll timeout.
    try std.testing.expect(dt >= 5);
    try std.testing.expect(dt < 500);

    // Timer should be consumed.
    try std.testing.expect(ep.timers.items.len == 0);
}

test "endpoint_timer_cancel" {
    var gpa = std.heap.page_allocator;
    const cfg = api.QuicConfig{ .alpn = &[_][]const u8{"h3"} };
    const ep = try api.endpointInit(&gpa, "127.0.0.1:0", &cfg);
    defer api.endpointDeinit(ep);

    _ = try api.scheduleTimer(ep, 200);
    const id2 = try api.scheduleTimer(ep, 200);
    try std.testing.expect(ep.timers.items.len == 2);

    try std.testing.expect(api.cancelTimer(ep, id2));
    try std.testing.expect(ep.timers.items.len == 1);

    // Poll briefly to let the remaining timer not fire yet; count stays 1.
    try api.poll(ep, 10);
    try std.testing.expect(ep.timers.items.len == 1);

    // Now poll long enough for it to expire and be removed.
    try api.poll(ep, 300);
    try std.testing.expect(ep.timers.items.len == 0);
}

test "endpoint_timer_heap_root_survives_insert_and_cancel" {
    var gpa = std.heap.page_allocator;
    const cfg = api.QuicConfig{ .alpn = &[_][]const u8{"h3"} };
    const ep = try api.endpointInit(&gpa, "127.0.0.1:0", &cfg);
    defer api.endpointDeinit(ep);

    _ = try api.scheduleTimer(ep, 200);
    const fast = try api.scheduleTimer(ep, 20);
    const mid = try api.scheduleTimer(ep, 100);

    try std.testing.expectEqual(fast, ep.timers.items[0].id);
    try std.testing.expect(api.cancelTimer(ep, fast));
    try std.testing.expectEqual(mid, ep.timers.items[0].id);
}

test "endpoint_pto_schedule_and_expire_flag" {
    var gpa = std.heap.page_allocator;
    const cfg = api.QuicConfig{ .alpn = &[_][]const u8{"h3"} };
    const ep = try api.endpointInit(&gpa, "127.0.0.1:0", &cfg);
    defer api.endpointDeinit(ep);

    // Build a minimal connection object and set a non-zero smoothed RTT so PTO computes
    var conn: @import("quic_conn").Connection = undefined;
    // Phase 8c: Pass -1 for sock_fd (I/O now via transport abstraction)
    conn.init(&gpa, .Server, -1, @import("quic_conn").SockAddr.ipv4(127, 0, 0, 1, 4433));
    defer conn.deinit();

    // Seed RTT so PTO > 0
    conn.rtt_app.have_sample = true;
    conn.rtt_app.smoothed_rtt_ns = 50 * std.time.ns_per_ms;
    conn.rtt_app.rttvar_ns = 10 * std.time.ns_per_ms;

    // With Recovery-based PTO, timers are only armed when there is an outstanding
    // ack-eliciting packet. Record one such send now.
    const now_ns_i128 = compat.nanoTimestamp();
    const now_ns_u64: u64 = @intCast(@max(@as(i128, 0), now_ns_i128));
    try conn.rec.onPacketSent(.Application, 1, 1200, true, now_ns_u64);

    // Arm PTO and ensure a timer is created
    conn.computeAndMaybeArmPto(ep);
    testlog.print("DEBUG app: active={any} timers={d} pto_count={d}\n", .{ conn.pto_app_active, ep.timers.items.len, conn.pto_app_count });
    try std.testing.expect(conn.pto_app_active);
    try std.testing.expect(ep.timers.items.len >= 1);

    // Deterministically expire all timers and verify PTO flag clears
    try ep.retired.append(gpa, &conn);
    ep.forceExpireAllTimers();
    ep.retired.clearRetainingCapacity();
    testlog.print("DEBUG app after expire: active={any} timers={d} pto_count={d}\n", .{ conn.pto_app_active, ep.timers.items.len, conn.pto_app_count });
    try std.testing.expect(!conn.pto_app_active);
    try std.testing.expect(ep.timers.items.len == 0);
}

test "pto dirty notifier is seeded when installed on already-dirty connection" {
    var gpa = std.heap.page_allocator;
    var conn: conn_mod.Connection = undefined;
    conn.init(&gpa, .Client, -1, conn_mod.SockAddr.ipv4(127, 0, 0, 1, 4433));
    defer conn.deinit();

    const Ctx = struct {
        count: std.atomic.Value(u32) = .init(0),

        fn notify(ctx: *anyopaque, c: *conn_mod.Connection) void {
            _ = c;
            const self: *@This() = @ptrCast(@alignCast(ctx));
            _ = self.count.fetchAdd(1, .seq_cst);
        }
    };

    var ctx = Ctx{};
    try std.testing.expect(conn.pto_dirty.load(.seq_cst));
    conn.setPtoDirtyNotifier(@ptrCast(&ctx), Ctx.notify);
    try std.testing.expectEqual(@as(u32, 1), ctx.count.load(.seq_cst));
}

test "short-header sends mark PTO dirty without arming connection shim timer" {
    var gpa = std.heap.page_allocator;
    var conn: conn_mod.Connection = undefined;
    conn.init(&gpa, .Client, -1, conn_mod.SockAddr.ipv4(127, 0, 0, 1, 4433));
    defer conn.deinit();

    const Ctx = struct {
        count: std.atomic.Value(u32) = .init(0),

        fn notify(ctx: *anyopaque, c: *conn_mod.Connection) void {
            _ = c;
            const self: *@This() = @ptrCast(@alignCast(ctx));
            _ = self.count.fetchAdd(1, .seq_cst);
        }
    };

    var ctx = Ctx{};
    conn.pto_dirty.store(false, .seq_cst);
    conn.pto_app_active = false;
    conn.pto_app_id = 0;
    conn.setPtoDirtyNotifier(@ptrCast(&ctx), Ctx.notify);

    conn.onShortHeaderPacketSent(1200, true);

    try std.testing.expect(conn.pto_dirty.load(.seq_cst));
    try std.testing.expectEqual(@as(u32, 1), ctx.count.load(.seq_cst));
    try std.testing.expect(!conn.pto_app_active);
    try std.testing.expectEqual(@as(u64, 0), conn.pto_app_id);
}

test "endpoint app PTO retransmits outstanding STREAM data" {
    var gpa = std.heap.DebugAllocator(.{}){};
    defer _ = gpa.deinit();
    var allocator = gpa.allocator();

    var cfg = api.QuicConfig{ .alpn = &[_][]const u8{"h3"} };
    cfg.enable_pacing = false;
    cfg.initial_congestion_window_packets = 64;
    var ep = try api.QuicEndpoint.initWithTransport(&allocator, NoopTransport.init(), &cfg, .Client);
    defer ep.deinit();
    ep.test_capture_enabled = true;

    const conn = try ep.connectClient("127.0.0.1:4433");
    _ = try ep.pollWithStats(0);

    conn.app_tx_keys = .{ .key = .{0} ** 16, .iv = .{0} ** 12, .hp = .{0} ** 16 };
    conn.peer_finished_verified = true;
    conn.address_validated = true;
    conn.peer_initial_scid.len = 4;
    std.mem.copyForwards(u8, conn.peer_initial_scid.bytes[0..4], "PEER");
    ep.captureClear();

    const written = try conn.writeStream(0, "EXECUTE", false);
    try std.testing.expectEqual(@as(usize, 7), written);
    try std.testing.expectEqual(@as(usize, 1), conn.app_stream_retx.count());
    try std.testing.expectEqual(@as(u64, 1), conn.pn_app_tx);

    _ = try ep.pollWithStats(0);
    try std.testing.expect(conn.pto_app_active);
    try std.testing.expect(ep.timers.items.len >= 1);

    ep.forceExpireAllTimers();

    try std.testing.expectEqual(@as(u32, 1), conn.pto_app_count);
    try std.testing.expectEqual(@as(u64, 2), conn.pn_app_tx);
    try std.testing.expectEqual(@as(usize, 1), conn.app_stream_retx.count());
    try std.testing.expect(conn.app_stream_retx.contains(1));
    try std.testing.expect(ep.captureLen() >= 2);
}

test "app ack time-threshold loss retransmits retained STREAM data" {
    var gpa = std.heap.DebugAllocator(.{}){};
    defer _ = gpa.deinit();
    var allocator = gpa.allocator();

    var cfg = api.QuicConfig{ .alpn = &[_][]const u8{"h3"} };
    cfg.enable_pacing = false;
    cfg.initial_congestion_window_packets = 64;
    var ep = try api.QuicEndpoint.initWithTransport(&allocator, NoopTransport.init(), &cfg, .Client);
    defer ep.deinit();
    ep.test_capture_enabled = true;

    const conn = try ep.connectClient("127.0.0.1:4433");
    conn.app_tx_keys = .{ .key = .{0} ** 16, .iv = .{0} ** 12, .hp = .{0} ** 16 };
    conn.peer_finished_verified = true;
    conn.address_validated = true;
    conn.peer_initial_scid.len = 4;
    std.mem.copyForwards(u8, conn.peer_initial_scid.bytes[0..4], "PEER");
    conn.rec.rtt.have_sample = true;
    conn.rec.rtt.smoothed_rtt_ns = std.time.ns_per_ms;
    conn.rec.rtt.latest_rtt_ns = std.time.ns_per_ms;
    conn.rec.rtt.rttvar_ns = 0;
    conn.rec.refreshAtomicMirrors();
    ep.captureClear();

    try std.testing.expectEqual(@as(usize, 4), try conn.writeStream(0, "AAAA", false));
    try std.testing.expectEqual(@as(usize, 4), try conn.writeStream(0, "BBBB", false));
    compat.threadSleep(8 * std.time.ns_per_ms);
    try std.testing.expectEqual(@as(usize, 4), try conn.writeStream(0, "CCCC", false));
    try std.testing.expectEqual(@as(u64, 3), conn.pn_app_tx);
    try std.testing.expectEqual(@as(usize, 3), conn.app_stream_retx.count());

    conn.onAckReceivedSpace(.Application, 2, 0, &.{}, null);

    try std.testing.expect(conn.pn_app_tx > 3);
    try std.testing.expect(conn.app_stream_retx.count() >= 2);
    try std.testing.expect(ep.captureLen() > 3);
}

test "app PTO send failure rearms retransmission timer" {
    var gpa = std.heap.DebugAllocator(.{}){};
    defer _ = gpa.deinit();
    var allocator = gpa.allocator();

    const Sender = struct {
        fail: bool = false,
        sends: usize = 0,

        fn send(ctx: *anyopaque, _: *conn_mod.Connection, data: []const u8) anyerror!usize {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            if (self.fail) return error.WouldBlock;
            self.sends += 1;
            return data.len;
        }
    };

    var sender = Sender{};
    var conn: conn_mod.Connection = undefined;
    conn.init(&allocator, .Client, -1, conn_mod.SockAddr.ipv4(127, 0, 0, 1, 4433));
    defer conn.deinit();
    conn.setSender(@ptrCast(&sender), Sender.send);
    conn.app_tx_keys = .{ .key = .{0} ** 16, .iv = .{0} ** 12, .hp = .{0} ** 16 };
    conn.peer_finished_verified = true;
    conn.address_validated = true;
    conn.peer_initial_scid.len = 4;
    std.mem.copyForwards(u8, conn.peer_initial_scid.bytes[0..4], "PEER");

    try std.testing.expectEqual(@as(usize, 7), try conn.writeStream(0, "EXECUTE", false));
    try std.testing.expectEqual(@as(usize, 1), sender.sends);
    try std.testing.expectEqual(@as(u64, 1), conn.pn_app_tx);
    try std.testing.expectEqual(@as(usize, 1), conn.app_stream_retx.count());

    conn.pto_dirty.store(false, .seq_cst);
    conn.pto_app_active = true;
    sender.fail = true;
    conn.setPtoExpiredApp();

    try std.testing.expectEqual(@as(u32, 1), conn.pto_app_count);
    try std.testing.expectEqual(@as(u64, 1), conn.pn_app_tx);
    try std.testing.expectEqual(@as(usize, 1), conn.app_stream_retx.count());
    try std.testing.expect(conn.pto_dirty.load(.seq_cst));
}

test "PTO arming skips spaces with no ack-eliciting packet in flight" {
    var gpa = std.heap.page_allocator;
    const cfg = api.QuicConfig{ .alpn = &[_][]const u8{"h3"} };
    const ep = try api.endpointInit(&gpa, "127.0.0.1:0", &cfg);
    defer api.endpointDeinit(ep);

    var conn: conn_mod.Connection = undefined;
    conn.init(&gpa, .Client, -1, conn_mod.SockAddr.ipv4(127, 0, 0, 1, 4433));
    defer conn.deinit();

    conn.computeAndMaybeArmPtoInitial(ep);
    conn.computeAndMaybeArmPtoHandshake(ep);
    conn.computeAndMaybeArmPto(ep);

    try std.testing.expect(!conn.pto_initial_active);
    try std.testing.expect(!conn.pto_handshake_active);
    try std.testing.expect(!conn.pto_app_active);
    try std.testing.expectEqual(@as(usize, 0), ep.timers.items.len);

    const now_ns_i128 = compat.nanoTimestamp();
    const now_ns_u64: u64 = @intCast(@max(@as(i128, 0), now_ns_i128));
    try conn.rec.onPacketSent(.Application, 1, 1200, false, now_ns_u64);
    conn.computeAndMaybeArmPto(ep);

    try std.testing.expect(!conn.pto_app_active);
    try std.testing.expectEqual(@as(usize, 0), ep.timers.items.len);
}

test "closed connection notification prunes only closed connections" {
    var gpa = std.heap.page_allocator;
    const cfg = api.QuicConfig{ .alpn = &[_][]const u8{"h3"} };
    const ep = try api.endpointInit(&gpa, "127.0.0.1:0", &cfg);
    defer api.endpointDeinit(ep);

    const closed_conn = try ep.connectClient("127.0.0.1:10000");
    const live_conn = try ep.connectClient("127.0.0.1:10001");
    _ = try ep.pollWithStats(0);

    closed_conn.markClosed();
    try std.testing.expectEqual(@as(u32, 1), ep.closed_conn_count.load(.acquire));

    _ = try ep.pollWithStats(0);
    try std.testing.expectEqual(@as(u32, 0), ep.closed_conn_count.load(.acquire));

    var found_closed = false;
    var found_live = false;
    var it = ep.conns.iterator();
    while (it.next()) |entry| {
        if (entry.value_ptr.* == closed_conn) found_closed = true;
        if (entry.value_ptr.* == live_conn) found_live = true;
    }
    try std.testing.expect(!found_closed);
    try std.testing.expect(found_live);
}

// New: per-space PTO arming/cancel and probe generation tests

test "initial_space_pto_arm_and_probe_on_expire" {
    var gpa = std.heap.page_allocator;
    const cfg = api.QuicConfig{ .alpn = &[_][]const u8{"h3"} };
    const ep = try api.endpointInit(&gpa, "127.0.0.1:0", &cfg);
    defer api.endpointDeinit(ep);

    // Create a server-side Connection and seed Initial RTT so PTO can be armed
    var conn: @import("quic_conn").Connection = undefined;
    // Phase 8c: Pass -1 for sock_fd (I/O now via transport abstraction)
    conn.init(&gpa, .Server, -1, @import("quic_conn").SockAddr.ipv4(127, 0, 0, 1, 4433));
    defer conn.deinit();
    conn.rtt_initial.have_sample = true;
    conn.rtt_initial.smoothed_rtt_ns = 30 * std.time.ns_per_ms;
    conn.rtt_initial.rttvar_ns = 5 * std.time.ns_per_ms;

    // Populate peer initial DCID/SCID and our SCID for building Initial probes
    conn.peer_initial_dcid.len = 8;
    @memcpy(conn.peer_initial_dcid.bytes[0..8], "12345678");
    conn.peer_initial_scid.len = 4;
    @memcpy(conn.peer_initial_scid.bytes[0..4], "ABCD");
    conn.our_scid.len = 4;
    @memcpy(conn.our_scid.bytes[0..4], "WXYZ");
    conn.initial_version = 0x00000001;

    // Recovery-driven PTO requires at least one in-flight ack-eliciting packet.
    // Record a synthetic Initial send and advance PN so the probe uses the next PN.
    conn.onPacketSent(.Initial, conn.pn_initial_tx, 1200, true);
    conn.pn_initial_tx +%= 1;

    // Arm Initial PTO
    conn.computeAndMaybeArmPtoInitial(ep);
    testlog.print("DEBUG init: active={any} timers={d} pn_tx={d} count={d}\n", .{ conn.pto_initial_active, ep.timers.items.len, conn.pn_initial_tx, conn.pto_initial_count });
    try std.testing.expect(conn.pto_initial_active);

    // Expire timers deterministically; this should send a PING probe
    const pn_before = conn.pn_initial_tx;
    const count_before = conn.pto_initial_count;
    try ep.retired.append(gpa, &conn);
    ep.forceExpireAllTimers();
    ep.retired.clearRetainingCapacity();
    testlog.print("DEBUG init after expire: active={any} timers={d} pn_tx={d}->{d} count={d}->{d}\n", .{ conn.pto_initial_active, ep.timers.items.len, pn_before, conn.pn_initial_tx, count_before, conn.pto_initial_count });
    try std.testing.expect(!conn.pto_initial_active);
    try std.testing.expect(conn.pn_initial_tx > pn_before);
    try std.testing.expect(conn.pto_initial_count > count_before);
}

test "handshake_space_pto_arm_cancel_on_ack_and_probe_on_expire" {
    var gpa = std.heap.page_allocator;
    const cfg = api.QuicConfig{ .alpn = &[_][]const u8{"h3"} };
    const ep = try api.endpointInit(&gpa, "127.0.0.1:0", &cfg);
    defer api.endpointDeinit(ep);

    var conn: @import("quic_conn").Connection = undefined;
    // Phase 8c: Pass -1 for sock_fd (I/O now via transport abstraction)
    conn.init(&gpa, .Server, -1, @import("quic_conn").SockAddr.ipv4(127, 0, 0, 1, 4433));
    defer conn.deinit();

    // Seed Handshake RTT
    conn.rtt_handshake.have_sample = true;
    conn.rtt_handshake.smoothed_rtt_ns = 40 * std.time.ns_per_ms;
    conn.rtt_handshake.rttvar_ns = 5 * std.time.ns_per_ms;

    // Seed hs_tx_keys minimally so we can build probes without deriving real keys
    conn.hs_tx_keys = .{ .key = .{0} ** 16, .iv = .{0} ** 12, .hp = .{0} ** 16 };

    // Required CIDs for header construction
    conn.peer_initial_scid.len = 4;
    @memcpy(conn.peer_initial_scid.bytes[0..4], "ABCD");
    conn.our_scid.len = 4;
    @memcpy(conn.our_scid.bytes[0..4], "WXYZ");
    conn.initial_version = 0x00000001;

    // Recovery-driven PTO requires an outstanding ack-eliciting packet in Handshake space
    conn.onPacketSent(.Handshake, conn.pn_handshake_tx, 1200, true);
    conn.pn_handshake_tx +%= 1;

    // Arm Handshake PTO
    conn.computeAndMaybeArmPtoHandshake(ep);
    testlog.print("DEBUG hs: active={any} timers={d} pn_tx={d} count={d}\n", .{ conn.pto_handshake_active, ep.timers.items.len, conn.pn_handshake_tx, conn.pto_handshake_count });
    try std.testing.expect(conn.pto_handshake_active);

    // Expire timers deterministically; should send a PING probe
    const pn_before = conn.pn_handshake_tx;
    const count_before = conn.pto_handshake_count;
    try ep.retired.append(gpa, &conn);
    ep.forceExpireAllTimers();
    ep.retired.clearRetainingCapacity();
    testlog.print("DEBUG hs after expire: active={any} timers={d} pn_tx={d}->{d} count={d}->{d}\n", .{ conn.pto_handshake_active, ep.timers.items.len, pn_before, conn.pn_handshake_tx, count_before, conn.pto_handshake_count });
    try std.testing.expect(!conn.pto_handshake_active);
    try std.testing.expect(conn.pn_handshake_tx > pn_before);
    try std.testing.expect(conn.pto_handshake_count > count_before);
}
