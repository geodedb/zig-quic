const std = @import("std");
const builtin = @import("builtin");
const datagram = @import("datagram");

// As in test_small_rcvbuf_bulk_stream, the loopback fixture cannot
// negotiate under FIPS policy. Keep the workload and accounting checks
// active there and run live UDP transfers in the Linux non-FIPS suites.
const supports_loopback = builtin.os.tag == .linux and !@import("quic_build_options").fips;

test "SONNY-4792 every datagram variant completes exact payload and FIN within one window" {
    if (!supports_loopback) return error.SkipZigTest;
    for (datagram.scenarios) |spec| {
        const result = try datagram.run(std.heap.smp_allocator, spec);
        defer std.heap.smp_allocator.free(result.latencies_ns);
        try std.testing.expectEqual(spec.iterations * 1024, result.bytes_transferred);
        try std.testing.expectEqual(spec.iterations, result.iterations);
        try std.testing.expect(result.packets_transferred > 0);
        try std.testing.expect(result.latencies_ns.len > 0);
        try std.testing.expect(result.mutex_hold_wall_ns > 0);
        try std.testing.expect(result.mutex_hold_wall_ns <= result.wall_time_ns);
    }
}

test "SONNY-4792 uneven client budgets preserve the exact requested workload" {
    if (!supports_loopback) return error.SkipZigTest;
    var spec = datagram.scenarios[1];
    spec.iterations = 19;
    const result = try datagram.run(std.heap.smp_allocator, spec);
    defer std.heap.smp_allocator.free(result.latencies_ns);
    try std.testing.expectEqual(@as(u64, 19 * 1024), result.bytes_transferred);
    try std.testing.expectEqual(@as(u64, 19), result.iterations);
}

test "SONNY-4792 a sender FIN with missing payload cannot produce a result" {
    if (!supports_loopback) return error.SkipZigTest;
    var spec = datagram.scenarios[1];
    spec.iterations = 19;
    try std.testing.expectError(error.IncompleteTransfer, datagram.runFaultForTest(std.heap.smp_allocator, spec, .missing_chunk));
}

test "SONNY-4792 corrupt UDP-delivered payload cannot produce a result" {
    if (!supports_loopback) return error.SkipZigTest;
    var spec = datagram.scenarios[1];
    spec.iterations = 19;
    try std.testing.expectError(error.CorruptPayload, datagram.runFaultForTest(std.heap.smp_allocator, spec, .corrupt_payload));
}

test "SONNY-4887 sampling keeps the four burst workloads and coverage floors" {
    try std.testing.expectEqual(@as(usize, 4), datagram.scenarios.len);
    const clients = [_]u32{ 1, 16, 64, 32 };
    for (datagram.scenarios, clients, 0..) |spec, n, i| {
        try std.testing.expectEqual(n, spec.connection_count);
        try std.testing.expectEqual(@as(u64, if (i == 3) 4096 else 1024), spec.iterations);
        try std.testing.expectEqual(@as(u16, if (n == 1) 6 else 192), spec.retained_runs);
        try std.testing.expectEqual(@as(u32, 1000), spec.min_latency_samples);
        try std.testing.expectEqual(@as(u32, 5), spec.min_latency_samples_per_run);
        try std.testing.expectEqual(@as(u8, if (n == 1) 25 else 5), spec.max_run_sample_share_percent);
    }
}
