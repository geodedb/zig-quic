// SPDX-License-Identifier: Apache-2.0
const std = @import("std");
const common = @import("bench_common");

test "equal-run ECDF uses exact cumulative boundaries and ties" {
    const allocator = std.testing.allocator;
    const boundary = try common.equal_run.quantiles(allocator, &.{ &.{ 1, 2 }, &.{ 3, 4 } });
    try std.testing.expectEqual(@as(u64, 2), boundary.p50_ns);
    try std.testing.expectEqual(@as(u64, 4), boundary.p95_ns);
    const ties = try common.equal_run.quantiles(allocator, &.{ &.{ 1, 1 }, &.{ 1, 2 } });
    try std.testing.expectEqual(@as(u64, 1), ties.p50_ns);
    try std.testing.expectEqual(@as(u64, 2), ties.p99_ns);
    // 19/20 mass is exactly95%; floating point accumulation must not move it.
    var runs: [20][]const u64 = @splat(&.{10});
    runs[19] = &.{1000};
    const exact = try common.equal_run.quantiles(allocator, &runs);
    try std.testing.expectEqual(@as(u64, 10), exact.p95_ns);
    try std.testing.expectEqual(@as(u64, 1000), exact.p99_ns);
}

test "equal-run ECDF is invariant to within-run duplication and run permutations" {
    const allocator = std.testing.allocator;
    const before = try common.equal_run.quantiles(allocator, &.{ &.{ 1, 2, 3 }, &.{ 10, 20 } });
    const duplicated = try common.equal_run.quantiles(allocator, &.{ &.{ 1, 2, 3, 1, 2, 3, 1, 2, 3 }, &.{ 10, 20 } });
    try std.testing.expectEqualDeep(before, duplicated);
    const permuted = try common.equal_run.quantiles(allocator, &.{ &.{ 20, 10 }, &.{ 3, 1, 2 } });
    try std.testing.expectEqualDeep(before, permuted);
    const repeated = try common.equal_run.quantiles(allocator, &.{ &.{ 1, 2, 3 }, &.{ 10, 20 }, &.{ 1, 2, 3 }, &.{ 10, 20 } });
    try std.testing.expectEqualDeep(before, repeated);
}

test "equal-run ECDF rejects empty runs and handles products beyond fixed integers" {
    const allocator = std.testing.allocator;
    try std.testing.expectError(error.InvalidSamplingPlan, common.equal_run.quantiles(allocator, &.{}));
    try std.testing.expectError(error.InsufficientLatencySamples, common.equal_run.quantiles(allocator, &.{ &.{1}, &.{} }));
    const runs = [_][]const u64{&.{ 1, 2, 3, 4, 5, 6, 7 }} ** 192;
    // The exact common scale is 7^192, larger than u128. Every run still has
    // the same empirical distribution and every observation is retained.
    const result = try common.equal_run.quantiles(allocator, &runs);
    try std.testing.expectEqual(@as(u64, 4), result.p50_ns);
    try std.testing.expectEqual(@as(u64, 7), result.p95_ns);
}

fn allocationProbe(allocator: std.mem.Allocator) !void {
    _ = try common.equal_run.quantiles(allocator, &.{ &.{ 1, 2, 3 }, &.{ 4, 5 } });
}

test "equal-run exact arithmetic propagates every allocation failure without leaking" {
    try std.testing.checkAllAllocationFailures(std.testing.allocator, allocationProbe, .{});
}

const PollHeavy = struct {
    var calls: usize = 0;
    fn run(allocator: std.mem.Allocator, _: common.ScenarioSpec) !common.RunOutput {
        const index = calls;
        calls += 1;
        const samples = try allocator.alloc(u64, if (index == 0 or index == 20) 1001 else 5);
        @memset(samples, if (index == 0) 999_999 else if (index == 20) 1000 else 10);
        return .{ .iterations = 1024, .wall_time_ns = 1000, .cpu_time_ns = 0, .latencies_ns = samples, .packets_transferred = samples.len, .bytes_transferred = 1_048_576 };
    }
};

const poll_heavy_spec = common.ScenarioSpec{
    .name = "synthetic-poll-heavy-burst",
    .retained_runs = 20,
    .latency_estimator = .equal_run_ecdf_v1,
    .min_latency_samples = 1000,
    .min_latency_samples_per_run = 5,
    .max_run_sample_share_percent = 5,
};

test "equal-run reporting preserves raw pooled tails and rare burst observations" {
    try common.prewarmEnvCache(std.heap.page_allocator, std.testing.io);
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    PollHeavy.calls = 0;
    const row = try common.runRepeated(arena.allocator(), std.testing.allocator, std.testing.io, poll_heavy_spec, PollHeavy.run);
    try std.testing.expectEqual(@as(usize, 21), PollHeavy.calls);
    try std.testing.expectEqual(@as(u8, 2), row.sampling_policy.?.version);
    try std.testing.expectEqual(@as(u64, 10), row.latency_p95_ns);
    try std.testing.expectEqual(@as(u64, 1000), row.latency_p99_ns);
    try std.testing.expectEqual(@as(u64, 1000), row.pooled_latency.?.p95_ns);
    try std.testing.expectEqual(@as(u64, 1000), row.pooled_latency.?.max_ns);
    try std.testing.expectEqual(@as(u64, 1096), row.latency_sample_count);
    try std.testing.expectEqual(@as(usize, 1001), row.latency_runs.?[19].latencies_ns.len);
    try std.testing.expectEqual(@as(usize, 20), row.latency_runs.?.len);
    for (row.latency_runs.?) |run| try std.testing.expect(!run.warmup);
}

test "failure sidecar preserves original rejection, all completed raw runs and prior rows" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    try common.prewarmEnvCache(std.heap.page_allocator, io);
    var temporary = std.testing.tmpDir(.{});
    defer temporary.cleanup();
    const directory = try temporary.dir.realPathFileAlloc(io, ".", allocator);
    defer allocator.free(directory);
    const path = try std.fs.path.join(allocator, &.{ directory, "capture.json.failure.json" });
    defer allocator.free(path);
    var arena = std.heap.ArenaAllocator.init(allocator);
    defer arena.deinit();
    PollHeavy.calls = 0;
    const prior = try common.runRepeated(arena.allocator(), allocator, io, poll_heavy_spec, PollHeavy.run);
    var spec = poll_heavy_spec;
    spec.latency_estimator = .pooled_lower_v1;
    PollHeavy.calls = 0;
    try std.testing.expectError(error.UnbalancedLatencySamples, common.runRepeatedWithDiagnostics(arena.allocator(), allocator, io, spec, PollHeavy.run, .{ .path = path, .completed_rows = &.{prior} }));
    const bytes = try temporary.dir.readFileAlloc(io, "capture.json.failure.json", allocator, .limited(2 * 1024 * 1024));
    defer allocator.free(bytes);
    const decoded = try std.json.parseFromSlice(common.SamplingFailure, allocator, bytes, .{});
    defer decoded.deinit();
    try std.testing.expectEqualStrings("failed", decoded.value.status);
    try std.testing.expectEqualStrings("UnbalancedLatencySamples", decoded.value.error_name);
    try std.testing.expectEqualStrings(spec.name, decoded.value.scenario_name);
    try std.testing.expectEqual(@as(usize, 21), decoded.value.runs.len);
    try std.testing.expect(decoded.value.runs[0].warmup);
    try std.testing.expectEqual(@as(u64, 999_999), decoded.value.runs[0].latency.max_ns);
    try std.testing.expectEqual(@as(usize, 1001), decoded.value.runs[20].latencies_ns.len);
    try std.testing.expectEqual(@as(usize, 1), decoded.value.completed_rows.len);
    try std.testing.expectEqual(@as(usize, 64), decoded.value.sampler_sha256.len);
    try std.testing.expectEqual(@as(u128, 1096), decoded.value.retained_sample_count);
    try std.testing.expectEqual(@as(usize, 1), decoded.value.violations.len);
    try std.testing.expectEqual(@as(?usize, 20), decoded.value.violations[0].run_index);
    try std.testing.expectEqual(@as(u128, 100100), decoded.value.violations[0].actual);
    try std.testing.expectEqual(@as(u128, 5480), decoded.value.violations[0].limit);
    // A sidecar is deliberately not a successful ResultDocument.
    try std.testing.expectError(error.UnknownField, std.json.parseFromSlice(common.ResultDocument, allocator, bytes, .{}));
    // Exclusive creation preserves prior evidence and still returns the
    // workload's original error if another capture reuses the same path.
    PollHeavy.calls = 0;
    try std.testing.expectError(error.UnbalancedLatencySamples, common.runRepeatedWithDiagnostics(arena.allocator(), allocator, io, spec, PollHeavy.run, .{ .path = path }));
    const unchanged = try temporary.dir.readFileAlloc(io, "capture.json.failure.json", allocator, .limited(2 * 1024 * 1024));
    defer allocator.free(unchanged);
    try std.testing.expectEqualSlices(u8, bytes, unchanged);
}

const Interrupted = struct {
    var calls: usize = 0;
    fn run(allocator: std.mem.Allocator, _: common.ScenarioSpec) !common.RunOutput {
        calls += 1;
        if (calls == 3) return error.IncompleteTransfer;
        return .{ .iterations = 1, .wall_time_ns = 100, .cpu_time_ns = 0, .latencies_ns = try allocator.dupe(u64, &.{ 1, 2, 3, 4, 5 }) };
    }
};

test "insufficient and interrupted captures retain diagnostic evidence and cannot become results" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    try common.prewarmEnvCache(std.heap.page_allocator, io);
    const cases = [_]struct { total: u32, per_run: u32, runs: u16, interrupted: bool = false, expected: anyerror, completed: usize }{
        .{ .total = 10_000, .per_run = 5, .runs = 20, .expected = error.InsufficientLatencySamples, .completed = 21 },
        .{ .total = 1000, .per_run = 1002, .runs = 20, .expected = error.InsufficientLatencySamples, .completed = 21 },
        .{ .total = 1000, .per_run = 5, .runs = 0, .expected = error.InvalidSamplingPlan, .completed = 0 },
        .{ .total = 1000, .per_run = 5, .runs = 20, .interrupted = true, .expected = error.IncompleteTransfer, .completed = 2 },
    };
    for (cases) |case| {
        var temporary = std.testing.tmpDir(.{});
        defer temporary.cleanup();
        const directory = try temporary.dir.realPathFileAlloc(io, ".", allocator);
        defer allocator.free(directory);
        const path = try std.fs.path.join(allocator, &.{ directory, "failure.json" });
        defer allocator.free(path);
        var arena = std.heap.ArenaAllocator.init(allocator);
        defer arena.deinit();
        var spec = poll_heavy_spec;
        spec.min_latency_samples = case.total;
        spec.min_latency_samples_per_run = case.per_run;
        spec.retained_runs = case.runs;
        PollHeavy.calls = 0;
        Interrupted.calls = 0;
        try std.testing.expectError(case.expected, common.runRepeatedWithDiagnostics(arena.allocator(), allocator, io, spec, if (case.interrupted) Interrupted.run else PollHeavy.run, .{ .path = path }));
        const bytes = try temporary.dir.readFileAlloc(io, "failure.json", allocator, .limited(2 * 1024 * 1024));
        defer allocator.free(bytes);
        const decoded = try std.json.parseFromSlice(common.SamplingFailure, allocator, bytes, .{});
        defer decoded.deinit();
        try std.testing.expectEqualStrings(@errorName(case.expected), decoded.value.error_name);
        try std.testing.expectEqual(case.completed, decoded.value.runs.len);
        if (case.interrupted) try std.testing.expectEqual(@as(u128, 5), decoded.value.retained_sample_count);
    }
}
