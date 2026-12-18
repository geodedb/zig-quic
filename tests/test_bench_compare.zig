// SPDX-License-Identifier: Apache-2.0
//
// Unit tests for the tier-aware bench comparator helpers.
// Imported via the `bench_compare` module wired in build.zig (the direct
// cross-module import `@import("../benchmarks/compare.zig")` is rejected by
// Zig 0.16's module system).

const std = @import("std");
const compare = @import("bench_compare");
const common = @import("bench_common");

test "classify: micro prefix" {
    try std.testing.expectEqual(@as(compare.Tier, .micro), compare.classify("micro/varint"));
}

test "classify: integration + external + unknown prefixes" {
    try std.testing.expectEqual(@as(compare.Tier, .integration), compare.classify("integration/handshake_e2e"));
    try std.testing.expectEqual(@as(compare.Tier, .external), compare.classify("external/quic-go/throughput"));
    try std.testing.expectEqual(@as(compare.Tier, .unknown), compare.classify("foo/bar"));
}

test "pctChange: positive improvement + regression" {
    // +10% improvement: (110 - 100) / 100 * 100 = +10
    try std.testing.expectApproxEqAbs(@as(f64, 10.0), compare.pctChange(100.0, 110.0), 1e-9);
    // -20% regression: (80 - 100) / 100 * 100 = -20
    try std.testing.expectApproxEqAbs(@as(f64, -20.0), compare.pctChange(100.0, 80.0), 1e-9);
}

test "pctChange: zero baseline returns 0 (divide-by-zero guard)" {
    try std.testing.expectEqual(@as(f64, 0.0), compare.pctChange(0.0, 1234.5));
}

test "computeWaitBoundPermille: null mutex_hold_wall_ns returns null" {
    // Benches that don't populate the field must not show up in wait-bound row.
    try std.testing.expectEqual(
        @as(?u64, null),
        compare.computeWaitBoundPermille(null, 1_000_000_000),
    );
}

test "computeWaitBoundPermille: zero wall_time guards against divide-by-zero" {
    try std.testing.expectEqual(
        @as(?u64, null),
        compare.computeWaitBoundPermille(@as(?u64, 500), 0),
    );
}

test "computeWaitBoundPermille: 25 percent wait-bound yields 250 permille" {
    // 25_000_000 ns hold / 100_000_000 ns wall = 0.25 -> 250 permille.
    try std.testing.expectEqual(
        @as(?u64, 250),
        compare.computeWaitBoundPermille(@as(?u64, 25_000_000), 100_000_000),
    );
}

test "computeWaitBoundPermille: avoids u64 overflow beyond ~18s mutex hold" {
    // hold = 20 s; naive u64 * 1000 would overflow. u128 path returns 1000
    // when hold == wall (100 percent wait-bound).
    const hold: u64 = 20 * std.time.ns_per_s;
    try std.testing.expectEqual(
        @as(?u64, 1000),
        compare.computeWaitBoundPermille(@as(?u64, hold), hold),
    );
}

test "isSkipRow: external_impl ending -SKIP detected" {
    const common_mod = @import("bench_common");
    const skip_row = common_mod.ResultRow{
        .git_sha = "x",
        .run_timestamp_unix_s = 0,
        .zig_version = "0.16.0",
        .os = "linux",
        .arch = "x86_64",
        .cpu = "x86_64",
        .hostname = "h",
        .kernel = "k",
        .scenario_name = "external/aioquic/handshake",
        .variant = "loopback",
        .iterations = 1,
        .throughput_ops_per_sec = 1000.0,
        .latency_p50_ns = 0,
        .latency_p95_ns = 0,
        .latency_p99_ns = 0,
        .cpu_time_ns = 0,
        .wall_time_ns = 1_000_000,
        .external_impl = "aioquic-SKIP",
    };
    try std.testing.expect(compare.isSkipRow(skip_row));
}

test "isSkipRow: normal external row is not a skip" {
    const common_mod = @import("bench_common");
    const real_row = common_mod.ResultRow{
        .git_sha = "x",
        .run_timestamp_unix_s = 0,
        .zig_version = "0.16.0",
        .os = "linux",
        .arch = "x86_64",
        .cpu = "x86_64",
        .hostname = "h",
        .kernel = "k",
        .scenario_name = "external/quic-go/handshake",
        .variant = "loopback",
        .iterations = 20,
        .throughput_ops_per_sec = 9.14,
        .latency_p50_ns = 100_000_000,
        .latency_p95_ns = 110_000_000,
        .latency_p99_ns = 111_000_000,
        .cpu_time_ns = 0,
        .wall_time_ns = 2_000_000_000,
        .external_impl = "quic-go",
    };
    try std.testing.expect(!compare.isSkipRow(real_row));
}

test "isSkipRow: null external_impl is not a skip" {
    const common_mod = @import("bench_common");
    const micro_row = common_mod.ResultRow{
        .git_sha = "x",
        .run_timestamp_unix_s = 0,
        .zig_version = "0.16.0",
        .os = "linux",
        .arch = "x86_64",
        .cpu = "x86_64",
        .hostname = "h",
        .kernel = "k",
        .scenario_name = "micro/varint",
        .variant = "encode",
        .iterations = 200_000,
        .throughput_ops_per_sec = 5_000_000.0,
        .latency_p50_ns = 100,
        .latency_p95_ns = 150,
        .latency_p99_ns = 200,
        .cpu_time_ns = 0,
        .wall_time_ns = 40_000_000,
    };
    try std.testing.expect(!compare.isSkipRow(micro_row));
}

// ---------------------------------------------------------------------------
// Noise tolerance: absolute floor + reproduction across rounds.
// ---------------------------------------------------------------------------

fn microRow(scenario: []const u8, variant: []const u8, ops: f64, p95: u64) @import("bench_common").ResultRow {
    return .{
        .git_sha = "x",
        .run_timestamp_unix_s = 0,
        .zig_version = "0.16.0",
        .os = "linux",
        .arch = "x86_64",
        .cpu = "x86_64",
        .hostname = "h",
        .kernel = "k",
        .scenario_name = scenario,
        .variant = variant,
        .iterations = 1000,
        .throughput_ops_per_sec = ops,
        .latency_p50_ns = p95,
        .latency_p95_ns = p95,
        .latency_p99_ns = p95,
        .cpu_time_ns = 0,
        .wall_time_ns = 1_000_000,
    };
}

test "floor: a 1 ns quantisation step on a 9 ns row is NOISE, not FAIL" {
    // Job 17111970401 round 3: goaway p95 9 -> 10 ns (+11%) with
    // throughput flat.
    const e = compare.evaluateRow(
        microRow("micro/frame_serialization", "goaway", 87_000_000.0, 9),
        microRow("micro/frame_serialization", "goaway", 87_000_000.0, 10),
    );
    try std.testing.expectEqual(compare.Level.pass, e.level);
    try std.testing.expect(e.noise);
    try std.testing.expectEqualStrings("NOISE", e.status());
}

test "floor: -15% throughput on a 2 ns op stays inside the 1 ns per-op floor" {
    // varint encode at ~500M ops/s is 2 ns/op; -20% is +0.5 ns/op.
    const e = compare.evaluateRow(
        microRow("micro/varint", "encode", 500_000_000.0, 2),
        microRow("micro/varint", "encode", 400_000_000.0, 2),
    );
    try std.testing.expectEqual(compare.Level.pass, e.level);
    try std.testing.expect(e.noise);
}

test "floor: a real regression on a tiny row still FAILs once it clears the floor" {
    // 9 -> 13 ns p95 (+44%, +4 ns) and 11.1 -> 15.4 ns per op.
    const e = compare.evaluateRow(
        microRow("micro/frame_serialization", "goaway", 90_000_000.0, 9),
        microRow("micro/frame_serialization", "goaway", 65_000_000.0, 13),
    );
    try std.testing.expectEqual(compare.Level.fail, e.level);
    try std.testing.expectEqualStrings("FAIL", e.status());
}

test "floor: keeps the 10 percent p95 threshold for meaningful values" {
    // 1000 -> 1110 ns: +11%, +110 ns -> FAIL. 1000 -> 1090: +9% -> WARN.
    const fail = compare.evaluateRow(
        microRow("micro/aead", "aes128_gcm", 1_000_000.0, 1000),
        microRow("micro/aead", "aes128_gcm", 1_000_000.0, 1110),
    );
    try std.testing.expectEqual(compare.Level.fail, fail.level);
    const warn = compare.evaluateRow(
        microRow("micro/aead", "aes128_gcm", 1_000_000.0, 1000),
        microRow("micro/aead", "aes128_gcm", 1_000_000.0, 1090),
    );
    try std.testing.expectEqual(compare.Level.warn, warn.level);
}

test "floor: integration tier keeps a zero floor" {
    try std.testing.expectEqual(@as(u64, 0), compare.thresholds(.integration).latency_floor_ns);
    try std.testing.expectEqual(@as(u64, 0), compare.thresholds(.integration).throughput_floor_ns);
    try std.testing.expectEqual(@as(u64, 3), compare.thresholds(.micro).latency_floor_ns);
    try std.testing.expectEqual(@as(u64, 1), compare.thresholds(.micro).throughput_floor_ns);
}

fn pair(scenario: []const u8, variant: []const u8, ops_base: f64, ops_cur: f64, p95_base: u64, p95_cur: u64) compare.RowPair {
    const base = microRow(scenario, variant, ops_base, p95_base);
    const cur = microRow(scenario, variant, ops_cur, p95_cur);
    return .{ .base = base, .cur = cur, .eval = compare.evaluateRow(base, cur) };
}

test "aggregate: one round is exactly that round's verdict" {
    const fail = [_]compare.RowPair{pair("micro/aead", "aes128_gcm", 1e6, 1e6, 1000, 1200)};
    try std.testing.expect(compare.aggregate(&fail).regression);
    const ok = [_]compare.RowPair{pair("micro/aead", "aes128_gcm", 1e6, 1e6, 1000, 1050)};
    try std.testing.expect(!compare.aggregate(&ok).regression);
}

test "aggregate: a tail-latency mode flip that overlaps the baseline does not fail" {
    // Job 17151264558 (MR !77, identical benchmarked sources):
    // send_buffer_alloc/multi_stream_batch p95 base {194, 272, 199} vs
    // HEAD {192, 374, 374}. Every round fails on its own here (the fixture
    // carries no stddev, so round 1's -17.7% throughput is not widened as
    // it was in CI), but HEAD's best p95 is better than baseline's worst
    // and the median throughput moved only -4%, so nothing reproduced.
    const rows = [_]compare.RowPair{
        pair("micro/send_buffer_alloc", "multi_stream_batch", 3746463.7, 3084204.2, 194, 192),
        pair("micro/send_buffer_alloc", "multi_stream_batch", 3666137.7, 3517511.7, 272, 374),
        pair("micro/send_buffer_alloc", "multi_stream_batch", 3598865.1, 3518585.4, 199, 374),
    };
    const v = compare.aggregate(&rows);
    try std.testing.expectEqual(@as(usize, 3), v.fail_rounds);
    try std.testing.expect(!v.p95_separated);
    try std.testing.expect(!v.failed());
    try std.testing.expectEqualStrings("NOT-REPRODUCED", v.status());
}

test "aggregate: a regression in every round fails" {
    const rows = [_]compare.RowPair{
        pair("micro/aead", "aes128_gcm", 1.00e6, 0.80e6, 1000, 1250),
        pair("micro/aead", "aes128_gcm", 1.05e6, 0.82e6, 980, 1210),
        pair("micro/aead", "aes128_gcm", 0.97e6, 0.79e6, 1020, 1290),
    };
    const v = compare.aggregate(&rows);
    try std.testing.expect(v.p95_separated and v.t_separated);
    try std.testing.expect(v.regression);
    try std.testing.expectEqualStrings("FAIL", v.status());
}

test "aggregate: separated but below threshold or floor does not fail" {
    // Every HEAD round slower, but the medians move only +6% (< 10%).
    const small = [_]compare.RowPair{
        pair("micro/aead", "aes128_gcm", 1e6, 1e6, 1000, 1060),
        pair("micro/aead", "aes128_gcm", 1e6, 1e6, 1010, 1070),
        pair("micro/aead", "aes128_gcm", 1e6, 1e6, 990, 1050),
    };
    try std.testing.expect(!compare.aggregate(&small).regression);
    // 9 -> 11 ns in every round: +22% but only +2 ns, inside the floor.
    const tiny = [_]compare.RowPair{
        pair("micro/frame_serialization", "goaway", 9e7, 9e7, 9, 11),
        pair("micro/frame_serialization", "goaway", 9e7, 9e7, 9, 11),
        pair("micro/frame_serialization", "goaway", 9e7, 9e7, 9, 11),
    };
    try std.testing.expect(!compare.aggregate(&tiny).regression);
}

const FixtureRow = struct {
    job: []const u8,
    round: usize,
    scenario: []const u8,
    variant: []const u8,
    ops_base: f64,
    ops_cur: f64,
    p95_base: u64,
    p95_cur: u64,
};

fn loadNoiseFixture(allocator: std.mem.Allocator) ![]FixtureRow {
    const text = @embedFile("fixtures/perf_gate_ci_noise.tsv");
    var rows: std.ArrayList(FixtureRow) = .empty;
    var lines = std.mem.tokenizeScalar(u8, text, '\n');
    while (lines.next()) |line| {
        if (line.len == 0 or line[0] == '#') continue;
        var f = std.mem.tokenizeScalar(u8, line, '\t');
        try rows.append(allocator, .{
            .job = f.next().?,
            .round = try std.fmt.parseInt(usize, f.next().?, 10),
            .scenario = f.next().?,
            .variant = f.next().?,
            .ops_base = try std.fmt.parseFloat(f64, f.next().?),
            .ops_cur = try std.fmt.parseFloat(f64, f.next().?),
            .p95_base = try std.fmt.parseInt(u64, f.next().?, 10),
            .p95_cur = try std.fmt.parseInt(u64, f.next().?, 10),
        });
    }
    return rows.toOwnedSlice(allocator);
}

/// Replays one CI job's rounds through evaluateRow + aggregate. When
/// `inject` is set, the current side of that scenario/variant gets a
/// regression of `factor` (p95 x factor, throughput / factor) in EVERY
/// round, on top of the recorded runner noise. Returns the number of rows
/// whose aggregate verdict fails, and whether the injected row failed.
fn replayJob(
    allocator: std.mem.Allocator,
    rows: []const FixtureRow,
    job: []const u8,
    inject: ?struct { scenario: []const u8, variant: []const u8, factor: f64 },
) !struct { failed_rows: usize, injected_failed: bool, rows: usize } {
    var by_row: std.StringArrayHashMapUnmanaged(std.ArrayList(compare.RowPair)) = .empty;
    for (rows) |r| {
        if (!std.mem.eql(u8, r.job, job)) continue;
        var ops_cur = r.ops_cur;
        var p95_cur = r.p95_cur;
        if (inject) |inj| {
            if (std.mem.eql(u8, inj.scenario, r.scenario) and std.mem.eql(u8, inj.variant, r.variant)) {
                ops_cur /= inj.factor;
                p95_cur = @intFromFloat(@round(@as(f64, @floatFromInt(p95_cur)) * inj.factor));
            }
        }
        const p = pair(r.scenario, r.variant, r.ops_base, ops_cur, r.p95_base, p95_cur);
        const key = try std.fmt.allocPrint(allocator, "{s}/{s}", .{ r.scenario, r.variant });
        const gop = try by_row.getOrPut(allocator, key);
        if (!gop.found_existing) gop.value_ptr.* = .empty;
        try gop.value_ptr.append(allocator, p);
    }
    var failed: usize = 0;
    var injected_failed = false;
    for (by_row.keys(), by_row.values()) |key, evals| {
        try std.testing.expectEqual(@as(usize, 3), evals.items.len);
        const v = compare.aggregate(evals.items);
        if (!v.failed()) continue;
        failed += 1;
        if (inject) |inj| {
            const want = try std.fmt.allocPrint(allocator, "{s}/{s}", .{ inj.scenario, inj.variant });
            if (std.mem.eql(u8, want, key)) injected_failed = true;
        }
    }
    return .{ .failed_rows = failed, .injected_failed = injected_failed, .rows = by_row.count() };
}

const noise_jobs = [_][]const u8{ "17111970401", "17111063471", "17100113155", "17151264558" };

test "self-test: recorded CI runner noise passes the gate" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const rows = try loadNoiseFixture(a);
    for (noise_jobs) |job| {
        // Under the old rule (any round FAILs -> gate fails) every one of
        // these jobs failed, each on different rows.
        var old_fails: usize = 0;
        for (rows) |r| {
            if (!std.mem.eql(u8, r.job, job)) continue;
            const pd = compare.pctChange(@floatFromInt(r.p95_base), @floatFromInt(r.p95_cur));
            const td = compare.pctChange(r.ops_base, r.ops_cur);
            if (pd > 10.0 or td < -15.0) old_fails += 1;
        }
        try std.testing.expect(old_fails > 0);

        const res = try replayJob(a, rows, job, null);
        try std.testing.expectEqual(@as(usize, 35), res.rows);
        try std.testing.expectEqual(@as(usize, 0), res.failed_rows);
    }
}

test "self-test: an injected real regression still fails on top of CI noise" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const rows = try loadNoiseFixture(a);
    // Representative rows from every micro family that the noisy runs
    // flagged at least once; a +25% regression in every round must
    // reproduce in each recorded job.
    const targets = [_][2][]const u8{
        .{ "micro/connection_lookup", "10000" },
        .{ "micro/connection_lookup", "100" },
        .{ "micro/loss_detection_scan", "1000" },
        // The row whose tail flipped modes in job 17151264558 (above).
        .{ "micro/send_buffer_alloc", "multi_stream_batch" },
        .{ "micro/loss_detection_scan", "10000" },
        .{ "micro/tls_keygen", "hkdf_expand_label" },
        .{ "micro/frame_serialization", "stop_sending" },
        .{ "micro/aead", "chacha20_poly1305" },
    };
    for (noise_jobs) |job| {
        for (targets) |t| {
            const res = try replayJob(a, rows, job, .{ .scenario = t[0], .variant = t[1], .factor = 1.25 });
            if (!res.injected_failed) {
                std.debug.print("injected +25% on {s}/{s} not detected in job {s}\n", .{ t[0], t[1], job });
            }
            try std.testing.expect(res.injected_failed);
            try std.testing.expectEqual(@as(usize, 1), res.failed_rows);
        }
    }
}

test "self-test: a +50% regression is detected on most rows above the floor" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const rows = try loadNoiseFixture(a);
    var detected: usize = 0;
    var total: usize = 0;
    for (noise_jobs) |job| {
        for (rows) |r| {
            if (!std.mem.eql(u8, r.job, job) or r.round != 1) continue;
            // Rows whose op costs <= 3 ns are guarded by the absolute
            // gates (varint/pacing p99), not by the relative gate.
            if (r.p95_base <= 3) continue;
            total += 1;
            const res = try replayJob(a, rows, job, .{ .scenario = r.scenario, .variant = r.variant, .factor = 1.5 });
            if (res.injected_failed) detected += 1;
        }
    }
    // 132 of 132 at the time of writing (+25%: 116 of 132; +15%: 81 of 132,
    // since a regression smaller than the runner's round-to-round spread
    // cannot be told apart from noise with three rounds per side).
    if (detected * 100 < total * 95) {
        std.debug.print("+50% injected regression detected on only {d}/{d} rows\n", .{ detected, total });
        return error.TestUnexpectedResult;
    }
}

// SONNY-4381: a scenario that could not measure (missing or invalid server
// credentials, a server that did not start) yields an explicit
// not-measured row, never placeholder numbers that pass the perf gate.

fn notMeasuredRun(allocator: std.mem.Allocator, spec: common.ScenarioSpec) anyerror!common.RunOutput {
    _ = spec;
    const latencies = try allocator.alloc(u64, 1);
    latencies[0] = 0;
    return .{
        .iterations = 1,
        .wall_time_ns = 1_000_000,
        .cpu_time_ns = 0,
        .latencies_ns = latencies,
        .not_measured = "CredentialsMissing",
    };
}

test "SONNY-4381 runRepeated turns a run that could not measure into a not-measured row" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const row = try common.runRepeated(arena.allocator(), std.testing.allocator, std.testing.io, .{ .name = "integration/handshake_e2e", .variant = "1conn" }, notMeasuredRun);
    try std.testing.expectEqualStrings("CredentialsMissing", row.not_measured.?);
    try std.testing.expectEqual(@as(u64, 0), row.iterations);
    try std.testing.expectEqual(@as(f64, 0), row.throughput_ops_per_sec);
    try std.testing.expect(compare.isNotMeasured(row));
}

fn latencyRow(raw_ns: u64, operations: ?u32) common.ResultRow {
    const whole_ns = raw_ns / (operations orelse 1);
    return .{
        .git_sha = "synthetic-unit-fixture",
        .run_timestamp_unix_s = 0,
        .zig_version = "0.16.0",
        .os = "linux",
        .arch = "x86_64",
        .cpu = "x86_64",
        .hostname = "unit-test",
        .kernel = "unit-test",
        .scenario_name = "micro/varint",
        .variant = "encode",
        .iterations = 1000,
        .throughput_ops_per_sec = 1e7,
        .latency_p50_ns = whole_ns,
        .latency_p95_ns = whole_ns,
        .latency_p99_ns = whole_ns,
        .latency_batch = if (operations) |n| .{ .operations = n, .p50_ns = raw_ns, .p95_ns = raw_ns, .p99_ns = raw_ns } else null,
        .cpu_time_ns = 100000,
        .wall_time_ns = 100000,
    };
}

test "SONNY-4798 integer boundary does not inflate fractional latency changes" {
    const delta = try compare.latencyChangePercent(latencyRow(2999, 1000), latencyRow(3000, 1000));
    try std.testing.expectApproxEqAbs(@as(f64, 100.0 / 2999.0), delta, 1e-9);
    try std.testing.expect(delta < 10);
    try std.testing.expectApproxEqAbs(@as(f64, 2.999), compare.latencyP95Ns(latencyRow(2999, 1000)), 1e-9);
}

test "SONNY-4798 subnanosecond and ordinary regressions exceed the unchanged limit" {
    const delta = try compare.latencyChangePercent(latencyRow(700, 1000), latencyRow(900, 1000));
    try std.testing.expectApproxEqAbs(@as(f64, 200.0 / 700.0 * 100.0), delta, 1e-9);
    try std.testing.expect(delta > 10);
    try std.testing.expect((try compare.latencyChangePercent(latencyRow(3000, 1000), latencyRow(3400, 1000))) > 10);
}

test "SONNY-4798 fractional absolute breaches and multiplication overflow fail safely" {
    try std.testing.expect(!(try compare.latencyP99Exceeds(latencyRow(250000, 1000), 250)));
    try std.testing.expect(try compare.latencyP99Exceeds(latencyRow(250001, 1000), 250));
    try std.testing.expect(!(try compare.latencyP99Exceeds(latencyRow(std.math.maxInt(u64), std.math.maxInt(u32)), std.math.maxInt(u64))));
}

test "SONNY-4798 mismatched or partial precision cannot silently fall back" {
    const batch = latencyRow(3000, 1000);
    const legacy = latencyRow(3, null);
    try std.testing.expectError(error.IncompatibleLatencySamples, compare.latencyChangePercent(batch, legacy));
    try std.testing.expectError(error.IncompatibleLatencySamples, compare.latencyChangePercent(legacy, batch));
    try std.testing.expectError(error.IncompatibleLatencySamples, compare.latencyChangePercent(batch, latencyRow(3000, 256)));
    var invalid = batch;
    invalid.latency_batch.?.operations = 0;
    try std.testing.expectError(error.InvalidLatencyBatch, compare.latencyChangePercent(batch, invalid));
    invalid = batch;
    invalid.latency_p95_ns = 2;
    try std.testing.expectError(error.InvalidLatencyBatch, compare.latencyChangePercent(batch, invalid));
    invalid = batch;
    invalid.latency_batch.?.p95_ns = 2999;
    try std.testing.expectError(error.InvalidLatencyBatch, compare.latencyP99Exceeds(invalid, 250));
}

test "SONNY-4798 legacy comparisons work and positive latency cannot hide behind zero" {
    try std.testing.expectApproxEqAbs(@as(f64, 20), try compare.latencyChangePercent(latencyRow(100, null), latencyRow(120, null)), 1e-9);
    try std.testing.expectEqual(@as(f64, 0), try compare.latencyChangePercent(latencyRow(0, null), latencyRow(0, null)));
    try std.testing.expectEqual(std.math.inf(f64), try compare.latencyChangePercent(latencyRow(0, null), latencyRow(1, null)));
}

test "SONNY-4887 incompatible or corrupt sampling coverage cannot pass comparison" {
    const legacy = latencyRow(100, null);
    var covered = legacy;
    covered.retained_run_count = 192;
    covered.latency_sample_count = 1152;
    const counts = [_]u64{6} ** 192;
    covered.latency_samples_per_run = &counts;
    covered.sampling_policy = .{ .min_latency_samples = 1000, .min_latency_samples_per_run = 5, .max_run_sample_share_percent = 5 };
    try std.testing.expectEqual(@as(f64, 0), try compare.latencyChangePercent(covered, covered));
    try std.testing.expectError(error.IncompatibleSamplingPlans, compare.latencyChangePercent(legacy, covered));
    try std.testing.expectError(error.IncompatibleSamplingPlans, compare.latencyChangePercent(covered, legacy));
    try checkComparatorCli(legacy, covered, 1, "IncompatibleSamplingPlans");
    var corrupt = covered;
    corrupt.latency_sample_count += 1;
    try std.testing.expectError(error.InvalidLatencySampleCounts, compare.latencyChangePercent(covered, corrupt));
    corrupt = covered;
    corrupt.latency_samples_per_run = null;
    try checkComparatorCli(covered, corrupt, 1, "InvalidLatencySampleCounts");
    corrupt = covered;
    corrupt.retained_run_count = 191;
    try std.testing.expectError(error.InvalidLatencySampleCounts, compare.latencyChangePercent(covered, corrupt));
    corrupt = covered;
    corrupt.sampling_policy.?.min_latency_samples = 999;
    try std.testing.expectError(error.IncompatibleSamplingPlans, compare.latencyChangePercent(covered, corrupt));
    corrupt = covered;
    const empty = [_]u64{0} ** 192;
    corrupt.latency_samples_per_run = &empty;
    corrupt.latency_sample_count = 0;
    try checkComparatorCli(covered, corrupt, 1, "InsufficientLatencySamples");
    var six_runs = legacy;
    six_runs.latency_sample_count = 1200;
    six_runs.latency_samples_per_run = &.{ 200, 200, 200, 200, 200, 200 };
    six_runs.sampling_policy = .{ .min_latency_samples = 1000, .min_latency_samples_per_run = 5, .max_run_sample_share_percent = 25 };
    try std.testing.expectError(error.IncompatibleSamplingPlans, compare.latencyChangePercent(legacy, six_runs));
    var dominated = six_runs;
    dominated.latency_samples_per_run = &.{ 1150, 10, 10, 10, 10, 10 };
    try checkComparatorCli(six_runs, dominated, 1, "UnbalancedLatencySamples");
}

fn checkComparatorCli(base: common.ResultRow, cur: common.ResultRow, expected: u8, marker: []const u8) !void {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var temporary = std.testing.tmpDir(.{});
    defer temporary.cleanup();
    const directory = try temporary.dir.realPathFileAlloc(io, ".", allocator);
    defer allocator.free(directory);
    var paths: [2][]const u8 = undefined;
    var completed: usize = 0;
    defer for (paths[0..completed]) |path| allocator.free(path);
    for ([_]common.ResultRow{ base, cur }, [_][]const u8{ "base.json", "current.json" }, 0..) |row, name, index| {
        var rows = [_]common.ResultRow{row};
        const document = common.ResultDocument{
            .generated_at_unix_s = 0,
            .zig_version = "0.16.0",
            .quic_git_sha = "synthetic-comparator-unit-fixture",
            .host = .{ .os = "linux", .arch = "x86_64", .cpu = "x86_64", .hostname = "unit-test", .kernel = "unit-test" },
            .rows = &rows,
        };
        const json = try std.json.Stringify.valueAlloc(allocator, document, .{});
        defer allocator.free(json);
        try temporary.dir.writeFile(io, .{ .sub_path = name, .data = json });
        paths[index] = try std.fs.path.join(allocator, &.{ directory, name });
        completed += 1;
    }
    const result = try std.process.run(allocator, io, .{
        .argv = &.{ @import("bench_compare_options").binary, "--baseline", paths[0], "--current", paths[1] },
        .stdout_limit = .limited(64 * 1024),
        .stderr_limit = .limited(64 * 1024),
    });
    defer allocator.free(result.stdout);
    defer allocator.free(result.stderr);
    const exit_code = switch (result.term) {
        .exited => |code| code,
        else => return error.ComparatorDidNotExitNormally,
    };
    if (exit_code != expected) std.debug.print("comparator stdout:\n{s}\nstderr:\n{s}\n", .{ result.stdout, result.stderr });
    try std.testing.expectEqual(expected, exit_code);
    try std.testing.expect(std.mem.indexOf(u8, result.stdout, marker) != null);
}

test "SONNY-4798 actual comparator preserves precision and existing failure gates" {
    try checkComparatorCli(latencyRow(2999, 1000), latencyRow(3000, 1000), 0, "+0.03%");
    // Preserve the current micro tier’s 3 ns absolute noise floor.
    try checkComparatorCli(latencyRow(3000, 1000), latencyRow(6001, 1000), 1, "FAIL");
    try checkComparatorCli(latencyRow(700, 1000), latencyRow(900, 1000), 0, "+28.57%");
    try checkComparatorCli(latencyRow(3000, 1000), latencyRow(3400, 1000), 0, "NOISE");
    try checkComparatorCli(latencyRow(250000, 1000), latencyRow(250001, 1000), 1, "ABSOLUTE-FAIL");
    try checkComparatorCli(latencyRow(100, null), latencyRow(105, null), 0, "+5.00%");
    try checkComparatorCli(latencyRow(0, null), latencyRow(4, null), 1, "FAIL");
    try checkComparatorCli(latencyRow(3, null), latencyRow(3000, 1000), 1, "INVALID-LATENCY");
    var invalid = latencyRow(3000, 1000);
    invalid.latency_batch.?.operations = 0;
    try checkComparatorCli(latencyRow(3000, 1000), invalid, 1, "INVALID-LATENCY");
}

test "SONNY-4798 legacy JSON defaults to unbatched and incomplete precision fails parsing" {
    const allocator = std.testing.allocator;
    const json = try std.json.Stringify.valueAlloc(allocator, latencyRow(3, null), .{});
    defer allocator.free(json);
    const legacy = try std.mem.replaceOwned(u8, allocator, json, "\"latency_batch\":null,", "");
    defer allocator.free(legacy);
    const decoded = try std.json.parseFromSlice(common.ResultRow, allocator, legacy, .{});
    defer decoded.deinit();
    try std.testing.expectEqual(@as(?common.LatencyBatch, null), decoded.value.latency_batch);
    const partial = try std.mem.replaceOwned(u8, allocator, json, "\"latency_batch\":null", "\"latency_batch\":{\"operations\":1000}");
    defer allocator.free(partial);
    try std.testing.expectError(error.MissingField, std.json.parseFromSlice(common.ResultRow, allocator, partial, .{}));
}

test "SONNY-4887 six unconstrained runs compare with legacy captures in either order" {
    const legacy = latencyRow(100, null);
    var current = legacy;
    current.latency_sample_count = 6;
    current.latency_samples_per_run = &.{ 1, 1, 1, 1, 1, 1 };
    current.sampling_policy = .{ .min_latency_samples = 0, .min_latency_samples_per_run = 0, .max_run_sample_share_percent = 0 };
    try std.testing.expectEqual(@as(f64, 0), try compare.latencyChangePercent(legacy, current));
    try std.testing.expectEqual(@as(f64, 0), try compare.latencyChangePercent(current, legacy));
    try checkComparatorCli(legacy, current, 0, "0.00%");
    current.latency_sample_count = 7;
    try std.testing.expectError(error.InvalidLatencySampleCounts, compare.latencyChangePercent(legacy, current));
}
