// benchmarks/common.zig
// SPDX-License-Identifier: Apache-2.0
//
// Shared benchmark harness for zig-quic performance work.
// Adapted from ../../thread-pool/benchmarks/common.zig — median-of-N
// sampling + CPU pinning helpers + JSON schema, restructured so benchmarks
// supply their own measurement functions.

const std = @import("std");
const builtin = @import("builtin");
pub const equal_run = @import("equal_run.zig");

pub const LatencyEstimator = enum { pooled_lower_v1, equal_run_ecdf_v1 };

pub const ScenarioSpec = struct {
    name: []const u8,
    variant: []const u8 = "default",
    iterations: u64 = 1,
    warmup_iterations: u64 = 0,
    payload_bytes: u32 = 0,
    connection_count: u32 = 1,
    streams_count: u32 = 1,
    /// One additional warmup is always discarded. Sparse poll-based scenarios
    /// need more repetitions without changing the individual burst workload.
    retained_runs: u16 = 6,
    latency_estimator: LatencyEstimator = .pooled_lower_v1,
    min_latency_samples: u32 = 0,
    min_latency_samples_per_run: u32 = 0,
    max_run_sample_share_percent: u8 = 0,
    extra: ?*const anyopaque = null,
};

/// Exact percentiles of measured batch durations, before division by the
/// operation count. The legacy latency fields remain whole ns per operation.
pub const LatencyBatch = struct {
    operations: u32,
    p50_ns: u64,
    p95_ns: u64,
    p99_ns: u64,
};

pub const SamplingPolicy = struct {
    version: u8 = 1,
    estimator: LatencyEstimator = .pooled_lower_v1,
    min_latency_samples: u32,
    min_latency_samples_per_run: u32,
    max_run_sample_share_percent: u8,
};

pub const ResultRow = struct {
    git_sha: []const u8,
    run_timestamp_unix_s: i64,
    zig_version: []const u8,
    os: []const u8,
    arch: []const u8,
    cpu: []const u8,
    hostname: []const u8,
    kernel: []const u8,
    scenario_name: []const u8,
    variant: []const u8,
    iterations: u64,
    throughput_ops_per_sec: f64,
    throughput_stddev_ops_per_sec: f64 = 0,
    latency_p50_ns: u64,
    latency_p95_ns: u64,
    latency_p99_ns: u64,
    latency_batch: ?LatencyBatch = null,
    retained_run_count: u16 = 6,
    latency_sample_count: u64 = 0,
    latency_samples_per_run: ?[]const u64 = null,
    sampling_policy: ?SamplingPolicy = null,
    // Raw measured durations, before latency_sample_operations division.
    pooled_latency: ?LatencySummary = null,
    latency_runs: ?[]const RunDiagnostic = null,
    cpu_time_ns: u64,
    wall_time_ns: u64,
    alloc_count: u64 = 0,
    alloc_bytes: u64 = 0,
    peak_live_bytes: u64 = 0,
    rss_current_bytes: u64 = 0,
    rss_peak_bytes: u64 = 0,

    // QUIC-specific optional fields
    bytes_per_sec: ?u64 = null,
    packets_per_sec: ?u64 = null,
    handshake_latency_p50_ns: ?u64 = null,
    handshake_latency_p99_ns: ?u64 = null,
    connection_count: ?u32 = null,
    streams_count: ?u32 = null,
    payload_bytes: ?u32 = null,
    retransmit_count: ?u64 = null,
    loss_rate_permille: ?u16 = null,
    cwnd_final_bytes: ?u64 = null,
    rtt_smoothed_ns: ?u64 = null,
    external_impl: ?[]const u8 = null,
    mutex_hold_wall_ns: ?u64 = null,
};

pub const HostInfo = struct {
    os: []const u8,
    arch: []const u8,
    cpu: []const u8,
    hostname: []const u8,
    kernel: []const u8,
};

pub const ResultDocument = struct {
    generated_at_unix_s: i64,
    zig_version: []const u8,
    quic_git_sha: []const u8,
    host: HostInfo,
    rows: []ResultRow,
};

pub const LatencySummary = struct {
    count: usize,
    min_ns: u64,
    mean_ns: u64,
    p50_ns: u64,
    p95_ns: u64,
    p99_ns: u64,
    max_ns: u64,
};

pub const RunOutput = struct {
    iterations: u64,
    wall_time_ns: u64,
    cpu_time_ns: u64,
    latencies_ns: []u64,
    /// Each latency is a raw duration for this many operations. Never divide
    /// individual measurements before aggregation: that loses sub-ns precision.
    latency_sample_operations: u32 = 1,
    alloc_count: u64 = 0,
    alloc_bytes: u64 = 0,
    peak_live_bytes: u64 = 0,
    bytes_transferred: u64 = 0,
    packets_transferred: u64 = 0,
    handshake_latencies_ns: ?[]u64 = null,
    retransmit_count: u64 = 0,
    cwnd_final_bytes: u64 = 0,
    rtt_smoothed_ns: u64 = 0,
    mutex_hold_wall_ns: u64 = 0,
    /// Owned allocation, released by runRepeated after copying to its result.
    /// Populated only by external-tier scenarios. Suffix "-SKIP" marks a
    /// row that was skipped (toolchain missing / build failed / server
    /// failed to start); downstream compare/gate treats skip rows as
    /// non-contributing rather than regressions.
    external_impl: ?[]const u8 = null,
};

pub const RunFn = *const fn (allocator: std.mem.Allocator, spec: ScenarioSpec) anyerror!RunOutput;

pub const RunDiagnostic = struct {
    index: usize,
    warmup: bool,
    latency_sample_operations: u32,
    latency: LatencySummary,
    latencies_ns: []const u64,
    wall_time_ns: u64,
    packets_transferred: u64,
    bytes_transferred: u64,
};

pub const FailureSink = struct {
    path: []const u8,
    completed_rows: []const ResultRow = &.{},
};

pub const SamplingViolation = struct {
    run_index: ?usize,
    kind: enum { minimum_total, minimum_per_run, maximum_contribution },
    actual: u128,
    limit: u128,
};

pub const SamplingFailure = struct {
    schema: []const u8 = "quic-benchmark-failure/v1",
    status: []const u8 = "failed",
    error_name: []const u8,
    runtime_commit: []const u8,
    sampler_sha256: []const u8,
    estimator_sha256: []const u8,
    scenario_name: []const u8,
    variant: []const u8,
    expected_retained_runs: u16,
    sampling_policy: SamplingPolicy,
    completed_rows: []const ResultRow,
    runs: []const RunDiagnostic,
    retained_sample_count: u128,
    violations: []const SamplingViolation,
};

pub fn samplingPolicy(spec: ScenarioSpec) SamplingPolicy {
    return .{
        .version = if (spec.latency_estimator == .equal_run_ecdf_v1) 2 else 1,
        .estimator = spec.latency_estimator,
        .min_latency_samples = spec.min_latency_samples,
        .min_latency_samples_per_run = spec.min_latency_samples_per_run,
        .max_run_sample_share_percent = spec.max_run_sample_share_percent,
    };
}

fn runDiagnostics(allocator: std.mem.Allocator, outputs: []const RunOutput, includes_warmup: bool) ![]const RunDiagnostic {
    const result = try allocator.alloc(RunDiagnostic, outputs.len);
    for (outputs, result, 0..) |sample, *diagnostic, index| {
        const values = try allocator.dupe(u64, sample.latencies_ns);
        const sorted = try allocator.dupe(u64, sample.latencies_ns);
        defer allocator.free(sorted);
        diagnostic.* = .{
            .index = index,
            .warmup = includes_warmup and index == 0,
            .latency_sample_operations = sample.latency_sample_operations,
            .latency = summarizeLatencies(sorted),
            .latencies_ns = values,
            .wall_time_ns = sample.wall_time_ns,
            .packets_transferred = sample.packets_transferred,
            .bytes_transferred = sample.bytes_transferred,
        };
    }
    return result;
}

fn writeSamplingFailure(io: std.Io, sink: FailureSink, spec: ScenarioSpec, outputs: []const RunOutput, failure: anyerror) !void {
    var arena = std.heap.ArenaAllocator.init(std.heap.page_allocator);
    defer arena.deinit();
    const allocator = arena.allocator();
    var digest: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(@embedFile("common.zig"), &digest, .{});
    const hex = std.fmt.bytesToHex(digest, .lower);
    var estimator_digest: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(@embedFile("equal_run.zig"), &estimator_digest, .{});
    const estimator_hex = std.fmt.bytesToHex(estimator_digest, .lower);
    var violations: std.ArrayList(SamplingViolation) = .empty;
    const retained = if (outputs.len > 0) outputs[1..] else outputs;
    var total: u128 = 0;
    for (retained) |sample| total += sample.latencies_ns.len;
    if (total < spec.min_latency_samples) try violations.append(allocator, .{ .run_index = null, .kind = .minimum_total, .actual = total, .limit = spec.min_latency_samples });
    for (retained, 1..) |sample, index| {
        if (sample.latencies_ns.len < spec.min_latency_samples_per_run) try violations.append(allocator, .{ .run_index = index, .kind = .minimum_per_run, .actual = sample.latencies_ns.len, .limit = spec.min_latency_samples_per_run });
        const numerator: u128 = if (spec.latency_estimator == .equal_run_ecdf_v1) 1 else sample.latencies_ns.len;
        const denominator: u128 = if (spec.latency_estimator == .equal_run_ecdf_v1) retained.len else total;
        if (spec.max_run_sample_share_percent != 0 and numerator * 100 > denominator * spec.max_run_sample_share_percent) try violations.append(allocator, .{ .run_index = index, .kind = .maximum_contribution, .actual = numerator * 100, .limit = denominator * spec.max_run_sample_share_percent });
    }
    const document = SamplingFailure{
        .error_name = @errorName(failure),
        .runtime_commit = try gitSha(allocator, io),
        .sampler_sha256 = &hex,
        .estimator_sha256 = &estimator_hex,
        .scenario_name = spec.name,
        .variant = spec.variant,
        .expected_retained_runs = spec.retained_runs,
        .sampling_policy = samplingPolicy(spec),
        .completed_rows = sink.completed_rows,
        .runs = try runDiagnostics(allocator, outputs, true),
        .retained_sample_count = total,
        .violations = violations.items,
    };
    const json = try std.json.Stringify.valueAlloc(allocator, document, .{ .whitespace = .indent_2 });
    // Never overwrite prior failure evidence or create a success-shaped result.
    // If the sidecar cannot be written, retain the complete record in stderr.
    writeFailureFile(io, sink.path, json) catch |write_error| {
        const stderr = std.Io.File.stderr();
        stderr.writeStreamingAll(io, "BENCHMARK_FAILURE_JSON\n") catch {};
        stderr.writeStreamingAll(io, json) catch {};
        stderr.writeStreamingAll(io, "\n") catch {};
        return write_error;
    };
}

fn writeFailureFile(io: std.Io, path: []const u8, json: []const u8) !void {
    var file = try std.Io.Dir.cwd().createFile(io, path, .{ .exclusive = true });
    defer file.close(io);
    try file.writeStreamingAll(io, json);
    try file.writeStreamingAll(io, "\n");
}

pub fn parseOutputArg(args: []const []const u8) ?[]const u8 {
    var i: usize = 0;
    while (i < args.len) : (i += 1) {
        if (std.mem.startsWith(u8, args[i], "--output=")) return args[i]["--output=".len..];
        if (std.mem.eql(u8, args[i], "--output") and i + 1 < args.len) return args[i + 1];
    }
    return null;
}

pub fn parseSuiteArg(args: []const []const u8) ?[]const u8 {
    var i: usize = 0;
    while (i < args.len) : (i += 1) {
        if (std.mem.startsWith(u8, args[i], "--suite=")) return args[i]["--suite=".len..];
        if (std.mem.eql(u8, args[i], "--suite") and i + 1 < args.len) return args[i + 1];
    }
    return null;
}

/// Discard one warmup and retain every configured run. Report median throughput
/// and the explicitly selected latency estimator; reject inadequate coverage.
pub fn runRepeated(
    allocator: std.mem.Allocator,
    workload_allocator: std.mem.Allocator,
    io: std.Io,
    spec: ScenarioSpec,
    runFn: RunFn,
) !ResultRow {
    return runRepeatedWithDiagnostics(allocator, workload_allocator, io, spec, runFn, null);
}

pub fn runRepeatedWithDiagnostics(
    allocator: std.mem.Allocator,
    workload_allocator: std.mem.Allocator,
    io: std.Io,
    spec: ScenarioSpec,
    runFn: RunFn,
    diagnostics: ?FailureSink,
) !ResultRow {
    if (spec.retained_runs == 0 or spec.retained_runs > 256 or
        spec.max_run_sample_share_percent > 100)
    {
        if (diagnostics) |sink| writeSamplingFailure(io, sink, spec, &.{}, error.InvalidSamplingPlan) catch |write_error| {
            std.debug.print("benchmark invalid sampling plan; failure sidecar {s}: {s}\n", .{ sink.path, @errorName(write_error) });
        };
        return error.InvalidSamplingPlan;
    }
    const RUN_COUNT: usize = @as(usize, spec.retained_runs) + 1;
    const WARMUP: usize = 1;
    const SAMPLES: usize = RUN_COUNT - WARMUP;

    // Results may live in an arena until JSON serialization, but connection
    // teardown must release workload memory between samples and scenarios.
    const outputs = try workload_allocator.alloc(RunOutput, RUN_COUNT);
    defer workload_allocator.free(outputs);
    var completed: usize = 0;
    defer {
        for (outputs[0..completed]) |o| {
            workload_allocator.free(o.latencies_ns);
            if (o.handshake_latencies_ns) |h| workload_allocator.free(h);
            if (o.external_impl) |label| workload_allocator.free(label);
        }
    }
    errdefer |failure| if (diagnostics) |sink| {
        writeSamplingFailure(io, sink, spec, outputs[0..completed], failure) catch |write_error| {
            std.debug.print("benchmark {s}/{s} failed with {s}; failure sidecar {s}: {s}\n", .{ spec.name, spec.variant, @errorName(failure), sink.path, @errorName(write_error) });
        };
    };
    for (outputs) |*o| {
        o.* = try runFn(workload_allocator, spec);
        completed += 1;
    }

    const warm_samples = outputs[WARMUP..];
    const sample_operations = warm_samples[0].latency_sample_operations;
    if (sample_operations == 0) return error.InvalidLatencySampleOperations;
    for (warm_samples) |sample| {
        if (sample.latency_sample_operations != sample_operations)
            return error.InconsistentLatencySampleOperations;
    }
    var sample_count: u64 = 0;
    for (warm_samples) |sample| {
        if (sample.latencies_ns.len < spec.min_latency_samples_per_run)
            return error.InsufficientLatencySamples;
        sample_count += sample.latencies_ns.len;
    }
    if (sample_count < spec.min_latency_samples) return error.InsufficientLatencySamples;
    if (spec.max_run_sample_share_percent != 0) {
        for (warm_samples) |sample| {
            const numerator: u128 = if (spec.latency_estimator == .equal_run_ecdf_v1) 1 else sample.latencies_ns.len;
            const denominator: u128 = if (spec.latency_estimator == .equal_run_ecdf_v1) SAMPLES else sample_count;
            if (numerator * 100 > denominator * spec.max_run_sample_share_percent)
                return error.UnbalancedLatencySamples;
        }
    }
    const throughputs = try workload_allocator.alloc(f64, SAMPLES);
    defer workload_allocator.free(throughputs);
    for (warm_samples, 0..) |o, i| {
        throughputs[i] = @as(f64, @floatFromInt(o.iterations)) /
            (@as(f64, @floatFromInt(o.wall_time_ns)) / std.time.ns_per_s);
    }
    std.sort.heap(f64, throughputs, {}, comptime std.sort.asc(f64));
    const median_throughput = throughputs[SAMPLES / 2];
    var sum_sq: f64 = 0;
    for (throughputs) |t| {
        const d = t - median_throughput;
        sum_sq += d * d;
    }
    const stddev = std.math.sqrt(sum_sq / @as(f64, @floatFromInt(SAMPLES)));

    var median_idx: usize = WARMUP;
    var best_diff: f64 = std.math.inf(f64);
    for (warm_samples, WARMUP..) |o, i| {
        const t = @as(f64, @floatFromInt(o.iterations)) /
            (@as(f64, @floatFromInt(o.wall_time_ns)) / std.time.ns_per_s);
        const d = @abs(t - median_throughput);
        if (d < best_diff) {
            best_diff = d;
            median_idx = i;
        }
    }
    const rep = outputs[median_idx];

    // Preserve every retained observation. Selecting the median-throughput
    // run for latency would discard observations from every other run.
    const pooled = try summarizeRetainedLatencies(workload_allocator, warm_samples, .operation);
    var summary = pooled;
    if (spec.latency_estimator == .equal_run_ecdf_v1) {
        const runs = try workload_allocator.alloc([]const u64, warm_samples.len);
        defer workload_allocator.free(runs);
        for (warm_samples, runs) |sample, *run| run.* = sample.latencies_ns;
        const quantiles = try equal_run.quantiles(workload_allocator, runs);
        summary.p50_ns = quantiles.p50_ns;
        summary.p95_ns = quantiles.p95_ns;
        summary.p99_ns = quantiles.p99_ns;
    }
    const retained_handshakes = try summarizeRetainedLatencies(workload_allocator, warm_samples, .handshake);
    const handshake_summary: ?LatencySummary = if (retained_handshakes.count == 0) null else retained_handshakes;
    const per_run = try allocator.alloc(u64, SAMPLES);
    for (warm_samples, per_run) |sample, *count| count.* = sample.latencies_ns.len;

    return ResultRow{
        .git_sha = try gitSha(allocator, io),
        .run_timestamp_unix_s = @as(i64, @intCast(@divTrunc(nanoTimestamp(), std.time.ns_per_s))),
        .zig_version = builtin.zig_version_string,
        .os = @tagName(builtin.os.tag),
        .arch = @tagName(builtin.cpu.arch),
        .cpu = try allocator.dupe(u8, @tagName(builtin.cpu.arch)),
        .hostname = try hostnameAlloc(allocator, io),
        .kernel = try kernelAlloc(allocator, io),
        .scenario_name = spec.name,
        .variant = spec.variant,
        .iterations = rep.iterations,
        .throughput_ops_per_sec = median_throughput,
        .throughput_stddev_ops_per_sec = stddev,
        .latency_p50_ns = summary.p50_ns / sample_operations,
        .latency_p95_ns = summary.p95_ns / sample_operations,
        .latency_p99_ns = summary.p99_ns / sample_operations,
        .retained_run_count = spec.retained_runs,
        .latency_sample_count = sample_count,
        .latency_samples_per_run = per_run,
        .sampling_policy = samplingPolicy(spec),
        .pooled_latency = if (spec.latency_estimator == .equal_run_ecdf_v1) pooled else null,
        .latency_runs = if (spec.latency_estimator == .equal_run_ecdf_v1) try runDiagnostics(allocator, warm_samples, false) else null,
        .latency_batch = if (sample_operations == 1) null else .{
            .operations = sample_operations,
            .p50_ns = summary.p50_ns,
            .p95_ns = summary.p95_ns,
            .p99_ns = summary.p99_ns,
        },
        .cpu_time_ns = rep.cpu_time_ns,
        .wall_time_ns = rep.wall_time_ns,
        .alloc_count = rep.alloc_count,
        .alloc_bytes = rep.alloc_bytes,
        .peak_live_bytes = rep.peak_live_bytes,
        .rss_current_bytes = rssCurrentBytes() catch 0,
        .rss_peak_bytes = rssPeakBytes() catch 0,
        .bytes_per_sec = if (rep.bytes_transferred == 0) null else @intFromFloat(@as(f64, @floatFromInt(rep.bytes_transferred)) * 1e9 / @as(f64, @floatFromInt(rep.wall_time_ns))),
        .packets_per_sec = if (rep.packets_transferred == 0) null else @intFromFloat(@as(f64, @floatFromInt(rep.packets_transferred)) * 1e9 / @as(f64, @floatFromInt(rep.wall_time_ns))),
        .handshake_latency_p50_ns = if (handshake_summary) |h| h.p50_ns else null,
        .handshake_latency_p99_ns = if (handshake_summary) |h| h.p99_ns else null,
        .connection_count = spec.connection_count,
        .streams_count = spec.streams_count,
        .payload_bytes = spec.payload_bytes,
        .retransmit_count = if (rep.retransmit_count == 0) null else rep.retransmit_count,
        .cwnd_final_bytes = if (rep.cwnd_final_bytes == 0) null else rep.cwnd_final_bytes,
        .rtt_smoothed_ns = if (rep.rtt_smoothed_ns == 0) null else rep.rtt_smoothed_ns,
        .mutex_hold_wall_ns = if (rep.mutex_hold_wall_ns == 0) null else rep.mutex_hold_wall_ns,
        .external_impl = if (rep.external_impl) |label| try allocator.dupe(u8, label) else null,
    };
}

pub fn writeDocument(
    allocator: std.mem.Allocator,
    io: std.Io,
    rows: []const ResultRow,
    output_path: ?[]const u8,
) !void {
    const doc = ResultDocument{
        .generated_at_unix_s = @as(i64, @intCast(@divTrunc(nanoTimestamp(), std.time.ns_per_s))),
        .zig_version = builtin.zig_version_string,
        .quic_git_sha = try gitSha(allocator, io),
        .host = .{
            .os = @tagName(builtin.os.tag),
            .arch = @tagName(builtin.cpu.arch),
            .cpu = @tagName(builtin.cpu.arch),
            .hostname = try hostnameAlloc(allocator, io),
            .kernel = try kernelAlloc(allocator, io),
        },
        .rows = @constCast(rows),
    };
    const json = try std.json.Stringify.valueAlloc(allocator, doc, .{ .whitespace = .indent_2 });
    defer allocator.free(json);
    if (output_path) |path| {
        var file = try std.Io.Dir.cwd().createFile(io, path, .{ .truncate = true });
        defer file.close(io);
        try file.writeStreamingAll(io, json);
        try file.writeStreamingAll(io, "\n");
    } else {
        const out = std.Io.File.stdout();
        try out.writeStreamingAll(io, json);
        try out.writeStreamingAll(io, "\n");
    }
}

/// Verify the complete raw evidence of a version2 row before comparing it.
/// This is outside every measured workload and prevents a partial or mismatched
/// sidecar/row from silently supplying an unrelated weighted percentile.
pub fn validateEqualRunEvidence(allocator: std.mem.Allocator, row: ResultRow) !void {
    const runs = row.latency_runs orelse return error.InvalidLatencyEvidence;
    const counts = row.latency_samples_per_run orelse return error.InvalidLatencyEvidence;
    const pooled = row.pooled_latency orelse return error.InvalidLatencyEvidence;
    if (runs.len != row.retained_run_count or counts.len != runs.len) return error.InvalidLatencyEvidence;
    const operations = if (row.latency_batch) |batch| batch.operations else 1;
    if (operations == 0) return error.InvalidLatencyBatch;
    var arena = std.heap.ArenaAllocator.init(allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const samples = try a.alloc([]const u64, runs.len);
    var combined: std.ArrayList(u64) = .empty;
    for (runs, counts, samples, 0..) |run, count, *sample, index| {
        if (run.index != index or run.warmup or run.latencies_ns.len != count or
            run.latency_sample_operations != operations) return error.InvalidLatencyEvidence;
        const copy = try a.dupe(u64, run.latencies_ns);
        if (!std.meta.eql(summarizeLatencies(copy), run.latency)) return error.InvalidLatencyEvidence;
        try combined.appendSlice(a, run.latencies_ns);
        sample.* = run.latencies_ns;
    }
    if (!std.meta.eql(summarizeLatencies(combined.items), pooled) or
        combined.items.len != row.latency_sample_count) return error.InvalidLatencyEvidence;
    const quantiles = try equal_run.quantiles(a, samples);
    if (row.latency_p50_ns != quantiles.p50_ns / operations or
        row.latency_p95_ns != quantiles.p95_ns / operations or
        row.latency_p99_ns != quantiles.p99_ns / operations) return error.InvalidLatencyEvidence;
    if (row.latency_batch) |batch| {
        if (batch.p50_ns != quantiles.p50_ns or batch.p95_ns != quantiles.p95_ns or
            batch.p99_ns != quantiles.p99_ns) return error.InvalidLatencyEvidence;
    }
}

// ---------- Latency + timing helpers ----------

const LatencyField = enum { operation, handshake };

fn summarizeRetainedLatencies(allocator: std.mem.Allocator, outputs: []const RunOutput, field: LatencyField) !LatencySummary {
    var values: std.ArrayList(u64) = .empty;
    defer values.deinit(allocator);
    for (outputs) |output| {
        const samples = switch (field) {
            .operation => output.latencies_ns,
            .handshake => output.handshake_latencies_ns orelse &.{},
        };
        try values.appendSlice(allocator, samples);
    }
    return summarizeLatencies(values.items);
}

pub fn summarizeLatencies(values: []u64) LatencySummary {
    std.sort.heap(u64, values, {}, comptime std.sort.asc(u64));
    return .{
        .count = values.len,
        .min_ns = if (values.len == 0) 0 else values[0],
        .mean_ns = mean(values),
        .p50_ns = percentile(values, 50),
        .p95_ns = percentile(values, 95),
        .p99_ns = percentile(values, 99),
        .max_ns = if (values.len == 0) 0 else values[values.len - 1],
    };
}

fn mean(values: []const u64) u64 {
    if (values.len == 0) return 0;
    var total: u128 = 0;
    for (values) |v| total += v;
    return @intCast(total / values.len);
}

fn percentile(values: []const u64, pct: u8) u64 {
    if (values.len == 0) return 0;
    const idx = @min((values.len - 1) * pct / 100, values.len - 1);
    return values[idx];
}

pub fn nowNs() u64 {
    const ts = nanoTimestamp();
    return if (ts < 0) 0 else @intCast(ts);
}

/// Zig 0.16.0 compat: std.time.nanoTimestamp() was removed. Mirrors the shim
/// used in tests/test_transport_geode_compat.zig so timestamps can be emitted
/// without a platform-specific branch on every caller.
fn nanoTimestamp() i128 {
    if (builtin.os.tag == .linux) {
        var ts: std.os.linux.timespec = undefined;
        _ = std.os.linux.clock_gettime(.REALTIME, &ts);
        return @as(i128, ts.sec) * std.time.ns_per_s + @as(i128, ts.nsec);
    }
    // Fallback: monotonic-ish but non-epoch on unsupported hosts. Callers
    // treat timestamps as opaque comparators; absolute epoch only matters
    // inside ResultDocument.generated_at_unix_s which divides by ns_per_s.
    var timer = std.time.Timer.start() catch return 0;
    return @as(i128, @intCast(timer.read()));
}

// ---------- Environment helpers ----------
//
// These spawn subprocesses (git, hostname, uname). Integration benches
// like handshake_e2e's 10Kp variant spawn thousands of concurrent threads
// that exhaust the process's FD limit — subsequent subprocess spawns
// then fail with resource exhaustion, leaving later rows' metadata as
// "unknown" in the JSON.
//
// Fix: cache the values once on first call. Subsequent calls return the
// cached copy without re-spawning. For a bench run, this means the very
// first scenario populates the cache (before any FD pressure) and all
// subsequent scenarios + the final writeDocument call share that cache.
//
// The cached strings are allocated with a dedicated cache_allocator set
// via initEnvCache() — typically the bench_runner arena that outlives
// the bench session. Individual callers still take allocator arguments
// for compat with existing call sites; they receive owned dupes.

// Benches run serially inside runRepeated, and prewarmEnvCache runs once
// at bench_runner entry before any scenario — so no mutex is needed.
const EnvCache = struct {
    git_sha: ?[]const u8 = null,
    hostname: ?[]const u8 = null,
    kernel: ?[]const u8 = null,
};

var env_cache: EnvCache = .{};

fn gitShaUncached(allocator: std.mem.Allocator, io: std.Io) ![]const u8 {
    const result = std.process.run(allocator, io, .{
        .argv = &.{ "git", "rev-parse", "HEAD" },
        .stdout_limit = .limited(128),
        .stderr_limit = .limited(512),
    }) catch return allocator.dupe(u8, "unknown");
    defer allocator.free(result.stderr);
    defer allocator.free(result.stdout);
    const exited = switch (result.term) {
        .exited => |c| c,
        else => 1,
    };
    if (exited != 0) return allocator.dupe(u8, "unknown");
    return allocator.dupe(u8, std.mem.trim(u8, result.stdout, " \r\n\t"));
}

fn hostnameUncached(allocator: std.mem.Allocator, io: std.Io) ![]const u8 {
    const result = std.process.run(allocator, io, .{
        .argv = &.{"hostname"},
        .stdout_limit = .limited(256),
        .stderr_limit = .limited(256),
    }) catch return allocator.dupe(u8, "unknown");
    defer allocator.free(result.stderr);
    defer allocator.free(result.stdout);
    return allocator.dupe(u8, std.mem.trim(u8, result.stdout, " \r\n\t"));
}

fn kernelUncached(allocator: std.mem.Allocator, io: std.Io) ![]const u8 {
    const result = std.process.run(allocator, io, .{
        .argv = &.{ "uname", "-r" },
        .stdout_limit = .limited(256),
        .stderr_limit = .limited(256),
    }) catch return allocator.dupe(u8, "unknown");
    defer allocator.free(result.stderr);
    defer allocator.free(result.stdout);
    return allocator.dupe(u8, std.mem.trim(u8, result.stdout, " \r\n\t"));
}

pub fn gitSha(allocator: std.mem.Allocator, io: std.Io) ![]const u8 {
    if (env_cache.git_sha) |cached| return allocator.dupe(u8, cached);
    const fresh = try gitShaUncached(allocator, io);
    env_cache.git_sha = try allocator.dupe(u8, fresh);
    return fresh;
}

pub fn hostnameAlloc(allocator: std.mem.Allocator, io: std.Io) ![]const u8 {
    if (env_cache.hostname) |cached| return allocator.dupe(u8, cached);
    const fresh = try hostnameUncached(allocator, io);
    env_cache.hostname = try allocator.dupe(u8, fresh);
    return fresh;
}

pub fn kernelAlloc(allocator: std.mem.Allocator, io: std.Io) ![]const u8 {
    if (env_cache.kernel) |cached| return allocator.dupe(u8, cached);
    const fresh = try kernelUncached(allocator, io);
    env_cache.kernel = try allocator.dupe(u8, fresh);
    return fresh;
}

/// Prewarm the env cache. Call once before scenarios run so integration
/// benches that exhaust FDs don't pollute metadata. Safe to skip — the
/// first call to any of the helpers will populate the cache.
pub fn prewarmEnvCache(allocator: std.mem.Allocator, io: std.Io) !void {
    const sha = try gitSha(allocator, io);
    allocator.free(sha);
    const host = try hostnameAlloc(allocator, io);
    allocator.free(host);
    const kern = try kernelAlloc(allocator, io);
    allocator.free(kern);
}

pub fn rssCurrentBytes() !u64 {
    if (builtin.os.tag != .linux) return 0;
    const page_size = std.heap.pageSize();
    const posix = std.posix;
    const fd = try posix.openat(posix.AT.FDCWD, "/proc/self/statm", .{ .ACCMODE = .RDONLY, .CLOEXEC = true }, 0);
    defer _ = std.os.linux.close(fd);
    var buf: [128]u8 = undefined;
    const n = try posix.read(fd, &buf);
    const contents = buf[0..n];
    var it = std.mem.tokenizeScalar(u8, contents, ' ');
    _ = it.next();
    const resident_str = it.next() orelse return 0;
    const resident_pages = std.fmt.parseInt(u64, std.mem.trim(u8, resident_str, " \n\r"), 10) catch return 0;
    return resident_pages * page_size;
}

pub fn rssPeakBytes() !u64 {
    if (builtin.os.tag != .linux) return 0;
    const posix = std.posix;
    const fd = try posix.openat(posix.AT.FDCWD, "/proc/self/status", .{ .ACCMODE = .RDONLY, .CLOEXEC = true }, 0);
    defer _ = std.os.linux.close(fd);
    var buf: [4096]u8 = undefined;
    var total: usize = 0;
    while (total < buf.len) {
        const n = try posix.read(fd, buf[total..]);
        if (n == 0) break;
        total += n;
    }
    const contents = buf[0..total];
    var lines = std.mem.tokenizeScalar(u8, contents, '\n');
    while (lines.next()) |line| {
        if (std.mem.startsWith(u8, line, "VmHWM:")) {
            var parts = std.mem.tokenizeScalar(u8, line, ' ');
            _ = parts.next();
            const kb_str = parts.next() orelse return 0;
            const kb = std.fmt.parseInt(u64, kb_str, 10) catch return 0;
            return kb * 1024;
        }
    }
    return 0;
}

// ---------- CPU affinity (Linux only) ----------

pub fn pinCurrentThreadToCpu(cpu_id: u32) !void {
    if (builtin.os.tag != .linux) return error.Unsupported;
    var set: std.os.linux.cpu_set_t = std.mem.zeroes(std.os.linux.cpu_set_t);
    const bits_per_word = @sizeOf(usize) * 8;
    const word_idx: usize = cpu_id / bits_per_word;
    if (word_idx >= set.len) return error.CpuIdOutOfRange;
    const bit_idx: u6 = @intCast(cpu_id % bits_per_word);
    set[word_idx] |= @as(usize, 1) << bit_idx;
    try std.os.linux.sched_setaffinity(0, &set);
}

pub fn cpuCount() u32 {
    return @intCast(std.Thread.getCpuCount() catch 1);
}
