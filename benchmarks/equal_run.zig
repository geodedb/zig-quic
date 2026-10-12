// SPDX-License-Identifier: Apache-2.0
// Exact equal-run empirical CDF. All arithmetic occurs after measurement.
const std = @import("std");
const Big = std.math.big.int.Managed;

pub const Quantiles = struct { p50_ns: u64, p95_ns: u64, p99_ns: u64 };
const Observation = struct {
    latency: u64,
    run: usize,

    fn lessThan(_: void, a: Observation, b: Observation) bool {
        return a.latency < b.latency;
    }
};

/// Each run has mass 1/R; each of its observations has mass 1/(R*n_r).
/// The percentile is the least observed value whose cumulative mass reaches p.
/// Use integer weights scaled by the product of run lengths, avoiding floating
/// point boundary errors. With <=256 runs, the product has <=256*usize.bit_count
/// bits even at the maximum representable slice length; no observation is capped.
pub fn quantiles(allocator: std.mem.Allocator, runs: []const []const u64) !Quantiles {
    if (runs.len == 0 or runs.len > 256) return error.InvalidSamplingPlan;
    var count: usize = 0;
    var product = try Big.initSet(allocator, 1);
    defer product.deinit();
    var scalar = try Big.init(allocator);
    defer scalar.deinit();
    for (runs) |run| {
        if (run.len == 0) return error.InsufficientLatencySamples;
        count = std.math.add(usize, count, run.len) catch return error.TooManyLatencySamples;
        try scalar.set(run.len);
        try product.mul(&product, &scalar);
    }

    const observations = try allocator.alloc(Observation, count);
    defer allocator.free(observations);
    var offset: usize = 0;
    for (runs, 0..) |run, index| for (run) |latency| {
        observations[offset] = .{ .latency = latency, .run = index };
        offset += 1;
    };
    std.sort.heap(Observation, observations, {}, Observation.lessThan);

    const weights = try allocator.alloc(Big, runs.len);
    defer allocator.free(weights);
    var initialized: usize = 0;
    defer for (weights[0..initialized]) |*weight| weight.deinit();
    var remainder = try Big.init(allocator);
    defer remainder.deinit();
    for (runs, weights) |run, *weight| {
        weight.* = try Big.init(allocator);
        initialized += 1;
        try scalar.set(run.len);
        try Big.divTrunc(weight, &remainder, &product, &scalar);
        std.debug.assert(remainder.toConst().eqlZero());
        try scalar.set(100);
        try weight.mul(weight, &scalar);
    }

    var cumulative = try Big.initSet(allocator, 0);
    defer cumulative.deinit();
    var target = try Big.init(allocator);
    defer target.deinit();
    const percentages = [_]u8{ 50, 95, 99 };
    var results: [3]u64 = undefined;
    var next: usize = 0;
    try scalar.set(runs.len * percentages[next]);
    try target.mul(&product, &scalar);
    for (observations) |observation| {
        try cumulative.add(&cumulative, &weights[observation.run]);
        while (Big.order(cumulative, target) != .lt) {
            results[next] = observation.latency;
            next += 1;
            if (next == percentages.len) return .{ .p50_ns = results[0], .p95_ns = results[1], .p99_ns = results[2] };
            try scalar.set(runs.len * percentages[next]);
            try target.mul(&product, &scalar);
        }
    }
    unreachable; // All positive exact weights sum to 100*R*product.
}
