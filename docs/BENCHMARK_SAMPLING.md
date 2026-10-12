# Benchmark sampling contracts

The datagram benchmark measures the mean wall time per processed datagram in
each positive-packet poll. A completed run includes the original burst, all
expected payload bytes and FIN acknowledgments. These are poll observations,
not independent packet latencies or mutex hold times.

## Versioned latency populations

`sampling_policy.version = 1`, `estimator = pooled_lower_v1` keeps the historical
estimator: pool every retained observation and select index
`floor((N - 1) * percentile / 100)`. Its maximum-run-share guard measures each
run's fraction of the pooled observation count. Existing micro and other
scenarios keep this path.

Datagram scenarios use `sampling_policy.version = 2`,
`estimator = equal_run_ecdf_v1`. A run is a complete, independently repeated
burst. Choose a run uniformly, then choose a poll observation uniformly within
that run. Its empirical distribution is:

```text
F(x) = sum_r(count(latency[r] <= x) / n_r) / R
```

Each run contributes `1/R` of the distribution; every observation has positive
weight `1/(R*n_r)`. A run producing unusually many polls cannot gain extra
influence merely from that poll count. The percentile is the least observed
latency whose cumulative weight reaches the requested percentage. No sample
is discarded, capped, clipped or selected by its observed latency.

This changes the measured population from a uniform pooled poll to a uniform
complete burst followed by a uniform poll. It is not an equivalent rewrite of
the old metric. Even with equal run lengths, the inverse-CDF boundary convention
can differ from the historical lower-index convention by one order statistic.
The comparator rejects mixed versions, estimators, run counts or policies.

## Workload and coverage

Burst sizes, active/idle connections, polling cadence, five-second transfer
deadline, byte/FIN completion checks and numerical performance thresholds are
unchanged. `batch_1` retains six runs; concurrent datagram variants retain 192.
Each invocation discards its one configured warmup before aggregation. The
existing minimum 1000 retained observations and minimum 5 per retained run apply.

The maximum contribution policy applies to the chosen distribution: version 1
uses `n_r/sum(n_r)`; version 2 uses `1/R`. The limits remain 25% for `batch_1` and 5%
for concurrent variants. This semantic difference is explicit in the versioned
policy. With 192 runs, no one run exceeds approximately 0.521% mixture mass.
Observations within a run are correlated; the pooled count is not a claim of
that many independent trials or a statistical confidence guarantee.

## Exact arithmetic and retained evidence

`benchmarks/equal_run.zig` scales weights by the product of the run lengths and
uses arbitrary-precision integers. Percentile decisions use exact integer
comparisons. With at most 256 runs the product needs at most `256 * usize_bits`
bits, including heterogeneous lengths that exceed `u128`. Allocation failures
propagate; there is no floating-point fallback or silent sample cap. All
aggregation, sorting and diagnostic work happens after the measured runs.

Version2 rows retain the historical `pooled_latency` count, minimum, mean,
p50/p95/p99 and maximum, as well as every run's raw `latencies_ns`, summary,
operation multiplier, duration, packet count and delivered-byte count. Raw
durations precede division by the operation multiplier. The comparator
reconstructs the pooled summaries and exact weighted percentiles from these
observations and rejects missing or inconsistent evidence. Rare slow bursts
remain visible even when their mixture mass lies beyond p95 or p99.

## Failed captures

The benchmark executable always supplies a failure sink. With
`--output=capture.json`, a failure writes `capture.json.failure.json`; without
an output argument it writes `benchmark.failure.json`. The separate
`quic-benchmark-failure/v1` document records the original error, runtime commit,
sampler and exact-estimator source hashes, scenario, policy, all completed raw runs, the explicitly
marked warmup, exact coverage violations and previously completed scenarios.
It cannot be parsed as a successful benchmark result.

Creation is exclusive: prior evidence is never overwritten. A write failure
emits the structured record to stderr, followed by the writer error, while
returning the original benchmark error. Incomplete runs and invalid sampling
plans remain failures. CI's existing `when: always` artifact collection for
`benchmarks/results/paired/` includes the adjacent failure sidecars.

The previous failed cohorts remain failed. Adoption requires independent review
of the chosen population and a fresh, predeclared same-harness comparison with
all measurements and unchanged baseline/candidate controls retained. Switching
estimators after inspecting which one passes is not an acceptance method.
