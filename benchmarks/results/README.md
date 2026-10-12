# Benchmark Results

JSON benchmark result files. Format version 1.

## Files

- `baseline.json` — accepted performance standard (update with `make bench-baseline`)
- `<git-sha>.json` — per-commit snapshots (save with `make bench-save`)

## Workflow

1. `make bench-baseline` — set new acceptance criteria
2. `make bench-save` — capture current performance snapshot
3. `make bench-compare` — detect regressions against baseline (exit 1 on fail)

## Datagram sampling (SONNY-4887)

The concurrent datagram variants retain 192 independent runs after one discarded
warmup. Each run keeps the original 1,024-chunk burst (4,096 for independent
progress), 100 idle connections, sender count, polling cadence, five-second
deadline, and complete payload/FIN checks. The single-sender variant already
produces thousands of poll observations and retains the ordinary six runs.

Every datagram row requires at least 1,000 retained positive-packet poll samples,
at least five per run, and no single run contributing more than 5% of samples
(25% for the six-run single-sender case). Inadequate captures fail; no run or
observation is removed to satisfy these conditions. Result rows expose retained
run count, pooled sample count, and per-run counts. Latency remains the pooled
distribution of mean wall time per datagram within each poll, not individual
packet latency or a CPU/lock-time metric.

Six concurrent runs previously yielded only 47–48 observations for `batch_16`,
making p95 roughly the third-largest observation and producing failing
unchanged-source controls. More repetitions improve measurement adequacy while
preserving burst semantics; they do not establish a performance pass. Compare
baseline and candidate with this same harness, retain all controls, and apply
the existing performance thresholds without changes. Historic six-run captures
are evidence of the earlier protocol and must not be compared as if they used
this sampling plan.
