# ADR-0103: Batch numeric strings and reuse decoded values across fields

- **Status:** proposed
- **Date:** 2026-12-24 (expected)
- **Version:** unreleased (post-v3.9.0)
- **PR:** No linked PR
- **Issue(s):** No linked issue
- **Deciders:** Pending review
- **Category:** Perf

## Context and Problem

After five warmup requests, the CRS Large POST benchmark averaged six
allocations per operation. Profiles showed decimal conversion for the
combined argument size and the length transformation. A separate form
with 20 values exposed repeated length conversions. Two different
5,000-byte values also displaced one another from the single Base64
cache entry as successive multiMatch rules visited them.

## Decision Drivers

- Reduce repeated work across payload sizes and field counts.
- Preserve the lifetime of strings visible to plugins and callers.
- Respect the existing phase budget and plugin overrides.

## Considered Options

- Keep the single decode entry and format each length independently.
- Return published output buffers to a pool. Callers can retain strings
  past transaction close, so later writes could change their contents.
- Batch numeric strings in active text blocks and retain a bounded table
  of immutable decode results for the current phase.

## Decision Outcome

Move decimal formatting from the transaction to TextBlocks. Ports,
status codes, lengths, collection sizes and rule counts use the same
formatter. Small nonnegative values below 100 use the standard library.
Larger values use active transaction or phase storage when available.
The length transformation produces at most 20 bytes even for long input.
Other short implementations retain their 256-byte input bound. Plugin
registration replaces the entire step, including its optimization flags.

Replace the single Base64 entry from ADR-0096 with a lazily created
table keyed by the complete input. Cache only the standard built-in
decoder on cacheable multiMatch paths with inputs longer than 256 bytes.
On a hit, preserve the changed flag and run subsequent transformations.
Use the shared 4 MiB phase budget in place of the 16 KiB input cutoff.
Charge 64 bytes per entry plus the input and maximum output lengths.
Stop inserting at 128 distinct values to bound the table retained by
the pooled transaction. Clear keys and values when resetting the phase
and when resetting the transaction.

## Technical Discussion

No substantive technical discussion recorded.

## Consequences

This revisits the length optimization discussed in ADR-0101. Formatting
one number saves few bytes. Batching numbers also reduces the count of
short-lived objects as the number of fields increases. The table can
retain more decoded data until phase end and leave less budget for
transformation prefixes. Entries beyond either limit are recomputed.
The budget accounts for logical lengths. A substring can keep a larger
backing string alive.

On an Apple M3 Pro, alternate the workspace through ADR-0102 and this
change in ABBA order for ten samples per version. For warm measurements
set GOMAXPROCS=1, run five requests before the timer starts and measure
12 more using the same WAF. The form variants change only the request
payload of BenchmarkCRSLargePOST.

| Warm workload | Median allocations/op before | After | Median KiB/op before | After |
| --- | ---: | ---: | ---: | ---: |
| CRS Large POST | 6 | 4 | 22.84 | 22.84 |
| 200-byte value | 4 | 2 | 5.79 | 5.77 |
| Two distinct 5,000-byte values | 14 | 7 | 49.84 | 33.82 |
| 20 values of 480 to 490 bytes | 84 | 59 | 56.80 | 55.23 |
| 24,000-byte value | 43 | 39 | 348.0 | 312.0 |
| Mixed case with plus signs | 159 | 157 | 784.2 | 784.2 |

A separate allocation profile over 30 warm Large POST requests identified
the four recurring allocations as the immutable body, the decoded value,
the text block and the interruption. The main byte savings came from
avoiding repeated decodes across fields or above the old size cutoff.

The 421 normalized lines of rule results, interruptions and audit data
from the standard benchmarks agreed. Another 2,674 lines agreed across
two passes over eight forms, including 145 distinct keys and reordered
values.

With default parallelism and startup included, the 32-iteration
Large POST median fell from 14 to 12 allocations/op. Simple GET and
POST stayed at one and two respectively over 400 iterations. All
warm and standard timing differences were inconclusive. Warm Large
POST allocation counts fell by 33.3% (p < 0.001), with no significant
change in bytes per operation (p = 0.360).

## References

- [ADR-0071](0071-empty-transformation-cache-at-phase-end.md)
- [ADR-0089](0089-private-match-storage.md)
- [ADR-0096](0096-crs-large-form-storage.md)
- [ADR-0101](0101-compact-transformation-prefixes.md)
- [ADR-0102](0102-inline-transaction-collections.md)
