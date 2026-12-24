# ADR-0102: Store fixed collections in the pooled transaction

- **Status:** proposed
- **Date:** 2026-12-24 (expected)
- **Version:** unreleased (post-v3.9.0)
- **PR:** No linked PR
- **Issue(s):** No linked issue
- **Deciders:** Pending review
- **Category:** Perf

## Context and Problem

An allocation profile of the first CRS Large POST attributed 61 objects
to single variables and 50 to map construction. The transaction owns
these collections for its entire lifetime. The benchmark includes this
setup whenever the transaction pool supplies a fresh object.

## Decision Drivers

- Reduce allocation count across request methods, body sizes and rulesets.
- Keep collection identity stable for plugins and composite views.
- Preserve reset behavior and the existing bounds on retained storage.

## Considered Options

- Keep separate allocations for each collection.
- Pool individual collections, introducing another checkout and reset
  cycle for objects that already share a lifetime.
- Store fixed collections in the existing pooled transaction and allocate
  each backing map on its first write.

## Decision Outcome

Store single variables and ordinary maps by value in TransactionVariables.
Initialize them in place so the XML view points at the same RequestXML
field as the public accessor. Always pass pointers to these fields when
returning interfaces or mutating through a local reference. Keep the
existing named collections and their views.

Allocate the Go map when recording the first key. Small maps retain
their tables across resets. An oversized map returns to the same nil
state as a fresh one. Reads, iteration and deletion already work on nil
maps.

## Technical Discussion

No substantive technical discussion recorded.

## Consequences

The transaction struct grows and owns fewer separate heap objects.
An initialized TransactionVariables must stay at its original address.
A retained pointer to an inline field can keep its containing object
alive. No new cross-request pool is needed.

Ten paired runs on an Apple M3 Pro compared the workspace through
ADR-0101 with this change. Each CRS sample included the first request.
GET and POST ran for 400 iterations and Large POST ran for 32.
TransactionCreation ran for 6,000 iterations with GOMAXPROCS=1.

| Benchmark | Median allocations/op before | After | Median time/op before | After |
| --- | ---: | ---: | ---: | ---: |
| TransactionCreation | 194 | 93 | 8.633 µs | 6.763 µs |
| CRS Simple GET | 1 | 1 | 609.8 µs | 595.9 µs |
| CRS Simple POST | 2 | 2 | 775.6 µs | 799.5 µs |
| CRS Large POST | 16 | 13.5 | 30.56 ms | 30.78 ms |

TransactionCreation dropped from 20.14 to 17.07 KiB/op. Large POST
allocation counts fell by 15.6% (p < 0.001). Large POST bytes per
operation and all three repeated CRS timings were inconclusive.
With GOMAXPROCS=1, the first Large POST fell from 322 to 223
allocations. A separate profile after five warmup requests measured
six allocations per Large POST in both versions.

The first ten single-request GET samples suggested a slowdown. Another
20 samples did not reproduce it. Across all 30 samples the median was
1.024 ms before and 1.036 ms after (p = 0.572).

All 421 normalized lines of matched rule data, interruptions and audit
output agreed across the three CRS benchmarks.

## References

- [ADR-0086](0086-reuse-transaction-storage.md)
- [ADR-0101](0101-compact-transformation-prefixes.md)
