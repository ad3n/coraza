# ADR-0087: Reuse field snapshots for counts and exclusions

- **Status:** proposed
- **Date:** 2026-12-23 (expected)
- **Version:** unreleased (post-v3.9.0)
- **PR:** No linked PR
- **Issue(s):** No linked issue
- **Deciders:** Pending review
- **Category:** Perf

## Context and Problem

Rules with counts or exclusions built match objects for every field, then copied
the fields into the transaction's existing buffer. CRS also repeatedly assembled
the same matched variable names and log data. Profiles of the simple GET and
POST benchmarks showed that these costs occur even when rules do not match.

## Decision Drivers

- Maintain the order and identity of matches, including split variables,
  repeated headers, aliases and run-time exclusions.
- Keep published match data valid for callbacks that retain it across requests.
- Bound memory retained by pooled transactions and avoid shared mutable state.

## Considered Options

- Pool match records and return them on transaction close. Callers can retain
  these records, so a later transaction could overwrite observable results.
- Allocate independent results and reuse the storage used to select fields.
  This keeps ownership of each result with its caller.
- Hand-write amd64 assembly. Profiles pointed to object lifetimes and string
  construction, and no native amd64 measurements demonstrated an advantage.

## Decision Outcome

Use the transaction's field buffer to select, filter and count values. Merge
run-time exclusions into private scratch space only when they apply. A small
local array holds intermediate multiMatch values and grows if needed. The
first match shares one allocation with its one-element result list. On a
second match, the initial growth estimate is capped at eight entries.

Cache eight short matched names with their folded keys per transaction. Keys
over 128 bytes keep the existing consecutive-match reuse path. Reset clears
the cache before the transaction returns to the pool. For short log data
macros, expand every token and reuse the previous string only if the entire
result agrees byte for byte. The existing log length limit still applies.
The built-in TX map can read and replace one value without an intermediate
heap slice. Other collection implementations retain the interface fallback.

## Technical Discussion

No substantive technical discussion recorded.

## Consequences

Field selection can run without allocations once the buffer has capacity.
Matches, changed macro results and oversized scratch lists may still allocate.
The name cache adds fixed storage to a transaction. The rule engine keeps
literal and regex exclusions separate and omits synthetic joined headers
from counts. A silent logger skips chain context formatting. Configured
loggers continue to receive chain identifiers.

The following medians compare the local tree after ADR-0086 with this change
on an Apple M3 Pro running Go 1.27.5 on darwin/arm64. Each benchmark ran ten
times per version in alternating order, with 120 ms per engine sample and
550 ms per CRS sample. The CRS benchmarks exclude rule compilation.

| Benchmark | Time before | Time after | Allocations per operation before | After |
| --- | ---: | ---: | ---: | ---: |
| RuleFieldSnapshot | 49.78 ns | 43.36 ns | 0 | 0 |
| RuleEvalWithTransformations | 1.332 µs | 1.019 µs | 20 | 7 |
| CRSSimpleGET | 1.104 ms | 1.010 ms | 2122 | 778 |
| CRSSimplePOST | 1.450 ms | 1.387 ms | 2577 | 1116 |

## References

- [ADR-0039](0039-bulk-allocate-matchdata.md)
- [ADR-0085](0085-reuse-rule-field-snapshots.md)
- [ADR-0086](0086-reuse-transaction-storage.md)
