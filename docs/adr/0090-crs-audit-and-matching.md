# ADR-0090: Reduce audit and pattern matching allocations in CRS requests

- **Status:** proposed
- **Date:** 2026-12-23 (expected)
- **Version:** unreleased (post-v3.9.0)
- **PR:** No linked PR
- **Issue(s):** No linked issue
- **Deciders:** Pending review
- **Category:** Perf

## Context and Problem

After ADR-0089, simple CRS requests still created phrase iterators for
unrelated words sharing three bytes with a phrase. Bytewise regex retries
allocated a rune slice and a string. HTML decoding copied plain query strings.
On POST the default serial writer discarded fully constructed audit records
when no destination was configured. With a destination, the native formatter
repeatedly copied the same transaction through its interface.

## Decision Drivers

- Preserve captured bytes, match order and HTML decoding of legacy names.
- Keep audit snapshots valid after close and keep write failures observable.
- Bound memory retained by pooled objects and filters.

## Considered Options

- Pool complete audit records. Plugins may keep references after Write.
- Skip every writer with an empty target. A plugin may use another destination.
- Keep caller-visible data independent and reuse private scratch only.
  Reject impossible matches before invoking the existing matchers.

## Decision Outcome

Skip building records only for the built-in no-op writer or a serial writer
without a formatter. Retain normal processing for uploaded files and invalid
request lengths to preserve diagnostics. Run phase five and audit relevance
checks as before. Write native output into an owned byte buffer, read the
transaction once and keep the same escaping rules. Pack each snapshot's
header and argument values into arrays with capacity limited per key.

For dictionaries with more than 16 entries and a shortest phrase of 4 to
128 bytes, group phrases by the existing prefix hash. Each bucket uses
the shortest prefix in its group, capped at 16 bytes, and records a bit
for each folded prefix. Check exactly that many bytes at a candidate.
Collisions can only cause additional full searches. Aho-Corasick still
selects the capture for these dictionaries.

Use the existing pool abstraction for a 1 KiB buffer on bytewise regex
retries up to 512 input bytes. Convert capture offsets to original byte
ranges before clearing the scratch. Larger inputs use independent storage.
For HTML without semicolons, send numeric and possible legacy named
references to x/net/html. Bound prefix checks to eight ampersands before
falling back to the decoder.

## Technical Discussion

No substantive technical discussion recorded.

## Consequences

Each eligible phrase matcher adds an 8 KiB index. A retained header slice
can keep other values in the same snapshot alive. The HTML prefix list must
be checked against legacy names if the dependency's entity set changes.
Active audit output, captures and larger inputs still allocate.

The table reports medians from ten alternating samples per version with
a 520 ms budget per sample on Go 1.27.5, darwin/arm64, Apple M3 Pro.
The baseline was 27bf2195. Compilation was excluded. The active audit
variant added SecAuditLog /dev/null to exercise native formatting and
serial writes without measuring storage latency.

| Benchmark | Allocations/op before | After | KiB/op before | After |
| --- | ---: | ---: | ---: | ---: |
| CRSSimpleGET | 92 | 69 | 15.28 | 15.79 |
| CRSSimplePOST | 191 | 88 | 28.24 | 17.55 |
| CRSLargePOST | 531 | 404.5 | 737.8 | 674.7 |
| CRSSimplePOST with active audit | 236 | 131 | 39.62 | 35.30 |

Allocations fell in all four cases. Only the two simple POST cases
showed a statistically significant reduction in bytes. None of the
timing differences reached statistical significance.

## References

- [ADR-0074](0074-audit-error-line-once-per-rule.md)
- [ADR-0083](0083-report-failed-audit-log-write-to-error-callback.md)
- [ADR-0088](0088-crs-request-allocations.md)
- [ADR-0089](0089-private-match-storage.md)
