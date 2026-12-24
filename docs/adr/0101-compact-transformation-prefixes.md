# ADR-0101: Group unchanged transformation prefixes and simplify request storage

- **Status:** proposed
- **Date:** 2026-12-24 (expected)
- **Version:** unreleased (post-v3.9.0)
- **PR:** No linked PR
- **Issue(s):** No linked issue
- **Deciders:** Pending review
- **Category:** Perf

## Context and Problem

The second phase of the CRS POST benchmarks stored 388 transformation
results for 15 input addresses and 40 prefix IDs. Most prefixes returned
the input itself. Growing the map allocated about 76 KiB on first use.
Earlier optimizations also introduced separate sizing and lookup rules
for headers, bodies and match text.

## Decision Drivers

- Preserve input identity, plugin results, errors and phase cleanup.
- Prefer shared mechanisms with measurable benefits across workloads.
- Confirm regex matches with Go and preserve byte capture offsets.

## Considered Options

- Preallocate a CRS-sized map. This would reserve memory for requests
  with few or no transformations.
- Skip caching unchanged results. This would repeat transformations and
  could change the number of plugin invocations.
- Group identity results inside the existing transaction map, keeping
  changed values and errors under their ordinary keys.

## Decision Outcome

Choose the third option. Prefix IDs are nonnegative. For each input
pointer and length, use a negative key for each group of 64 IDs. A set
bit means the result has the original address and length and no errors.
A lookup can therefore return the input or resume at the next step.
Equal lengths alone are insufficient. Charge 72 bytes per logical
prefix, including the extra eight-byte mask, even when a group shares
one entry. Keep the 4 MiB phase budget, the limit on retained map
entries and the cleanup from ADR-0071.

Use one bounded size hint for transaction text, based on bytes written
in the previous request. A 64-slot offset table replaces both the
recent strings and the separate shared-text lookup. A hit requires a
full comparison. Clear offsets when switching blocks. The table holds
no references to earlier blocks. A phase can append up to 512 bytes to
an active transaction block. Reset drops the builder, so published
strings remain immutable.

Use one growable scratch pool for byte retries. Clear retained bytes
and keep buffers only up to 16 KiB. Convert capture offsets back to
original byte indices regardless of buffer size.

## Technical Discussion

No substantive technical discussion recorded.

## Consequences

Changed values can require an extra map lookup and the larger entry
charge can reach the phase limit sooner. Entries past the limit are
recomputed. Common unchanged prefixes share a single entry.

This revises parts of ADR-0093 through ADR-0098. In isolated comparison
runs with the compact regex path from ADR-0100, removing delimiter
rewriting changed large POST allocation by less than 20 bytes per
request. Removing the special length transformation path cost about
14 bytes. Remove both. Disabling the extended phrase check added about
30 allocations per simple POST. Disabling Base64 reuse added about
16 KiB per large POST. Keep those two optimizations.

A cold large POST on Go 1.27.5, darwin/arm64, Apple M3 Pro, with
GOMAXPROCS=1 and a 128-byte profile sampling rate attributed 76.37 KiB
to map growth in transformArgBudget before and 9.25 KiB after.
Go's backtracking state still took about 36 KiB. The first allocation
was recorded on a successful match. Go reused that state on subsequent
matches. Avoid an additional matcher for this case.

Ten samples per version in ABBA order compared this change with the
local workspace through ADR-0100. One request per sample with
GOMAXPROCS=1 included cold pool acquisition and excluded compilation.

| First request | KiB before | KiB after | Change |
| --- | ---: | ---: | ---: |
| Simple GET | 165.9 | 138.5 | -16.55% |
| Simple POST | 208.7 | 149.6 | -28.29% |
| Large POST | 237.7 | 170.4 | -28.31% |

With the default scheduler, each sample ran 400 simple requests or 32
large requests. Medians include amortized pool acquisition.

| Workload | KiB/op before | After | Allocs/op before | After | Time/op before | After |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Simple GET | 3.942 | 3.897 | 1 | 1 | 575.7 µs | 582.9 µs |
| Simple POST | 5.552 | 5.280 | 3 | 2 | 751.4 µs | 752.0 µs |
| Large POST | 30.27 | 28.11 | 16 | 16 | 30.34 ms | 29.75 ms |

The POST byte reductions and the simple POST allocation count reduction
had p < 0.001. GET bytes and all timing differences were inconclusive.

All 421 normalized lines of rule results, interruptions and audit output
agreed with the workspace through ADR-0100. A separate comparison of
175 request expressions against 8,529 inputs agreed with the original
regex engines on all 1,492,575 decisions.

## References

- [ADR-0044](0044-prefix-transformation-cache.md)
- [ADR-0061](0061-transformation-cache-value-identity.md)
- [ADR-0071](0071-empty-transformation-cache-at-phase-end.md)
- [ADR-0093](0093-crs-text-and-capture-reuse.md)
- [ADR-0096](0096-crs-large-form-storage.md)
- [ADR-0098](0098-crs-regex-stack-and-shared-text.md)
- [ADR-0100](0100-crs-regex-byte-queues.md)
