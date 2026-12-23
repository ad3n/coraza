# ADR-0088: Reduce per-request allocations in CRS evaluation

- **Status:** proposed
- **Date:** 2026-12-23 (expected)
- **Version:** unreleased (post-v3.9.0)
- **PR:** No linked PR
- **Issue(s):** No linked issue
- **Deciders:** Pending review
- **Category:** Perf

## Context and Problem

Allocation profiles of CRSSimpleGET and CRSSimplePOST after ADR-0087 showed
repeated phrase iterator construction, key folding and small allocations for
matching rules. Form processing also allocated a 32 KiB copy buffer for a
short POST. Audit records copied the same arguments more than once.

## Decision Drivers

- Preserve the compiled phrase matcher's choice of capture and byte handling.
- Keep audit records and callback results valid across transaction reuse.
- Bound the scratch storage that survives a request.

## Considered Options

- Recycle all match records on Close. A caller holding a matched rule could
  then observe another transaction's data.
- Replace the phrase matcher. This would require reproducing its handling
  of overlapping phrases, case and captures.
- Pool private scratch storage, batch published results within one request
  and reject impossible short phrase searches before creating an iterator.

## Decision Outcome

Use the existing Go and TinyGo pool abstraction for form copies. Reset the
builder and clear the copy buffer on every exit. The builder relinquishes
its backing bytes, so the form string stays valid. Keep up to 128 single
exclusions in transaction storage with capacity limited to one per rule.
Clear the target map and folded-key cache on close and drop oversized maps.

After four recorded matches, allocate first matches and matched rules in
groups of nine and six respectively. Append short expanded strings and names to 1 KiB blocks.
Only unused slots can be written. Drop all references to these blocks and
groups on close. Keep the existing per-string bounds on log text.

For inputs up to 128 bytes, check possible phrase start positions against
a 2048-bit table built from the decoded patterns, including their alternate
spellings. Use two bytes when the shortest phrase has length two and three
when it is longer. Skip the check for shorter phrases. Folding the ASCII
case bit and hashing can cause collisions. For at most 16 short phrases with
distinct prefix hashes, an exact byte match at the first candidate position
is necessarily the leftmost and only match there. Capture the original input
span directly. If no exact phrase matches there, or any two prefixes share a
hash, run the original matcher on the entire input. This preserves mixed-case
matches and the longest capture even for overlapping phrases.

Snapshot audit arguments once after processing the requested parts. Quote
individual log fields with strconv.AppendQuote to preserve Go string escaping.

## Technical Discussion

No substantive technical discussion recorded.

## Consequences

The prefix table costs 256 bytes per operator. Eligible small dictionaries
also keep up to 16 short strings for direct comparison. The transaction holds
a bounded cache for eight folded keys. A retained result can keep other
entries in its small allocation group alive. Independent snapshots, matching
phrase searches and larger expansions can still allocate.

The table compares medians before and after this change, starting from the
local tree after ADR-0087. Go 1.27.5 ran on an Apple M3 Pro under darwin/arm64.
Each CRS benchmark ran ten times per version in alternating order with a
420 ms time budget per sample. Compilation was excluded. Only the simple
POST showed a statistically significant timing change, down 2.36%. The
large POST byte measurements varied too much to infer a byte reduction.

| Benchmark | Allocations/op before | After | KiB/op before | After | Time before | After |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| CRSSimpleGET | 779 | 253 | 51.12 | 39.41 | 985.8 µs | 985.6 µs |
| CRSSimplePOST | 1116.5 | 406 | 106.37 | 53.90 | 1.356 ms | 1.324 ms |
| CRSLargePOST | 1541.5 | 815 | 983.2 | 949.4 | 86.83 ms | 86.49 ms |

## References

- [ADR-0086](0086-reuse-transaction-storage.md)
- [ADR-0087](0087-rule-evaluation-storage.md)
