# ADR-0093: Reduce CRS allocations for short text, rule exclusions and captures

- **Status:** proposed
- **Date:** 2026-12-24 (expected)
- **Version:** unreleased (post-v3.9.0)
- **PR:** No linked PR
- **Issue(s):** No linked issue
- **Deciders:** Pending review
- **Category:** Perf

## Context and Problem

After ADR-0092, profiles of simple CRS GET and POST requests showed
four or five immutable text blocks, two allocations for an exclusion
map and a separate whitespace removal result. A POST content type token
also required a submatch index slice just to fill TX.0.

## Decision Drivers

- Preserve empty matches, capture bytes, bytewise retries and plugin overrides.
- Never let an exclusion survive reuse of a transaction.
- Keep returned strings valid after phase cleanup and transaction close.
- Limit retained memory and avoid increasing allocation size on every block.

## Considered Options

- Refill pooled byte slices for published strings. This would let later
  requests modify earlier results.
- Size every block from the previous request. A trial with a 4 KiB cap
  allocated two 4 KiB blocks when the POST text just exceeded that cap.
- Reserve a larger first block only, keep subsequent blocks small and
  reuse the transaction's private map.
- Use FindString for every expression without subgroups. An empty result
  can also mean a successful zero-width match.

## Decision Outcome

Keep one bit of history for match text. If a transaction used more than
1536 bytes of block storage, the next one starts with a 3072-byte block
on demand. All additional blocks remain 1536 bytes. The cache selects
a slot by length and both endpoint bytes, then compares the whole result.
Phase-local transformation blocks use 512 bytes and reset at each phase.
Short removeWhitespace inputs use stack scratch and the same Unicode and
raw non-breaking space handling as the ordinary path.

Clear the map of individual excluded rule IDs on close and retain it
only if it has at most 128 entries. The rule range slice remains separate.

Reuse the parsed regex tree to check whether a match must consume input.
For such patterns with zero subgroups, use FindString to capture TX.0
directly. Keep the index-based path for optional or zero-width matches
and subgroups. Leave the bytewise fallback unchanged.

## Technical Discussion

No substantive technical discussion recorded.

## Consequences

A pooled transaction can retain a small cleared map. A small request
following a larger one may use a larger first block, and retaining one
substring can keep that whole block alive. No backing bytes are recycled
after publication. Cold transactions and general submatch captures can
still allocate.

Go 1.27.5 on darwin/arm64 (Apple M3 Pro) ran ten alternating samples per
version against the local working tree through ADR-0092. Each sample had
a 550 ms budget, or 520 ms with serial audit output to /dev/null. The
mixed workload alternated the two simple requests against one WAF.
The table shows median allocations per request, excluding compilation.

| Workload | Before | After | Change |
| --- | ---: | ---: | ---: |
| CRSSimpleGET | 18 | 14.5 | -19.44% |
| CRSSimplePOST | 22 | 17 | -22.73% |
| Alternating GET and POST | 20.5 | 15.5 | -24.39% |
| CRSSimplePOST with active audit | 65 | 60 | -7.69% |
| CRSLargePOST | 317.5 | 339 | Inconclusive (p = 0.342) |

Time and allocated bytes did not differ significantly in these samples.
Large POST completed only six or seven requests per sample, with high
variance in both allocation count and volume.

A second run used GOMAXPROCS=1 to reduce variability in pool reuse.
Each version ran ten samples with fixed counts of 400 simple requests
or 24 large requests. These figures describe that configuration only.
The test matrix ran concurrently, so this run focuses on allocations.

| Workload | Allocations/op before | After | KiB/op before | After |
| --- | ---: | ---: | ---: | ---: |
| CRSSimpleGET | 18 | 14 | 7.498 | 6.686 |
| CRSSimplePOST | 21 | 16 | 9.169 | 8.342 |
| CRSLargePOST | 119 | 114 | 248.6 | 247.8 |

## References

- [ADR-0071](0071-empty-transformation-cache-at-phase-end.md)
- [ADR-0089](0089-private-match-storage.md)
- [ADR-0091](0091-crs-capture-and-request-storage.md)
- [ADR-0092](0092-crs-logging-phrases-and-buffers.md)
