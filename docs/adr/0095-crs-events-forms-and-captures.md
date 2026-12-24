# ADR-0095: Reduce allocations for debug events, forms and binary captures

- **Status:** proposed
- **Date:** 2026-12-24 (expected)
- **Version:** unreleased (post-v3.9.0)
- **PR:** No linked PR
- **Issue(s):** No linked issue
- **Deciders:** Pending review
- **Category:** Perf

## Context and Problem

After ADR-0094, simple CRS requests still allocated a transaction logger
to emit disabled events. Short URL-encoded bodies had a separate string
allocation and repeated POST requests often used a second match block.
The byte-oriented regex engine built a submatch slice for a successful
capture even when the expression had no subgroups.

## Decision Drivers

- Keep logger context, custom logger overrides and retained loggers valid.
- Preserve form order, aliases, argument limits and immutable body strings.
- Keep the prefilter directive independent of capture extraction.
- Distinguish empty matches from misses and preserve all capture bytes.

## Considered Options

- Reuse exported logger wrappers. A caller can retain a wrapper and enable
  it after the transaction closes.
- Publish the body buffer directly. Its bytes may change on the next request.
- Combine three 1536-byte blocks after consecutive large requests. Go
  rounded 4608 bytes up to 4864. A fixed-count POST trial saved an
  allocation but increased total bytes per request by 2.32%.
- Defer creation of a retained logger, share immutable transaction text and
  use a single-match API when the pattern guarantees a nonempty result.

## Decision Outcome

The engine emits events through the current transaction logger. Actions
and macros use an internal event helper with a fallback to DebugLogger
for other transaction states, including wrappers overriding that method.
The public accessor still provides a logger with the original ID when
a caller derives a child. Explicitly configured loggers retain their level,
fields and output.

When match batching is active, copy built-in in-memory URL-encoded forms
up to 256 bytes into match text storage. Keep an independent copy for
longer bodies. The parser preserves an already correct body length.
Streaming and replacement processors keep their existing dispatch.

Keep the 3072-byte maximum for the first match block. When a doubled
first block needed just one additional block, use the bytes written in
that second block to size the next transaction's second allocation.
Round up in 256-byte units and cap it at 1536 bytes. Further spills use
the regular size and cancel the hint for the next request. Only size
hints survive reset. Phase-local storage still resets after each phase.

For binary regexes without subgroups, inspect the byte matcher syntax
tree at compile time. Use FindString only when all matching paths must
consume a byte. Other expressions retain FindStringSubmatch, including
assertions and optional alternatives. Leave the standard library regex
machine pool and the SecRxPreFilter setting unchanged.

## Technical Discussion

No substantive technical discussion recorded.

## Consequences

A retained short form or match can keep up to 3072 bytes of backing
text alive. A larger request following a smaller spill can need an
additional block. Binary patterns without subgroups may incur an
additional syntax parse on compilation. The ordinary regex engine can
still allocate when its internal pools need replenishment.

Go 1.27.5 on darwin/arm64 (Apple M3 Pro) ran ten alternating samples
against the local working tree through ADR-0094. Compilation was excluded.
Samples used 550 ms, or 520 ms for active serial audit output to /dev/null.
The mixed workload alternated the simple requests on one WAF.

| Workload | Median allocations/op before | After | Change |
| --- | ---: | ---: | ---: |
| CRSSimpleGET | 7 | 5.5 | -21.43% |
| CRSSimplePOST | 11 | 8.5 | -22.73% |
| Alternating GET and POST | 9 | 8 | -11.11% |
| CRSSimplePOST with active audit | 53 | 51 | -3.77% |
| CRSLargePOST | 323.5 | 349 | Inconclusive (p = 0.723) |

Median POST time with active audit decreased from 1.551 ms to 1.493 ms
(p = 0.035). The other timing differences and all byte changes were
inconclusive. A separate allocation check for a successful
binary character-class capture measured one allocation with submatch
extraction and zero with direct capture, with the prefilter both on and off.

To check the variance in large POST allocations, a second run used
GOMAXPROCS=1 and ten samples per version with fixed iteration counts.
Other tests ran concurrently, so this run compares allocations only.

| Workload | Iterations per sample | Allocations/op before | After | KiB/op before | After |
| --- | ---: | ---: | ---: | ---: | ---: |
| CRSSimpleGET | 400 | 6 | 5 | 6.331 | 6.300 |
| CRSSimplePOST | 400 | 9 | 7 | 7.994 | 7.683 |
| CRSLargePOST | 24 | 107 | 105 | 247.4 | 247.4 |

## References

- [ADR-0050](0050-secrxprefilter-directive.md)
- [ADR-0071](0071-empty-transformation-cache-at-phase-end.md)
- [ADR-0092](0092-crs-logging-phrases-and-buffers.md)
- [ADR-0093](0093-crs-text-and-capture-reuse.md)
- [ADR-0094](0094-crs-request-metadata.md)
