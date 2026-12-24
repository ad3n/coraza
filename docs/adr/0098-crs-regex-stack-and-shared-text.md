# ADR-0098: Bound regex search work and reuse transaction text

- **Status:** proposed
- **Date:** 2026-12-24 (expected)
- **Version:** unreleased (post-v3.9.0)
- **PR:** No linked PR
- **Issue(s):** No linked issue
- **Deciders:** Pending review
- **Category:** Perf

## Context and Problem

After ADR-0097, the first large POST spent about 755 KiB on Go regexp
machine acquisition and 661 KiB growing a backtracking job stack.
Ordinary regex execution reuses this state. A fresh worker or pool
eviction can incur the cost again. In GET processing, phase two also
copied transformed text already present in the transaction builder.

## Decision Drivers

- Keep Go's engine, capture ordering and original prefilter configuration.
- Preserve phase cleanup, transaction isolation and retained strings.
- Avoid depending on private pool layouts or controlling the Go scheduler.

## Considered Options

- Add another pool around compiled regexes. Memoization already shares
  the expressions and Go owns their execution state.
- Change one greedy class run. Profiling then attributed the same 661 KiB
  allocation to another pattern with the same kind of run.
- Prefer a mandatory delimiter at each position only when the class
  cannot match it. Reuse immutable bytes in the active text block.

## Decision Outcome

For Go patterns up to 256 bytes, inspect the syntax tree already parsed
for capture and byte analysis. A concatenation starting with a greedy
class plus or star can try exiting the loop first when all continuations
must start with a literal outside that class. An intervening optional
ASCII class star must also be disjoint. For alternatives, require the
proof for every branch. Decline folded literals and unknown shapes.

If a character still belongs to the run, the continuation cannot start
there. At the first character outside the class the run cannot continue.
This leaves exactly the same possible exit position for each start.
Trying the exit first lets the engine discard failed jobs incrementally.
Validate the original expression first. Only substitute the compiled
variant if the serialized tree parses back identically and compiles.
Use the original expression for the prefilter, minimum length and
character versus byte policy. The binary regex engine is unchanged.

Phase two can share the active doubled block even on a bodyless request.
Use eight offsets for shared results of 32 to 256 bytes. Verify bounds
and every byte on a hit. Clear offsets on spill and reset. Only numeric
sizing hints survive reuse. Raise the regular block request from 1600
to 1728 bytes so the doubled block can hold the measured 3445 bytes
for GET. An unpredicted spill on a bodyless request starts at 512 bytes.

## Technical Discussion

No substantive technical discussion recorded.

## Consequences

Selected patterns incur another compile at rule load. The Go runtime
can still allocate machine queues, and patterns with overlapping
continuations retain their original behavior. Each text builder gains
16 bytes of offsets. A retained string can keep up to 3456 bytes alive
in the first match block. Different requests can still need extra blocks.

On Go 1.27.5, darwin/arm64, Apple M3 Pro, the single-request large POST
profile fell from 1,835,472 to 1,158,336 allocated bytes. The 661 KiB
job stack growth disappeared. Machine acquisition still used about
755 KiB. Over 64 requests with one processor, profiles reported 52,072
and 41,494 bytes per operation and 22 allocations per operation in both.

A separate fixed-count comparison against the workspace through ADR-0097
used ten samples per version in ABBA order with GOMAXPROCS=1. Compilation
was excluded. Verification jobs ran concurrently, so this comparison
covers allocation only.

| Workload | Iterations per sample | Allocations/op before | After | KiB/op before | After |
| --- | ---: | ---: | ---: | ---: | ---: |
| CRSSimpleGET | 400 | 4 | 3 | 6.144 | 5.895 |
| CRSSimplePOST | 400 | 5 | 5 | 7.526 | 7.528 |
| CRSLargePOST | 24 | 48 | 48 | 96.93 | 69.39 |

With the default scheduler, ten samples per version in ABBA order
gave the following medians. Each sample used 400 requests, or 32 for
large POST. Compilation was excluded.

| Workload | Allocations/op before | After | KiB/op before | After |
| --- | ---: | ---: | ---: | ---: |
| CRSSimpleGET | 5 | 4 | 8.412 | 8.071 |
| CRSSimplePOST | 6 | 6 | 9.795 | 9.644 |
| CRSLargePOST | 79.5 | 77 | 179.7 | 117.3 |
| Alternating GET and POST | 5 | 5 | 9.283 | 9.283 |

The GET allocation count fell 20% (p = 0.004). Large POST allocated
34.71% fewer bytes (p < 0.001), while its allocation count difference
was inconclusive (p = 0.362). Simple POST bytes fell 1.55% (p = 0.026)
in this run and rose 0.02% in the single-processor comparison. No
timing difference was statistically significant.

## References

- [ADR-0042](0042-regex-memoize-default-on.md)
- [ADR-0050](0050-secrxprefilter-directive.md)
- [ADR-0071](0071-empty-transformation-cache-at-phase-end.md)
- [ADR-0096](0096-crs-large-form-storage.md)
- [ADR-0097](0097-crs-body-text-and-regex-captures.md)
