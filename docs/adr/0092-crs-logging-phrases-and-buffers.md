# ADR-0092: Reduce CRS logging, phrase search and buffer allocations

- **Status:** proposed
- **Date:** 2026-12-24 (expected)
- **Version:** unreleased (post-v3.9.0)
- **PR:** No linked PR
- **Issue(s):** No linked issue
- **Deciders:** Pending review
- **Category:** Perf

## Context and Problem

After ADR-0091, profiling simple CRS requests showed that a disabled
logger formatted the transaction ID. Two dictionaries allocated iterators
to reject the same User-Agent. The shortest prefix in each bucket lost
information about longer phrases. Text blocks accounted for most of the
remaining allocated bytes. Buffered form parsing also registered a reader
and copied the body through a streaming buffer.

## Decision Drivers

- Keep the original match selection, capture bytes and plugin dispatch.
- Bound the work and storage of the phrase filter.
- Preserve logs, request strings and reader close semantics across pool reuse.

## Considered Options

- Share a context-free logger. A plugin can enable a retained child later.
- Use a shared bitset for each phrase length. Profiling found new collisions
  on ordinary argument names.
- Pool the published readers and string backing storage. Both may outlive
  their transaction.
- Defer formatting and reuse only private storage with a bounded lifetime.

## Decision Outcome

Store the ID in the silent logger. Add it to the context before deriving
a child with fields, output or a new level. Configured loggers keep their
existing behavior.

For dictionaries eligible for the extended filter, index the first 16
bytes or the whole phrase when shorter. Store up to 2048 folded signatures
and examine at most eight per candidate position. Any possible match,
overflowed bucket or unfinished chain falls back to the original matcher.
The extra scan remains limited to inputs of at most 128 bytes.

Use 1536-byte blocks for match text accumulated across phases and 768-byte
blocks for phase-local transformations. Index 32 recent results by length
and final byte, checking the entire string before reuse. Reset the cache
with its owner and leave previously published bytes immutable.

Pass in-memory forms to the built-in URL-encoded parser with a single
immutable copy. Keep the existing streaming path for files and replacement
processors. Close every reader on reset and retain only a cleared list
with capacity at most eight in the pooled body buffer.

## Technical Discussion

No substantive technical discussion recorded.

## Consequences

The two caches add 768 bytes of string headers per transaction on 64-bit
systems. Each extended index replaces an 8 KiB table with a 4 KiB head
table and eight bytes per indexed phrase, up to 16 KiB of entries.
A silent logger still allocates one wrapper. Published strings and
confirmed phrase searches can still allocate.

Go 1.27.5 on darwin/arm64 (Apple M3 Pro) ran ten alternating samples per
version against the local tree through ADR-0091. The benchmarks excluded
compilation and used 550 ms per sample, or 520 ms for serial audit output
to /dev/null. The table shows medians.

| Benchmark | Allocations/op before | After | KiB/op before | After |
| --- | ---: | ---: | ---: | ---: |
| CRSSimpleGET | 33.5 | 18 | 11.270 | 8.367 |
| CRSSimplePOST | 40 | 22 | 12.92 | 10.47 |
| CRSLargePOST | 359 | 341 | 670.6 | 657.4 |
| CRSSimplePOST with active audit | 83 | 65 | 30.39 | 26.88 |

Timing differences were inconclusive across all four scenarios. Large
POST allocations varied substantially, with a borderline result for
allocation count and no significant difference in allocated bytes.

## References

- [ADR-0090](0090-crs-audit-and-matching.md)
- [ADR-0091](0091-crs-capture-and-request-storage.md)
