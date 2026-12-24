# ADR-0096: Reduce allocations for CRS headers and large forms

- **Status:** proposed
- **Date:** 2026-12-24 (expected)
- **Version:** unreleased (post-v3.9.0)
- **PR:** No linked PR
- **Issue(s):** No linked issue
- **Deciders:** Pending review
- **Category:** Perf

## Context and Problem

After ADR-0095, request header transformations occupied a separate
256-byte block. The large form benchmark submitted a 10,000-byte value.
Eleven phrase lookups copied input into iterators, three multiMatch rules
decoded the same value and a byte-oriented regex retry allocated a
temporary UTF-8 buffer. Single-digit macro changes also replaced shared
numeric cache entries.

## Decision Drivers

- Preserve match selection, captured bytes and the order of multiMatch results.
- Keep the phase cache limit and release phase references promptly.
- Separate reusable scratch space from text that consumers can retain.
- Measure large requests separately since regex pool activity varies across runs.

## Considered Options

- Share a single lookup table between header transformations and match
  messages. An initial trial displaced useful entries and complicated cleanup.
- Return a pooled byte slice as a string. Callers can retain a match after
  the transaction closes, so the buffer cannot safely be recycled.
- Keep lookup tables independent and share a bounded part of the append-only
  builder. Pool only temporary regex input and avoid redundant work on large forms.

## Decision Outcome

Header transformations can append up to 256 bytes to an active transaction
builder. The phase owns its lookup slots and clears them and the builder
reference at phase end. A regular match block requests 1600 bytes, so a
doubled first block fits the measured 3141 bytes of GET text. Round the
second block hint to 128 bytes, always reserving enough for the next write.
Only numeric size hints survive transaction reuse.

Use a separate 16 KiB scratch pool for byte-oriented regex retries on
513 through 8192 input bytes. Each byte takes at most two UTF-8 bytes.
Map captures back to the original value and clear the used scratch bytes
before returning the buffer. Larger inputs keep the existing exact-size
allocation. The regex engines and SecRxPreFilter setting are unchanged.

Extend the existing phrase prefix check to inputs up to 16 KiB.
Possible matches still use the original selection and capture logic.
Parse single ASCII digit arguments directly, preserving the empty
significant digits of zero and the existing overflow comparison.

Cache one built-in standard Base64 decode for cacheable multiMatch inputs
of 257 through 16384 bytes. Compare the entire input, report the same
changed flag and evaluate every subsequent transformation. Plugin
overrides and the extended decoder take their own paths. Charge the input
and maximum output length against the same 4 MiB phase budget as the
prefix cache. Reset both at phase end and transaction close.

## Technical Discussion

No substantive technical discussion recorded.

## Consequences

A retained short result can keep a 3200-byte block alive. Cold requests
can pay for a larger first allocation. Dense phrase prefix hits can add
scan work before the full matcher runs. Each pooled large scratch buffer
can retain 16 KiB until pool eviction. The single decode entry can retain
input backing storage until phase cleanup. Standard regex pools, published
strings, large bodies and interruptions can still allocate.

Go 1.27.5 on darwin/arm64 (Apple M3 Pro) ran ten samples per version
against the working tree through ADR-0095, alternating in ABBA order.
The fixed-count run used GOMAXPROCS=1 to limit variability from
regex pools and worker migration. Some verification jobs ran in parallel,
so these results describe allocations only. Compilation was excluded.

| Workload | Iterations per sample | Allocations/op before | After | KiB/op before | After |
| --- | ---: | ---: | ---: | ---: | ---: |
| CRSSimpleGET | 400 | 5 | 4 | 6.299 | 6.144 |
| CRSSimplePOST | 400 | 7 | 6 | 7.683 | 7.651 |
| CRSLargePOST | 24 | 105 | 54 | 247.4 | 106.9 |
| Alternating GET and POST | 400 | 6 | 5 | 7.172 | 7.140 |

An isolated warmed byte-retry miss at 513, 7500 and 8192 bytes went
from one allocation to zero. At 8193 bytes it still allocated once.
The large POST allocation profile showed one 8192-byte decoded buffer
per request, down from three. The phrase iterator had previously copied
eleven large values per request.

With the default scheduler, ten 550 ms samples per version gave the
following medians. The serial audit case used 520 ms and /dev/null.

| Workload | Allocations/op before | After | KiB/op before | After |
| --- | ---: | ---: | ---: | ---: |
| CRSSimpleGET | 6 | 4 | 8.174 | 6.604 |
| CRSSimplePOST | 8.5 | 6.5 | 10.203 | 9.412 |
| CRSLargePOST | 366 | 247.5 | 775.2 | 518.6 |
| Alternating GET and POST | 7 | 6 | 8.249 | 9.828 |
| CRSSimplePOST with active audit | 50.5 | 49 | 27.10 | 27.03 |

All five allocation count reductions were significant (p <= 0.016).
GET and large POST showed significant byte reductions (p = 0.008 and
0.009). The mixed byte increase was inconclusive (p = 0.075), as were
the other byte changes and all timing changes. Median large POST time
went from 89.26 to 89.92 ms (p = 0.436).

## References

- [ADR-0071](0071-empty-transformation-cache-at-phase-end.md)
- [ADR-0092](0092-crs-logging-phrases-and-buffers.md)
- [ADR-0093](0093-crs-text-and-capture-reuse.md)
- [ADR-0095](0095-crs-events-forms-and-captures.md)
