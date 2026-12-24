# ADR-0097: Share immutable body text and full-span regex captures

- **Status:** proposed
- **Date:** 2026-12-24 (expected)
- **Version:** unreleased (post-v3.9.0)
- **PR:** No linked PR
- **Issue(s):** No linked issue
- **Deciders:** Pending review
- **Category:** Perf

## Context and Problem

After ADR-0096, the 10,000-byte value in CRSLargePOST was copied while
parsing its immutable form. Go regexp machines still allocated on pool
misses, and a successful regex with a single outer capture allocated
submatch indexes even when both captures had identical spans. Audit
part C and response processing read in-memory buffers through temporary
readers. The raw processor made a second length string.

## Decision Drivers

- Preserve the original matching engine, prefilter setting and capture bytes.
- Keep raw audit content independent of processor output and respect the
  memory limit, including when the body spills to disk.
- Preserve argument limits, decoding order and plugin dispatch.
- Keep published strings valid after phase cleanup and transaction close.

## Considered Options

- Run MatchString before extracting captures on long inputs. A 22-iteration
  large POST trial still used 58 allocations per operation and successful
  matches would require two regex executions.
- Keep all form fields as slices of the original body. A tiny retained key
  could then keep a large allocation alive.
- Reuse immutable spans selectively and pool temporary file-read storage.

## Decision Outcome

Use the existing syntax walk to recognize one outer capture, including
a capture between start and end anchors. Require a positive minimum
length. FindString then supplies both TX.0 and TX.1. Retain submatch
extraction for repeated, partial, optional or nested groups. Keep Go's
machine pools under the standard library's control.

When transaction text storage is active, an unescaped form component
can share the immutable body if the remaining content is at most 4096
bytes. Copy small fields into transaction blocks and clone other plain
fields. The existing decoder still handles percent signs and plus signs.

If request headers have filled over half a doubled match block, let
the body phase append up to 512 bytes of short transformations to
transaction text. Allow up to 2048 bytes on the first spill, subject to
the prior size hint. Weight the last byte differently in the slot index
to reduce collisions between results with swapped ends. Check the full
string on every hit and clear the phase's references as before. Format
lengths of 100 or more directly into short text storage when available.

Use a single immutable snapshot for buffered raw requests and responses.
Read in-memory FULL_REQUEST content directly. Reuse published request
text for audit part C only after comparing it to the raw bytes. A file
snapshot uses a section reader and the existing WAF copy pool. Clear
the scratch buffer before returning it. Connector readers retain their
existing independent cursors and close behavior.

## Technical Discussion

No substantive technical discussion recorded.

## Consequences

The first spill may reserve more bytes for a request with little subsequent
work. A retained dominant field can retain up to 4096 additional bytes of
form content. Comparing an existing audit body costs a linear scan on
equal inputs. Cold regex machines, nontrivial submatches and published
body strings can still allocate.

Go 1.27.5 on darwin/arm64 (Apple M3 Pro) ran ten samples per version,
alternating in ABBA order against the workspace through ADR-0096.
Compilation was excluded. The fixed-count run used GOMAXPROCS=1 to
limit variation from regex pools. Other checks ran concurrently, so
this run compares allocations only.

| Workload | Iterations per sample | Allocations/op before | After | KiB/op before | After |
| --- | ---: | ---: | ---: | ---: | ---: |
| CRSSimpleGET | 400 | 4 | 4 | 6.144 | 6.144 |
| CRSSimplePOST | 400 | 6 | 5 | 7.651 | 7.526 |
| CRSLargePOST | 24 | 54 | 48 | 106.87 | 96.94 |
| Alternating GET and POST | 400 | 5 | 4 | 7.140 | 7.015 |

In isolated warmed tests, a successful single full-span group used zero
allocations, down from one with both prefilter settings. Repeated and
nullable controls still allocated once. A 96,000-byte body in a WAF
without CRS used 4 allocations per response transaction (previously 9),
4 for a raw request (10) and 13 for a raw request with an ABCZ audit
snapshot (39).

With the default scheduler, ten 550 ms samples per version gave these
medians. The serial audit workload used 520 ms and /dev/null.

| Workload | Allocations/op before | After | p for allocations | KiB/op before | After |
| --- | ---: | ---: | ---: | ---: | ---: |
| CRSSimpleGET | 4 | 3 | 0.038 | 7.207 | 6.418 |
| CRSSimplePOST | 6 | 5 | 0.008 | 8.771 | 8.931 |
| CRSLargePOST | 234.5 | 267.5 | 0.382 | 516.5 | 633.3 |
| Alternating GET and POST | 5 | 4 | 0.015 | 7.949 | 7.718 |
| CRSSimplePOST with active audit | 47 | 46.5 | 0.277 | 24.45 | 24.68 |

The short default runs showed no significant timing or byte changes.
Large POST results varied substantially with roughly seven iterations per
sample. An 80-iteration allocation profile with GOMAXPROCS=1 no longer
attributed allocations to form unescaping or the length transformation
in that workload. The standard regex engine still allocated machine
queues and threads.

A follow-up kept the default scheduler and fixed each of ten samples
per version at 32 large POSTs. Median allocations fell from 85.5 to
70.5 per operation and bytes from 189.6 to 175.3 KiB per operation
(both p = 0.001). Time went from 86.91 to 86.59 ms (p = 0.353).

## References

- [ADR-0010](0010-raw-body-processor.md)
- [ADR-0050](0050-secrxprefilter-directive.md)
- [ADR-0071](0071-empty-transformation-cache-at-phase-end.md)
- [ADR-0091](0091-crs-capture-and-request-storage.md)
- [ADR-0096](0096-crs-large-form-storage.md)
