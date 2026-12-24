# ADR-0094: Batch request metadata and generated transaction IDs

- **Status:** proposed
- **Date:** 2026-12-24 (expected)
- **Version:** unreleased (post-v3.9.0)
- **PR:** No linked PR
- **Issue(s):** No linked issue
- **Deciders:** Pending review
- **Category:** Perf

## Context and Problem

After ADR-0093, simple CRS requests allocated a raw request line, a
transaction ID and lowercase copies of control values. Decimal ports,
lengths and status codes also allocated small strings. Meanwhile the
transaction already owned partially filled text blocks.

## Decision Drivers

- Keep the original raw request line, URI parsing and error flags.
- Maintain ID validation and preserve the 19-letter random distribution.
- Let callers retain IDs and request metadata safely after Close.
- Keep small rule sets off the large text allocation path.

## Considered Options

- Rewrite a pooled ID buffer on every request. This could change IDs
  already published in matches, audit records or logs.
- Place IDs in the request text block. Retaining one ID could then pin
  unrelated request data.
- Use append-only storage dedicated to generated IDs and share the
  existing match text blocks for short metadata within a transaction.
- Replace all lowercase comparisons with EqualFold. A dotted capital I
  lowercases to ASCII i in Go but does not fold to it with EqualFold.

## Decision Outcome

Generate an ID after acquiring the transaction when the caller provides
no ID or validation rejects it. Keep the warning free of rejected input.
Draw each letter using the same random source and alphabet. Append those
letters to a dedicated builder with 256 bytes of initial capacity. Reset
the builder only when another ID cannot fit, leaving the old bytes valid.
Caller-supplied IDs and request fields never enter this builder.

Use the match text block for short request lines and decimal metadata
when a block is active or the previous request indicated a large batch.
Keep direct concatenation for small workloads and use standard conversion
for integers from 0 to 99. Capture the raw line before any URI processing.
Use 256-byte transformation blocks in the request header phase and 512
bytes in other phases. Keep the phase reset policy.

Compare rule engine and on/off values without allocating a lowercase
copy on the ASCII success path. Preserve the longer Unicode spelling of
DetectionOnly via the previous lowercase comparison and report invalid
input in its original form.

## Technical Discussion

No substantive technical discussion recorded.

## Consequences

A pooled transaction has one additional builder and can retain a page
of generated IDs. With 256 bytes, thirteen IDs share an allocation. A
retained ID can keep that page alive. A retained request line can keep
its transaction's block alive. A small request following a large one
can now allocate the first block earlier. Cold requests, long lines and
block rollover can still allocate.

Go 1.27.5 on darwin/arm64 (Apple M3 Pro) ran ten alternating samples per
version against the local working tree through ADR-0093. Compilation was
excluded. Samples ran for 550 ms, or 520 ms for serial audit output to
/dev/null. The mixed workload alternated simple requests on one WAF.

| Workload | Median allocations/op before | After | Change |
| --- | ---: | ---: | ---: |
| CRSSimpleGET | 15 | 6 | -60.00% |
| CRSSimplePOST | 18 | 10.5 | -41.67% |
| Alternating GET and POST | 16 | 8.5 | -46.88% |
| CRSSimplePOST with active audit | 61.5 | 52.5 | -14.63% |
| CRSLargePOST | 350 | 345.5 | Inconclusive (p = 0.896) |

Simple GET fell from 8.657 to 6.788 KiB/op (p = 0.011). Other byte
changes and all timing differences were inconclusive.

A second run with GOMAXPROCS=1 reduced pool variability. Each version
ran ten samples of 400 simple requests or 24 large requests. The test
matrix ran concurrently, so these results focus on allocation medians.

| Workload | Allocations/op before | After | KiB/op before | After |
| --- | ---: | ---: | ---: | ---: |
| CRSSimpleGET | 14 | 6 | 6.687 | 6.331 |
| CRSSimplePOST | 16 | 9 | 8.342 | 7.994 |
| CRSLargePOST | 114 | 107 | 247.8 | 247.4 |

## References

- [ADR-0063](0063-transaction-id-validation.md)
- [ADR-0071](0071-empty-transformation-cache-at-phase-end.md)
- [ADR-0075](0075-request-uri-percent-decoded.md)
- [ADR-0093](0093-crs-text-and-capture-reuse.md)
