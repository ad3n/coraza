# ADR-0091: Reduce allocations for captures, request parsing and matched names

- **Status:** proposed
- **Date:** 2026-12-24 (expected)
- **Version:** unreleased (post-v3.9.0)
- **PR:** No linked PR
- **Issue(s):** No linked issue
- **Deciders:** Pending review
- **Category:** Perf

## Context and Problem

Profiles after ADR-0090 showed repeated submatch index allocations for
whole-input header captures. Request processing also built temporary
argument slices, folded header names twice and copied every header to
measure the request. Rule evaluation repeatedly assembled the same TX
names and short macro results.

## Decision Drivers

- Preserve original capture bytes, request variables and argument order.
- Enforce the argument limit while parsing, including repeated keys.
- Keep text returned to plugins and callers valid after transaction reuse.

## Considered Options

- Pool regex index slices. Go's regexp API allocates its own result.
- Reuse writable byte buffers for returned strings. Captures and log data
  can remain visible after a transaction closes.
- Use direct captures for the two known whole-input patterns and share
  immutable strings in bounded caches owned by the existing transaction
  pool or compiled rules.

## Decision Outcome

For the exact dotall expressions `.*` and `^.*$`, capture the original value
as TX.0 when capture is enabled. Both are greedy with no subgroups and
cover the full input in either anchor mode. Keep the normal regex path
for other patterns, including explicit flag changes.

Build REQUEST_LINE by concatenation. Split a slash-prefixed target directly
when it has no percent escapes or control bytes, after existing fragment
and CONNECT handling. Retain the original parser and error recovery for
other forms. Deliver decoded arguments in order to a callback. Unescaped
components may share a query or form string up to 4096 bytes. Larger
inputs keep the previous copying behavior to bound retention.

Use stored header byte and value counts for FULL_REQUEST_LENGTH, including
three separator bytes per line. Share folded spellings of common header
names and preserve the original key. Store up to 256 literal TX names of
at most 128 key bytes per rule group. Look them up by exact spelling.
Handle other names with the transaction cache.

TextBlocks remembers eight immutable strings by length modulo eight.
Compare the entire result before a hit. Clear references on reset and
release the builder's backing storage. Previously returned strings can
still be read. Dynamic TX assignments can share folded key storage
without changing the original spelling used by the collection.

## Technical Discussion

No substantive technical discussion recorded.

## Consequences

The two text caches add 256 bytes of string headers per transaction on
64-bit platforms. Each may retain sections of older blocks until reset.
The compiled TX name table adds bounded memory per rule group. General
regex captures and published strings can still allocate.

The baseline was the local tree through ADR-0090. Go 1.27.5 on an Apple
M3 Pro under darwin/arm64 ran ten alternating samples per version with
compilation excluded. Each sample had a 550 ms budget, or 520 ms with
native serial audit output to /dev/null. Medians are shown below.

| Benchmark | Allocations/op before | After | KiB/op before | After |
| --- | ---: | ---: | ---: | ---: |
| CRSSimpleGET | 68 | 33 | 15.014 | 9.946 |
| CRSSimplePOST | 88 | 40 | 18.33 | 13.28 |
| CRSLargePOST | 395.5 | 351 | 673.8 | 669.5 |
| CRSSimplePOST with active audit | 131 | 82 | 34.69 | 28.99 |

Allocation and byte reductions were significant for the simple requests.
The large POST results and timing changes were inconclusive.

## References

- [ADR-0075](0075-request-uri-percent-decoded.md)
- [ADR-0076](0076-rx-anchors-whole-value.md)
- [ADR-0089](0089-private-match-storage.md)
- [ADR-0090](0090-crs-audit-and-matching.md)
