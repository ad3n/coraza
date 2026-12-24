# ADR-0100: Reuse bounded regex queues for byte matching and large POSTs

- **Status:** proposed
- **Date:** 2026-12-24 (expected)
- **Version:** unreleased (post-v3.9.0)
- **PR:** No linked PR
- **Issue(s):** No linked issue
- **Deciders:** Pending review
- **Category:** Perf

## Context and Problem

ADR-0099 reduced cold allocations for the largest Go regex programs.
On a large form POST, a 1,839-instruction pattern still triggered the
2,048-entry queue class. A 1,724-instruction binary pattern had a similar
cost. Shorter patterns also used machine queues on long inputs. Bytewise
retries expanded non-ASCII bytes into UTF-8 before checking for a match.

## Decision Drivers

- Reduce queue initialization and scanning costs on long form values.
- Keep byte and character interpretations separate, including invalid UTF-8.
- Keep the original engines responsible for match priority and captures.
- Avoid retaining request data in a pool.

## Considered Options

- Cover only the next queue size class. A threshold of 512 instructions
  reduced cold allocations but left much of the large POST runtime intact.
- Reuse the same bounded state for smaller expressions and for binary
  programs, retaining separate compilers and input decoding.
- Recycle form and Base64 output buffers. Published strings can outlive
  the transaction, which makes reuse unsafe.

## Decision Outcome

Extend the compact execution path from ADR-0099 to eligible Go programs
above 16 instructions and binary programs above eight instructions.
Keep the 8,192-instruction ceiling, stack overflow fallback and single
pool. These cutoffs are performance choices based on CRS benchmarks.
The optional SecRxPreFilter analysis remains separately configurable.

For Go byte retries, advance by one byte per symbol and run the exact
matcher on expanded input only when a match remains possible. A prefix
in the expanded encoding may differ from the original bytes, so skip
that shortcut for retries.

For binary rules, ask the binary engine for its literal byte prefix.
Translate the binary compiler's instructions explicitly and use its
own character class membership for ASCII. Treat assertions as passable
and allow newline on the wildcard path. This can admit extra candidates.
The binary engine confirms every possible match. Unknown instructions
disable the optimization for that program.

Reuse the syntax tree from successful whitespace or case rewrite
validation when the default mode prefix cannot affect its meaning.
Parse the wrapped expression again under multiline mode or for a
potential wildcard dot. Always compile the original wrapped matcher.
Reserve builder capacity for rewrites, write ASCII ranges directly
and skip folding if no lowercase i can appear in the mode flags.

## Technical Discussion

No substantive technical discussion recorded.

## Consequences

On Go 1.27.5, darwin/arm64, Apple M3 Pro, a large POST profile with
GOMAXPROCS=1 and a 128-byte sampling rate attributed 109.46 KiB to Go
machine acquisition and 86.07 KiB to binary machine acquisition before
the change. Neither appeared in the new profile. Go's backtracking
state still required about 36 KiB and the pooled scratch object 18 KiB.
Matches and dense programs can still incur machine acquisition and a
second scan.

With a live CRS WAF after two collections, the measured heap increase
was 22,008,736 bytes compared with 21,702,816 bytes previously. The
extra program storage is shared by users of the same memoized pattern.

Ten samples per version in ABBA order compared the workspace through
ADR-0099 with this change. A single iteration with GOMAXPROCS=1
included cold pool acquisition. Request timing excludes compilation.

| First request | KiB before | KiB after | Allocations before | Allocations after |
| --- | ---: | ---: | ---: | ---: |
| Simple GET | 370.0 | 166.0 | 535.5 | 319.5 |
| Simple POST | 412.7 | 208.6 | 533 | 318.5 |
| Large POST | 497.4 | 237.7 | 708 | 324 |

Compilation allocated 144.0 MiB compared with 147.2 MiB before.
The timing difference was inconclusive (205.1 ms before, 207.0 ms
after, p = 0.436).

With the default scheduler, each sample comprised 400 requests for
simple GET and POST or 32 for large POST. Medians include amortized
pool initialization. All nine reductions had p < 0.001.

| Workload | KiB/op before | After | Allocs/op before | After | Time/op before | After |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Simple GET | 4.895 | 3.965 | 2.5 | 1 | 874.0 µs | 598.5 µs |
| Simple POST | 6.632 | 5.598 | 4 | 3 | 1,150.9 µs | 777.7 µs |
| Large POST | 57.00 | 30.27 | 50 | 16 | 79.04 ms | 30.68 ms |

Three isolated misses (a long ASCII value, a bytewise retry and a
binary expression) each measured zero allocations with a warm pool
over 100 runs of testing.AllocsPerRun. Request processing still
allocates, including the immutable body string and decoded Base64.

A temporary differential check compared 166 Go and nine binary request
expressions on 8,529 CRS and synthetic inputs. All 1,492,575 decisions
agreed, including 26,828 matches. The reference performed 22,982 byte
retries. All 421 normalized lines of audit, rule, match and interruption
output agreed for the three benchmark requests.

## References

- [ADR-0050](0050-secrxprefilter-directive.md)
- [ADR-0096](0096-crs-large-form-storage.md)
- [ADR-0099](0099-crs-sparse-regex.md)
