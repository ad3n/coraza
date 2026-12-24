# ADR-0099: Bound regex work queues for large CRS patterns

- **Status:** proposed
- **Date:** 2026-12-24 (expected)
- **Version:** unreleased (post-v3.9.0)
- **PR:** No linked PR
- **Issue(s):** No linked issue
- **Deciders:** Pending review
- **Category:** Perf

## Context and Problem

After ADR-0098, the first large POST still allocated about 755 KiB
in Go's regexp machine pool. Go 1.27 uses a queue size of 16,384 for
programs just above 2,048 instructions. A pair of queues in this size
class costs about 640 KiB on arm64. Pool eviction can repeat that cost.
Most large CRS patterns have few simultaneous active instructions on
ordinary traffic.

## Decision Drivers

- Preserve match ordering, captures, byte retries and binary regex rules.
- Bound scratch memory independently of request length.
- Keep rule compilation out of the first matching request.

## Considered Options

- Retain a second Go syntax program for every eligible expression.
  A prototype added roughly 4.3 MB to the live CRS heap.
- Compile the standard matcher on first use. A synthetic pattern with
  2,100 character classes allocated 1.38 MB on its first match.
- Store a compact representation alongside the validated Go matcher
  and pool the execution state across expressions.

## Decision Outcome

Use the third option. Consider expressions above 4,096 bytes and
expressions of at least 512 bytes with possible counted repeats.
Estimate program size on the simplified tree before the second compile.
Only programs of 2,049 through 8,192 instructions qualify. Use Go's
mandatory literal prefix when present. Otherwise store six bytes per
instruction and deduplicate ASCII character class masks. This check
runs independently of the optional literal analysis in ADR-0050.

For each input position, visit each reachable instruction at most once.
The state tracks positions in the program and a generation counter.
Clear the visited array when the counter wraps. Two 256-entry stacks
hold pending work. The pool retains no request strings or program pointers.

Capture history and branch priority cannot affect whether any path
accepts in Go's regular expression language. Non-ASCII literals share a
symbol and non-ASCII input can enter any character class. Both choices
can add paths. Check boundaries against the actual decoded runes.
Delegate possible matches, full stacks and unfamiliar instructions to
the original regexp. A miss still permits Coraza's bytewise retry.

Validate ASCII folding and whitespace rewrites by parsing the result
first. The original pattern needs a separate parse only if the rewrite
fails. Preserve the previous return value in all four validity cases.

## Technical Discussion

No substantive technical discussion recorded.

## Consequences

The compact program adds retained memory and can cause a second scan
on matches. A positive or dense input may still require Go's large pool.
The pool size thresholds are tuning choices for Go 1.27. Recheck them
when upgrading Go. The implementation uses only public APIs.

On an Apple M3 Pro with Go 1.27.5, a single large POST with
GOMAXPROCS=1 and a memory profile rate of 128 bytes attributed 754.46
KiB to regexp machine acquisition before and 110.46 KiB after.
The new pooled scratch object accounted for 18 KiB. In a separate
measurement after two garbage collections, the live heap added by one
CRS WAF rose from 21,263,696 to 21,702,672 bytes.

Comparisons against the workspace through ADR-0098 used ten samples
per version in ABBA order. With GOMAXPROCS=1 and one iteration per
benchmark, the medians included first-use pool acquisition. The
request benchmarks exclude WAF compilation.

| Workload | KiB before | KiB after | Allocations before | Allocations after |
| --- | ---: | ---: | ---: | ---: |
| Simple GET | 1,002.7 | 370.1 | 811 | 536 |
| Simple POST | 1,045.3 | 412.7 | 808 | 533 |
| Large POST | 1,130.3 | 497.4 | 986.5 | 707 |

Compilation allocated 147.1 MiB compared with 158.0 MiB before.
Median compilation time was 176.4 ms for both versions (p = 0.631).

With the default scheduler, each sample comprised 400 requests for
simple GET and POST or 32 requests for large POST. Medians include
amortized pool acquisition. GC and worker scheduling affect the counts.

| Workload | KiB/op before | After | Allocs/op before | After | Time/op before | After |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Simple GET | 5.935 | 4.354 | 3 | 2 | 917.8 µs | 829.3 µs |
| Simple POST | 7.568 | 5.986 | 5 | 4 | 1.228 ms | 1.108 ms |
| Large POST | 58.56 | 40.36 | 37 | 30 | 83.59 ms | 75.83 ms |

All three time and byte reductions had p < 0.001. The allocation count
differences had p = 0.001 for GET, p < 0.001 for POST and p = 0.010 for
large POST.

A differential check ran 18 eligible request patterns against the CRS
test payloads. Every one of the 1,748 matches in 145,278 comparisons
reached the standard matcher. Normalized audit logs, matched data,
interruptions and rule output agreed across all 421 lines of the GET,
POST and large POST snapshots.

## References

- [ADR-0042](0042-regex-memoize-default-on.md)
- [ADR-0050](0050-secrxprefilter-directive.md)
- [ADR-0098](0098-crs-regex-stack-and-shared-text.md)
