# ADR-0086: Reuse collection storage and formatted time in pooled transactions

- **Status:** proposed
- **Date:** 2026-12-23 (expected)
- **Version:** unreleased (post-v3.9.0)
- **PR:** No linked PR
- **Issue(s):** No linked issue
- **Deciders:** Pending review
- **Category:** Perf

## Context and Problem

Allocation profiles for `BenchmarkTransactionBodyRead` and `BenchmarkCRSSimpleGET`
showed repeated work in timestamp formatting, transaction log context, collection
writes and macro expansion. The WAF already pools transactions, so these paths
can reuse storage without introducing a second pool shared by requests.

## Decision Drivers

- Keep rule results, collection order, captures and log context unchanged.
- Release request strings when returning a transaction to its pool.
- Keep retained storage bounded and avoid locks on the request path.

## Considered Options

- Retain a slice per key. This would keep arbitrary request keys alive or
  require a separate list of free slices for every collection.
- Keep a bounded slice of single values in each collection. Limit each view
  to capacity one so adding a second value cannot overwrite a neighboring key.
- Pool builders for macros. An expanded string may outlive the transaction.
  Reusing its backing array would require an extra copy or risk changing it.

## Decision Outcome

Each map reuses storage for its first 128 single-value insertions between
resets. Further insertions use independent slices. Reset clears the used
slots and key references, and releases oversized key lists. The transaction
keeps one formatted time snapshot keyed by Unix second and location. Each
checkout restores all time variables from that snapshot or refreshes it.

The built-in silent logger defers adding the transaction ID until a caller
requests the logger or changes its level. Configured loggers keep their
existing behavior. Short macros expand their tokens once into a fixed local
array and concatenate the nonempty results. Longer macros keep the streaming
builder. Returned strings and match records remain independent of pooled
storage.

## Technical Discussion

No substantive technical discussion recorded.

## Consequences

Warm transactions can reuse the clock and collection storage without
allocating. The first use, a change of second, a generated ID, a configured
logger and escaping results can still allocate. Each active collection can
retain storage for a small set of entries even when the next request is smaller.

## References

- [ADR-0039](0039-bulk-allocate-matchdata.md)
- [ADR-0071](0071-empty-transformation-cache-at-phase-end.md)
- [ADR-0085](0085-reuse-rule-field-snapshots.md)
