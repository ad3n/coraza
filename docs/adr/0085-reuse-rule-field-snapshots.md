# ADR-0085: Reuse the transaction's rule field buffer

- **Status:** proposed
- **Date:** 2026-12-23 (expected)
- **Version:** unreleased (post-v3.7.0)
- **PR:** No linked PR
- **Issue(s):** No linked issue
- **Deciders:** Pending review
- **Category:** Perf

## Context and Problem

Rule evaluation reads collections before evaluating operators and actions.
Previously each read assembled a slice of interfaces and match objects.
Repeated reads of the same collection produced short-lived allocations,
including for rules that did not match. Actions can update collections, so
each rule still needs a snapshot of the current values.

## Decision Drivers

- Reduce allocations on the request path without changing variable selection.
- Preserve snapshots when actions or plugins modify the transaction.
- Keep phase and transaction cleanup bounded.

## Considered Options

- Keep allocating independent match data for every lookup. This also serves
  callers that retain collection results, but makes the engine allocate for
  data it uses only while evaluating the current rule.
- Iterate directly over collection storage and evaluate operators during the
  walk. Operators and actions can write to that storage, so this would change
  what a rule sees.
- Copy fields into a reusable slice of values for internal rule evaluation.

## Decision Outcome

Reuse a slice owned by the transaction's existing pool. Snapshot values before
evaluation, return the slice after the rule finishes reading it, and copy
successful matches into their own match records. The public collection APIs
continue to return independent results. Each phase clears the slice, and drops
its backing array when capacity exceeds 64 values. Transaction cleanup also
clears any buffer left by an unfinished phase.

The transaction also reuses its phase timing map. The target exclusion map is
created on the first target removal. Rules without target removals therefore
avoid allocating that map.

## Technical Discussion

No substantive technical discussion recorded. The proposal is based on the
allocation profile of `BenchmarkCRSSimpleGET` and the CRS request benchmarks.

## Consequences

- Repeated field reads can run at zero allocations once the buffer has capacity.
- Growing the buffer and creating externally visible matches can still allocate.
- The engine and public collection methods share the same selection semantics.
  The variable profiles and CRS suite exercise both literal and regex selectors,
  counts, and exclusions.

## References

- [ADR-0039](0039-bulk-allocate-matchdata.md)
- [ADR-0071](0071-empty-transformation-cache-at-phase-end.md)
