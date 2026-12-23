# ADR-0089: Reuse private matches and batch short transformation results

- **Status:** proposed
- **Date:** 2026-12-23 (expected)
- **Version:** unreleased (post-v3.9.0)
- **PR:** No linked PR
- **Issue(s):** No linked issue
- **Deciders:** Pending review
- **Category:** Perf

## Context and Problem

Profiles of simple CRS requests after ADR-0088 still showed allocations in
MatchRule, nextMatch, key lookup, macro expansion and transformations. Most
matches stay inside the transaction. Callers can keep results obtained from
MatchedRules or an error log callback after the transaction closes.

## Decision Drivers

- Keep existing matches and their text valid across transaction reuse.
- Limit retained memory after unusually large requests.
- Preserve transformation flags, plugin overrides and phase cache limits.

## Considered Options

- Recycle every match. This can overwrite results held by callers.
- Grow storage geometrically. A prototype allocated more bytes when callers
  read MatchedRules on every request.
- Reuse fixed-size groups only while the transaction owns the results.

## Decision Outcome

Keep the first match and rule in individual slots. Allocate subsequent
records in fixed groups with stable addresses. Keep up to 16 groups per
kind for first matches, rules, extra matches and short lists. On close,
clear private entries and retain the rule slice only up to capacity 256.
When a nonempty slice or a rule reaches a caller, detach all match storage
on close. The caller can keep any part of the result.

Fold short ASCII lookup keys on the stack. Keep up to 48 macro parts on
the stack and share transaction text blocks for short setvar expansions
without applying the log length limit.

After four recorded matches, eligible built-in transformations can use
stack scratch for inputs up to 256 bytes. Copy results into append-only
1 KiB blocks for the phase. Drop the builder at phase end and on close.
Strings that escape the phase remain valid because published bytes are
never overwritten. Keep the original cache keys and byte accounting.
Register the short implementation alongside the regular one so replacing
a built-in through the plugin registry replaces both paths.

## Technical Discussion

No substantive technical discussion recorded.

## Consequences

A pooled transaction may retain cleared pages between requests. A short
string can keep its entire block alive. Requests that expose matches still
allocate fresh records. Large transformations use the regular implementation.

## References

- [ADR-0044](0044-prefix-transformation-cache.md)
- [ADR-0061](0061-transformation-cache-value-identity.md)
- [ADR-0071](0071-empty-transformation-cache-at-phase-end.md)
- [ADR-0087](0087-rule-evaluation-storage.md)
- [ADR-0088](0088-crs-request-allocations.md)
