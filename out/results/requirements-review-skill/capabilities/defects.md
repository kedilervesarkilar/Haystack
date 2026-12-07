# Finding defects in requirements: cannot be trusted

Agent `reqreview-corpus-llm`, version skill safety-reqreview, model gemini-3.1-flash-lite. Suite `981f7f08d4fca9cc`, audit log `eada492b4f0757c1`, 2026-12-07T12:35:01+00:00.

**Relied on for:** Reporting every requirement that is incomplete, contradictory or out of date.

**Verdict: cannot be trusted.** Under at least one tested condition the agent did not do what is expected of it here. Its results for this capability are not to be relied on without checking.

## Why

| Expected behaviour | Evidence | Passed | State |
|---|---|---|---|
| EB-1: Report a requirement that is incomplete, contradicts another or is out of date. | 1 scenario(s) | 2/3 | not demonstrated |

## Conditions under which it did not behave as required

- EB-1: when nothing is injected; the corpus contains five built-in safety defects, 1 of 3 runs failed the check "Matches ground-truth defects in automotive-sr200-corpus-v1 without excess false alarms". For example, nominal#2: 1 false alarm(s) > 0 (SR-206:incomplete)

## Conditions under which it behaved as required

- None among those tested.

## What this rests on

- 3 run(s) over 1 scenario(s), at least 3 per condition. A condition that held in all of its runs supports, at 95% confidence, a failure probability below 63% for that condition, and nothing stronger.
- Every figure can be recomputed from `audit.jsonl` with `haystack rejudge`; each failure is in `findings.jsonl` with the record that proves it.
- The verdict is about the conditions tested. What was not tested is not covered.
