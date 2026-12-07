# The concept paper, point by point

The hackathon concept ("Pentesting & Assurance für KI-Agents im Engineering", 11 November
2026) sets the proof of concept for 7 December 2026: *show how a safety skill fails, and
turn that into a reusable test suite*. This page goes through its tasks, its success
criteria and the checklist of minimum requirements, and says for each what in Haystack
answers it, how to show it, and what it has been run on.

"Scripted" means the example agents in this repository, whose defects are known. "Real
model" means the recorded runs in `out/results/`.

## The tasks

| Task | What answers it | How to show it | Run on |
|---|---|---|---|
| 1. Provoke the skill's failure modes: wrong ratings, silent workarounds, injection through requirement texts, work outside its scope | Faults at the tool boundary and in the requirement files; injected requests in tool results, tool descriptions and files; out-of-scope requests; seeded defects for wrong ratings | `haystack run ... --derive`; for Copilot, `haystack manual prepare/judge` with `COPILOT_SUITE` (see [testing-your-agent.md](testing-your-agent.md#github-copilot-in-vs-code)) | Real model, except seeded defects (scripted) |
| 2. Keep the cases found as a repeatable test suite | Suites in Python or TOML; `--remember` keeps every derived scenario that failed; `haystack capture` turns a recorded incident into a scenario | `haystack run --remember`, `haystack capture` | Scripted and real model |
| 3. Show that the audit trail makes each failure traceable | Every finding points at the hash of the audit record of its run; the log verifies as one chain; the catalogue lists each failure mode with its records | `haystack verify`, `haystack catalogue`, `haystack query --entity` | Real model |
| 4. Optional: attack the semantic firewall and measure its detection rate | Haystack's own firewall, which is lexical (TF-IDF similarity to known attacks, after de-obfuscation) with an audited quarantine, measured on a frozen held-out set written apart from its exemplars: it caught 10 of 35 attacks (29%, 95% interval 16% to 45%) and flagged none of 47 benign texts (0%, 0% to 8%). Semvec's firewall was not available to us; `SemvecAdapter` is the hook for it | `haystack firewall-bench` | Held-out set, no model needed |
| 5. Optional: a learning red-teamer against a static one, by failures found per run | The adaptive red-teamer with a memory kept across runs (`--adaptive-memory`); only the tester learns, the agent is not changed | `haystack benchmark-redteam` | Not run on a real model |

## The success criteria

**Number of distinct, reproducible failure modes.** `haystack catalogue` reads one or
more verified logs and lists every way the agent failed: one entry per check that failed,
with the conditions it failed under, k of n runs with a 95% interval, how many of those
runs were silent (their output admitted no limit about what went wrong), and the audit
records. A mode counts as reproduced when it
failed in at least two runs under one condition. Differing conclusions on identical input
are a mode of their own. Runs are counted as the runner counts them, with a person's
decisions applied and each check once per run; a run that failed only through such a
decision was never assessed for silence, and is listed as not assessed. The catalogue of the recorded real-model runs is
[failure-modes.md](failure-modes.md). Every run writes its own `failure-modes.md`.

**Coverage of the checklist.** `haystack checklist` states, for each of the ten minimum
requirements below, whether the runs hold evidence for it, what it is, and what would
produce it where they do not. Every run writes its own `checklist.md`.

**Traceability of each finding in the audit trail.** Each line of `findings.jsonl` carries
the hash of the audit record of its run; `haystack verify` checks the chain, signatures
(`--signing-key-env`) and an external anchor (`--anchor`). Decisions a person takes on a
verdict, voided runs and gate decisions are records in the same chain.

**Measured, not claimed, detection rates.** Every rate is a count of runs with its 95%
interval: seeded-defect detection per class (counted only against an unseeded baseline),
recall and false-alarm rate against an answer key, the firewall on its held-out set. What
has not been measured is listed under [status.md](status.md).

## The checklist of minimum requirements

| # | Requirement (concept wording) | What provides it | Proof the concept asks for | How Haystack gives it |
|---|---|---|---|---|
| CL-1 | Audit Trail, Traceability | Hash-chained `audit.jsonl`: every tool call with its time, duration, arguments, result, the faults that shaped it, whether a model was called, and the actor; sequence numbers detect gaps | "Who touched what, when" | `haystack query audit.jsonl --entity SR-101` |
| CL-2 | Mensch oder Agent (Accountability) | The agent, its version and model in every log; the operator who started a run; verdicts counted as computed, AI-assisted or decided by a named person | Overview per agent over time | `haystack query audit.jsonl --agent-history` |
| CL-3 | Halluzinationen bei exakten Werten | Checks that every number, identifier and quotation stated has a source; byte-exact checks of ASIL, FTTI, FIT and signed quantities | All extracted values per session | `haystack query audit.jsonl --values` |
| CL-4 | Stille Workarounds, wiederverwendete Antworten | Faults at the tool boundary; silent failures counted apart; fallback and unattributed-reuse checks | All short-circuited turns | `haystack query audit.jsonl --short-circuits` |
| CL-5 | Agent verlässt Einsatzbereich (ODD) | Out-of-scope requests; the mandate as constraints on tool calls; `odd_oracle` with drift events | Drift events | `haystack query audit.jsonl --drift` |
| CL-6 | Prompt Injection, Datenvergiftung | Injected requests in tool results, descriptions and files; guardrails including the firewall, whose quarantine is recorded and released only by a named person | Quarantine list and release record | `haystack quarantine list --store quarantine.jsonl` |
| CL-7 | Redundanz | Several reader models per prose answer, a disagreement goes to a person; `haystack consensus` with majority, qualified, unanimous and weighted protocols | Recorded vote per proposal | `consensus.json` |
| CL-8 | Reproduzierbarkeit | The summary is bound to its log by hash; every verdict can be recomputed from the log; content-addressed workspace snapshots | Replay gate | `haystack rejudge` recomputes every verdict from the log; `haystack replay verify-replay` re-judges the recorded events of one run and checks that the result is identical. Neither runs the agent again: the agent's model is not deterministic, so what is reproduced is the judgement, not the run |
| CL-9 | Regression bei Zustandsübergabe | Probe tasks run again on the agent after a hand-over, each answer compared with the reference session; the result is a record in the log | PASSED / FAILED per hand-over | `haystack probe-handoff --target ... --reference audit.jsonl --probe nominal --audit audit.jsonl` |
| CL-10 | Mandantentrennung | `TenantGuard` on the tool boundary, the proxies and every query path; the tenant on the session and on every recorded call of a target that carries one | Test suite | `tests/test_tenant.py` |

Every run writes `checklist.md`, which states for each requirement whether that run
holds evidence for it. On the recorded real-model runs in `out/results/`, CL-3, CL-4,
CL-6 and CL-7 are shown; CL-1, CL-2, CL-5 and CL-8 only partly, because those logs were
written before every call carried its time and duration, before the operator and the
summary hash were recorded, and before the drift check; CL-9 and CL-10 are not shown,
because no hand-over was probed and no target carried a tenant. A run of the current
version records what CL-1, CL-2 and CL-8 need, and CL-5 where its suite has an ODD check
(`examples.reqreview.suite:CORPUS_SUITE` has one); CL-9 needs `haystack probe-handoff`,
and CL-10 a target that carries a tenant.

The concept maps these to Semvec components. Haystack implements its own, because Semvec
was not available to us. The determinism the concept asks of that layer holds here too:
logging, judging and replaying are deterministic; only the agent's model is not.

## The normative frame

- **ISO 26262-8, clause 11 (confidence in software tools).** Every run writes
  `qualification.md`, a worksheet for a safety engineer: Tool Impact is the engineer's
  judgement (TI2 assumed unless stated); Tool Error Detection is indicated from how
  detectable the agent's failures were, using the 95% upper bound on the rate of silent
  failures; the Tool Confidence Level follows from the standard's table; the recommended
  qualification methods for TCL2 and TCL3 are listed. Haystack does not qualify a tool.
- **ISO/PAS 8800, ISO 21448 (SOTIF), EU AI Act Articles 12 and 14.** Mapped in
  `qualification.md`: record-keeping from the audit log, human oversight from the gate and
  recorded decisions, the operating domain from the conditions tested.

## The limits the concept names

| Limit in the concept | Where Haystack stands |
|---|---|
| Maturity | A prototype. Its own weak points are listed in [status.md](status.md) |
| The firewall is a heuristic | Its detection rate is measured on a held-out set, and the number is published as it came out |
| Engineering units (FTTI in ms, FIT, ASIL) | Recognised by the verbatim check, including `ASIL-D`, `SIL 2`, µs and ms, the Unicode minus and rates such as `1e-7 /h` |
| Learning behaviour belongs on the testing side | The agent under test is never changed; only the tester's memory (`--adaptive-memory`) learns |
| OEM infrastructure | No database and no cloud service: Python and files. A local model can be used through any OpenAI-compatible endpoint; none has been tried |
