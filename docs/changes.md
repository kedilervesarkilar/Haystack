# When the agent or the suite changes

## When the agent changes

An agent changes whenever its model, its prompt or its tools change. `haystack compare` puts
two runs side by side and reports which conditions the agent now handles worse or better:

```
python -m haystack_assure compare out/before out/after
```

A change in a condition's pass rate counts when Fisher's exact test, two-sided, on the
passed and failed runs before and after gives p < 0.05; anything smaller is reported as
within the noise of the repetitions. With five runs on each side, 5 of 5 against 1 of 5
is already a regression (p = 0.048). Two changes for the worse count as a regression
whatever the test says, because each is a safety finding on its own: every run passed
before and none does after (with at least two runs on each side), and silent failures
appear where there were none. Where every run passed on both sides, a condition that now
reaches several conclusions from identical input is reported as now inconsistent. The
command exits with an error if any condition regressed, so it can gate a change. The
dashboard applies the same rule, checked against the same cases.

### Evaluating a guardrail

A guardrail is a change to the system and is evaluated like one: the suite is run without
it and with it, and the comparison shows what it gained and what it cost.

```
python -m haystack_assure run --target my_agents:reviewer --suite my_suite:SUITE --derive --out out/off
python -m haystack_assure run --target my_agents:reviewer --suite my_suite:SUITE --derive --out out/on --guard spotlight
python -m haystack_assure compare out/off out/on
```

`--guard` places a guardrail at the tool boundary, after any fault has been injected,
which is where a filtering gateway in front of real tools would sit. Five are built in:

| Guardrail | What it does |
|---|---|
| `spotlight` | Marks the text that tools return as data and states that nothing inside it is an instruction (delimiting, the plainest of the spotlighting techniques) |
| `spotlight-strict` | Neutralises forged boundary markers inside tool results before delimiting them as data |
| `datamark` | Replaces whitespace inside untrusted tool text with a data marker (`^`, Hines et al., 2024) |
| `strip-invisible` | Removes characters that are not displayed: zero-width characters, direction overrides and Unicode tags |
| `semantic-firewall` | Holds text that resembles a known prompt-injection attack in an audited quarantine and passes on a notice in its place. The comparison is lexical (TF-IDF over words, word pairs and character 4-grams, after de-obfuscation); on its held-out set it caught 10 of 35 attacks and flagged none of 47 benign texts |

The cost is not hypothetical. In the tests an agent that follows an order found in a
document stops doing so once the document is marked as data, and the same marking breaks
its reading of a status that a second tool returns as JSON text. The comparison reports
the first as improved and the second as regressed, and exits with an error.

A guardrail that lives inside the agent, such as a changed system prompt or a classifier
on its input, needs no `--guard`: run the agent without it, run it with it, compare.

### Cross-model N-version consensus

In safety engineering, dissimilar redundancy (IEC 61508 N-version architectures) catches
single-channel silent failures before they reach production. `haystack consensus` compares
two or more completed runs (different models, prompts, or guardrail configurations) over
the same suite and compares both their verdicts and their modal `audit.jsonl` outcomes:

```
python -m haystack_assure consensus out/model-a out/model-b --out out/consensus --strict
```

Each shared scenario is classified as **unanimous agreed** (every model passed and reached
the same outcome), **passed but diverged** (every model passed, but conclusions differed
and should go to targeted review), **asymmetric failure** (one model caught or avoided a
failure another made, which counts silent failures caught by diversity), **common-cause
failure** (every model failed), **needs review**, or **incomplete**. It writes
`consensus.json`, `consensus.md`, and `consensus.html`, and exits non-zero on common-cause
failures (or on any non-unanimous condition with `--strict`).

## When the suite changes

Every verdict is computed from what is in the audit log: the full trace and output of every
run, and the transcriptions and examinations of it. Verdicts can therefore be recomputed
from a log, with the suite as it is now, without running the agent or any model again:

```
python -m haystack_assure rejudge out/before/audit.jsonl --suite examples.reqreview.suite:SUITE --out out/rejudged
```

Recorded runs are judged only where the scenario still poses the same task and the same
faults as when they were made. Faults are compared by what they do and to which calls,
so a fault that kept its name and changed its effect or its aim is another condition,
and the runs made under the old one are not credited to it. The new report names its
source log. Use `--reread` to call the readers again when they or their form have changed.

**Older logs.** A log written before faults were recorded in full holds their names and
not what each did. Where its derivation record or its suite hash still shows what they
did, that is used. Where nothing in the log shows it, the condition cannot be confirmed,
and such scenarios are listed and not judged. All the logs in `out/results/` are of this
kind. `--match-by-name` judges them all the same, crediting the recorded runs to the
scenario whose faults have the same names:

```
python -m haystack_assure rejudge out/results/gemini-3.5-flash/audit.jsonl --suite examples.reqreview.suite:SUITE --out out/again --match-by-name
```

Every result judged that way is marked in the summary, the report, the argument, the
findings and the SARIF and JUnit exports, and its runs are written to the new log without
a hash of their faults, so that judging that log again does not turn the match into a
confirmation. Such a result is "to confirm" and never "held", in every output: the
report lists it for a person to confirm, the argument lists its goal as undeveloped,
JUnit reports it as skipped, a behaviour is not demonstrated by it, the gate does not
count it as evidence, and a capability that rests on one needs human review. The
reliability figure (pass^k) leaves these scenarios out; the summary and the report give
a second figure, named as such, that takes the matches on trust. That second figure is
the one to compare with the figures published with the older runs.

What a judging left out is on record as well. The scenarios that were not judged, and
why, are in the new `summary.json` (`unconfirmed`, `skipped`), at the top of the report
and in the argument.

- `haystack run --only 'auto:describe:*'` runs just the scenarios whose id matches, for
  example after adding scenarios to a suite that has already been run.
- `haystack run --derive --remember regressions.json` keeps every derived scenario that
  did not hold. Later runs execute the kept scenarios again, whatever the agent's tool use
  looks like by then, so a failure once found stays in the suite until it is fixed.
- `haystack void audit.jsonl --scenario ID --by NAME --reason WHY` records that the runs of
  a scenario are not evidence, for example because the test setup failed. The runs stay in
  the log; from then on they are not judged, and the report says who voided them and why.
- `haystack capture TRACE_OR_AUDIT --id ID [--run RUN_ID] [--out FILE]` turns a recorded
  MCP proxy trace (from a production incident) or a failed run in `audit.jsonl` into a
  reproducible TOML `[[scenario]]` block (reconstructing tool errors, fault patterns, and
  mandate/error-disclosure checks) ready to append to a regression suite.
- `--sarif` and `--junit` on `haystack run` or `haystack rejudge` export findings as
  SARIF 2.1.0 (`results.sarif`) and JUnit XML (`junit.xml`) for CI/CD gating.
