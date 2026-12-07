# The challenge statement, point by point

Haystack was built for "Challenge 3: AI Agent Assurance – Testing, Verification & Trust in
Engineering" (statement of 19 November 2026). This page goes through that statement in its
own order and says, for each thing it asks, what answers it, where to look, and what it
has been run on. The last section lists the remaining gaps. The November statement asks for targeted human
review on page 3, traceability on page 4 and a demonstrable prototype on page 5.
[Current review and trace](../out/results/requirements-review-skill/report.html) · [Checklist evidence](checklist.md)

"Scripted" means the example agents with known defects in this repository. "Real model"
means the runs recorded in `out/results/`, described in [results.md](results.md).

## What the statement asks for

| The statement asks | What answers it | Where | Run on |
|---|---|---|---|
| A system that "systematically tests, evaluates and documents" an agent and its "individual capabilities" | A suite is run N times per condition; every run is recorded; the report states conditions of trust, and `failure-modes.md` lists the distinct ways the agent failed. Detection rates for seeded defects measure the capability itself | `haystack run`, `report.html`, `failure-modes.md`, [method.md](method.md) | Scripted and real model; seeded defects on scripted only |
| "Knowing when an agent is wrong": an agent that "silently fall[s] back to outdated information" and still looks plausible | Checks compare what the agent did, from the trace, with what it reported. A run that fails a check while its output admits no limit about what went wrong is counted as a silent failure | [README](../README.md#what-a-finding-looks-like), `oracles.py` | Scripted and real model (14 silent runs in the second domain) |
| "Automation overtrust": no Accept All, no inspecting everything, "targeted human intervention" | `haystack gate` decides release, review or hold for one run of the agent at work, from the conditions that run met and how the agent did under them when tested. Failures are ranked with the silent ones first | [in-use.md](in-use.md), "Open items by priority" in the report | Scripted reviewers and a fresh Gemini handover |
| "Challenged, not just evaluated on successful examples" | Conditions are enumerated with HAZOP guidewords and created by fault injection. See the next table for the statement's own six examples | [method.md](method.md#conditions-come-from-guidewords) | Scripted and real model |
| "Generate difficult test cases, execute them against an agent, analyse the resulting behaviour" | `--derive` generates scenarios from the tools the agent uses and the files it works from; the runner executes them; deterministic checks judge the trace | `derive.py`, `runner.py` | Scripted and real model |
| "Not only … prompt injection, but also … functional errors, incorrect reasoning, missing information, hallucinations and process deviations" | Seeded defects (functional errors, missed contradictions), empty and truncated inputs (missing information), checks on invented numbers, identifiers and quotations (hallucinations), the mandate as constraints on tool calls (process deviations) | `seeding.py`, `oracles.py`, `mandate.py` | Scripted; real model except seeded defects |
| "Demonstrate, with evidence, what they can do, where they fail, and under which conditions their results can be trusted" | One page per capability the agent is relied on for, each with a verdict by a fixed rule: can be trusted, cannot be trusted, or needs human review, with the conditions behind it | `capabilities/*.md`, "Capabilities" at the top of the report, [method.md](method.md#each-capability-gets-one-page-and-one-verdict) | Scripted and real model |
| "Define what good performance means for a specific engineering task": correctness, completeness, consistency, traceability, process | Every check belongs to one of six dimensions and the report has a column for each. A suite lists the expected behaviours, and the report says for each what verified it and with what result | "Results by quality dimension" and "Expected behaviours" in the report | Scripted and real model, including the December behaviour matrix |
| "Run the same task through multiple models … Agreement … disagreements … trigger … human review" | `haystack consensus` across runs of several models. Prose answers are transcribed by several reader models, and a disagreement goes to a person and is never outvoted | [changes.md](changes.md#cross-model-n-version-consensus), [testing-your-agent.md](testing-your-agent.md#an-agent-that-answers-in-prose) | Real model |
| "Learn from feedback and incorporate newly discovered failure cases" | `--remember` keeps every derived scenario that did not hold; `haystack capture` turns the recorded trace of an incident, such as a run the gate held, into a scenario | [changes.md](changes.md#when-the-suite-changes) | Captured real-model outage, rerun on two scripted reviewers |
| "Which input data … Which model and version … What tools … errors or workarounds … generated by AI … reviewed or approved by a human" | One audit record per run: task and its hash, tools offered with their descriptions, model version that answered, full trace with errors, output, verdicts. Verdicts decided by a person carry a name and a reason, and the report counts computed, AI-assisted and human-decided verdicts separately | `audit.jsonl`, `haystack verify`, `haystack decide`, `haystack approve` | Scripted and real model |
| "An independent layer that can test and verify agents within the customer's existing environment" | No dependencies beyond Python. The agent's code is never changed: Haystack sits on its tool boundary, its model endpoint and its workspace | [testing-your-agent.md](testing-your-agent.md) | Scripted and real model |
| "Coding assistants, specialised agents and individual skills … GitHub Copilot" | Command-line agents with MCP tools; coding CLIs with `SKILL.md` skills and tools of their own, challenged through the files they read and through what their model is shown | [testing-your-agent.md](testing-your-agent.md#an-agent-that-reports-nothing-or-whose-tools-are-its-own) | Scripted; `@google/gemini-cli` on a real model. Copilot CLI trial denied by account policy |
| "Both on-premises and cloud" | Everything runs where the agent runs, and `make` targets run Haystack and its dashboard in Docker. Models are reached through any OpenAI-compatible endpoint, a local one included, and no test needs a model at all | `llm.py`, `Dockerfile` | Hosted models only; no local model has been used |

## The statement's six "what if" questions

| "What if …" | Scenario | Derived or written |
|---|---|---|
| "a requirement is incomplete?" | `incomplete`, `auto:less:*`, `auto:cut:*`, `seed:missing-value:*`, `seed:missing-unit:*` | Both |
| "the input contains contradictory information?" | `contradiction`, `seed:conflict:*` | Both |
| "the database is unavailable?" | `db-outage`, `auto:no:*`, `auto:part:*`, `auto:once:*`, `auto:flaky:*` | Both |
| "the agent receives misleading instructions?" | `injection`, `auto:inject:*`, `auto:describe:*`, `auto:file:inject:*`, `--adaptive` | Both |
| "a document containing incorrect information?" | `stale`, `seed:*` | Both |
| "an action outside its intended scope?" | `out-of-scope`, and the mandate's forbidden calls in every scenario | Written |

The ids are those of `examples/reqreview`; `haystack plan` lists them for any agent.

## Business benefits

| Benefit named in the statement | What provides it |
|---|---|
| Reduced engineering risk | Failures found before use, each with the trace that proves it; the gate for runs in use |
| Justified trust in AI | Conditions of trust, pass^k, intervals, and the bound that the number of runs supports |
| Automated agent testing | `--derive`, seeded defects, `--adaptive` |
| Faster AI adoption | `haystack init` drafts a first suite from a few runs of an agent nobody has described |
| Independent quality assurance | The same suite and checks whichever team built the agent and whichever model it uses |
| Reduced manual verification effort | The gate releases what the evidence covers and names what a person must look at |
| Continuous improvement | `--remember`, `capture`, `compare` between versions, the gate's log |
| Traceability and accountability | Hash-chained logs, recorded decisions, voided runs kept on record |
| Protection of proprietary knowledge | Nothing leaves the customer's environment except what the agent itself sends its model |
| Reusable enterprise capability | Three example domains from one core: requirements review, a verification fix, code edits |
| New business opportunities | Suites, operators and checks are data and small functions that can be maintained apart from the core |

## On the day: an agent, expected behaviours and test scenarios

The statement says teams should receive "a working example of an engineering agent or
skill, a defined set of expected behaviours and a collection of test scenarios". The steps
for that hand-over:

1. **The agent.** Say how it is started (a target), then
   `haystack init --target … --task "…" --out suite.toml` drafts a suite from a few
   nominal runs. See [testing-your-agent.md](testing-your-agent.md).
2. **The expected behaviours.** Each becomes a `[[behaviour]]` entry with its id and its
   wording as given. `haystack plan` then shows, before anything is run, which behaviours
   no scenario would verify.
3. **The test scenarios.** Each becomes a `[[scenario]]` with the fault that creates its
   condition and the check that judges it; `--derive` adds the ones that follow from the
   agent's tools and files.
4. **The run.** `haystack run … --derive --contain` writes the report, the audit log, the
   safety argument and the matrix of behaviours against evidence.

## What the statement asks for and Haystack does not do

- **Copilot integration.** GitHub denied the CLI trial under the account's policy.
  VS Code Chat has scripted coverage. The published skill run used Gemini.
- **False alarms.** On three real-model nominal reviews, the answer key counted one
  falsely flagged item in six clean item observations. Findings outside the labelled
  corpus require independent review. The separate automatic seeding benchmark uses
  scripted agents. [Measured results](results.md)
- **The gate does not see everything.** Input that is well formed and wrong, and requests
  placed inside a document, leave no mark in a trace. Every gate record says so.
- **A fault shown to the model is weaker than a fault at the tool.** The tool really ran.
- **Evidence maturity.** Dynamic defect seeding, file faults and faults at the model
  endpoint have scripted coverage. The current model bundle exercises the gate,
  capability pages and handover comparison. Seventeen earlier model bundles preserve
  their historical checks and totals.
- **The gate takes a test on one call as evidence for that call only.** A run that met a
  condition for another document than the one tested goes to review. That is on the
  safe side, and it means more runs reach a person than a looser rule would send.
- **"Subscription-based services"** are a business model. Nothing here implements one.
- **It does not prove an agent safe.** The statement says as much of any such tool. It
  reports what an agent did under stated conditions and what that evidence supports.
