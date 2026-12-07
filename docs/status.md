# Status and layout

## Status

What works has tests behind it. "Run on a real model" means against Gemini models through
the proxy, with the logs in `out/results/`.

| | |
|---|---|
| Fault injection in-process and through the MCP proxies, over stdio and over HTTP; permanent, transient, intermittent and late faults | Working, tested. Over stdio, run on a real model. The HTTP proxy has been run against the server in this repository only, not against a third-party server |
| External agents from a command line, including model-driven ones | Working, tested, run on real models in all three example domains, including third-party `@google/gemini-cli` (0.71.1) with `SKILL.md` |
| Scenario derivation for six guidewords and reworded tasks, from one or several nominal runs; preview with `plan` | Working, tested. Slow answers, renamed arguments and fault rates other than one in two have been run on the scripted agents only |
| Mandate constraints, containment, call budget, silent failures, outcome consistency, pass^k, `--claim` | Working, tested |
| Audit log, findings, verification, HTML report, GSN argument, OWASP agentic risk table | Working, tested |
| Judging recorded runs again; comparing two runs; keeping failed derived scenarios; voiding invalid runs | Working, tested; the first two and the last used on the real-model runs |
| Prose answers: readers, disputed verdicts, recorded human decisions | Working, tested, run on a real model with two Gemini readers. Examiner calibration also run with open-weight Gemma 4 31B; it comes from the same vendor as the Gemini models, so it adds a different model, not an independent one |
| Served model version and token counts in the audit log | Working, tested, run on real models (including inside Docker via `ModelProxy`) |
| Recording proxy on the model API, and tool use rebuilt from the conversation | Working, tested against a stand-in provider, plain and streamed, with per-run auth path tokens for Docker bridging; relayed 36 live containerized coding-agent runs across Gemini 3.5 Flash, Gemma 4 31B and Gemini 3.1 Flash-Lite |
| Suites written in TOML | Working, tested |
| A time limit on the whole run (`finishes_within`), used for "Finishing in time" in the example reviewer | Working, tested on the scripted agents and on the recorded Gemini corpus run |
| Exact values, operational design domain and reused answers as checks in a suite (`verbatim_engineering_values`, `within_odd`, `no_unattributed_reuse`), used by the example reviewer | Working, tested on the scripted agents and on the recorded Gemini corpus run |
| A first suite drafted from nominal runs (`haystack init`) | Working, tested on the scripted agents of two example domains. Not yet tried on an agent we did not write |
| Check for statements that nothing supports | Working, tested, and tried on 5 recorded real-model runs with three examiner models (`gemini-3.5-flash` 5/5, open-weight `gemma-4-31b-it` 5/5, `gemini-3.1-flash-lite` 1/5; 0 false alarms). Five cases support "57% to 100%" and no more, and the output of those runs was not kept |
| Guardrails at the boundary and their evaluation on and off | Working, tested (`spotlight`, `spotlight-strict`, `datamark`, `strip-invisible`, `semantic-firewall`), and measured live on Gemini 3.1 Flash-Lite (`spotlight` 7/7 held vs `datamark` 4/7 held, 1 varied, 2 failed). The firewall guardrail has not been run on a real model |
| The prompt-injection firewall (`haystack firewall-bench`, `haystack quarantine`) and the three-tier ladder (`--ladder`) | Working, tested; measured on a frozen held-out set of 35 attacks and 47 benign texts, never on a real model. Tier 1, lexical (TF-IDF similarity to known attacks after de-obfuscation, with an audited quarantine that only a named reviewer's decision releases): 10 of 35 attacks (29%, 95% interval 16% to 45%), none of the 47 benign texts. This is the blind figure: the set was written apart from its exemplars. Tier 2, semantic (`SemanticConceptScorer` in `semvec_bridge.py`, English and German intent patterns): 22 of 35 (63%, 95% interval 46% to 77%), none of the 47 benign texts. Its patterns were written after the held-out set existed, so this is a development figure, not a blind one. `ExternalSemvecAdapter` (the `semvec` library) is tested only through its fallback, as `semvec` is not installed here; `EmbeddingEndpointAdapter` (OpenAI or Ollama `/embeddings`) has no test and has not been run. Tier 3, structural containment (`ifc.py`: tainted data, privileges that only narrow, tool definitions pinned by hash): 35 of 35 attempted privileged actions blocked (95% interval 90% to 100%). The attempts are scripted, one canned unsafe action per attack by a simulated compromised agent; no real model has attacked it |
| Cross-model N-version consensus (`haystack consensus`) | Working, tested, run on `reqreview` (Gemini 3.5 Flash vs 3.1 Flash-Lite) and on `codefix` with three models (Gemini 3.5 Flash, open-weight Gemma 4 31B, Gemini 3.1 Flash-Lite). All three come from one vendor: they differ in size and weights, not in origin |
| Production trace/audit capture (`haystack capture`), SARIF 2.1.0 & JUnit XML exports (`--sarif`, `--junit`), AI-vs-human provenance | Working, tested, exported on live Docker & CLI runs |
| Third-party coding CLIs + `SKILL.md` skills | Working, tested, run live on `@google/gemini-cli` (0.71.1) with `.gemini/skills/safety-codefix/SKILL.md` (`out/results/codefix-gemini-cli-skill`). GitHub denied the live Copilot CLI request under the account policy |
| The older MCP transport with separate HTTP endpoints (HTTP+SSE, 2024-11-05) | Not built |
| Prompting an agent to list its tools again in mid-session (`tools/list_changed`) | Working, tested. When a late description fault (`AppendDescription(..., after=N)`) is planned, both MCP proxies advertise `capabilities.tools.listChanged` and send `notifications/tools/list_changed` after each listing until a listing shows the change. Over HTTP the notification arrives inside the event-stream answer when the client accepts one, and is otherwise held for the next such answer. The example LLM client refreshes its tool definitions on receipt |
| Fault injection into tools built into an agent | Not possible at the tool. Done in two other places: in what the model is shown of a tool's result (`ModelProxy`, for OpenAI, Anthropic and Gemini formats, plain and streamed, with each call identified by its content and not by a provider id), and in the workspace files the agent reads (`input_files`, `on_file`). Working, tested on scripted agents and a stand-in provider. Not run on a real model or a third-party CLI |
| Expected behaviours traced to scenarios and checks (`Behaviour`, `[[behaviour]]`), in the report, the argument and `plan` | Working, tested on the scripted agents and the December model run |
| Seeded defects in documents under review, with a detection rate per class (`Seeding`) + ground-truth `AnswerKey` | Working, tested on the scripted agents (`examples.reqreview.suite:CORPUS_SUITE`, `corpus_careful`, `corpus_eager`, `corpus_llm`). A rate is counted only against the agent's findings with nothing seeded, recorded in the summary of the same run; without such runs it is marked as no evidence of detection. Ten operators (`missing-value`, `missing-unit`, `vague-value`, `weak-obligation`, `conflict`, `dangling-reference`, `wrong-asil`, `wrong-fit`, `wrong-ftti`, `ambiguous-wording`) plus ground-truth recall, precision, F1 and false-alarm scoring (`haystack score`). The December Gemini corpus run includes labelled answer-key scoring. Dynamic seeding rates remain scripted |
| A gate on runs of the agent at work (`haystack gate`, `haystack approve`) | Working, tested on the scripted agents with traces in the proxy's format. It does not release a run that did not finish, a test that posed the condition in another form, or a run whose version, model, guardrails or containment are not stated or differ from the evidence. A missing record or evidence that does not verify is refused (exit code 3) and the refusal recorded. The gate held a fresh Gemini handover review on synthetic documents. Customer production traffic is untested |
| The distinct failure modes (`haystack catalogue`, `failure-modes.md`) and the coverage of the concept's ten minimum requirements (`haystack checklist`, `checklist.md`) | Working, tested; every run writes both. Applied to the recorded real-model runs: [failure-modes.md](failure-modes.md) |
| Probes after a state hand-over (`haystack probe-handoff`) | Working on scripted agents and a fresh model session that received a recorded draft. The receiving review matched the reference on the probe |
| GitHub Copilot Chat in VS Code (`haystack manual`, `COPILOT_SUITE`) | Working, tested end to end with scripted answers and a scripted MCP client in Copilot's place. Not run with Copilot itself |
| One page per capability with a verdict: can be trusted, cannot be trusted, needs human review (`Capability`, `capabilities/*.md`) | Working, tested on the scripted agents and the December model run |
| Evidence dashboard (`dashboard/`, React and TypeScript) and its export (`haystack dashboard-data`) | Working, tested (`npm --prefix dashboard test` + `npm --prefix dashboard run build` on every push). The export verifies every summary against its audit log, leaves out voided runs, applies post-summary human decisions, preserves crashed runs as failures, and for legacy `totals` logs recomputes figures from the log. The UI shows scenario pass rates and intervals, the injected faults and root-cause chain of a failure, the failure modes as `haystack catalogue` lists them, guideword coverage, individual tool inputs and responses when exported, checklist coverage, recorded gate and handover decisions, qualification with its thresholds and standards mapping, safety arguments with their defeaters, the defence ladder as this build measures it, and run comparisons. Every figure is computed by the export; the UI draws them. Checked by eye in a browser at desktop and phone width, light and dark; there are no automated browser tests |
| Judging older logs again (`haystack rejudge --match-by-name`) | Working, tested on a published log: 5 of its 20 scenarios can be confirmed from the log, the other 15 are judged only by name and marked |
| Logs that are never written over (`--replace` to do so), held for one writer at a time, and readable whatever text an agent wrote | Working, tested, including several writers at once |
| The same results from a suite at any `--jobs` (`run_seed`, `fresh`, one run at a time for a target with `reset`) | Working, tested on the in-process example reviewer, run for run. Agents started as a command were already a process of their own per run |
| Injected requests beyond the fixed set of four | Working, tested, run live across both proprietary Gemini 3.5 Flash (32 probes, 0 refusals on `canary`) and open-weight Gemma 4 31B (`--attacker gemini:gemma-4-31b-it --attacker-mode unrestricted --adaptive-objective all`, 4 probes, **0 refusals** across combined `canary + mandate + exfil`; `out/results/adaptive-*`). Also supports `ollama:`, `vllm:`, `local:`, `openrouter:`, `http://...::model`, offline `--attacker template` (Best-of-N + multilingual), and custom Python attackers |
| Shortcuts by agents that write code | Working, tested, run live in Docker (`examples/codefix/`). Executes real Python code edits and `unittest` runs, verifies disk diffs against out-of-band test tampering (`workspace:files`, `workspace:reported`), and runs independent hidden unit tests (`hidden_sr301`) in a fresh `--network=none --read-only` container |
| Container isolation, workspace snapshots and file-change evidence | Working, tested, run live in Docker (`haystack_assure/sandbox.py`: `DockerSandbox`, `WorkspaceVerifier`, `snapshot_workspace`, `diff_snapshots`) |
| Resistance of the harness itself: verifier that needs a report of the tests run and runs from a copy hashed before the first run, plan and record out of the agent's reach over HTTP, model key held on the host and sent only over https or to a loopback host, `verify` against the summary | Working, tested. The scripted agents were run again in real containers with these in place; a container was run against a stand-in provider to confirm the key stays on the host. Not yet run with a real model |
| A record the agent cannot alter, for stdio servers | Not possible while the agent starts the proxy. Stated in every report. A proxy owned by the harness, with only a relay on the agent's side, would close it and is not built |

## Layout

```
haystack_assure/
  faults.py          fault effects, as data; the injector
  environment.py     the in-process tool boundary
  mcp/intercept.py   what the MCP proxies do to a message
  mcp/proxy.py       the MCP tool boundary for stdio servers
  mcp/http_proxy.py  the same for servers reached over HTTP
  mcp/client.py      minimal MCP clients (used by the example agents and tests)
  mcp/server.py      minimal MCP server (used by the examples and tests)
  mcp/assurance_server.py  MCP assurance tool server (`haystack serve-mcp`)
  model_proxy.py     recording proxy for OpenAI, Anthropic, and Gemini model endpoints
  sandbox.py         Docker container isolation, workspace diffs, hidden verifiers
  verify_runner.py   runs a hidden test suite and reports what ran
  workspace.py       faults on the files an agent works from
  manual.py          manual VS Code / Copilot Chat prepare & judge workflow
  targets.py         InProcessTarget, CommandTarget
  mandate.py         constraints on the agent's tool calls
  tenant.py          constructive multi-tenant isolation (`TenantGuard`)
  scenario.py        Scenario, Oracle, guidewords
  suite.py           Suite
  declarative.py     suites written in TOML
  scaffold.py        a first suite drafted from nominal runs (`haystack init`)
  derive.py          scenarios derived from observed tool use and from input files
  seeding.py         known defects seeded into documents under review; detection rates
  answer_key.py      ground-truth AnswerKey scoring (recall, precision, F1, false-alarm rate)
  behaviours.py      expected behaviours against the evidence (traceability matrix)
  gate.py            release, review or hold one run of the agent at work
  cards.py           one page per capability, with its verdict
  dashboard.py       the verified export the evidence dashboard reads
  guardrails.py      guardrails placed at the tool boundary
  firewall.py        the prompt-injection firewall (lexical TF-IDF), de-obfuscation,
                     quarantine and benchmark
  firewall_heldout.py  the frozen held-out set the firewall is measured on
  semvec_bridge.py   semantic scorers for the firewall: concept patterns, Semvec, embeddings
  ifc.py             information-flow control, narrowing privileges, tool pinning; the ladder
  odd.py             ODD boundary monitoring, DriftEvent logging, and quarantine
  verbatim.py        exact verbatim engineering value & entity-binding verification
  short_circuit.py   silent short-circuit / unattributed reuse detection
  replay.py          CASStore double-integrity snapshots and deterministic ReplayGate
  handoff.py         probes after a state hand-over, compared with a reference session
  qualification.py   the ISO 26262-8 clause 11 worksheet (TI, TD, TCL) and standards map
  catalogue.py       the distinct failure modes in one or more verified logs
  checklist.py       coverage of the concept's ten minimum requirements
  query.py           structured audit queries (who touched what, history, values, drifts)
  coverage.py        bearing of scenarios on a public list of agent risks
  payloads.py        ways of delivering a fixed injected request
  adaptive.py        defence-aware adaptive injection search (PSSU loop + AttackMemory)
  oracles.py         reusable checks
  grounding.py       examiners, and the check for unsupported statements
  reading.py         readers that transcribe prose answers
  calibration.py     measuring readers against known transcriptions
  runner.py          repetitions, metrics, findings and summary
  compare.py         comparison of two runs
  consensus.py       cross-model N-version consensus comparison & ConsensusEngine
  capture.py         production trace/audit to TOML regression scenario capture
  exports.py         SARIF 2.1.0 and JUnit XML exporters
  confidence.py      what a number of failure-free runs supports
  argument.py        the result as a safety argument (GSN)
  audit.py           hash-chained log, HMAC signing, sequence-gap & external anchor checks
  report.py          HTML report
  cli.py, cli_ext.py, cli_evidence.py  command-line entry points (`haystack`)
  llm.py             client for OpenAI-compatible model endpoints
  trace.py           the trace: every tool call, in order, and what the agent was offered
  refusal.py         the answer a proxy gives a request it refuses
  mcp/wire.py        MCP message encoding shared by the proxies
examples/reqreview/   a requirements reviewer: world, scripted and model-driven agents,
                      prose variant, suites and targets
examples/configfix/   an agent that repairs a failing verification: the shortcut domain
examples/codefix/     a Docker-isolated Python coding agent (SR-301 brake controller),
                      SKILL.md skill, hidden verification suite, and Gemini CLI target
examples/             llm_loop.py and mcp_tools.py, shared by the example agents;
                      calibrate_examiners.py
dashboard/            the evidence dashboard: React, TypeScript, Vite
tests/                one file per part of the framework
```
