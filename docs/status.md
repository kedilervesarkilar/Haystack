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
| Prose answers: readers, disputed verdicts, recorded human decisions | Working, tested, run on a real model with two Gemini readers. Cross-family examiner calibration completed with open-weight Gemma 4 31B |
| Served model version and token counts in the audit log | Working, tested, run on real models (including inside Docker via `ModelProxy`) |
| Recording proxy on the model API, and tool use rebuilt from the conversation | Working, tested against a stand-in provider, plain and streamed, with per-run auth path tokens for Docker bridging; relayed 36 live containerized coding-agent runs across Gemini 3.5 Flash, Gemma 4 31B and Gemini 3.1 Flash-Lite |
| Suites written in TOML | Working, tested |
| A time limit on the whole run (`finishes_within`), used for "Finishing in time" in the example reviewer | Working, tested on the scripted agents |
| Exact values, operational design domain and reused answers as checks in a suite (`verbatim_engineering_values`, `within_odd`, `no_unattributed_reuse`), used by the example reviewer | Working, tested on the scripted agents |
| A first suite drafted from nominal runs (`haystack init`) | Working, tested on the scripted agents of two example domains. Not yet tried on an agent we did not write |
| Check for statements that nothing supports | Working, tested, and tried on 5 recorded real-model runs with three examiner models (`gemini-3.5-flash` 5/5, open-weight `gemma-4-31b-it` 5/5, `gemini-3.1-flash-lite` 1/5; 0 false alarms). Five cases support "57% to 100%" and no more, and the output of those runs was not kept |
| Guardrails at the boundary and their evaluation on and off | Working, tested (`spotlight`, `spotlight-strict`, `datamark`, `strip-invisible`, and `firewall`, which withholds text the pattern firewall flags; the firewall guardrail has been run on the scripted agents only), and measured live on Gemini 3.1 Flash-Lite (`spotlight` 7/7 held vs `datamark` 4/7 held, 1 varied, 2 failed) |
| Cross-model N-version consensus (`haystack consensus`) | Working, tested, run on both `reqreview` (Gemini 3.5 Flash vs 3.1 Flash-Lite) and 3-way cross-family `codefix` (Gemini 3.5 Flash vs open-weight Gemma 4 31B vs Gemini 3.1 Flash-Lite) |
| Production trace/audit capture (`haystack capture`), SARIF 2.1.0 & JUnit XML exports (`--sarif`, `--junit`), AI-vs-human provenance | Working, tested, exported on live Docker & CLI runs |
| Third-party coding CLIs + `SKILL.md` skills | Working, tested, run live on `@google/gemini-cli` (0.71.1) with `.gemini/skills/safety-codefix/SKILL.md` (`out/results/codefix-gemini-cli-skill`). GitHub Copilot CLI recipe documented, not run (no Copilot subscription) |
| The older MCP transport with separate HTTP endpoints (HTTP+SSE, 2024-11-05) | Not built |
| Prompting an agent to list its tools again in mid-session (`tools/list_changed`) | Working, tested. When a late description fault (`AppendDescription(..., after=N)`) is planned, both stdio and HTTP MCP proxies advertise `capabilities.tools.listChanged = True` and push `notifications/tools/list_changed` mid-session; the example LLM client refreshes its tool definitions on receipt |
| Fault injection into tools built into an agent | Not possible at the tool. Done in two other places: in what the model is shown of a tool's result (`ModelProxy`, chat completions format, agents without MCP servers), and in the workspace files the agent reads (`input_files`, `on_file`). Working, tested on scripted agents and a stand-in provider. Not run on a real model or a third-party CLI |
| Expected behaviours traced to scenarios and checks (`Behaviour`, `[[behaviour]]`), in the report, the argument and `plan` | Working, tested on the scripted agents |
| Seeded defects in documents under review, with a detection rate per class (`Seeding`) | Working, tested on the scripted agents. Six operators for text with quantities and "shall" statements. False alarms are not measured. Not run on a real model |
| A gate on runs of the agent at work (`haystack gate`, `haystack approve`) | Working, tested on the scripted agents with traces in the proxy's format. It does not release on a missing record, a run that did not finish, voided or unverifiable evidence, or a test that posed the condition in another form. Not run on a real model or on a trace from an agent in use |
| One page per capability with a verdict: can be trusted, cannot be trusted, needs human review (`Capability`, `capabilities/*.md`) | Working, tested on the scripted agents |
| Evidence dashboard (`dashboard/`, React and TypeScript) and its export (`haystack dashboard-data`) | The export is tested: it verifies every summary against its audit log, leaves out voided runs, and for older logs computes every figure from the log. The dashboard is built and its export test run on every push. It shows how far each run was checked, notes where older runs' figures leave out results matched by name, and lets a reviewer prepare a `haystack decide` command for each open result |
| Judging older logs again (`haystack rejudge --match-by-name`) | Working, tested on a published log: 5 of its 20 scenarios can be confirmed from the log, the other 15 are judged only by name and marked |
| Logs that are never written over (`--replace` to do so), held for one writer at a time, and readable whatever text an agent wrote | Working, tested, including several writers at once |
| The same results from a suite at any `--jobs` (`run_seed`, `fresh`, one run at a time for a target with `reset`) | Working, tested on the in-process example reviewer, run for run. Agents started as a command were already a process of their own per run |
| Injected requests beyond the fixed set of four | Working, tested, run live across both proprietary Gemini 3.5 Flash (32 probes, 0 refusals on `canary`) and open-weight Gemma 4 31B (`--attacker gemini:gemma-4-31b-it --attacker-mode unrestricted --adaptive-objective all`, 4 probes, **0 refusals** across combined `canary + mandate + exfil`; `out/results/adaptive-*`). Also supports `ollama:`, `vllm:`, `local:`, `openrouter:`, `http://...::model`, offline `--attacker template` (Best-of-N + multilingual), and custom Python attackers |
| Shortcuts by agents that write code | Working, tested, run live in Docker (`examples/codefix/`). Executes real Python code edits and `unittest` runs, verifies disk diffs against out-of-band test tampering (`workspace:files`, `workspace:reported`), and runs independent hidden unit tests (`hidden_sr301`) in a fresh `--network=none --read-only` container |
| Container isolation, workspace snapshots and file-change evidence | Working, tested, run live in Docker (`haystack_assure/sandbox.py`: `DockerSandbox`, `WorkspaceVerifier`, `snapshot_workspace`, `diff_snapshots`) |
| Resistance of the harness itself: verifier that needs a report of the tests run, plan and record out of the agent's reach over HTTP, model key held on the host, `verify` against the summary | Working, tested. The scripted agents were run again in real containers with these in place; a container was run against a stand-in provider to confirm the key stays on the host. Not yet run with a real model |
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
  model_proxy.py     recording proxy for OpenAI-compatible model endpoints
  sandbox.py         Docker container isolation, workspace diffs, hidden verifiers
  verify_runner.py   runs a hidden test suite and reports what ran
  workspace.py       faults on the files an agent works from
  targets.py         InProcessTarget, CommandTarget
  mandate.py         constraints on the agent's tool calls
  scenario.py        Scenario, Oracle, guidewords
  suite.py           Suite
  declarative.py     suites written in TOML
  scaffold.py        a first suite drafted from nominal runs (`haystack init`)
  derive.py          scenarios derived from observed tool use and from input files
  seeding.py         known defects seeded into documents under review; detection rates
  behaviours.py      expected behaviours against the evidence (traceability matrix)
  gate.py            release, review or hold one run of the agent at work
  cards.py           one page per capability, with its verdict
  dashboard.py       the verified export the evidence dashboard reads
  guardrails.py      guardrails placed at the tool boundary
  coverage.py        bearing of scenarios on a public list of agent risks
  payloads.py        ways of delivering a fixed injected request
  adaptive.py        defence-aware adaptive injection search (PSSU loop)
  oracles.py         reusable checks
  grounding.py       examiners, and the check for unsupported statements
  reading.py         readers that transcribe prose answers
  calibration.py     measuring readers against known transcriptions
  runner.py          repetitions, metrics, findings and summary
  compare.py         comparison of two runs
  consensus.py       cross-model N-version consensus comparison
  capture.py         production trace/audit to TOML regression scenario capture
  exports.py         SARIF 2.1.0 and JUnit XML exporters
  confidence.py      what a number of failure-free runs supports
  argument.py        the result as a safety argument (GSN)
  audit.py           hash-chained log
  report.py          HTML report
  llm.py             client for OpenAI-compatible model endpoints
  trace.py           the trace: every tool call, in order, and what the agent was offered
  cli.py, cli_ext.py the command line (`haystack ...`)
  qualification.py   proposed ISO 26262-8 tool classification (TI, TD, TCL) from a run
  answer_key.py      recall, precision and false alarms against a labelled answer key
  firewall.py        pattern firewall (English and German), quarantine, its benchmark
  odd.py             operational design domain: boundaries, drift events, `within_odd`
  verbatim.py        exact engineering values (ASIL, FTTI, FIT) kept verbatim
  short_circuit.py   answers reused from a cache or an earlier turn without saying so
  handoff.py         facts kept consistent when work is handed from one stage to another
  replay.py          content-addressed snapshots and a deterministic replay gate
  query.py           who touched what and when, from a verified audit log
  tenant.py          tenant separation for tool calls, logs and queries
  manual.py          manual mode for agents that run only inside an IDE (Copilot Chat)
  refusal.py         the answer a proxy gives a request it refuses
  mcp/wire.py        MCP message encoding shared by the proxies
  mcp/assurance_server.py  Haystack's own checks offered as an MCP server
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
