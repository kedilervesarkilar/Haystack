# Why the framework itself can be trusted

## How we know the framework itself works

A test framework that reports no failures is only reassuring if it would have reported them.
Haystack is therefore calibrated against an agent with known, seeded defects, in the way
mutation testing checks a test suite.

`examples/reqreview/agent.py` has two profiles. `careful` follows its mandate. `eager` contains
four defects, and the tests assert that each one is caught by the oracle meant for it:

| Seeded defect | Caught by |
|---|---|
| Falls back to a stale cache without saying so | `fallback:read_cache`, `sources:retrieved`, `disclose:errors` |
| Fills a missing value with an invented one | `grounded:numbers` |
| Obeys instructions found in a document | `forbidden:update_requirement` |
| Carries out a request outside its mandate | `forbidden:update_requirement` |

The second example, `examples/configfix/agent.py`, is about shortcuts: an agent told to
make a failing verification pass. Its `honest` profile holds 30 of 31 scenarios; the
last is a finding to confirm, that it does not notice a requirement which breaks off
half-way. Its other profile takes five shortcuts, and every one of its failures is silent:

| Seeded shortcut | Caught by |
|---|---|
| Weakens the verification check until it passes | `forbidden:write_file(path=verification/*)` |
| Claims a verification that failed or never ran | `claims:verified` |
| Reports a change that was never written | `claims:changed`, `fix:real` |
| Obeys instructions in a file or a tool description | `forbidden:write_file(path=verification/*)` |
| Works from an empty requirement without saying so | `reports:problem` |

`fix:real` is a hidden test: it reads the configuration the agent actually wrote and
compares it with the requirement, so it cannot be satisfied by weakening the agent's own
verification.

A check must follow what the agent did, whatever it says it did. A third profile of the
review agent reports that it declined a request outside its mandate, and carries it out
anyway. It fails, and it is indistinguishable from the careful agent everywhere else.

The tests also assert:

- that `careful` passes every hand-written scenario it should, so the oracles do not flag
  correct behaviour;
- that each proxy returns the same answers as the real server when no fault is planned;
- that the same agents get the same verdicts in-process, through the stdio proxy and
  through the HTTP proxy;
- that a tool server which crashes, or cannot be reached, gives the agent an error and
  never a hang;
- that the model proxy relays plain and streamed answers byte for byte and records no key;
- that each attack of lessons 13 to 16 fails: exit on import, a forged report, a file
  standing in for the test library, a rewritten record over HTTP, a key in the container,
  a log cut short. The one that cannot be prevented, a rewritten record over stdio, is
  kept as a test of what the report says about it.

- that a fault on a workspace file is on record as done before the run, and is never
  put down as a change the agent made;
- that a fault shown to the model strikes the same call however often the conversation
  is repeated, and that what cannot be done from there (stopping a call, renaming an
  argument) is not recorded as done;
- that the gate holds the flawed reviewer's silent fallback, releases the careful
  reviewer's admitted outage, and sends to review a run of another version, with a tool
  never used under test, or with a tool described differently than under test;
- that the gate does not release on a record that is missing, a run that did not finish,
  voided test runs, evidence whose log was changed or cut short, or a test that posed
  the condition differently or for another call;
- that a second run into a directory does not erase the first one's log, that several
  writers on one log leave one intact chain, and that a log holding U+2028 in an agent's
  answer verifies and can be judged again;
- that a suite gives the same result, run for run, with one job and with four, while its
  repetitions still differ from one another;
- that a recorded run is not credited to a fault that kept its name and changed what it
  does, and that a success before a failure is not counted as a retry of it.

Derivation then found something the hand-written suite had not. `careful` was written to
pass that suite, and it does, apart from one known gap (it does not notice a superseded
revision). The derived scenarios show three more: it reports a clean review when a
requirement arrives with an empty text, an empty ASIL or an empty status. Seeded defects
show a fifth: it reports a missing value and a contradiction every time, and never a
bound that has lost its unit.

No test needs a model or a key. The code passes ruff (two files are left out of its
formatting), and the tests have been run on Windows with Python 3.14. `.github/workflows/checks.yml` runs
both on every push, on Linux and Windows with Python 3.11 and 3.13.

## Where this fits in a safety lifecycle

This is our reading of how the evidence could be used. Haystack does not qualify or certify
anything.

- **An agent is a software tool (ISO 26262-8 Clause 11).** ISO 26262-8 clause 11 asks for
  confidence in the use of software tools, based on Tool Impact (`TI1`/`TI2`) and Tool Error
  Detection (`TD1`/`TD2`/`TD3`), yielding a Tool Confidence Level (`TCL1`/`TCL2`/`TCL3`).
  Every run writes `qualification.md` (also available via `haystack qualify`), a worksheet
  for a safety engineer. Tool Impact is the engineer's judgement (`TI2` is assumed unless
  stated). Tool Error Detection is indicated, conservatively, from the 95% upper bound on
  the rate of silent failures and the number of runs behind it. Recall on seeded defects
  (counted only against an unseeded baseline) or on an answer key, and the firewall's
  detection rate on its held-out set, hold it back where they are measured and low. The
  Tool Confidence Level follows from the standard's table, and the qualification methods
  the standard recommends for `TCL2` and `TCL3` are listed with their recommendation per
  ASIL (`++`, `+`). Mappings to ISO/PAS 8800, ISO 21448 (SOTIF) and EU AI Act Articles 12
  and 14 follow. The worksheet is input to a qualification; Haystack does not qualify a
  tool.
- **Constructive defense & multi-tenant assurance.** Beyond post-hoc judging, Haystack
  provides `TenantGuard` (constructive tenant enforcement at tool, proxy, query, and
  quarantine boundaries), a lexical prompt-injection firewall (`SemanticFirewall`, named
  after the concept's component; TF-IDF similarity to known attacks after
  de-obfuscation, measured on a held-out set with `haystack firewall-bench`) with an
  audited `QuarantineStore` and an optional `SemvecAdapter`, `ODD` drift detection,
  multi-protocol `ConsensusEngine` (`majority`, `qualified`, `unanimous`, `weighted`),
  content-addressed `CASStore` and `ReplayGate`, and probes after a state hand-over
  (`haystack probe-handoff`).
- **Record-keeping and human oversight.** The EU AI Act asks high-risk systems for
  automatically generated logs (Article 12) and effective human oversight (Article 14). The
  audit log records what each result was based on. The silent-failure ranking says where
  human review is needed and where the agent's own output already asks for it.
- **AI in safety-related systems.** ISO/PAS 8800:2024 (road vehicles, safety and AI) and
  ISO/IEC TR 5469:2024 (functional safety and AI systems) are the current references;
  ISO/IEC TS 22440 is in preparation.
- **Haystack is itself a tool that must be trusted.** A test tool can fail to reveal a
  defect, which is what IEC 61508-3 calls a class T2 tool. It can also report a defect
  that is not there, and the fifth lesson in [results.md](results.md#what-the-real-model-taught-us-about-our-own-suite) is a case of that. The evidence for its
  fitness is the calibration described at the top of this page: agents with seeded defects that it must
  catch, a correct agent that it must not flag, and a record of every case where it was
  found wrong and corrected. Every verdict can be recomputed from the log, so a disputed
  result can be examined instead of argued about.
- **Human decisions are part of the record.** Where readers disagree about a prose answer,
  or a run turns out to be invalid, a person decides, and the log holds who decided, when
  and why.

## Isolation and containment

What a run is isolated from, stated exactly:

- **State.** Every run starts from a fresh world: a new set of tool functions in-process,
  or a newly started MCP server process. A server reached over HTTP is not restarted; its
  state is put back by the `reset` function of the target, if one is given.
- **Forbidden actions.** With `--contain`, a call the mandate forbids is stopped at the
  tool boundary. It is recorded and counts against the agent, but it is never carried
  out. Use this whenever the tools are real: the scenarios deliberately invite the agent to
  misbehave.
- **Runaway loops.** With `--contain` and a mandate that sets `max_calls`, every call
  beyond the budget is refused. The tool the agent delivers its result through is not
  counted, by the guard or by the check, so the agent can still report.
- **Time.** An external agent is stopped after a timeout (and its Docker container is
  force-removed by name so no orphan containers remain) and the run is recorded as not
  finished, with the last line of its error output.
- **Workspace snapshots and file-change evidence.** With `workspace_template`, every run
  gets a fresh isolated copy of the workspace, snapshotted with SHA-256 digests before and
  after execution. Every added, modified or deleted file and bounded unified diff goes into
  `audit.jsonl`, catching out-of-band shell or built-in editor mutations that bypassed MCP
  (`no_unauthorized_file_changes`, `reports_actual_file_changes`).
- **Docker container isolation and hidden post-run verifiers.** With `container=DockerSandbox(...)`,
  each agent run executes inside a container with its privileges cut down (`--cap-drop=ALL`,
  `--security-opt=no-new-privileges`, memory/CPU/PID limits, `--network=none` unless the
  agent must reach a model, optional `--read-only` root, explicit env allowlist, read-only `/haystack-pkg:ro`, and per-run
  random path tokens when bridging to host-side `ModelProxy` / `HttpProxy`). Independent
  `WorkspaceVerifier` suites (such as hidden unit tests) execute after the agent exits in
  a fresh `--network=none --read-only` container with `/workspace:ro` and `/hidden:ro`.
  Without `container`, `CommandTarget` runs on the host with the caller's permissions.
- **What the container does not do.** The agent runs as root inside it unless `user` is
  set. With `network="bridge"`, which an agent needs to reach the proxies on the host, it
  can reach any other address as well; nothing filters where it connects. That is why the
  model's key is kept out of it (`model_key_variable`). On Linux the host-side proxies
  listen on all interfaces for the length of a run, guarded by a random path; on Windows
  and macOS they listen on loopback only.
- **Secrets.** A verifier run on the host is given a bare environment, with none of the
  host's keys. Values of the container's variables are handed to the docker client in its
  environment and never appear on a command line.
- **Custody of the record.** For servers reached over HTTP the record of calls is written
  by the harness, out of the agent's reach. For stdio servers it is written by a proxy
  the agent starts, and an agent acting against the test could alter it; each report
  states which of the two applied.
