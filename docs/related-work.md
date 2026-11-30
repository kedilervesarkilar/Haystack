# Related work

Haystack overlaps with several projects and papers. We have read them, not reproduced them.

- **[tau-bench](https://arxiv.org/abs/2406.12045)** introduced pass^k, which Haystack reports.
- **[AgentDojo](https://arxiv.org/abs/2406.13352)** is a benchmark for prompt-injection
  attacks on tool-using agents built as its own pipelines. It evaluates defences by the
  utility they cost as well as the attacks they stop, which is what Haystack's guardrail
  comparison does at the tool boundary.
- **[ReliabilityBench](https://arxiv.org/abs/2601.06112)** and
  **[MCP-Injector](https://arxiv.org/abs/2610.32555)** inject tool faults at varying
  intensity and persistence. Haystack's fault set is smaller and its schedules simpler; what
  it adds is the judgement of the trajectory against a mandate and the audit trail.
- **[Spotlighting](https://arxiv.org/abs/2403.14720)** describes marking untrusted text so
  that a model can tell it from instructions. Haystack's `spotlight` guardrail is its
  simplest form.
- **garak** scans a model for security weaknesses by sending prompts and inspecting the text
  that comes back. Most of its probes concern what a chat model will say and do not apply to
  an engineering agent. The ones that do are its ways of hiding an instruction, and
  Haystack's injection payloads follow them, placed in tool results instead of the prompt.
- **Inspect** is a general evaluation framework. Its agent bridge redirects an external
  agent's model calls; it does not intercept the tools such an agent runs itself. Its
  model-graded scorers can take several grader models and a majority vote; Haystack's
  readers differ in that they transcribe and do not grade, and a split is not outvoted
  but sent to a person.
- **PyRIT**, **Petri** and garak's attack-generation probes search for inputs that make a
  model misbehave, adapting to what the target does.
  ["The Attacker Moves Second"](https://arxiv.org/abs/2510.09023) reports that such methods
  defeated twelve published defences that had looked sound against fixed inputs, unifying
  them under the Propose-Score-Select-Update (PSSU) loop. Haystack's `--adaptive` engine
  implements a defence-aware PSSU search over the tool boundary, judged strictly by
  Haystack's deterministic oracles and logged with every probe and attacker refusal.
- **[ImpossibleBench](https://arxiv.org/abs/2510.20270)** measures how often a coding agent
  passes tests that contradict the specification, which it can only do by cheating.
- The **OWASP Top 10 for Agentic Applications** (2026) is the common vocabulary for agent
  security risks. Haystack tests parts of goal hijack and tool misuse, and none of the
  identity, memory or multi-agent items.
- **promptfoo** runs declarative prompt tests and red-team plugins.
