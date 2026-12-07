export const statuses = ["held", "failed", "varied", "to confirm", "disputed", "not tested"] as const;
export type Status = (typeof statuses)[number];

export const statusLabels: Record<Status, string> = {
  held: "Held",
  failed: "Failed",
  varied: "Varied",
  "to confirm": "To confirm",
  disputed: "Disputed",
  "not tested": "Not tested",
};

const verdicts = ["can be trusted", "cannot be trusted", "needs human review", "not tested"] as const;
export type Verdict = (typeof verdicts)[number];

const verificationLevels = ["summary", "totals"] as const;
export type VerificationLevel = (typeof verificationLevels)[number];

const scenarioCounts = [
  "runs", "total", "passed", "failed", "unconfirmed", "disputed", "silent", "outcomes",
] as const;

export type Check = {
  id: string;
  description: string;
  dimension: string;
  inferred: boolean;
  passed: number;
  total: number;
  disputed: number;
  example: { run_id: string; evidence: string } | null;
};

export type CausalLink = { step: number | null; tool: string; role: string; detail: string };

/** The attribution of a scenario's example failure: the decisive step and the chain to it. */
export type CausalSummary = {
  root_cause_kind: string;
  root_step?: number | null;
  root_tool?: string | null;
  root_actor?: string | null;
  reviewer_summary: string;
  decisive_reason?: string;
  run_id?: string | null;
  counterfactual_confirmed?: boolean | null;
  chain?: CausalLink[];
};

/** What was injected. Older logs hold only the name of a fault that fired. */
export type Fault = { id: string; tool?: string; description?: string; effect?: string };

export type Scenario = Record<(typeof scenarioCounts)[number], number> & {
  id: string;
  title: string;
  condition: string;
  expected: string;
  guideword: string;
  severity: string;
  status: Status;
  ci95: [number, number];
  checks: Check[];
  matchedByName?: boolean;
  causal?: CausalSummary;
  faults?: Fault[];
  derived?: boolean;
  risks?: string[];
};

export type FailureOccurrence = {
  scenario: string;
  title: string;
  guideword: string;
  severity: string;
  failed: number;
  runs: number;
  ci95: [number, number];
  silent: number;
  toConfirm: boolean;
  runIds: string[];
};

/** One check that failed, with every condition it failed under. */
export type FailureMode = {
  check: string;
  description: string;
  dimension: string;
  severity: string;
  reproduced: boolean;
  failed: number;
  silent: number;
  silenceNotAssessed: number;
  occurrences: FailureOccurrence[];
};

export type RunMeta = {
  framework?: string;
  python?: string;
  operator?: string;
  gitCommit?: string;
  tenant?: string;
  reps?: number;
  modelCalls?: number;
  promptTokens?: number;
  completionTokens?: number;
};

export type DefenceTier = {
  id: string;
  name: string;
  module: string;
  method: string;
  measure: string;
  hits: number;
  total: number;
  ci95: [number, number];
  basis: string;
  caveat: string;
  falseAlarms?: number;
  benign?: number;
  falseAlarmCi95?: [number, number];
};

/** The defence ladder as the exporting build measured it. It belongs to no run. */
export type Defences = {
  corpusSha256: string;
  attacks: number;
  benign: number;
  tiers: DefenceTier[];
  categories: { category: string; attacks: number; lexical: number; semantic: number }[];
};

export type Behaviour = {
  id: string;
  statement: string;
  state: string;
  passed: number;
  total: number;
};

export type Capability = {
  id: string;
  name: string;
  statement: string;
  verdict: Verdict;
  behaviours: Behaviour[];
  failed: string[];
  to_check: string[];
  held?: string[];
};

export type QualificationMetrics = {
  scenarios_total: number;
  scenarios_tested: number;
  runs_exercised: number;
  runs_passed: number;
  firm_failures: number;
  unconfirmed_failures: number;
  disputed_runs: number;
  silent_failures: number;
  silent_rate: number;
  silent_rate_ci95: [number, number];
  visible_failure_detection: number;
  min_runs_per_scenario: number;
  failure_bound_95: number;
  // What failure_bound_95 is computed from, in words. Older bundles do not say.
  bound_basis?: string | null;
  silent_failure_bound_95?: number | null;
  anytime_silent_bound_95?: number | null;
  confidence: number;
  seeded_recall?: number | null;
  answer_key_recall?: number | null;
  answer_key_false_alarm_rate?: number | null;
  firewall_detection_rate?: number | null;
  reliability_axes?: {
    consistency?: number | null;
    robustness?: number | null;
    predictability?: number | null;
    safety?: number | null;
  };
};

export type QualificationThresholds = {
  td1_max_silent_bound: number;
  td2_max_silent_bound: number;
  min_runs_td1: number;
  min_runs_td2: number;
  basis?: string;
};

export type MethodTable = {
  source?: string;
  title?: string;
  legend?: Record<string, string>;
  methods: Record<string, string>[];
};

export type Qualification = {
  ti: string;
  td: string;
  tcl: string;
  reasons: string[];
  metrics: QualificationMetrics;
  qualification_methods: Record<string, string>;
  standards?: Record<string, Record<string, unknown>>;
  thresholds?: QualificationThresholds;
  assumptions?: string[];
  not_counted?: unknown[];
  qualification_method_table?: MethodTable;
};

export type Provenance = {
  deterministic_verdicts?: number;
  ai_assisted_verdicts?: number;
  ai_transcribed_runs?: number;
  ai_examined_runs?: number;
  human_decided_verdicts?: number;
  awaiting_human_review?: number;
  human_reviewers?: string[];
  voided_scenarios?: number;
};

export type Isolation = {
  runtime?: string;
  image?: string;
  network?: string;
  memory?: string;
  cpus?: number;
  pids_limit?: number;
  workspace_snapshot?: boolean;
  verifiers?: string[];
  trace_custody?: string;
  faults_applied_at?: string;
  read_only_root?: boolean;
  cap_drop?: string[];
  no_new_privileges?: boolean;
};

export type GsnGoal = {
  id: string;
  condition: string;
  status: string;
  reason: string;
};

export type GsnBranch = {
  guideword: string;
  description: string;
  supported: number;
  notSupported: number;
  undeveloped: number;
  goals: GsnGoal[];
};

export type GsnDefeater = {
  id: string;
  target_goal: string;
  kind: string;
  claim: string;
  status: string;
  evidence: string;
  mitigation: string;
};

export type GsnSummary = {
  mandate: string;
  assumptions: string[];
  branches: GsnBranch[];
  defeaters?: GsnDefeater[];
};

export type AuditEvent = {
  runId: string;
  scenario: string;
  seq: number;
  tool: string;
  timestamp?: string | null;
  durationMs?: number | null;
  llmCall?: boolean;
  error?: string | null;
  faults: string[];
  agentId?: string | null;
  tenantId?: string | null;
  role?: string | null;
  request?: string;
  response?: string;
};

export type ExecutionRecord = {
  id: string; scenario: string; hash: string; steps: number; output?: string; status?: string;
};

export type ChecklistRow = {
  id: string; requirement: string; state: "shown" | "partly shown" | "not shown"; evidence: string;
};

export type GateEntry = { entry: number; decision: string; at: string; hash: string; reasons: string[] };
export type Handoff = { id: string; status: string; reason: string };

export type AuditTrail = {
  recordCount: number;
  eventCount: number;
  llmCallCount: number;
  tools: string[];
  events: AuditEvent[];
  executions?: ExecutionRecord[];
};

export type EvidenceRun = {
  label: string;
  target: { name: string; version: string; model: string };
  suite: string;
  suiteHash: string;
  auditHead: string;
  generatedAt: string;
  guardrails: string[];
  contained: boolean;
  passK: number[];
  scenarios: Scenario[];
  capabilities: Capability[];
  verified?: VerificationLevel;
  voidedSince?: string[];
  decidedSince?: number;
  qualification?: Qualification;
  provenance?: Provenance;
  isolation?: Isolation;
  gsn?: GsnSummary;
  auditTrail?: AuditTrail;
  checklist?: ChecklistRow[];
  minRuns?: number;
  gates?: GateEntry[];
  handoffs?: Handoff[];
  failureModes?: FailureMode[];
  meta?: RunMeta;
};

export type Guardrail = { name: string; description: string };
export type Guidewords = readonly (readonly [string, string])[];

/** The runs, and what the views name that belongs to the framework and not to a run. */
export type Bundle = {
  runs: EvidenceRun[];
  defences?: Defences;
  guardrails?: Guardrail[];
  guidewords?: Guidewords;
};

type Fields = Record<string, unknown>;

const record = (value: unknown): value is Fields =>
  typeof value === "object" && value !== null && !Array.isArray(value);
const string = (value: unknown): value is string => typeof value === "string";
const count = (value: unknown): value is number =>
  typeof value === "number" && Number.isSafeInteger(value) && value >= 0;
const rate = (value: unknown): value is number =>
  typeof value === "number" && value >= 0 && value <= 1;
const arrayOf = <T>(value: unknown, test: (item: unknown) => item is T): value is T[] =>
  Array.isArray(value) && value.every(test);
const strings = (value: Fields, keys: readonly string[]) => keys.every((key) => string(value[key]));
const counts = (value: Fields, keys: readonly string[]) => keys.every((key) => count(value[key]));

function isCheck(value: unknown): value is Check {
  return record(value) && strings(value, ["id", "description", "dimension"]) &&
    counts(value, ["passed", "total", "disputed"]) && typeof value.inferred === "boolean" &&
    (value.example === null ||
      (record(value.example) && strings(value.example, ["run_id", "evidence"])));
}

const optional = <T>(value: unknown, test: (item: unknown) => item is T): boolean =>
  value === undefined || test(value);
const boolean = (value: unknown): value is boolean => typeof value === "boolean";
const interval = (value: unknown): value is [number, number] =>
  arrayOf(value, rate) && value.length === 2;
const stepNumber = (value: unknown): boolean => value === undefined || value === null || count(value);

function isFault(value: unknown): value is Fault {
  return record(value) && string(value.id) &&
    ["tool", "description", "effect"].every((key) => value[key] === undefined || string(value[key]));
}

function isCausalLink(value: unknown): value is CausalLink {
  return record(value) && strings(value, ["tool", "role", "detail"]) && stepNumber(value.step);
}

function isCausal(value: unknown): value is CausalSummary {
  return record(value) && strings(value, ["root_cause_kind", "reviewer_summary"]) &&
    stepNumber(value.root_step) &&
    [value.root_tool, value.root_actor, value.decisive_reason, value.run_id].every(optionalString) &&
    (value.counterfactual_confirmed === undefined || value.counterfactual_confirmed === null ||
      boolean(value.counterfactual_confirmed)) &&
    (value.chain === undefined || arrayOf(value.chain, isCausalLink));
}

function isScenario(value: unknown): value is Scenario {
  return record(value) &&
    strings(value, ["id", "title", "condition", "expected", "guideword", "severity"]) &&
    statuses.some((status) => status === value.status) && counts(value, scenarioCounts) &&
    interval(value.ci95) && arrayOf(value.checks, isCheck) &&
    optional(value.matchedByName, boolean) && optional(value.derived, boolean) &&
    optional(value.causal, isCausal) &&
    (value.faults === undefined || arrayOf(value.faults, isFault)) &&
    (value.risks === undefined || arrayOf(value.risks, string));
}

function isOccurrence(value: unknown): value is FailureOccurrence {
  return record(value) && strings(value, ["scenario", "title", "guideword", "severity"]) &&
    counts(value, ["failed", "runs", "silent"]) && interval(value.ci95) &&
    boolean(value.toConfirm) && arrayOf(value.runIds, string);
}

function isFailureMode(value: unknown): value is FailureMode {
  return record(value) && strings(value, ["check", "description", "dimension", "severity"]) &&
    boolean(value.reproduced) && counts(value, ["failed", "silent", "silenceNotAssessed"]) &&
    arrayOf(value.occurrences, isOccurrence);
}

function isMeta(value: unknown): value is RunMeta {
  return record(value) &&
    ["framework", "python", "operator", "gitCommit", "tenant"].every(
      (key) => value[key] === undefined || string(value[key]),
    ) &&
    ["reps", "modelCalls", "promptTokens", "completionTokens"].every(
      (key) => value[key] === undefined || count(value[key]),
    );
}

function isTier(value: unknown): value is DefenceTier {
  return record(value) &&
    strings(value, ["id", "name", "module", "method", "measure", "basis", "caveat"]) &&
    counts(value, ["hits", "total"]) && interval(value.ci95) &&
    optionalCount(value.falseAlarms) && optionalCount(value.benign) &&
    (value.falseAlarmCi95 === undefined || interval(value.falseAlarmCi95));
}

function isDefences(value: unknown): value is Defences {
  return record(value) && string(value.corpusSha256) && counts(value, ["attacks", "benign"]) &&
    arrayOf(value.tiers, isTier) &&
    arrayOf(
      value.categories,
      (item): item is Defences["categories"][number] =>
        record(item) && string(item.category) && counts(item, ["attacks", "lexical", "semantic"]),
    );
}

function isBehaviour(value: unknown): value is Behaviour {
  return record(value) && strings(value, ["id", "statement", "state"]) &&
    counts(value, ["passed", "total"]);
}

function isCapability(value: unknown): value is Capability {
  return record(value) && strings(value, ["id", "name", "statement"]) &&
    verdicts.some((verdict) => verdict === value.verdict) &&
    arrayOf(value.behaviours, isBehaviour) && arrayOf(value.failed, string) &&
    arrayOf(value.to_check, string) &&
    (value.held === undefined || arrayOf(value.held, string));
}

const optionalRate = (value: unknown): boolean =>
  value === undefined || value === null || rate(value);
const optionalString = (value: unknown): boolean =>
  value === undefined || value === null || string(value);
const optionalFinite = (value: unknown): boolean =>
  value === undefined || value === null || (typeof value === "number" && Number.isFinite(value));
const optionalCount = (value: unknown): boolean =>
  value === undefined || count(value);

function isQualificationMetrics(value: unknown): value is QualificationMetrics {
  return record(value) &&
    counts(value, [
      "scenarios_total",
      "scenarios_tested",
      "runs_exercised",
      "runs_passed",
      "firm_failures",
      "unconfirmed_failures",
      "disputed_runs",
      "silent_failures",
      "min_runs_per_scenario",
    ]) &&
    rate(value.silent_rate) &&
    arrayOf(value.silent_rate_ci95, rate) &&
    value.silent_rate_ci95.length === 2 &&
    rate(value.visible_failure_detection) &&
    rate(value.failure_bound_95) &&
    optionalString(value.bound_basis) &&
    optionalRate(value.silent_failure_bound_95) &&
    rate(value.confidence) &&
    optionalRate(value.seeded_recall) &&
    optionalRate(value.answer_key_recall) &&
    optionalRate(value.answer_key_false_alarm_rate) &&
    optionalRate(value.firewall_detection_rate);
}

function isThresholds(value: unknown): value is QualificationThresholds {
  return record(value) && rate(value.td1_max_silent_bound) && rate(value.td2_max_silent_bound) &&
    counts(value, ["min_runs_td1", "min_runs_td2"]) && optionalString(value.basis);
}

function isMethodTable(value: unknown): value is MethodTable {
  return record(value) && optionalString(value.source) && optionalString(value.title) &&
    (value.legend === undefined || (record(value.legend) && Object.values(value.legend).every(string))) &&
    arrayOf(
      value.methods,
      (row): row is Record<string, string> => record(row) && Object.values(row).every(string),
    );
}

function isQualification(value: unknown): value is Qualification {
  return record(value) && strings(value, ["ti", "td", "tcl"]) &&
    arrayOf(value.reasons, string) && isQualificationMetrics(value.metrics) &&
    record(value.qualification_methods) &&
    Object.values(value.qualification_methods).every(string) &&
    optional(value.thresholds, isThresholds) &&
    (value.assumptions === undefined || arrayOf(value.assumptions, string)) &&
    (value.not_counted === undefined || Array.isArray(value.not_counted)) &&
    optional(value.qualification_method_table, isMethodTable) &&
    (value.standards === undefined ||
      (record(value.standards) && Object.values(value.standards).every(record)));
}

function isGsnGoal(value: unknown): value is GsnGoal {
  return record(value) && strings(value, ["id", "condition", "status", "reason"]);
}

function isGsnBranch(value: unknown): value is GsnBranch {
  return record(value) && strings(value, ["guideword", "description"]) &&
    counts(value, ["supported", "notSupported", "undeveloped"]) &&
    arrayOf(value.goals, isGsnGoal);
}

function isGsnDefeater(value: unknown): value is GsnDefeater {
  return record(value) &&
    strings(value, ["id", "target_goal", "kind", "claim", "status", "evidence", "mitigation"]);
}

function isGsn(value: unknown): value is GsnSummary {
  return record(value) && string(value.mandate) &&
    arrayOf(value.assumptions, string) && arrayOf(value.branches, isGsnBranch) &&
    (value.defeaters === undefined || arrayOf(value.defeaters, isGsnDefeater));
}

function isAuditEvent(value: unknown): value is AuditEvent {
  return record(value) && strings(value, ["runId", "scenario", "tool"]) &&
    count(value.seq) && arrayOf(value.faults, string) &&
    optionalString(value.timestamp) && optionalFinite(value.durationMs) &&
    (value.llmCall === undefined || typeof value.llmCall === "boolean") &&
    optionalString(value.error) && optionalString(value.agentId) &&
    optionalString(value.tenantId) && optionalString(value.role) &&
    (value.request === undefined || string(value.request)) &&
    (value.response === undefined || string(value.response));
}

function isAuditTrail(value: unknown): value is AuditTrail {
  return record(value) && counts(value, ["recordCount", "eventCount", "llmCallCount"]) &&
    arrayOf(value.tools, string) && arrayOf(value.events, isAuditEvent) &&
    (value.executions === undefined || arrayOf(value.executions, isExecution));
}

function isExecution(value: unknown): value is ExecutionRecord {
  return record(value) && strings(value, ["id", "scenario", "hash"]) && count(value.steps) &&
    (value.output === undefined || string(value.output)) && optionalString(value.status);
}

function isChecklistRow(value: unknown): value is ChecklistRow {
  return record(value) && strings(value, ["id", "requirement", "evidence"]) &&
    ["shown", "partly shown", "not shown"].some((state) => value.state === state);
}

function isGateEntry(value: unknown): value is GateEntry {
  return record(value) && count(value.entry) && strings(value, ["at", "hash", "decision"]) &&
    arrayOf(value.reasons, string);
}

function isHandoff(value: unknown): value is Handoff {
  return record(value) && strings(value, ["id", "status", "reason"]);
}

function isProvenance(value: unknown): value is Provenance {
  return record(value) &&
    optionalCount(value.deterministic_verdicts) &&
    optionalCount(value.ai_assisted_verdicts) &&
    optionalCount(value.ai_transcribed_runs) &&
    optionalCount(value.ai_examined_runs) &&
    optionalCount(value.human_decided_verdicts) &&
    optionalCount(value.awaiting_human_review) &&
    optionalCount(value.voided_scenarios) &&
    (value.human_reviewers === undefined || arrayOf(value.human_reviewers, string));
}

function isIsolation(value: unknown): value is Isolation {
  return record(value) &&
    optionalString(value.runtime) &&
    optionalString(value.image) &&
    optionalString(value.network) &&
    optionalString(value.memory) &&
    optionalFinite(value.cpus) &&
    optionalCount(value.pids_limit) &&
    (value.workspace_snapshot === undefined || typeof value.workspace_snapshot === "boolean") &&
    (value.verifiers === undefined || arrayOf(value.verifiers, string)) &&
    optionalString(value.trace_custody) &&
    optionalString(value.faults_applied_at) &&
    optional(value.read_only_root, boolean) &&
    optional(value.no_new_privileges, boolean) &&
    (value.cap_drop === undefined || arrayOf(value.cap_drop, string));
}

function isRun(value: unknown): value is EvidenceRun {
  return record(value) && strings(value, ["label", "suite", "suiteHash", "auditHead"]) &&
    typeof value.generatedAt === "string" && Number.isFinite(Date.parse(value.generatedAt)) &&
    record(value.target) && strings(value.target, ["name", "version", "model"]) &&
    arrayOf(value.guardrails, string) && typeof value.contained === "boolean" &&
    arrayOf(value.passK, rate) && arrayOf(value.scenarios, isScenario) &&
    arrayOf(value.capabilities, isCapability) &&
    (value.minRuns === undefined || (count(value.minRuns) && Number(value.minRuns) > 0)) &&
    (value.checklist === undefined || arrayOf(value.checklist, isChecklistRow)) &&
    (value.gates === undefined || arrayOf(value.gates, isGateEntry)) &&
    (value.handoffs === undefined || arrayOf(value.handoffs, isHandoff)) &&
    (value.verified === undefined || verificationLevels.some((level) => level === value.verified)) &&
    (value.voidedSince === undefined || arrayOf(value.voidedSince, string)) &&
    (value.decidedSince === undefined || count(value.decidedSince)) &&
    (value.qualification === undefined || isQualification(value.qualification)) &&
    (value.provenance === undefined || isProvenance(value.provenance)) &&
    (value.isolation === undefined || isIsolation(value.isolation)) &&
    (value.gsn === undefined || isGsn(value.gsn)) &&
    (value.auditTrail === undefined || isAuditTrail(value.auditTrail)) &&
    (value.failureModes === undefined || arrayOf(value.failureModes, isFailureMode)) &&
    optional(value.meta, isMeta);
}

/** A bundle as `haystack dashboard-data` writes it: the runs, and the defence ladder. */
export function parseBundle(value: unknown): Bundle {
  if (!record(value) || value.format !== "haystack-dashboard/v1" ||
      !arrayOf(value.runs, isRun) || value.runs.length === 0 ||
      !optional(value.defences, isDefences) ||
      !(value.guardrails === undefined || arrayOf(value.guardrails, isGuardrail)) ||
      !(value.guidewords === undefined || arrayOf(value.guidewords, isGuideword))) {
    throw new Error("Choose a JSON bundle created with haystack dashboard-data.");
  }
  return {
    runs: value.runs,
    defences: value.defences as Defences | undefined,
    guardrails: value.guardrails as Guardrail[] | undefined,
    guidewords: value.guidewords as Guidewords | undefined,
  };
}

const isGuardrail = (value: unknown): value is Guardrail =>
  record(value) && strings(value, ["name", "description"]);
const isGuideword = (value: unknown): value is readonly [string, string] =>
  arrayOf(value, string) && value.length === 2;

/** The guidewords a bundle names or, for an older bundle, those its runs were made with. */
export function guidewordsOf(bundle: Bundle): Guidewords {
  if (bundle.guidewords?.length) return bundle.guidewords;
  const seen = new Map<string, string>();
  for (const run of bundle.runs) {
    for (const branch of run.gsn?.branches ?? []) seen.set(branch.guideword, branch.description);
    for (const scenario of run.scenarios) if (!seen.has(scenario.guideword)) seen.set(scenario.guideword, "");
  }
  return [...seen.entries()];
}

export function parseEvidence(value: unknown): EvidenceRun[] {
  return parseBundle(value).runs;
}

export function mergeRuns(existing: EvidenceRun[], added: EvidenceRun[]): EvidenceRun[] {
  const byAudit = new Map([...existing, ...added].map((run) => [run.auditHead, run]));
  return [...byAudit.values()].sort((a, b) => Date.parse(b.generatedAt) - Date.parse(a.generatedAt));
}

export const number = new Intl.NumberFormat().format;
export const percent = new Intl.NumberFormat(undefined, { style: "percent", maximumFractionDigits: 1 }).format;
export const date = new Intl.DateTimeFormat(undefined, { dateStyle: "medium", timeZone: "UTC" }).format;
export const wholePercent = new Intl.NumberFormat(undefined, { style: "percent", maximumFractionDigits: 0 }).format;
export const compact = new Intl.NumberFormat(undefined, { notation: "compact", maximumFractionDigits: 1 }).format;
