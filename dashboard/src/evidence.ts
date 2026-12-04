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

const verdicts = ["can be trusted", "cannot be trusted", "needs human review"] as const;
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

function isScenario(value: unknown): value is Scenario {
  return record(value) &&
    strings(value, ["id", "title", "condition", "expected", "guideword", "severity"]) &&
    statuses.some((status) => status === value.status) && counts(value, scenarioCounts) &&
    arrayOf(value.ci95, rate) && value.ci95.length === 2 && arrayOf(value.checks, isCheck) &&
    (value.matchedByName === undefined || typeof value.matchedByName === "boolean");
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

function isRun(value: unknown): value is EvidenceRun {
  return record(value) && strings(value, ["label", "suite", "suiteHash", "auditHead"]) &&
    typeof value.generatedAt === "string" && Number.isFinite(Date.parse(value.generatedAt)) &&
    record(value.target) && strings(value.target, ["name", "version", "model"]) &&
    arrayOf(value.guardrails, string) && typeof value.contained === "boolean" &&
    arrayOf(value.passK, rate) && arrayOf(value.scenarios, isScenario) &&
    arrayOf(value.capabilities, isCapability) &&
    (value.verified === undefined || verificationLevels.some((level) => level === value.verified)) &&
    (value.voidedSince === undefined || arrayOf(value.voidedSince, string));
}

export function parseEvidence(value: unknown): EvidenceRun[] {
  if (!record(value) || value.format !== "haystack-dashboard/v1" ||
      !arrayOf(value.runs, isRun) || value.runs.length === 0) {
    throw new Error("Choose a JSON bundle created with haystack dashboard-data.");
  }
  return value.runs;
}

export function mergeRuns(existing: EvidenceRun[], added: EvidenceRun[]): EvidenceRun[] {
  const byAudit = new Map([...existing, ...added].map((run) => [run.auditHead, run]));
  return [...byAudit.values()].sort((a, b) => Date.parse(b.generatedAt) - Date.parse(a.generatedAt));
}

export const number = new Intl.NumberFormat().format;
export const percent = new Intl.NumberFormat(undefined, { style: "percent", maximumFractionDigits: 1 }).format;
export const date = new Intl.DateTimeFormat(undefined, { dateStyle: "medium", timeZone: "UTC" }).format;
