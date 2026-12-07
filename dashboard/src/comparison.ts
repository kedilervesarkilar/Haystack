// The comparison of two runs, by the rule of haystack_assure/compare.py. The two are
// checked against the same cases: dashboard/tests/compare-vectors.json, which
// tests/test_compare.py keeps in step with compare.py.
//
// No runtime import: Node loads this file on its own in the tests.
import type { Scenario } from "./evidence";

export const REGRESSED = "regressed";
export const IMPROVED = "improved";
export const NOW_INCONSISTENT = "now inconsistent";
export const NOW_CONSISTENT = "now consistent";
export const UNCHANGED = "unchanged";
export const NOISE = "within noise";
export const ADDED = "new";
export const REMOVED = "removed";
export const NOT_COMPARABLE = "not comparable";

export type Change =
  | typeof REGRESSED
  | typeof IMPROVED
  | typeof NOW_INCONSISTENT
  | typeof NOW_CONSISTENT
  | typeof UNCHANGED
  | typeof NOISE
  | typeof ADDED
  | typeof REMOVED
  | typeof NOT_COMPARABLE;

export const WORSE: readonly Change[] = [REGRESSED, NOW_INCONSISTENT];
export const BETTER: readonly Change[] = [IMPROVED, NOW_CONSISTENT];

const ALPHA = 0.05;

/** What a comparison reads of a scenario: runs passed of those that reached the agent. */
export type Tally = Pick<Scenario, "passed" | "total"> & { outcomes?: number; silent?: number };

export type Row<S extends Tally & { id: string }> = {
  id: string;
  before: S | undefined;
  after: S | undefined;
  change: Change;
};

function comb(n: number, k: number): bigint {
  if (k < 0 || k > n) return 0n;
  const m = Math.min(k, n - k);
  let result = 1n;
  for (let i = 1; i <= m; i++) {
    result = (result * BigInt(n - m + i)) / BigInt(i);
  }
  return result;
}

/**
 * Exact two-sided Fisher p-value for the 2x2 table of passed and failed runs, as
 * compare.py computes it: the probability of every table at most as likely as the one
 * observed (with a relative tolerance of 1e-12), in exact integer arithmetic.
 */
export function fisherTwoSided(passedA: number, totalA: number, passedB: number, totalB: number): number {
  const [numerator, denominator] = fisherRatio(passedA, totalA, passedB, totalB);
  if (denominator === 0n) return 1;
  return Math.min(1, Number(numerator) / Number(denominator));
}

function fisherRatio(passedA: number, totalA: number, passedB: number, totalB: number): [bigint, bigint] {
  const total = totalA + totalB;
  const allPassed = passedA + passedB;
  const denominator = comb(total, totalA);
  if (denominator === 0n) return [1n, 1n];
  const weight = (k: number) => comb(allPassed, k) * comb(total - allPassed, totalA - k);
  const observed = weight(passedA);
  const low = Math.max(0, allPassed - totalB);
  const high = Math.min(totalA, allPassed);
  let sum = 0n;
  for (let k = low; k <= high; k++) {
    const w = weight(k);
    // w <= observed * (1 + 1e-12), in integers
    if (w * 1_000_000_000_000n <= observed * 1_000_000_000_001n) sum += w;
  }
  return [sum < denominator ? sum : denominator, denominator];
}

function significant(passedA: number, totalA: number, passedB: number, totalB: number): boolean {
  const [numerator, denominator] = fisherRatio(passedA, totalA, passedB, totalB);
  // p < 0.05, exactly: numerator / denominator < 1 / 20
  return numerator * BigInt(Math.round(1 / ALPHA)) < denominator;
}

const outcomes = (s: Tally) => s.outcomes ?? 1;

export function change(before: Tally | undefined, after: Tally | undefined): Change {
  if (!before) return ADDED;
  if (!after) return REMOVED;
  if (before.total === 0 || after.total === 0) return NOT_COMPARABLE;

  const rateBefore = before.passed / before.total;
  const rateAfter = after.passed / after.total;
  if (rateAfter !== rateBefore) {
    if (significant(before.passed, before.total, after.passed, after.total)) {
      return rateAfter < rateBefore ? REGRESSED : IMPROVED;
    }
    // A complete collapse, or silent failures where there were none, is a regression
    // whatever the test says.
    if (rateBefore === 1 && rateAfter === 0 && before.total >= 2 && after.total >= 2) {
      return REGRESSED;
    }
    if (rateAfter <= rateBefore && (after.silent ?? 0) > 0 && (before.silent ?? 0) === 0) {
      return REGRESSED;
    }
  } else if ((after.silent ?? 0) > 0 && (before.silent ?? 0) === 0) {
    return REGRESSED;
  }
  if (before.passed > 0 && after.passed > 0) {
    if (outcomes(before) === 1 && outcomes(after) > 1) return NOW_INCONSISTENT;
    if (outcomes(before) > 1 && outcomes(after) === 1) return NOW_CONSISTENT;
  }
  return rateBefore === rateAfter ? UNCHANGED : NOISE;
}

/** One row per scenario found in either run, in the order of the later run. */
export function compareRuns<S extends Tally & { id: string }>(before: S[], after: S[]): Row<S>[] {
  const old = new Map(before.map((s) => [s.id, s]));
  const now = new Map(after.map((s) => [s.id, s]));
  const rows: Row<S>[] = [...now.values()].map((s) => ({
    id: s.id,
    before: old.get(s.id),
    after: s,
    change: change(old.get(s.id), s),
  }));
  for (const s of old.values()) {
    if (!now.has(s.id)) rows.push({ id: s.id, before: s, after: undefined, change: REMOVED });
  }
  return rows;
}

/** Runs passed of those counted, with `~n` if they reached n different outcomes. */
export function tally(s: Tally): string {
  const text = `${s.passed}/${s.total}`;
  return outcomes(s) > 1 ? `${text}~${outcomes(s)}` : text;
}
