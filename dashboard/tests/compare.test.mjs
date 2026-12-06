import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import test from "node:test";

import { change, compareRuns, fisherTwoSided } from "../src/comparison.ts";

// Written by tests/test_compare.py from haystack_assure/compare.py, which asserts that
// it still holds what compare.py computes. Here: that comparison.ts computes the same.
const vectors = JSON.parse(
  readFileSync(resolve(import.meta.dirname, "compare-vectors.json"), "utf-8"),
);

test("the published comparisons come out as haystack compare has them", () => {
  assert.equal(vectors.archived.length, 3);
  for (const pair of vectors.archived) {
    const rows = compareRuns(pair.scenarios.before, pair.scenarios.after);
    assert.deepEqual(
      rows.map((row) => ({ id: row.id, change: row.change })),
      pair.changes,
      `${pair.before} -> ${pair.after}`,
    );
  }
});

test("the published counts", () => {
  const count = (pair, kind) =>
    compareRuns(pair.scenarios.before, pair.scenarios.after).filter((r) => r.change === kind).length;
  const [flashToLite, liteV1ToV2, spotlightToDatamark] = vectors.archived;
  assert.equal(count(flashToLite, "regressed"), 1);
  assert.equal(count(flashToLite, "now inconsistent"), 8);
  assert.equal(count(liteV1ToV2, "regressed"), 0);
  assert.equal(count(spotlightToDatamark, "regressed"), 1);
});

test("every branch of the rule, and Fisher's p-values, as compare.py gives them", () => {
  for (const edge of vectors.edges) {
    const label = JSON.stringify([edge.before, edge.after]);
    assert.equal(change(edge.before ?? undefined, edge.after ?? undefined), edge.change, label);
    if (edge.p !== undefined) {
      const { before: b, after: a } = edge;
      assert.ok(Math.abs(fisherTwoSided(b.passed, b.total, a.passed, a.total) - edge.p) < 1e-12, label);
    }
  }
});
