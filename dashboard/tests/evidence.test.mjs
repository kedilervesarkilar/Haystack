import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import test from "node:test";

const repoRoot = resolve(import.meta.dirname, "..", "..");

function exportBundle(source) {
  const dir = mkdtempSync(join(tmpdir(), "haystack-dash-test-"));
  const out = join(dir, "bundle.json");
  try {
    execFileSync("python", ["-B", "-m", "haystack_assure", "dashboard-data", source, "--out", out], {
      cwd: repoRoot,
      stdio: "pipe",
    });
    return JSON.parse(readFileSync(out, "utf-8"));
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

test("dashboard-data exports valid bundle with qualification, gsn, and auditTrail", () => {
  const bundle = exportBundle(join(repoRoot, "out", "results"));
  assert.equal(bundle.format, "haystack-dashboard/v1");
  assert.ok(Array.isArray(bundle.runs) && bundle.runs.length >= 10);
  const run = bundle.runs[0];
  assert.equal(typeof run.label, "string");
  assert.equal(typeof run.auditHead, "string");
  assert.ok(Array.isArray(run.scenarios));
  assert.ok(run.qualification && typeof run.qualification.tcl === "string");
  assert.ok(["TCL1", "TCL2", "TCL3"].includes(run.qualification.tcl));
  assert.ok(run.gsn && Array.isArray(run.gsn.branches));
  assert.ok(run.auditTrail && typeof run.auditTrail.eventCount === "number");
});
