import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import test from "node:test";

const repoRoot = resolve(import.meta.dirname, "..", "..");

function findPython() {
  if (process.env.HAYSTACK_PYTHON) return process.env.HAYSTACK_PYTHON;
  const candidates = process.platform === "win32" ? ["python", "python3"] : ["python3", "python"];
  for (const cmd of candidates) {
    const probe = spawnSync(cmd, ["--version"], { stdio: "pipe" });
    if (probe.status === 0) return cmd;
  }
  return candidates[0];
}

const python = findPython();

function exportBundle(source) {
  const dir = mkdtempSync(join(tmpdir(), "haystack-dash-test-"));
  const out = join(dir, "bundle.json");
  try {
    execFileSync(python, ["-B", "-m", "haystack_assure", "dashboard-data", source, "--out", out], {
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
  for (const run of bundle.runs) {
    assert.equal(typeof run.label, "string");
    assert.equal(typeof run.auditHead, "string");
    assert.ok(Array.isArray(run.scenarios));
    assert.ok(run.qualification && typeof run.qualification.tcl === "string");
    assert.ok(["TCL1", "TCL2", "TCL3"].includes(run.qualification.tcl));
    assert.ok(
      run.qualification.metrics &&
        typeof run.qualification.metrics.silent_rate === "number" &&
        Array.isArray(run.qualification.metrics.silent_rate_ci95) &&
        run.qualification.metrics.silent_rate_ci95.length === 2,
    );
    assert.ok(run.gsn && Array.isArray(run.gsn.branches));
    assert.ok(run.auditTrail && typeof run.auditTrail.eventCount === "number");
    assert.ok(Array.isArray(run.auditTrail.events));
  }
});

test("parseEvidence validates real bundles and rejects malformed nested qualification/gsn/auditTrail", async () => {
  const bundle = exportBundle(join(repoRoot, "out", "results"));
  // Node loads the TypeScript source itself (type stripping, Node >= 22.6 as package.json
  // requires). If it cannot, this test fails: there is no other check of parseEvidence.
  const { parseEvidence } = await import("../src/evidence.ts");
  const parsed = parseEvidence(bundle);
  assert.equal(parsed.length, bundle.runs.length);

  // Corrupt nested qualification.metrics
  const badQual = structuredClone(bundle);
  badQual.runs[0].qualification.metrics = { broken: true };
  assert.throws(() => parseEvidence(badQual));

  // Corrupt nested gsn.branches
  const badGsn = structuredClone(bundle);
  badGsn.runs[0].gsn.branches = [{ guideword: "NO" }];
  assert.throws(() => parseEvidence(badGsn));

  // Corrupt nested auditTrail.events
  const badTrail = structuredClone(bundle);
  badTrail.runs[0].auditTrail.events = [{ runId: 123 }];
  assert.throws(() => parseEvidence(badTrail));
});

test("review skill evidence connects the checklist, follow-up decisions and trace", async () => {
  const bundle = exportBundle(join(repoRoot, "out", "results", "requirements-review-skill"));
  const { parseEvidence } = await import("../src/evidence.ts");
  const [run] = parseEvidence(bundle);
  assert.equal(run.minRuns, 3);
  assert.equal(run.auditTrail.executions.length, 12);
  assert.equal(run.auditTrail.eventCount, 105);
  assert.equal(run.checklist.filter(row => row.state === "shown").length, 8);
  assert.equal(run.gates[0].decision, "hold");
  assert.equal(run.handoffs[0].status, "PASSED");
  assert.equal(run.auditTrail.events[0].request, undefined);
  for (const field of ["gates", "handoffs", "checklist"]) {
    const invalid = structuredClone(bundle);
    invalid.runs[0][field] = [{}];
    assert.throws(() => parseEvidence(invalid));
  }
  for (const field of ["gates", "handoffs", "checklist", "minRuns"]) delete bundle.runs[0][field];
  delete bundle.runs[0].auditTrail.executions;
  assert.equal(parseEvidence(bundle).length, 1);
});
