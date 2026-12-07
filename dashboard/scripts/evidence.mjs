import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";

const root = fileURLToPath(new URL("../../", import.meta.url));
const python = process.env.HAYSTACK_PYTHON || (process.platform === "win32" ? "python" : "python3");
const result = spawnSync(
  python,
  ["-B", "-m", "haystack_assure", "dashboard-data", "out/results", "--trace-content", "--out", "dashboard/public/evidence.json"],
  { cwd: root, stdio: "inherit" },
);
if (result.error) {
  console.error(result.error.message);
}
process.exitCode = result.status ?? 1;
