// Starts the FastAPI backend for the browser tests.
//
// The tests also need the fictional sixth pack (backend/tests/fixtures/example_pack),
// which only exists as a test fixture. This script copies the real policy packs and
// that fixture into a temporary folder and points the backend at it through
// BORDER_CHECKER_POLICY_PACKS_DIR, so backend/policy_packs is never modified.
//
// It also creates the test login account (see e2e/credentials.mjs) in a
// temporary users file and keeps the audit log there too, so backend/data/
// is never touched either.
//
// Python: E2E_PYTHON if set (for example a virtualenv's python), otherwise "python".
import { spawn, spawnSync } from "node:child_process";
import { randomBytes } from "node:crypto";
import { cpSync, mkdirSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

import { E2E_PASSWORD, E2E_USERNAME } from "./credentials.mjs";

const here = dirname(fileURLToPath(import.meta.url));
const backendDir = resolve(here, "..", "..", "backend");
const workDir = join(tmpdir(), "border-checker-e2e");
const packsDir = join(workDir, "policy_packs");
const usersFile = join(workDir, "users.json");
const auditLogFile = join(workDir, "audit_log.jsonl");

rmSync(workDir, { recursive: true, force: true });
mkdirSync(packsDir, { recursive: true });
cpSync(join(backendDir, "policy_packs"), packsDir, { recursive: true });
cpSync(
  join(backendDir, "tests", "fixtures", "example_pack"),
  join(packsDir, "example_pack"),
  { recursive: true },
);

const python = process.env.E2E_PYTHON || "python";
const env = {
  ...process.env,
  BORDER_CHECKER_POLICY_PACKS_DIR: packsDir,
  BORDER_CHECKER_USERS_FILE: usersFile,
  BORDER_CHECKER_AUDIT_LOG_FILE: auditLogFile,
  BORDER_CHECKER_AUTH_SECRET: randomBytes(32).toString("hex"),
};

const created = spawnSync(
  python,
  ["scripts/manage_users.py", "add", E2E_USERNAME, "--password-stdin"],
  { cwd: backendDir, env, input: `${E2E_PASSWORD}\n`, stdio: ["pipe", "inherit", "inherit"] },
);
if (created.status !== 0) {
  console.error("Could not create the e2e login account.");
  process.exit(1);
}

const server = spawn(
  python,
  ["-m", "uvicorn", "app.main:app", "--host", "127.0.0.1", "--port", "8000"],
  {
    cwd: backendDir,
    stdio: "inherit",
    env,
  },
);

server.on("exit", (code) => process.exit(code ?? 1));
for (const signal of ["SIGINT", "SIGTERM"]) {
  process.on(signal, () => server.kill(signal));
}
