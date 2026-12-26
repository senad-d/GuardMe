import assert from "node:assert/strict";
import { mkdir, readFile, symlink, writeFile } from "node:fs/promises";
import { join } from "node:path";
import test from "node:test";

import { evaluateGuardedToolCall } from "../src/events/register-guard.ts";
import { startGuardMeSession, stopGuardMeSession } from "../src/events/register-lifecycle.ts";
import { hiddenMarker } from "../src/policy/secret-values.ts";
import { outsideRoot } from "./support/outside-root.mjs";

const PASSWORD = "synthetic-db-Value-0101";
const IN_FILE = hiddenMarker("DB_PASSWORD", ".env");
const TOKEN = "synthetic-deploy-Value-0106";
const IN_ENVIRONMENT = hiddenMarker("GUARDME_TEST_DEPLOY_TOKEN");
const DEPLOY = `token: ${TOKEN}\nregion: west\n`;
const COMPOSE = `services:\n  db:\n    environment:\n      POSTGRES_PASSWORD: ${PASSWORD}\n`;

async function project(t) {
  const root = outsideRoot("guardme-marker-");
  const cwd = join(root, "project");
  await mkdir(join(cwd, ".git"), { recursive: true });
  await writeFile(join(cwd, ".env"), `DB_PASSWORD=${PASSWORD}\n`);
  await writeFile(join(cwd, "compose.yml"), COMPOSE);
  await writeFile(join(cwd, "deploy.yml"), DEPLOY);
  await writeFile(join(cwd, "notes.md"), `The result showed ${IN_FILE}.\n`);
  await writeFile(join(cwd, "mixed.yml"), `${DEPLOY}# ${IN_FILE}\n`);
  await symlink("compose.yml", join(cwd, "linked.yml"));
  const ctx = { cwd, hasUI: false, mode: "print", isProjectTrusted: () => true, ui: { setStatus() {}, notify() {} } };
  await startGuardMeSession(ctx, { homeDir: join(root, "home"), environment: {} });
  process.env.GUARDME_TEST_DEPLOY_TOKEN = TOKEN;
  t.after(() => { delete process.env.GUARDME_TEST_DEPLOY_TOKEN; stopGuardMeSession(ctx); });
  return { cwd, call: (toolName, input) => evaluateGuardedToolCall({ toolName, toolCallId: "call", input }, ctx) };
}

test("hidden markers M1: a write that would put a marker in the place of the real value is refused", async (t) => {
  const { cwd, call } = await project(t);
  const seen = COMPOSE.replace(PASSWORD, IN_FILE);
  const refused = await call("write", { path: "compose.yml", content: `name: app\n${seen}` });
  assert.equal(refused?.block, true);
  assert.match(refused.reason, /stands for a value that GuardMe hides/u);
  assert.match(refused.reason, /compose\.yml/u);
  assert.match(refused.reason, /'edit'/u);
  assert.ok(refused.reason.includes(IN_FILE) && !refused.reason.includes(PASSWORD));
  assert.equal((await call("write", { path: "linked.yml", content: seen }))?.block, true);
  assert.equal((await call("edit", { path: "compose.yml", edits: [{ oldText: "services:", newText: `# ${IN_FILE}\nservices:` }] }))?.block, true);
  for (const command of [`cat > deploy.yml <<'EOF'\ntoken: ${IN_ENVIRONMENT}\nEOF`, `echo 'token: ${IN_ENVIRONMENT}' | tee deploy.yml`]) {
    assert.match((await call("bash", { command }))?.reason ?? "", /stands for a value that GuardMe hides in 'deploy\.yml'/u, command);
  }
  assert.equal(await readFile(join(cwd, "compose.yml"), "utf8"), COMPOSE);
});

test("hidden markers M2: a text with a marker that stands for no value of the file is written", async (t) => {
  const { call } = await project(t);
  assert.equal(await call("write", { path: "report.md", content: `The result showed ${IN_FILE}.\n` }), undefined);
  assert.equal(await call("write", { path: "notes.md", content: `# Notes\nThe result showed ${IN_FILE}.\n` }), undefined);
  assert.equal(await call("write", { path: "mixed.yml", content: `region: east\n# ${IN_FILE}\n` }), undefined);
  assert.equal(await call("write", { path: "compose.yml", content: `# ${hiddenMarker("OTHER", ".env")}\n` }), undefined);
  assert.equal(await call("write", { path: "compose.yml", content: "services: {}\n" }), undefined);
  assert.equal(await call("edit", { path: "compose.yml", edits: [{ oldText: "services:", newText: "name: app\nservices:" }] }), undefined);
  for (const command of [`echo '${IN_ENVIRONMENT}' | cat - deploy.yml`, `echo 'token: ${IN_ENVIRONMENT}' > report.txt`, "echo 'token: none' > deploy.yml"]) {
    assert.equal(await call("bash", { command }), undefined, command);
  }
  assert.equal(await call("read", { path: "compose.yml" }), undefined);
});
