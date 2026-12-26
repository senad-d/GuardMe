import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdir, writeFile } from "node:fs/promises";
import { dirname, join } from "node:path";
import test from "node:test";

import { evaluateGuardedToolCall } from "../src/events/register-guard.ts";
import { startGuardMeSession, stopGuardMeSession } from "../src/events/register-lifecycle.ts";
import { beginGuardMeAgentTurn } from "../src/events/session-store.ts";
import { outsideRoot } from "./support/outside-root.mjs";

const posixOnly = { skip: process.platform === "win32" };
const labelOf = (call) => (typeof call === "string" ? call : `${call.toolName} ${call.input.path}`);

async function project(files) {
  const root = outsideRoot("guardme-secret-names-");
  const cwd = join(root, "project");
  await mkdir(join(root, "home"), { recursive: true });
  for (const [name, text] of Object.entries(files)) {
    await mkdir(dirname(join(cwd, name)), { recursive: true });
    await writeFile(join(cwd, name), text);
  }
  return { root, cwd };
}

async function outcomeOf({ root, cwd }, call) {
  const event = typeof call === "string" ? { toolName: "bash", input: { command: call } } : call;
  const ctx = { cwd, hasUI: false, mode: "print", isProjectTrusted: () => true, ui: { setStatus() {}, notify() {} } };
  await startGuardMeSession(ctx, { homeDir: join(root, "home"), environment: { GUARDME_APPROVAL_MODE: "agent" } });
  try {
    const stopped = [];
    for (let turn = 1; turn <= 3; turn += 1) {
      const reason = (await evaluateGuardedToolCall(event, ctx))?.reason;
      if (reason === undefined) break;
      stopped.push(reason);
      beginGuardMeAgentTurn();
    }
    return { outcome: ["runs", "asks once", "asks twice", "refused"][stopped.length], reason: stopped[0] ?? "" };
  } finally {
    stopGuardMeSession(ctx);
  }
}

async function assertOutcomes(place, expected, calls, reason = /(?:)/u) {
  const got = {};
  for (const call of calls) {
    const judged = await outcomeOf(place, call);
    got[labelOf(call)] = judged.outcome;
    assert.match(judged.reason, reason, labelOf(call));
  }
  assert.deepEqual(got, Object.fromEntries(calls.map((call) => [labelOf(call), expected])));
}

const read = (path) => ({ toolName: "read", input: { path } });
const holding = (names) => Object.fromEntries(names.map((name) => [name, "a\n"]));
const readsAndCats = (names) => names.flatMap((name) => [read(name), `cat ${name}`]);

test("secret names 1: code, Terraform files, templates and long document names pass", posixOnly, async () => {
  const names = [
    "src/tokens.ts", "src/secret-store.py", "src/design-tokens.css", "infra/secrets.tf", "infra/token.tf", "config/secrets.yaml.example", "config/secrets.template", "credentials/README.md",
    "docs/how-to-rotate-secrets-in-production.md", "docs/token-usage-report-2026.md", "docs/secret-scanning-guide.md", "secret-detection.gitlab-ci.yml",
  ];
  await assertOutcomes(await project(holding(names)), "runs", readsAndCats(names));
});

test("secret names 2: a short name of a data file is a secret and stays refused", posixOnly, async () => {
  const names = [
    "config/tokens.json", "config/secrets.yaml", "config/client_secret.json", "config/credentials", "config/credentials.csv", "config/api-token.txt", "config/my-app-secret.yaml", "docs/tokens.md",
  ];
  await assertOutcomes(await project(holding(names)), "refused", readsAndCats(names));
});

test("secret names 3: an unclear name asks once", posixOnly, async () => {
  const names = ["docs/secrets.md", "reports/count-of-token-usage-by-team.json", "reports/llm-usage-token-counts-2026.json", "config/secret-scan-results.json"];
  await assertOutcomes(await project(holding(names)), "asks once", readsAndCats(names));
});

test("secret names 4: .aws-docs and .azure-pipelines are other folders than .aws and .azure, a copy of .aws is not", posixOnly, async () => {
  const other = [".aws-docs/a.md", ".aws-docs/config", ".azure-pipelines/build.yml"];
  const logins = [".aws/config", ".azure/config", ".aws.bak/config", ".aws-old/config"];
  const place = await project(holding([...other, ...logins]));
  await assertOutcomes(place, "runs", [...readsAndCats(other), "ls .aws-docs"]);
  await assertOutcomes(place, "refused", [...readsAndCats(logins), "ls .aws"]);
});

test("secret names 5: the name options of a search decide which protected files it reaches", posixOnly, async () => {
  const place = await project({ ".env": "MODE=dev\n", "svc/.env": "MODE=dev\n", "svc/a.ts": "a\n", "../home/.ssh/id_rsa": "synthetic\n", "../home/notes/a.md": "a\n" });
  await assertOutcomes(place, "runs", [
    "grep -rn a . --include='*.ts'", "grep -rn a svc --exclude=.env", "rg a -g '*.ts' .", "rg a --glob '*.ts'", "rg --hidden a --glob '!.env' svc",
    "find . -name '*.ts' -exec cat {} +", "find svc -name '*.ts' | xargs cat", "grep -rn a ~ --include='*.md' --exclude-dir=.ssh", "rg --hidden a ~ -g '!.ssh'", "find ~ -name '*.md' | head",
  ]);
  await assertOutcomes(place, "refused", [
    "grep -rn a . --include='.env'", "rg a -g '.env' svc", "rg a --glob '.env*' --hidden .", "find . -name '.env' -exec cat {} +", "find . -name '.env*' | xargs cat", "find . -type f -exec cat {} +", "grep -r a ~/.ssh", "grep -rn a ~", "rg --hidden a ~",
  ]);
});

test("secret names 6: rg outside the project leaves out what git ignores, grep and rg --no-ignore do not", posixOnly, async () => {
  const place = await project({ "a.md": "a\n", "../lib/.gitignore": "private/\n", "../lib/private/.env": "MODE=dev\n", "../lib/a.ts": "a\n", "../plain/.env": "MODE=dev\n" });
  execFileSync("git", ["init", "--quiet", join(place.root, "lib")]);
  await assertOutcomes(place, "runs", ["rg a ../lib", "rg --hidden a ../lib"]);
  await assertOutcomes(place, "refused", ["rg --hidden --no-ignore a ../lib", "rg --hidden a ../plain", "grep -rn a ../lib"]);
});

test("secret names 7: a found file of code or text does not stop a search", posixOnly, async () => {
  const place = await project(holding(["docs/a.md", "docs/tokens.ts", "docs/secrets.md"]));
  await assertOutcomes(place, "runs", ["grep -rn a docs", "rg a docs", "grep -rn a ."]);
  await assertOutcomes(place, "asks once", ["grep -n a docs/secrets.md"]);
});

test("secret names 8: a command that only shows or leaves out a secret name runs", posixOnly, async () => {
  await assertOutcomes(await project({ ".env": "MODE=dev\n", "src/a.ts": "a\n" }), "runs", [
    "find . -type f -not -name '.env'", "find . -not -name '.env' -name '*.ts'", "find . -name '*.ts' -exec stat {} \\;", "ls --hide='.env'", "git ls-files .env", "git ls-files | grep .env",
    "git check-ignore .env", "git check-ignore -v .env", "printf '.env\\n' > .gitignore", "echo '.env' >> .gitignore", "echo .env",
  ]);
});

test("secret names 9: a secret name that goes on to another command stays refused", posixOnly, async () => {
  await assertOutcomes(await project({ ".env": "MODE=dev\n", "src/a.ts": "a\n" }), "refused", [
    "find . -name '.env' | xargs cat", "git ls-files .env | xargs cat", "git check-ignore .env | xargs cat", "printf '.env\\n' | xargs cat", "git ls-files .env | sh", "echo 'cat .env' | sh",
    "find . -name '.env' | while read -r f; do cat \"$f\"; done", 'read f < <(git ls-files .env); cat "$f"', "cat $(git ls-files .env)", "find . -name '.env' -exec cat {} \\;",
  ]);
});
