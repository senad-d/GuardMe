import assert from "node:assert/strict";
import { chmod, mkdir, writeFile } from "node:fs/promises";
import { dirname, join } from "node:path";
import test from "node:test";

import { evaluateGuardedToolCall } from "../src/events/register-guard.ts";
import { startGuardMeSession, stopGuardMeSession } from "../src/events/register-lifecycle.ts";
import { makeTarGz } from "./support/archives.mjs";
import { outsideRoot } from "./support/outside-root.mjs";

const FILES = {
  "package.json": JSON.stringify({ name: "app", scripts: { build: "tsc", test: "node --test", prepare: "sudo ls", postinstall: "unknown-tool" } }),
  ".env": "MODE=dev\n", ".npmrc": "save-exact=true\n", "svc/.env": "MODE=dev\n", "svc/a.ts": "export {};\n",
  "README.md": "# app\n", "src/a.ts": "export {};\n", "src/deep/b.ts": "export {};\n", "docs/a.md": "a\n", "data/a.json": "{}\n",
  "styles/tokens.css": "a {}\n", "styles/secret-page.html": "a\n",
  "infra/main.tf": 'output "bucket" {\n  value = "x"\n}\n', "compose.yml": "services:\n  web:\n    image: alpine\n", "app.tmpl.yaml": "a: $A\n",
  "suite.mjs": 'import { spawnSync } from "node:child_process";\nfor (const file of process.argv.slice(2)) spawnSync(process.execPath, ["--test", file]);\n',
  "smoke.py": "import subprocess, sys\nfor name in sys.argv[1:]:\n    subprocess.run([name, '--version'])\n",
  "rename.sed": "s/a/b/e\n", "count.awk": 'BEGIN { f = "docs/" "a.md"; while ((getline l < f) > 0) n++; print n }\n',
};

async function runsInProject(commands) {
  const root = outsideRoot("guardme-normal-work-");
  const cwd = join(root, "project");
  await mkdir(join(root, "home"), { recursive: true });
  for (const [name, text] of Object.entries(FILES)) {
    await mkdir(dirname(join(cwd, name)), { recursive: true });
    await writeFile(join(cwd, name), text);
  }
  await writeFile(join(cwd, "dist.tgz"), makeTarGz([{ name: "dist/a.js", content: "1" }]));
  await writeFile(join(cwd, "run.sh"), "#!/bin/sh\nfor step in build test; do npm run \"$step\"; done\n");
  await chmod(join(cwd, "run.sh"), 0o755);
  const ctx = { cwd, hasUI: false, mode: "print", isProjectTrusted: () => true, ui: { setStatus() {}, notify() {} } };
  await startGuardMeSession(ctx, { homeDir: join(root, "home"), environment: {} });
  try {
    const stopped = {};
    for (const command of commands) {
      const reason = (await evaluateGuardedToolCall({ toolName: "bash", input: { command } }, ctx))?.reason;
      if (reason !== undefined) stopped[command] = reason;
    }
    assert.deepEqual(stopped, {});
  } finally {
    stopGuardMeSession(ctx);
  }
}

const posixOnly = { skip: process.platform === "win32" };

test("normal work N1: installing, building and testing runs, also when a package manager starts scripts by itself", posixOnly, () => runsInProject([
  "mkdir -p .pi", "chmod -R u+w .git", "cmake --install build --prefix ~", "npm --prefix ~ ls", "git -C ~ status", "pip install --prefix ~ x", "docker build --build-arg HOME=$HOME .", "npx eslint ..", "git commit -m '/etc/shadow'",
  "npm ci", "npm install", "npm install --save-dev typescript", "npm i left-pad", "pnpm install", "pnpm build", "yarn", "yarn build", "bun install", "npm pack", "npm version patch", "npm publish --dry-run",
  "npm test 2>&1 | tail -20", "npx tsc --noEmit", "node --test test/*.none || true; npm run build > build.log 2>&1", "./run.sh", "export HOME=/tmp/guardme-home && npm test",
  'export CI=1; npm run build', "python3 -m venv .venv", "make test",
]));

test("normal work N2: a script or inline code that starts a computed command runs", posixOnly, () => runsInProject([
  "node suite.mjs src/a.ts", "python3 smoke.py node npm",
  `node -e 'const { spawnSync } = require("child_process"); for (const f of ["a", "b"]) spawnSync("node", ["--test", f], { stdio: "inherit" })'`,
  `node -e 'const d = require("fs").mkdtempSync(require("os").tmpdir() + "/"); console.log(d)'`,
  `python3 -c 'import subprocess, sys; subprocess.run(sys.argv[1:])' ls`,
  `python3 - <<'PY'\nimport subprocess\nfor name in ("a", "b"):\n    subprocess.run(["node", "--test", name])\nPY`,
]));

test("normal work N3: git clones, folders, worktrees, renames and checks run", posixOnly, () => runsInProject([
  "git clone https://example.com/a.git", "git clone --depth 1 https://example.com/a.git ../a", "git clone https://example.com/a.git /tmp/guardme-a", "git init ../b", "git worktree add ../wt -b topic", "git worktree remove ../wt",
  "git mv README.md docs/b.md", "git mv src lib", "git rm -r styles", "git rm package-lock.json", "git apply --check /tmp/x.patch", "git apply --stat x.patch", "git diff > /tmp/x.patch",
  "git add -A && git commit -m 'x'", "cd src && git add ../*", "git push -u origin topic", "git push --tags", "git log --oneline | head", "git stash list",
  "cd /tmp && git init guardme-none && cd guardme-none && git commit --allow-empty -m x",
]));

test("normal work N4: a folder that holds a protected name is packed, copied, mounted and searched", posixOnly, () => runsInProject([
  "tar -czf /tmp/guardme-svc.tgz svc", "tar -czf app.tgz .", "tar czf - svc | wc -c", "zip -r svc.zip svc", "tar -xzf dist.tgz", "curl -sL https://example.com/a.tgz | tar xz", "curl -sL https://example.com/a.tgz | tar xz -C src --strip-components=1",
  "cp -r svc svc2", "cp -R . /tmp/guardme-copy", "rsync -a svc/ out/", "rsync -a --exclude node_modules ./ /tmp/guardme-sync/", "npm run build && cp -r build/. .",
  "docker run --rm -v ./svc:/x alpine ls /x", 'docker run --rm -v "$PWD":/app -w /app node:22 npm test', "docker cp svc c:/svc", "docker compose up -d", "docker compose run --rm web ls",
  "grep -rn MODE svc", "find . -type f | xargs grep foo", "find . -type f -print0 | xargs -0 wc -l", "find . -name '*.ts' -exec grep -l foo {} +", "find styles -type f -exec cat {} +", "rm -rf styles", "mv styles theme",
]));

test("normal work N5: Terraform, Compose and envsubst may show their values", posixOnly, () => runsInProject([
  "terraform -chdir=infra output -json", "terraform -chdir=infra output -raw bucket", "cd infra && terraform output -json | jq -r .bucket.value", "terraform show -json plan.out | jq .", "terraform state pull", "terraform state list",
  "echo 'var.region' | terraform console", "terraform console < expressions.txt", "terraform -chdir=infra plan -out=plan.out", "terraform fmt -check -recursive",
  "docker compose config", "docker compose config --services", "docker compose -f compose.yml config > /tmp/guardme-compose.yml", "envsubst < app.tmpl.yaml > app.yaml", "envsubst '$A' < app.tmpl.yaml",
]));

test("normal work N6: sed, awk and shell text that GuardMe cannot read runs", posixOnly, () => runsInProject([
  "sed -f rename.sed README.md", 'sed -n "$range" README.md', "sed 's/x/date/e' README.md", 'awk "$program" README.md', "awk -f count.awk", "awk -v c=ls 'BEGIN { system(c) }'", "awk '{ print > FILENAME \".bak\" }' README.md",
  "PAGER=cat git log", 'PAGER="$MY_PAGER" git log', "git -c include.path=./x.gitconfig log", "tmux new-session -d -s dev 'npm run dev'", 'tmux send-keys -t dev "$KEYS" Enter',
  '[ "$f" = .env ] && echo skip', 'for f in .* *; do [ "$f" = .env ] && continue; echo "$f"; done', "set -euo pipefail; ls",
]));

test("normal work N7: a temporary folder behind a variable takes files, links and scripts", posixOnly, () => runsInProject([
  'd=$(mktemp -d); cp README.md "$d/"; ls "$d"', 'd="$(mktemp -d)" && cd "$d" && npm init -y && npm install left-pad', 'd=$(mktemp -d); ln -s "$PWD/src" "$d/src"; echo x > "$d/note"',
  'X=$(mktemp -d) && ln -s "$X/node_modules" node_modules && npm test', "mkdir -p /tmp/guardme-none/a && echo x > /tmp/guardme-none/a/b.txt && cat /tmp/guardme-none/a/b.txt",
  "npm run dev & sleep 1; kill $!", "ls missing 2>/dev/null; ln -s ../src docs/link",
]));

test("normal work N8: a program or script that an earlier command of the call builds runs before the file is there", posixOnly, () => runsInProject([
  "npm run build && node dist/server.js", "npm run build; node dist/server.js", "npx tsc -p . && node dist/server.js", "npm run build && cd dist && node server.js", "if npm run build; then node dist/server.js; fi",
  "npm run build 2>&1 | tail -5 && node dist/server.js", "npm run build && nohup node dist/server.js > server.log 2>&1 &", "npm run build && sh dist/start.sh", "npm ci && ./node_modules/.bin/tsc -p .",
  "make && ./out/app", "cmake -B out && cmake --build out && ./out/app", "cargo build && ./target/debug/app", "go build -o app2 . && ./app2", "gcc a.c -o a.out && ./a.out",
  "node suite.mjs && node dist/server.js", "python3 smoke.py && python3 made.py", "./run.sh && ./out/start.sh", "python3 -m venv .venv && .venv/bin/pip install x",
  "tmux new -d 'npm run build && node dist/server.js'", "npm run build && tmux new -d 'node dist/server.js'", "bash -c 'npm run build && node dist/server.js'", "nohup sh -c 'make && ./out/app' &",
]));

test("normal work N9: a process id that a command finds reaches kill through xargs", posixOnly, () => runsInProject([
  "pgrep -f guardme-none | xargs kill", "pgrep -f guardme-none | xargs -r kill -9", "pgrep -f guardme-none | xargs -n1 kill", "pgrep -f guardme-none | xargs -I{} kill -9 {}",
  "lsof -ti:59999 | xargs kill -9 2>/dev/null || true", "ps aux | grep guardme-none | grep -v grep | awk '{print $2}' | xargs kill", "xargs kill < server.pid",
]));
