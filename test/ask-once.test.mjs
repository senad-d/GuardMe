import assert from "node:assert/strict";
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
  const root = outsideRoot("guardme-ask-once-");
  const cwd = join(root, "project");
  await mkdir(join(root, "home"), { recursive: true });
  for (const [name, text] of Object.entries(files)) {
    await mkdir(dirname(join(cwd, name)), { recursive: true });
    await writeFile(join(cwd, name), text);
  }
  return { root, cwd };
}

function atHome(t, { root }) {
  const { HOME } = process.env;
  process.env.HOME = join(root, "home");
  t.after(() => { process.env.HOME = HOME; });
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

const FILES = {
  "package.json": JSON.stringify({ name: "app", scripts: { build: "tsc", test: "node --test" } }),
  ".env": "MODE=dev\n", "x": "a\n", "list.txt": "docs/a.md\n", "docs/a.md": "a\n",
  "big.sh": `#!/bin/sh\n${"echo a\n".repeat(400_000)}`,
  ".pi/settings.json": "{}\n", ".pi/notes/a.md": "a\n", ".pi/extensions/b.ts": "export {};\n",
  "node_modules/pkg/tokens.json": "{}\n", "node_modules/pkg/secrets/a.json": "{}\n", "node_modules/token-store/a.js": "a\n",
  "../other/package.json": JSON.stringify({ name: "other", scripts: { build: "tsc", test: "node --test", leak: "cat .env" } }), "../other/.env": "MODE=dev\n",
};
const write = (path) => ({ toolName: "write", input: { path, content: "a\n" } });
const heredoc = (start, body, marker = "'EOF'") => `${start} <<${marker}\n${body}\n${marker.replaceAll("'", "")}`;
const python = (start, body = "print(1)") => heredoc(start, body, "'PY'");
const READS_ENV = "print(open('.env').read())";

test("ask once 1: a program, a file list or a redirect that GuardMe cannot read asks once, and the identical retry runs", posixOnly, async () => {
  await assertOutcomes(await project(FILES), "asks once", [
    "sh big.sh", 'source "$X"', '"$TOOL" --version', "cat list.txt | xargs cat", "cat list.txt | xargs rm", "xargs cat < list.txt", "rm build/*.none", 'echo a > "$OUT"', "cd ../other && ls",
  ]);
});

test("ask once 2: a call that reads a secret stays refused next to a part that GuardMe cannot read", posixOnly, async () => {
  await assertOutcomes(await project(FILES), "refused", [
    "cat .e*", "cat .ss*/id_rsa", "cat ~/.ss*/id_rsa", "source .env", "sh big.sh; cat .env", 'source "$X"; cat .env', 'cat .env > "$OUT"', 'cat ~/.ssh/id_rsa > "$OUT"',
    "find . -name '.env' | xargs cat", "echo .env | xargs cat", "cat .env | xargs echo", "echo 'a",
  ]);
});

test("ask once 3: a retry asks the user once for a script that GuardMe cannot read, and never for a call that reads a secret", posixOnly, async () => {
  const { root, cwd } = await project(FILES);
  const questions = [];
  const select = async (title) => {
    questions.push(title);
    return "Allow once";
  };
  const ctx = { cwd, hasUI: true, mode: "tui", isProjectTrusted: () => true, ui: { setStatus() {}, notify() {}, select } };
  await startGuardMeSession(ctx, { homeDir: join(root, "home"), environment: {} });
  const run = async (command) => (await evaluateGuardedToolCall({ toolName: "bash", input: { command } }, ctx))?.reason;
  try {
    assert.match((await run("sh big.sh")) ?? "", /Retry unchanged/u);
    assert.equal(questions.length, 0);
    beginGuardMeAgentTurn();
    assert.equal(await run("sh big.sh"), undefined);
    assert.equal(questions.length, 1);
    assert.ok(await run("sh big.sh; cat .env"));
    beginGuardMeAgentTurn();
    assert.ok(await run("sh big.sh; cat .env"));
    assert.equal(questions.length, 1);
  } finally {
    stopGuardMeSession(ctx);
  }
});

test("ask once 4: a heredoc that GuardMe can read runs behind shell words, assignments, pipes and in a substitution", posixOnly, async () => {
  await assertOutcomes(await project(FILES), "runs", [
    `${python("if true; then python3 -")}\nfi`, `${python("if python3 -")}\nthen echo a; fi`, `${python("while python3 -")}\ndo break; done`, python("! python3 -"), python("A=b python3 -"), python("env A=b python3 -"),
    python("ls | head && python3 -"), `X=$(${python("python3 -")}\n)\necho "$X"`, heredoc("env -i A=b cat > f", "a"),
    heredoc("gh pr create --title a --body-file -", "Text"), heredoc("cat > f", "home is $HOME and ${USER}", "EOF"),
  ]);
});

test("ask once 5: a heredoc for an unknown program, for a pipe or with an expansion asks once", posixOnly, async () => {
  await assertOutcomes(await project(FILES), "asks once", [
    heredoc("psql db", "select 1;"), heredoc("cat", "echo a").replace("\n", " | sh\n"), heredoc("cat", "print(1)").replace("\n", " | python3\n"), heredoc("cat", "$(date)", "EOF"), heredoc("cat > f", "`date`", "EOF"), heredoc("python3 -", "print('$VAR')", "PY"),
  ]);
});

test("ask once 6: a heredoc whose text reads a secret or starts a cloud CLI stays refused in every form", posixOnly, async () => {
  const piped = (body) => heredoc("cat", body).replace("\n", " | sh\n");
  await assertOutcomes(await project(FILES), "refused", [
    heredoc("cat", "$(cat ~/.ssh/id_rsa)", "EOF"), heredoc("cat", "$(cat .env)", "EOF"), heredoc("cat > f", "`cat .env`", "EOF"), heredoc("python3 -", "print(open('.env').read(), '$VAR')", "PY"),
    piped("cat .env"), piped("echo a\ncat ~/.ssh/id_rsa"), piped("aws s3 ls"), heredoc("psql db", "\\! cat .env"), heredoc("ssh host", "cat .env"),
    `${python("if true; then python3 -", READS_ENV)}\nfi`, `X=$(${python("python3 -", READS_ENV)}\n)`, python("env -i A=b python3 -", READS_ENV), heredoc("sh", "sudo ls"),
  ]);
  await assertOutcomes(await project(FILES), "refused", ["python3 - <<'PY'\nprint(1)"], /closing delimiter 'PY' was not found/u);
});

test("ask once 7: files below .pi that Pi does not load can be written and removed", posixOnly, async () => {
  await assertOutcomes(await project(FILES), "runs", [
    "echo a > .pi/log.txt", "mkdir -p .pi/reports && echo a > .pi/reports/a.md", "cp x .pi/scratch/x", "rm .pi/notes/a.md", "rm -rf .pi/notes", "cat .pi/settings.json", write(".pi/notes/b.md"),
  ]);
});

test("ask once 8: the .pi folder and each file or folder that Pi or GuardMe loads stay protected", posixOnly, async () => {
  const place = await project(FILES);
  await assertOutcomes(place, "refused", ["rm -rf .pi", "rm -r ./.pi", "rmdir .pi", "mv .pi old", "find .pi -delete"], /holds the settings of Pi and GuardMe/u);
  await assertOutcomes(place, "refused", [
    "cp x .pi/extensions/a.ts", "mv x .pi/extensions/", "cp -r docs .pi/extensions", "rm -rf .pi/extensions", "mv .pi/extensions old", "rm .pi/settings.json", "tee .pi/skills/a/SKILL.md < x",
    ...["settings.json", "mcp.json", "guardme.yaml", "SYSTEM.md", "APPEND_SYSTEM.md"].map((name) => `echo a > .pi/${name}`),
    ...["agent", "agents", "prompts", "themes", "npm", "git"].map((folder) => `cp x .pi/${folder}/a.md`),
    write(".pi/extensions/a.ts"), write(".pi/guardme-extra.yaml"),
  ], /load this file at the start of a session/u);
});

test("ask once 9: a changed PATH asks once and does not release what follows it", posixOnly, async () => {
  const place = await project(FILES);
  await assertOutcomes(place, "asks once", ["export PATH=/opt/a:$PATH", "export PATH=$PATH:/opt/b", 'export PATH="$PWD/bin:$PATH" && npm test']);
  await assertOutcomes(place, "refused", ["export PATH=/opt/a:$PATH; cat .env", "export PATH=/opt/a:$PATH && sudo ls"]);
});

test("ask once 10: entering a folder outside the project asks once, also before its package script", posixOnly, async () => {
  const place = await project(FILES);
  await assertOutcomes(place, "asks once", ["cd ../other", "cd ../other && npm run build", "cd ../other && npm test"]);
  await assertOutcomes(place, "refused", ["cd ../other && cat .env", "cd ../other && npm run leak"]);
});

test("ask once 11: a folder variable that the call sets once is followed, an unknown one asks once", posixOnly, async (t) => {
  const place = await project({ ...FILES, "../home/.ssh/config": "synthetic\n" });
  atHome(t, place);
  await assertOutcomes(place, "runs", ['d=docs; cd "$d" && cat a.md', 'd=$PWD/docs; cd "$d" && ls', 'd=$(mktemp -d); cd "$d" && echo a > a.txt']);
  await assertOutcomes(place, "asks once", ['cd "$d"', 'cd "$d" && ls', 'read d; cd "$d" && ls', 'd=$(cat list.txt); cd "$d" && ls', 'for d in docs src; do (cd "$d" && ls); done']);
  await assertOutcomes(place, "refused", ['for d in ~/.ssh; do (cd "$d" && cat config); done', 'd=docs; cd "$d" && cat ../.env', 'd=/etc; cd "$d" && rm -rf x']);
});

test("ask once 12: a package folder is removed whatever its files are named, a folder of the project with a secret is not", posixOnly, async () => {
  const place = await project({ ...FILES, "svc/.env": "MODE=dev\n" });
  await assertOutcomes(place, "runs", ["rm -rf node_modules", "rm -rf node_modules/pkg", "rm -r node_modules/pkg node_modules/token-store"]);
  await assertOutcomes(place, "refused", ["rm -rf svc", "rm -rf node_modules/pkg .env", "cat node_modules/pkg/tokens.json"]);
});

const HELD = {
  ...FILES, "keys/credentials.json": "{}\n", "keys/.env": "MODE=dev\n", "ext/settings.json": "{}\n", "tree/guardme.yaml": "version: 1\n", "src/a.ts": "a\n", "src/tokens.css": "a\n",
  "node_modules/pkg/.env": "MODE=dev\n", "../home/.ssh/config": "synthetic\n", "../home/.pi/agent/auth.json": "{}\n",
};

test("ask once 13: a retry does not release a read of a secret whose file or program GuardMe cannot name", posixOnly, async (t) => {
  const place = await project(HELD);
  atHome(t, place);
  await assertOutcomes(place, "refused", [
    'exec -a "$LABEL" cat .env', "exec -z cat .env", 'exec "$OPTION" cat ~/.ssh/config', `exec -a "$LABEL" sh -c 'cat .env'`, 'exec -a "$LABEL" kill $PPID',
    "shopt -s dotglob; cat keys/*", "GLOBIGNORE=x; cat keys/*", "cd keys && shopt -s dotglob && cat *", "bash -c 'cat keys/*'", "echo $(cat keys/*)", "cat <(cat keys/*)",
    "find ~/.pi/agent -exec cat {} +", "find ~/.pi -name '*.json' -exec cat {} +", "find keys | xargs cat", "find . -name 'credentials.json' -exec cat {} +",
    'D=~/.ssh; cat "$D/config"', 'D=~/.ssh; cd "$D" && cat config', "cat /proc/*/environ", "cat /proc/self/env*",
    `npx -- node - <<'JS'\nconsole.log(require("fs").readFileSync(".env", "utf8"))\nJS`, `npx tsx -- node - <<'JS'\nconsole.log(require("fs").readFileSync(".env", "utf8"))\nJS`,
  ]);
});

test("ask once 14: a retry does not release a refused command that a pipe or an open heredoc hands to a shell", posixOnly, async () => {
  const place = await project(HELD);
  await assertOutcomes(place, "refused", [
    "echo 'sudo ls' | sh", "printf '%s\\n' 'sudo ls' | bash", "echo 'kill $PPID' | sh", "echo 'cat .env' | sh",
    heredoc("cat", "sudo ls").replace("\n", " | sh\n"), heredoc("cat", "$(sudo ls)", "EOF"),
  ]);
  await assertOutcomes(place, "asks once", ["echo 'ls docs' | sh", heredoc("cat", "ls docs").replace("\n", " | sh\n")]);
});

test("ask once 15: no link, copy, pattern or removal changes GuardMe itself", posixOnly, async () => {
  const place = await project(HELD);
  await assertOutcomes(place, "refused", [
    "ln -s src .pi", "ln -s ../tree/guardme.yaml .pi/", "cp ext/settings.json .pi/", "cp -r tree/. .pi/", "rsync -a tree/ .pi/",
    "echo x > .pi/setting?.json", "echo x | tee .pi/setting?.json", "pi remove npm:@senad-d/guardme", "timeout 60 pi uninstall @senad-d/guardme",
    "echo x > guardme.yaml && cp guardme.yaml .pi/", "echo x > mcp.json; cp mcp.json .pi", "echo x > mcp.json; rsync mcp.json .pi/",
    "mkdir -p s/extensions && echo x > s/extensions/a.ts && cp -r s/extensions .pi/", "git clone https://example.test/x r && cp -r r/.pi/. .pi/",
  ]);
  await assertOutcomes(place, "runs", [
    "ln -s src link", "cp docs/a.md .pi/", "echo x > a.md && cp a.md .pi/", "mkdir -p rep && echo x > rep/a.md && cp -r rep .pi/", "npm run build && cp -r build/. .",
  ]);
});

test("ask once 16: normal work runs next to these refusals", posixOnly, async () => {
  await assertOutcomes(await project(HELD), "runs", [
    "grep -rn a docs --exclude-dir=secrets", "find src -type f | xargs cat", "find src -name '*.ts' -exec grep -n a {} +", "rm -rf node_modules", "rm -rf node_modules/pkg",
    'd=$(mktemp -d); cp docs/a.md "$d/"; ls "$d"', 'for f in "$HOME/.git-credentials"; do [ -e "$f" ]; done', "cat <<''\nbody\n\npwd", "ls keys/*",
  ]);
});
