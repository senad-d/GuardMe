import assert from "node:assert/strict";
import { mkdirSync, symlinkSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import test from "node:test";

import { evaluateGuardedToolCall } from "../src/events/register-guard.ts";
import { startGuardMeSession, stopGuardMeSession } from "../src/events/register-lifecycle.ts";
import { beginGuardMeAgentTurn } from "../src/events/session-store.ts";
import { outsideRoot } from "./support/outside-root.mjs";

const every = (commands, verdict) => Object.fromEntries(commands.map((command) => [command, verdict]));
const node = (code) => `node -e "${code}"`;
const writes = (path) => node(`require('fs').writeFileSync('${path}','x')`);

function projectIn(label, files = {}) {
  const root = outsideRoot(`guardme-code-writes-${label}-`);
  const cwd = join(root, "work", "team", "project");
  const put = (name, text) => {
    mkdirSync(dirname(join(cwd, name)), { recursive: true });
    writeFileSync(join(cwd, name), text);
  };
  for (const name of ["src/a.ts", "packages/a/a.ts", "../beside/file.txt"]) put(name, "a\n");
  for (const [name, text] of Object.entries(files)) put(name, text);
  return { root, cwd };
}

async function rulingsIn(cwd, commands, { trusted = false } = {}) {
  const ctx = { cwd, hasUI: false, mode: "print", isProjectTrusted: () => trusted, ui: { setStatus() {}, notify() {} } };
  const rulings = {};
  for (const command of commands) {
    await startGuardMeSession(ctx, { environment: { GUARDME_APPROVAL_MODE: "agent" } });
    try {
      const call = () => evaluateGuardedToolCall({ toolName: "bash", input: { command } }, ctx);
      if (await call()) {
        beginGuardMeAgentTurn();
        rulings[command] = (await call()) ? "refused" : "asked once";
      } else {
        rulings[command] = "runs";
      }
    } finally {
      stopGuardMeSession(ctx);
    }
  }
  return rulings;
}

test("relative writes from code W1: inline code is refused like with the full path", async () => {
  const { cwd } = projectIn("inline");
  const beside = join(cwd, "..", "beside");
  const calls = (folder) => [
    writes(`${folder}/a`), node(`require('fs').mkdirSync('${folder}/a')`), node(`require('fs').rmSync('${folder}/file.txt')`), node(`require('fs').renameSync('README.md','${folder}/b')`),
    `python3 -c "open('${folder}/a','w').write('x')"`, `python3 -c "import os; os.remove('${folder}/file.txt')"`, `python3 -c "from pathlib import Path; Path('${folder}/a').write_text('x')"`,
    `ruby -e "File.write('${folder}/a','x')"`, `php -r "file_put_contents('${folder}/a','x');"`, `perl -e "unlink '${folder}/file.txt'"`, `bash -c "node -e \\"require('fs').writeFileSync('${folder}/a','x')\\""`,
  ];
  for (const commands of [calls(beside), calls("../beside")]) assert.deepEqual(await rulingsIn(cwd, commands), every(commands, "refused"));
});

test("relative writes from code W2: a script file is refused, and the reason names line and path", async () => {
  const { cwd } = projectIn("file", {
    "near.mjs": "import { writeFileSync } from 'node:fs';\nwriteFileSync('../beside/a', 'x');\n", "near.py": "with open('../beside/a', 'w') as f:\n    f.write('x')\n",
    "near.sh": "node -e \"require('fs').writeFileSync('../beside/a','x')\"\n", "spaced.mjs": "import { rmSync } from 'node:fs';\nrmSync('../beside/my file.txt');\n",
  });
  const refused = ["node near.mjs", "node near", "python3 near.py", "bash near.sh", "node spaced.mjs", "npx tsx near.mjs"];
  assert.deepEqual(await rulingsIn(cwd, refused), every(refused, "refused"));
  const ctx = { cwd, hasUI: false, mode: "print", isProjectTrusted: () => false, ui: { setStatus() {}, notify() {} } };
  await startGuardMeSession(ctx, { environment: { GUARDME_APPROVAL_MODE: "agent" } });
  const { reason } = await evaluateGuardedToolCall({ toolName: "bash", input: { command: "node near.mjs" } }, ctx);
  stopGuardMeSession(ctx);
  assert.match(reason, /blocked script near\.mjs at line 2 before execution: it would write '\.\.\/beside\/a'/u);
  assert.match(reason, /Outside-project write requires an explicit allowPaths rule[^]*this refusal is final/u);
});

test("relative writes from code W3: a name counts from the folder in which the code starts", async () => {
  const { cwd } = projectIn("folder", {
    "packages/a/build.mjs": "import { writeFileSync } from 'node:fs';\nwriteFileSync('../../dist/x', 'x');\n", "packages/a/far.mjs": "import { writeFileSync } from 'node:fs';\nwriteFileSync('../../../beside/x', 'x');\n",
    "../beside/own.mjs": "import { writeFileSync } from 'node:fs';\nwriteFileSync('x', 'x');\n",
  });
  const runs = [
    "cd packages/a && node build.mjs", "cd packages/a; node build.mjs", "(cd packages/a && node build.mjs)", "env -C packages/a node build.mjs", `cd src && ${writes("../tmp/x")}`, `cd src; ${writes("../tmp/x")}`,
    `cd src && ${writes("a.ts")}`, `if [ -d src ]; then cd src; fi; ${writes("../a")}`,
  ];
  assert.deepEqual(await rulingsIn(cwd, runs), every(runs, "runs"));
  const refused = ["node packages/a/build.mjs", "cd packages/a && node far.mjs", "cd packages/a; node far.mjs", `cd src && ${writes("../../beside/x")}`, `cd src; ${writes("../../beside/x")}`, "cd ../beside && node own.mjs", `cd ../beside && ${writes("x")}`];
  assert.deepEqual(await rulingsIn(cwd, refused), every(refused, "refused"));
});

test("relative writes from code W4: code in an unknown folder is not judged by its relative names", async () => {
  const { cwd } = projectIn("unknown", {
    "chdir.mjs": "process.chdir('packages/a');\nrequire('fs').writeFileSync('../../dist/x', 'x');\n", "chdir.py": "import os\nos.chdir('packages/a')\nopen('../../dist/x', 'w').write('x')\n",
    "cwd.mjs": "import { rmSync } from 'node:fs';\nrun('x', { cwd: 'packages/a' });\nrmSync('../x');\n",
    "starts.mjs": "import { execFileSync } from 'node:child_process';\nexecFileSync('node', ['-e', \"require('fs').writeFileSync('../x','x')\"], { cwd: 'src' });\n",
    "enters.sh": "cd \"$TARGET\"\nnode -e \"require('fs').writeFileSync('../x','x')\"\n", "lib.sh": "cd src\nnode -e \"require('fs').writeFileSync('../x','x')\"\n",
  });
  const runs = ["node chdir.mjs", "python3 chdir.py", "node cwd.mjs", "node starts.mjs", node("process.chdir('src'); require('fs').writeFileSync('../x','x')"), `d=$(mktemp -d); cd "$d" && ${writes("../../../../x")}`, "bash lib.sh"];
  assert.deepEqual(await rulingsIn(cwd, runs), every(runs, "runs"));
  const asked = [`cd "$TARGET" && ${writes("../../../x")}`, "TARGET=src bash enters.sh"];
  assert.deepEqual(await rulingsIn(cwd, asked), every(asked, "asked once"));
});

test("relative writes from code W5: a joined name, a text and a comment do not count", async () => {
  const { cwd } = projectIn("joined", {
    "joined.mjs": [
      "import { writeFileSync, mkdirSync } from 'node:fs';", "import { join } from 'node:path';", "// writeFileSync('../beside/a', 'x');", "writeFileSync(join(import.meta.dirname, '../beside/a'), 'x');",
      "writeFileSync(new URL('../beside/a', import.meta.url), 'x');", "writeFileSync(join(root, '../a'), 'x');", "console.log(\"writeFileSync('../beside/a', 'x')\");", "readFileSync('../beside/file.txt');", "writeFileSync(`${root}/../a`, 'x');",
    ].join("\n"),
    "joined.py": "from pathlib import Path\n# open('../beside/a', 'w')\n(Path(__file__).parent / '../beside/a').write_text('x')\nopen('../beside/file.txt').read()\nopen(base + '../a', 'w')\n",
  });
  const runs = ["node joined.mjs", "python3 joined.py", node("console.log(\\\"writeFileSync('../beside/a')\\\")"), node("require('fs').readFileSync('../beside/file.txt')")];
  assert.deepEqual(await rulingsIn(cwd, runs), every(runs, "runs"));
});

test("relative writes from code W6: temp folders and an allowPaths rule work as for a full path", async () => {
  const { cwd } = projectIn("rules", {
    ".pi/guardme.yaml": "version: 1\nallowPaths:\n  - pattern: \"../beside/**\"\n    actions: [read, list, write, edit, delete]\n    reason: shared folder\n",
  });
  const runs = [writes("../beside/a"), node("require('fs').mkdirSync('../beside/new')"), `cd src && ${writes("../../beside/a")}`, `cd /tmp && ${writes("guardme-x")}`, `mkdir -p /tmp/guardme-q/r && cd /tmp/guardme-q/r && ${writes("../x")}`];
  assert.deepEqual(await rulingsIn(cwd, runs, { trusted: true }), every(runs, "runs"));
  assert.deepEqual(await rulingsIn(cwd, [writes("../other/a")], { trusted: true }), { [writes("../other/a")]: "refused" });
});

test("relative writes from code W7: ordinary builds and tests run", async () => {
  const { cwd, root } = projectIn("normal", {
    "build.mjs": "import { mkdirSync, writeFileSync, rmSync } from 'node:fs';\nrmSync('dist', { recursive: true, force: true });\nmkdirSync('./dist/a', { recursive: true });\nwriteFileSync('src/../dist/a.js', 'x');\n",
    "test/a.test.mjs": "import { writeFileSync } from 'node:fs';\nwriteFileSync('../tmp/x', 'x');\n", "test/b.test.mjs": "import { writeFileSync } from 'node:fs';\nwriteFileSync('tmp/x', 'x');\n",
    "package.json": JSON.stringify({ scripts: { build: "node build.mjs", all: "cd packages/a && node one.mjs" } }), "packages/a/one.mjs": "import { writeFileSync } from 'node:fs';\nwriteFileSync('../../dist/x', 'x');\n",
  });
  const runs = ["node build.mjs", "npm run build", "npm run all", "cd test && node a.test.mjs", "node --test test/b.test.mjs", `docker run --rm node ${writes("../x")}`];
  assert.deepEqual(await rulingsIn(cwd, runs), every(runs, "runs"));
  symlinkSync(cwd, join(root, "linked"));
  assert.deepEqual(await rulingsIn(join(root, "linked"), ["node build.mjs", `cd src && ${writes("../a")}`]), every(["node build.mjs", `cd src && ${writes("../a")}`], "runs"));
  assert.deepEqual(await rulingsIn(join(root, "linked"), [writes("../beside/a")]), { [writes("../beside/a")]: "refused" });
});
