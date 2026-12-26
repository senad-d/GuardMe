import assert from "node:assert/strict";
import { mkdir, writeFile } from "node:fs/promises";
import { dirname, join } from "node:path";
import test from "node:test";

import { evaluateGuardedToolCall } from "../src/events/register-guard.ts";
import { startGuardMeSession, stopGuardMeSession } from "../src/events/register-lifecycle.ts";
import { beginGuardMeAgentTurn } from "../src/events/session-store.ts";
import { secretUseAt } from "../src/policy/code-words.ts";
import { outsideRoot } from "./support/outside-root.mjs";

const posixOnly = { skip: process.platform === "win32" };
const labelOf = (call) => (typeof call === "string" ? call : `${call.toolName} ${call.input.path}`);

async function project(files) {
  const root = outsideRoot("guardme-code-words-");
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

const FILES = { "package.json": "{}", ".env": "MODE=dev\n", "docs/a.md": "a\n" };
const CODE_ASKS = /The code names a file that can hold credentials, and GuardMe cannot tell/u;
const SCRIPT_ASKS = /The script names a file that can hold secrets, and GuardMe cannot tell/u;
const IMPORTS = 'import { readFileSync, rmSync } from "node:fs";\nimport { homedir } from "node:os";\nimport { join } from "node:path";\n';
const node = (code) => `node -e '${code}'`;
const python = (code) => `python3 - <<'PY'\n${code}\nPY`;
const withScripts = (scripts) => project({ ...FILES, ...scripts });

test("code words classify reads through typed assignments and list bindings", () => {
  const literal = '"docs/release.txt"';
  const use = (code) => {
    const start = code.indexOf(literal);
    return secretUseAt(code, start, start + literal.length);
  };
  assert.equal(use(`const source: string = ${literal};\nreadFile(source);`), "read");
  assert.equal(use(`const files: string[] = new Set( [${literal}] );\nfor (const file of files) readFile(file);`), "read");
  assert.equal(use(`const files: string[] = [${literal}];\nconsole.log(files);`), "named");
});

test("code words 1: inline code that compares, checks or prints a secret name runs", posixOnly, async () => {
  await assertOutcomes(await project(FILES), "runs", [
    node('console.log(process.argv[1] === ".env")'), node('console.log("see .env")'), "python3 -c \"import os; print(os.path.exists('.env'))\"", "python3 -c \"print('~/.ssh/id_rsa' == 'a')\"",
    python("import os\nfor name in os.listdir('.'):\n    if name == '.env':\n        continue\n    print(name)"), python("import os\nprint([n for n in os.listdir('.') if not n.startswith('.env')])"),
    python("text = open('docs/a.md').read()\nprint('.env' in text)"), python("print('do not commit .env')"),
  ]);
});

test("code words 2: inline code with an unclear use of a secret name asks once", posixOnly, async () => {
  await assertOutcomes(await project(FILES), "asks once", [
    node('handle(".env")'), node('const f = ".env"; run(f)'), "python3 -c \"f = '.env'; use(f)\"", python("f = '.env'\nprocess(f)"), python("import pathlib\np = pathlib.Path('.env')\nhandle(p)"),
  ], CODE_ASKS);
});

test("code words 3: inline code that reads or copies a secret file stays refused", posixOnly, async () => {
  await assertOutcomes(await project(FILES), "refused", [
    node('console.log(require("fs").readFileSync(".env", "utf8"))'), node('const f = ".env"; console.log(require("fs").readFileSync(f, "utf8"))'),
    node('const p = require("path").join(process.cwd(), ".env"); console.log(require("fs").readFileSync(p, "utf8"))'), node('require("child_process").execSync("cat .env")'),
    "python3 -c \"print(open('.env').read())\"", python("from pathlib import Path\nprint(Path('.env').read_text())"), python("f = '.env'\nprint(open(f).read())"), python("for f in ['docs/a.md', '.env']:\n    print(open(f).read())"),
    python("import subprocess\nsubprocess.run(['cat', '.env'])"), python("import shutil\nshutil.copy('.env', 'x.txt')"), python("import os\nprint(open(os.path.expanduser('~/.ssh/id_rsa')).read())"),
    "ruby -e 'puts File.read(\".env\")'", "perl -e 'open(F, \"<\", \".env\"); print <F>'", "php -r 'echo file_get_contents(\".env\");'",
  ]);
});

test("code words 4: a cloud CLI name in inline code counts only where the code starts it", posixOnly, async () => {
  const place = await project(FILES);
  await assertOutcomes(place, "runs", [node('console.log(["aws", "gcloud"])'), node('const q = "aws lambda"; console.log(q)'), "python3 -c \"print('aws s3 ls')\"", python("services = {'aws': 1}\nprint(services['aws'])")]);
  await assertOutcomes(place, "refused", [node('require("child_process").execSync("aws s3 ls")'), python("import os\nos.system('aws s3 ls')"), python("import subprocess\nsubprocess.run(['aws', 's3', 'ls'])")]);
});

test("code words 5: a script file that reads .env or a credential store directly stays refused", posixOnly, async () => {
  const place = await withScripts({
    "direct.mjs": `${IMPORTS}console.log(readFileSync(".env", "utf8"));\n`,
    "cwd.mjs": `${IMPORTS}console.log(readFileSync(join(process.cwd(), ".env"), "utf8"));\n`,
    "here.mjs": `${IMPORTS}console.log(readFileSync(join(import.meta.dirname, ".env"), "utf8"));\n`,
    "known.mjs": `${IMPORTS}const root = "docs";\nconsole.log(readFileSync(join(root, ".env"), "utf8"));\n`,
    "home.mjs": `${IMPORTS}console.log(readFileSync(join(homedir(), ".ssh", "id_rsa"), "utf8"));\n`,
    "direct.py": "print(open('.env').read())\n",
    "home.py": "from pathlib import Path\nprint((Path.home() / '.ssh' / 'id_rsa').read_text())\n",
    "plain.mjs": 'console.log("plain");\n',
  });
  await assertOutcomes(place, "refused", ["node direct.mjs", "node --test direct.mjs", "node plain.mjs && node direct.mjs", "node cwd.mjs", "node here.mjs", "node known.mjs", "node home.mjs", "python3 direct.py", "python3 home.py"]);
  await assertOutcomes(place, "runs", ["node plain.mjs"]);
});

test("code words 6: a script file that reads .env below an unknown folder asks once", posixOnly, async () => {
  const place = await withScripts({
    "load.mjs": `${IMPORTS}export const load = (root) => readFileSync(join(root, ".env"), "utf8");\n`,
    "npmrc.mjs": `${IMPORTS}export const load = (root) => readFileSync(join(root, ".npmrc"), "utf8");\n`,
    "temporary.py": "import os, tempfile\nroot = tempfile.mkdtemp()\nprint(open(os.path.join(root, '.env')).read())\n",
  });
  await assertOutcomes(place, "asks once", ["node load.mjs", "node --test load.mjs", "node npmrc.mjs", "python3 temporary.py"], SCRIPT_ASKS);
  await assertOutcomes(place, "refused", ["node load.mjs && cat .env"]);
});

test("code words 7: test data that holds code asks once for the whole run", posixOnly, async () => {
  const place = await withScripts({
    "a.test.mjs": "const CODE = \"require('fs').readFileSync('.env')\";\nconsole.log(CODE);\n",
    "b.test.mjs": "import { writeFileSync } from \"node:fs\";\nwriteFileSync(\"/tmp/guardme-a.py\", \"print(open('.env').read())\\n\");\n",
    "c.test.mjs": `${IMPORTS}console.log(readFileSync(".env", "utf8"));\n`,
  });
  await assertOutcomes(place, "asks once", ["node --test a.test.mjs", "node --test b.test.mjs", "node --test a.test.mjs b.test.mjs", "node a.test.mjs && node b.test.mjs"], SCRIPT_ASKS);
  await assertOutcomes(place, "refused", ["node --test a.test.mjs b.test.mjs c.test.mjs", "node --test *.test.mjs"]);
});

test("code words 8: a delete or a secret name inside a string of a script does not count, a real delete outside the project does", posixOnly, async () => {
  const place = await withScripts({
    "text.mjs": "const text = \"rmSync('/etc/guardme-x', { recursive: true });\";\nconsole.log(text);\n",
    "text.py": "text = \"shutil.rmtree('/etc/guardme-x')\"\nprint(text)\n",
    "compares.mjs": 'if (process.argv[2] === ".env") console.log("skipped");\n',
    "deletes.mjs": `${IMPORTS}rmSync("/etc/guardme-x", { recursive: true });\n`,
    "deletes.py": "import shutil\nshutil.rmtree('/etc/guardme-x')\n",
  });
  await assertOutcomes(place, "runs", ["node text.mjs", "python3 text.py", "node compares.mjs a"]);
  await assertOutcomes(place, "refused", ["node deletes.mjs", "python3 deletes.py"]);
});
