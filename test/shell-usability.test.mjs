import assert from "node:assert/strict";
import { mkdir, symlink, writeFile } from "node:fs/promises";
import { join } from "node:path";
import test from "node:test";

import { mergePolicyConfigs, sourcePolicyConfig } from "../src/config/merge-policy.ts";
import { createBuiltInDefaultPolicy } from "../src/config/schema.ts";
import { mapToolCallToPolicyRequest } from "../src/events/register-guard.ts";
import { classifyShellCommand, shellLoopLists } from "../src/policy/commands.ts";
import { evaluatePolicyRequest } from "../src/policy/evaluate.ts";
import { writeOutListedFiles } from "../src/policy/listed-files.ts";
import { braceChoices, braceRange } from "../src/policy/shell-patterns.ts";
import { outsideRoot } from "./support/outside-root.mjs";

const skip = process.platform === "win32";

async function fixture() {
  const root = outsideRoot("guardme-usability-");
  const cwd = join(root, "project");
  const home = join(root, "home");
  const folders = ["docs", "src", "closed", "my docs", "keys", "out", "notes/deep"];
  await Promise.all([join(home, ".ssh"), join(root, "outside"), ...folders.map((folder) => join(cwd, folder))].map((path) => mkdir(path, { recursive: true })));
  const files = [
    "docs/a.md", "docs/b.md", "src/a.ts", "src/b.ts", "closed/one.txt", "my docs/note.md", "keys/.env", ".env", "one.txt", "notes/deep/n.md",
    "../home/.zshrc", "../home/.npmrc", "../home/.ssh/id_rsa", "../outside/note.txt",
  ];
  await Promise.all(files.map((path) => writeFile(join(cwd, path), "x\n")));
  await symlink(join(root, "outside"), join(cwd, "link"));
  const defaults = createBuiltInDefaultPolicy();
  const policy = mergePolicyConfigs([sourcePolicyConfig("builtin", { ...defaults, denyPaths: [...defaults.denyPaths, { pattern: "closed/**" }] })]).config;
  const decide = async (command) => {
    const mapped = await mapToolCallToPolicyRequest({ toolName: "bash", input: { command } }, cwd, home, "bash");
    assert.ok("request" in mapped, command);
    return { mapped, decision: evaluatePolicyRequest({ policy, ...mapped }) };
  };
  const outcome = async (command) => {
    const { decision } = await decide(command);
    return decision.reasonCode === "inspection-review" ? "review" : decision.outcome;
  };
  const each = async (expected, commands) => {
    for (const command of commands) assert.equal(await outcome(command), expected, command);
  };
  return { root, cwd, home, decide, each };
}

test("loops U1: a brace range is written out only in the form that every bash expands the same way", () => {
  assert.deepEqual(braceRange("1..3", 16), ["1", "2", "3"]);
  assert.deepEqual(braceRange("3..1", 16), ["3", "2", "1"]);
  assert.deepEqual(braceRange("-1..1", 16), ["-1", "0", "1"]);
  assert.deepEqual(braceRange("a..c", 16), ["a", "b", "c"]);
  assert.deepEqual(braceRange("C..A", 16), ["C", "B", "A"]);
  for (const range of ["01..03", "1..10..2", "a..e..2", "1..a", "a..C", "1..99", "1..", "..3", "1...3", "x..yz"]) assert.equal(braceRange(range, 16), undefined, range);
  assert.deepEqual(braceChoices("f{1..2}.log", 16), ["f1.log", "f2.log"]);
  assert.deepEqual(braceChoices("f{01..02}.log", 16), ["f*.log"]);
});

test("loops U2: the list of a for loop is read with the place where the loop starts", () => {
  const lists = (command) => shellLoopLists(command).map(({ name, start, values }) => [name, start, values.map(({ value }) => value)]);
  assert.deepEqual(lists('for f in a b; do cat "$f"; done'), [["f", 0, ["a", "b"]]]);
  assert.deepEqual(lists('ls; for f in docs/*.md; do cat "$f"; done; for g in x; do :; done'), [["f", 4, ["docs/*.md"]], ["g", 43, ["x"]]]);
  const unread = [
    'for f in a; do f=b; cat "$f"; done',
    'for f in a; do read -r f; cat "$f"; done',
    'for f in a; do cat "$f"; done; f=.env',
    'for f; do cat "$f"; done',
    'for ((i = 0; i < 2; i++)); do cat "$i"; done',
    'for f in a; do eval "f=b"; cat "$f"; done',
    'show() { cat "$f"; }; for f in a; do show; done',
    'select f in a b; do cat "$f"; done',
    'for f in a; do printf -v f %s b; cat "$f"; done',
    'for f in a; do unset f; cat "$f"; done',
  ];
  for (const command of unread) assert.deepEqual(lists(command).filter(([name]) => name === "f"), [], command);
});

test("loops U3: a read of a loop value is judged by the file that the value names", { skip }, async () => {
  const { each, decide, home } = await fixture();
  await each("allow", [
    'for f in docs/*.md; do head -5 "$f"; done',
    'for f in docs/*.md; do echo "--- $f"; tail -n 3 "$f"; done',
    'for f in docs/a.md docs/b.md; do wc -l "$f"; done',
    'for f in src/{a,b}.ts; do rg -n x "$f"; done',
    'for d in src docs; do printf "%s: " "$d"; ls "$d" | wc -l; done',
    'for d in src docs; do grep -l x "$d/a.ts" 2>/dev/null || true; done',
    'for f in docs/*.md; do printf "%s\\n" "$(basename "$f")"; head -2 "$f"; done',
    'for f in "my docs"/*.md; do head -2 "$f"; done',
    'for n in {1..3}; do echo "$n"; done',
    'for f in docs/a.md; do for g in src/a.ts; do cat "$f" "$g"; done; done',
    `for f in ~/.zshrc; do [ -f "$f" ] && grep -n PATH "$f"; done`,
    `for f in "${home}/.zshrc"; do grep -n PATH "$f"; done`,
  ]);
  const refused = [
    ['for f in .env docs/a.md; do cat "$f"; done', /Environment files may contain credentials/u],
    ['for f in closed/*.txt; do head -2 "$f"; done', /closed\/one\.txt/u],
    ['for f in keys/.e*; do cat "$f"; done', /keys\/\.env/u],
    ['for d in docs closed; do cat "$d/one.txt"; done', /closed\/one\.txt/u],
    ['for f in ~/.ssh/id_rsa; do cat "$f"; done', /hardDeny \.ssh/u],
    ['for f in .env; do x=$(cat "$f"); echo "$x"; done', /Environment files may contain credentials/u],
    ['for f in docs/a.md; do f=.env; cat "$f"; done', /Environment files may contain credentials/u],
  ];
  for (const [command, reason] of refused) {
    const { decision } = await decide(command);
    assert.equal(decision.outcome, "deny", command);
    assert.match(decision.reason, reason, command);
  }
  await each("review", [
    'for f in docs/a.md; do x=$(cat "$f"); echo "$x"; done',
    'cat "$f"; for f in docs/a.md; do head -2 "$f"; done',
    'for f in $(ls docs); do cat "$f"; done',
    'for f in "my docs"/*.md; do head -2 $f; done',
    'for f in docs/a.md; do sh -c \'cat "$f"\'; head -2 "$f"; done',
  ]);
  await each("coach", ['for f in docs/*.md; do cp "$f" "$f.bak"; done']);
});

test("text commands T1: a text command takes a variable inside a command substitution", { skip }, async () => {
  const { each, decide } = await fixture();
  await each("allow", [
    'x=docs/a.md; echo "$(basename "$x" .md)"',
    'for t in jq rg; do if command -v "$t" >/dev/null 2>&1; then echo "$t: $(command -v "$t")"; fi; done',
    'for f in docs/*.md; do n=$(basename "$f"); echo "$n"; done',
    'd=$(dirname "$PWD/src/a.ts"); echo "$d"',
    'x=$(type "$t"); echo "$x"',
    "x=`basename \"$f\"`; echo \"$x\"",
  ]);
  await each("review", [
    'x=$(cat "$f"); echo "$x"',
    'x=$(command "$t" -v ls); echo "$x"',
    'x=$(printf "$a" "$b"); echo "$x"',
    'x=$(printf -v "$a" %s b); echo "$x"',
    'nice basename "$f"',
    `watch 'basename "$NOTE"'`,
  ]);
  await each("deny", [
    'f=.env; cat "$(echo "$f")"',
    'f=.env; n=$(basename "$f"); cat "$n"',
  ]);
  const { decision } = await decide('x=$(basename "$(cat .env)"); echo "$x"');
  assert.match(decision.reason, /Credential-like file read detected/u);
  assert.deepEqual(classifyShellCommand('x=$(basename "$f")').unresolvedChildren, undefined);
  assert.equal(classifyShellCommand('nice basename "$f"').inspectionError, "source");
});

test("listed files F1: the files of a find in the project are written into the command that is judged", { skip }, async () => {
  const { cwd, root } = await fixture();
  const written = async (command) => (await writeOutListedFiles(command, cwd))?.command;
  assert.equal(await written("find docs -type f -exec wc -l {} +"), "wc -l docs/a.md docs/b.md ; find docs -type f ");
  assert.equal(await written(String.raw`find docs -type f -print -exec wc -l '{}' \; | sort`), "wc -l docs/a.md docs/b.md ; find docs -type f -print  | sort");
  assert.equal(await written("find docs -name '*.md' | sort | xargs rg -n 'x|y' | head -3"), "find docs -name '*.md' | sort | rg -n 'x|y' docs/a.md docs/b.md | head -3");
  assert.equal(await written("find 'my docs' docs -name '*.md' -print0 | xargs -0 -n 1 wc -l 2>/dev/null"), "find 'my docs' docs -name '*.md' -print0 | wc -l docs/a.md docs/b.md 'my docs/note.md' 2>/dev/null");
  assert.equal(await written("find docs -name '*.none' | xargs cat"), "find docs -name '*.none' | cat");
  assert.equal(await written("find docs -name '*.none' -exec cat {} +"), "find docs -name '*.none' ");
  assert.equal(await written("find docs -type f -name -print -exec cat {} +"), "find docs -type f -name -print ");
  assert.equal(await written("find docs -name a.md -o -name b.md -print | xargs cat"), "find docs -name a.md -o -name b.md -print | cat docs/b.md");
  assert.equal(await written(`find ${cwd}/src -name a.ts | xargs cat`), `find ${cwd}/src -name a.ts | cat ${cwd}/src/a.ts`);
  const unwritten = [
    "find docs -type f",
    "find docs -type f -exec rm {} +",
    "find docs -type f -exec sed -i s/a/b/ {} +",
    "find docs -type f -exec sh -c 'cat \"$1\"' _ {} \\;",
    "find docs -type f -exec cat {} + -exec wc -l {} +",
    "find docs -type f -delete -exec cat {} +",
    "find docs -type f -regex '.*md' -exec cat {} +",
    "find docs -type f -mmin +5 -exec cat {} +",
    "find -L docs -type f -exec cat {} +",
    "find docs ../outside -type f -exec cat {} +",
    `find ${root}/outside -type f -exec cat {} +`,
    "find link/ -type f -exec cat {} +",
    "find docs -type f -execdir cat {} +",
    "find docs -type f -print | xargs -0 cat",
    "find docs -type f -print0 | xargs cat",
    "find docs -type f | xargs -I{} cat {}",
    "find docs -type f | sed s/a/b/ | xargs cat",
    "find docs -type f | grep -o a | xargs cat",
    "find docs -type f | grep -n a | xargs cat",
    "find docs -type f | sort -o list.txt | xargs cat",
    "find 'my docs' -type f | xargs cat",
    "cd docs && find . -type f | xargs cat",
    "touch docs/c.md; find docs -type f | xargs cat",
    "ln -s ../one.txt docs/l.md; find docs -name '*.md' | xargs cat",
    "npm run build && find docs -type f | xargs cat",
    "find() { cat one.txt; }; find docs -type f -exec cat {} +",
    'x=$(find docs -type f | xargs cat); echo "$x"',
    "git ls-files | xargs cat",
    "ls docs | xargs cat",
  ];
  for (const command of unwritten) assert.equal(await written(command), undefined, command);
});

test("listed files are projected in locale-independent code-unit order", { skip }, async () => {
  const { cwd } = await fixture();
  await writeFile(join(cwd, "docs/Z.md"), "x\n");
  assert.equal((await writeOutListedFiles("find docs -type f | xargs cat", cwd))?.command, "find docs -type f | cat docs/Z.md docs/a.md docs/b.md");
});

test("listed files F2: a find that feeds a reading command is judged by the files it lists", { skip }, async () => {
  const { each, decide } = await fixture();
  await each("allow", [
    "find docs -type f -exec wc -l {} +",
    "find src docs -type f \\( -name '*.ts' -o -name '*.md' \\) -print0 | xargs -0 wc -l | sort -n | tail -3",
    "find . -name '*.md' -not -path './closed/*' -print0 | xargs -0 grep -n x",
    "find docs -name '*.md' | sort | xargs rg -n 'x|y'",
    "printf 'lines:\\n'; find src -name '*.ts' | xargs wc -l; git status --short",
  ]);
  const refused = [
    ["find . -type f -name '*.txt' -exec cat {} +", /closed\/one\.txt/u],
    ["find keys -type f -print0 | xargs -0 cat", /Credential-like file read detected: 'keys\/\.env'/u],
    ["find . -maxdepth 1 -name '.e*' | xargs cat", /\.env/u],
  ];
  for (const [command, reason] of refused) {
    const { decision } = await decide(command);
    assert.equal(decision.outcome, "deny", command);
    assert.match(decision.reason, reason, command);
  }
  await each("review", ["find docs -type f -exec rm {} +", "find docs -type f -mmin +5 -exec cat {} +", "git ls-files | xargs cat"]);
  const { mapped } = await decide("find docs -type f | xargs wc -l");
  assert.equal(mapped.request.runtimeFilesListed, true);
  assert.equal(mapped.request.originalCommand, "find docs -type f | xargs wc -l");
  assert.equal(mapped.request.command, "find docs -type f | wc -l docs/a.md docs/b.md");
});

test("patterns P1: a pattern behind a command wrapper is judged by the files it matches", { skip }, async () => {
  const { each, decide } = await fixture();
  await each("allow", [
    "time wc -l src/*.ts",
    "timeout 5 wc -l src/*.ts docs/*.md",
    "npx prettier --check docs/*.md",
    "npx tsc --noEmit src/{a,b}.ts",
    "npx prettier --check docs/*.none",
  ]);
  await each("review", ["ls docs | xargs -I{} echo {}"]);
  const refused = [
    ["time cat .e*", /\.env/u],
    ["npx prettier --check keys/.e*", /keys\/\.env/u],
    ["timeout 5 cat closed/*.txt", /closed\/one\.txt/u],
  ];
  for (const [command, reason] of refused) {
    const { decision } = await decide(command);
    assert.equal(decision.outcome, "deny", command);
    assert.match(decision.reason, reason, command);
  }
  const asked = [
    ['time wc -l "$dir"/*.ts', /could not safely resolve a child command/u],
    ["time rm docs/*.md", /could not safely resolve a child command/u],
  ];
  for (const [command, reason] of asked) {
    const { decision } = await decide(command);
    assert.deepEqual([decision.outcome, decision.reasonCode], ["coach", "inspection-review"], command);
    assert.match(decision.reason, reason, command);
  }
});

test("patterns P2: two stars match one folder level, as in a bash without globstar", { skip }, async () => {
  const { each, decide } = await fixture();
  await each("allow", ["wc -l notes/**/*.md", "wc -l src/** docs/**", "cat notes/**/*.none"]);
  for (const [command, outcome, reason] of [
    ["cat **/.env", "deny", /keys\/\.env/u], ["cat clos**/*.txt", "deny", /closed\/one\.txt/u],
    ["touch notes/c.none; cat notes/**/*.none", "coach", /matches no file, and the call can make one/u], ["shopt -s globstar; cat notes/**/*.md", "coach", /how patterns match/u],
  ]) {
    const { decision } = await decide(command);
    assert.equal(decision.outcome, outcome, command);
    assert.match(decision.reason, reason, command);
  }
});

test("patterns P3: a pattern is read in the folder that the call is in when it uses the pattern", { skip }, async () => {
  const { each, decide } = await fixture();
  await each("allow", [
    "wc -l src/*.ts && cd docs && ls",
    "cat docs/*.md; cd src",
    "cd docs && wc -l *.md",
    "cd notes && cd deep && wc -l *.md",
    "(cd docs && wc -l *.md)",
    "cd docs && time wc -l *.md",
    'cd docs && for f in *.md; do head -2 "$f"; done',
    "cat docs/*.md | (cd src; cat)",
    "x=$(cd src && ls); cat docs/*.md",
  ]);
  const refused = [
    ["cd closed && cat *.txt", /closed\/one\.txt/u],
    ["cd docs && cat ../closed/*.txt", /closed\/one\.txt/u],
    ["cd keys && cat .e*", /\.env/u],
    ['cd closed && for f in *.txt; do head -2 "$f"; done', /closed\/one\.txt/u],
    ["cd keys; cat .e*", /unverified file targets/u],
    ["cd docs && shopt -s dotglob && cat *", /\S/u],
  ];
  for (const [command, reason] of refused) {
    const { decision } = await decide(command);
    assert.equal(decision.outcome, "deny", command);
    assert.match(decision.reason, reason, command);
  }
  const asked = [
    ["cd docs; wc -l *.md", /changes the folder/u],
    ["cd docs && wc -l *.md; cd ..; cat *.txt", /changes the folder/u],
    ["pushd docs && wc -l *.md", /changes the folder/u],
    ["cat docs/*.md; GLOBIGNORE=x", /how patterns match/u],
    ['cd "$dir" && wc -l *.md', /changes the folder|directory change destination cannot be verified/u],
    ["for d in docs src; do cat docs/*.md; cd \"$d\"; done", /changes the folder|directory change destination cannot be verified/u],
  ];
  for (const [command, reason] of asked) {
    const { decision } = await decide(command);
    assert.deepEqual([decision.outcome, decision.reasonCode], ["coach", "inspection-review"], command);
    assert.match(decision.reason, reason, command);
  }
});

test("heredocs H1: a command before a semicolon does not count for the heredoc after it, as before a line end", { skip }, async () => {
  const { decide } = await fixture();
  const twins = [
    ["ls | wc -l; cat <<'EOF'\nhello\nEOF", "allow"],
    ["ls > /tmp/guardme-usability-out.txt 2>&1; printf '%s\\n' \"$?\"; python3 - <<'PY'\nprint(1)\nPY", "allow"],
    ["x=$(echo hi); python3 - <<'PY'\nprint(1)\nPY", "allow"],
    ["case x in a) echo 1;; esac; cat <<'EOF'\nx\nEOF", "allow"],
    ["echo a | cat; sh <<'EOF'\ncat ~/.ssh/id_rsa\nEOF", "deny"],
    ["x=$(echo hi); python3 - <<'PY'\nprint(open('.env').read())\nPY", "deny"],
    ["(echo a); cat <<'EOF' | sh\ncat .env\nEOF", "deny"],
    ["echo a | cat; cat <<'EOF'; echo b | sh\ncat .env\nEOF", "deny"],
    ["true; cat <<'EOF' > .env\nA=1\nEOF", "deny"],
    ["echo x; a=$(cat <<'EOF'\nx\nEOF\n); echo \"$a\"", "allow"],
    ["echo x; a=$(sh <<'EOF'\ncat .env\nEOF\n); echo \"$a\"", "deny"],
    ["f() { sh; }; f <<'EOF'\ncat .env\nEOF", "deny"],
  ];
  for (const [command, expected] of twins) {
    const withLineEnd = command.replace("; ", "\n");
    for (const text of [command, withLineEnd]) assert.equal((await decide(text)).decision.outcome, expected, text);
  }
  for (const command of ["echo a & cat <<'EOF'\nx\nEOF", "echo a | cat <<'EOF'\nx\nEOF", "echo \"a;b\" | cat <<'EOF'\nx\nEOF"]) {
    const { decision } = await decide(command);
    assert.deepEqual([decision.outcome, decision.reasonCode], ["coach", "inspection-review"], command);
    assert.match(decision.reason, /Heredoc/u, command);
  }
});

test("listed files F3: the files are listed only when the find of the system is the first one on PATH", { skip }, async (t) => {
  const { cwd, root, home } = await fixture();
  const command = "find docs -type f -exec wc -l {} +";
  const saved = { PATH: process.env.PATH, HOME: process.env.HOME };
  t.after(() => Object.assign(process.env, saved));
  const other = join(root, "other-bin");
  await mkdir(other);
  await mkdir(join(home, "bin"));
  process.env.HOME = home;
  process.env.PATH = `~/bin:${saved.PATH}`;
  assert.notEqual(await writeOutListedFiles(command, cwd), undefined, "a home folder without a find");
  for (const path of [`bin:${saved.PATH}`, `:${saved.PATH}`, `.:${saved.PATH}`]) {
    process.env.PATH = path;
    assert.equal(await writeOutListedFiles(command, cwd), undefined, path);
  }
  await writeFile(join(other, "find"), '#!/bin/sh\nexec /usr/bin/find "$@"\n', { mode: 0o755 });
  await writeFile(join(home, "bin", "find"), '#!/bin/sh\nexec /usr/bin/find "$@"\n', { mode: 0o755 });
  for (const path of [`${other}:${saved.PATH}`, `~/bin:${saved.PATH}`]) {
    process.env.PATH = path;
    assert.equal(await writeOutListedFiles(command, cwd), undefined, path);
  }
});
