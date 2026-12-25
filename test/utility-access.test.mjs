import assert from "node:assert/strict";
import { mkdir, writeFile } from "node:fs/promises";
import { join } from "node:path";
import test from "node:test";

import { loadGuardMeConfig } from "../src/config/load-config.ts";
import { mergePolicyConfigs, sourcePolicyConfig } from "../src/config/merge-policy.ts";
import { createBuiltInDefaultPolicy } from "../src/config/schema.ts";
import { mapToolCallToPolicyRequest } from "../src/events/register-guard.ts";
import { evaluatePolicyRequest } from "../src/policy/evaluate.ts";
import { utilityEffects } from "../src/policy/utility-access.ts";
import { makeZip } from "./support/archives.mjs";
import { outsideRoot } from "./support/outside-root.mjs";

const effects = (command) => {
  const [name, ...args] = command.split(" ");
  return utilityEffects(name, args)?.map(({ rawPath, action }) => `${action} ${rawPath}`);
};

test("file effects U1: a link, a download and an unpacked archive name the file or folder they write", () => {
  assert.deepEqual(effects("ln -s target name"), ["write name"]);
  assert.deepEqual(effects("ln -sf a b dir"), ["write dir"]);
  assert.deepEqual(effects("ln -s ../shared/config.json"), ["write config.json"]);
  assert.deepEqual(effects("ln -st dir target"), ["write dir"]);
  assert.deepEqual(effects("ln -s --target-directory=dir target"), ["write dir"]);
  assert.deepEqual(effects("wget -O out.bin https://example.com/a"), ["write out.bin"]);
  assert.deepEqual(effects("wget -qO out.bin https://example.com/a"), ["write out.bin"]);
  assert.deepEqual(effects("wget -qOout.bin https://example.com/a"), ["write out.bin"]);
  assert.deepEqual(effects("wget --output-document=out.bin -P dir https://example.com/a"), ["write out.bin", "write dir"]);
  assert.deepEqual(effects("wget --post-file=body.json -o log.txt https://example.com/a"), ["read body.json", "write log.txt"]);
  assert.deepEqual(effects("wget -qO- https://example.com/a"), []);
  assert.deepEqual(effects("wget -t 3 -T 10 https://example.com/a"), []);
  assert.deepEqual(effects("unzip -qo a.zip -d out"), ["write out"]);
  assert.deepEqual(effects("unzip a.zip"), []);
  assert.deepEqual(effects("sort -k 2 -o out.txt in.txt"), ["write out.txt"]);
  assert.deepEqual(effects("sort --output=out.txt in.txt"), ["write out.txt"]);
  assert.deepEqual(effects("sort -t, -k2 in.txt"), []);
  assert.deepEqual(effects("uniq -c in.txt out.txt"), ["write out.txt"]);
  assert.deepEqual(effects("uniq -f 1 in.txt"), []);
  assert.deepEqual(effects("pi -p --no-tools @notes.md summarize"), ["read notes.md"]);
  assert.deepEqual(effects("pi -p --no-tools summarize"), []);
  assert.equal(effects("cat a"), undefined);
});

test("file effects U2: a git command names the working-tree files it changes", () => {
  assert.deepEqual(effects("git mv a b"), ["move a", "write b"]);
  assert.deepEqual(effects("git -C sub mv -f a b dir"), ["move a", "move b", "write dir"]);
  assert.deepEqual(effects("git rm -r docs"), ["delete docs"]);
  assert.deepEqual(effects("git rm -- a b"), ["delete a", "delete b"]);
  assert.deepEqual(effects("git checkout other -- a b"), ["write a", "write b"]);
  assert.deepEqual(effects("git checkout other a"), ["write a"]);
  assert.deepEqual(effects("git restore --source=other a"), ["write a"]);
  assert.deepEqual(effects("git restore -s other --worktree --staged a"), ["write a"]);
  assert.deepEqual(effects("git clone --depth 1 https://example.com/r.git dir"), ["write dir"]);
  assert.deepEqual(effects("git init dir"), ["write dir"]);
  assert.deepEqual(effects("git worktree add -b topic ../wt"), ["write ../wt"]);
  assert.deepEqual(effects("git worktree remove ../wt"), ["delete ../wt"]);
  assert.deepEqual(effects("git archive -o out.tar HEAD"), ["write out.tar"]);
  assert.deepEqual(effects("git diff --output=out.diff"), ["write out.diff"]);
  assert.deepEqual(effects("git format-patch -o patches HEAD~1"), ["write patches"]);
  assert.deepEqual(effects("git init $dir"), []);
  assert.deepEqual(effects("git mv $a b"), ["write b"]);
  for (const command of ["git rm --cached a", "git rm -n a", "git restore --staged a", "git checkout main", "git checkout -b topic", "git clone https://example.com/r.git", "git init", "git worktree list", "git status", "git commit -m x", "git add ."]) {
    assert.deepEqual(effects(command), [], command);
  }
});

async function fixture() {
  const root = outsideRoot("guardme-utility-access-");
  const home = join(root, "home");
  const cwd = join(root, "project");
  await Promise.all([join(cwd, "docs"), join(cwd, "closed"), join(cwd, "src"), join(cwd, ".pi"), home].map((path) => mkdir(path, { recursive: true })));
  await Promise.all([["README.md", "a\n"], ["docs/a.md", "a\n"], ["closed/one.txt", "a\n"], ["src/x.ts", "a\n"], ["package-lock.json", "{}\n"], [".pi/guardme.yaml", "version: 1\n"],
    ["a.zip", makeZip([{ name: "lib/x.js", content: "1" }])]]
    .map(([name, text]) => writeFile(join(cwd, name), text)));
  const defaults = createBuiltInDefaultPolicy();
  const policy = mergePolicyConfigs([sourcePolicyConfig("builtin", {
    ...defaults, readOnlyPaths: [...defaults.readOnlyPaths, { pattern: "docs/**" }], denyPaths: [...defaults.denyPaths, { pattern: "closed/**" }],
  })]).config;
  const ruling = async (command) => {
    const mapped = await mapToolCallToPolicyRequest({ toolName: "bash", input: { command } }, cwd, home);
    assert.ok("request" in mapped, command);
    const decision = evaluatePolicyRequest({ policy, ...mapped });
    return decision.outcome === "deny" ? decision.matchedRules[0]?.category ?? "outside" : decision.outcome;
  };
  const rulings = async (commands) => Object.fromEntries(await Promise.all(commands.map(async (command) => [command, await ruling(command)])));
  return { cwd, home, rulings };
}

test("file effects U3: a path rule and the project boundary hold for these commands", async () => {
  const { rulings } = await fixture();
  const expected = {
    "ln -sf README.md ~/.bashrc": "outside", "ln -s /etc/hosts ~/h": "outside", "wget -O ~/.bashrc https://example.com/a": "outside", "wget -qO ~/.bashrc https://example.com/a": "outside",
    "wget -P /etc https://example.com/a": "outside", "unzip -o a.zip -d /etc": "outside", "git clone https://example.com/r.git /etc/r": "outside", "git init ../other": "outside",
    "git worktree add ../wt": "outside", "git archive -o /etc/a.tar HEAD": "outside",
    "ln README.md docs/l": "readOnlyPaths", "ln -s README.md .pi/guardme.yaml": "readOnlyPaths", "ln -s src .pi": "readOnlyPaths", "wget -P docs https://example.com/a": "readOnlyPaths",
    "unzip a.zip -d docs": "readOnlyPaths", "git mv README.md docs/x.md": "readOnlyPaths", "git mv -f README.md .pi/guardme.yaml": "readOnlyPaths", "git rm docs/a.md": "readOnlyPaths",
    "git rm -r docs": "readOnlyPaths", "git checkout other -- docs/a.md": "readOnlyPaths", "git restore --source=other .pi/guardme.yaml": "readOnlyPaths",
    "sort -o docs/a.md README.md": "readOnlyPaths", "uniq README.md docs/a.md": "readOnlyPaths", "git diff --output=docs/x.diff": "readOnlyPaths",
    "git rm package-lock.json": "noDeletePaths",
    "ln -s README.md closed/l": "denyPaths", "wget -O closed/x https://example.com/a": "denyPaths", "git mv README.md closed/x": "denyPaths", "unzip a.zip -d closed": "denyPaths",
    "pi -p --no-tools @closed/one.txt summarize": "denyPaths",
  };
  assert.deepEqual(await rulings(Object.keys(expected)), expected);
  const allowed = [
    "ln -s README.md link.md", "ln -s ../shared/config.json", "ln -sf \"$PWD/README.md\" /tmp/guardme-link", "wget https://example.com/a", "wget -qO- https://example.com/a",
    "wget -O out.bin https://example.com/a", "wget -O /tmp/guardme-out.bin https://example.com/a", "unzip -q a.zip -d vendor", "unzip a.zip", "git mv src/x.ts src/y.ts",
    "git rm README.md", "git rm --cached docs/a.md", "git checkout -- README.md", "git checkout main", "git checkout -b topic", "git restore README.md", "git restore --staged docs/a.md",
    "git clone https://example.com/r.git", "git clone https://example.com/r.git vendor/r", "git clone https://example.com/r.git /tmp/guardme-r", "git init", "git worktree add /tmp/guardme-wt",
    "git status", "git add .", "git commit -m x", "sort -o out.txt README.md", "sort -k2 -t, README.md", "uniq -c README.md", "pi -p --no-tools @README.md summarize",
    "git init \"$dir\"", "git clone https://example.com/r.git \"$dir\"",
  ];
  assert.deepEqual(await rulings(allowed), Object.fromEntries(allowed.map((command) => [command, "allow"])));
});

test("file effects U4: the folder of GuardMe's policy inside a removed or moved folder refuses the call", async () => {
  const { cwd, rulings } = await fixture();
  await mkdir(join(cwd, "packages", "app", ".pi"), { recursive: true });
  await writeFile(join(cwd, "packages", "app", ".pi", "guardme.yaml"), "version: 1\n");
  await mkdir(join(cwd, "packages", "lib"), { recursive: true });
  assert.deepEqual(await rulings(["rm -rf packages/app", "mv packages/app packages/old", "rm -rf packages/lib", "rm -rf src"]),
    { "rm -rf packages/app": "readOnlyPaths", "mv packages/app packages/old": "readOnlyPaths", "rm -rf packages/lib": "allow", "rm -rf src": "allow" });
});

test("file effects U5: no tool call writes the session policy file", async () => {
  const { cwd, home } = await fixture();
  const sessionPolicy = join(cwd, "run", "guard-session.yaml");
  await mkdir(join(cwd, "run"));
  await writeFile(sessionPolicy, "version: 1\n");
  const { config } = await loadGuardMeConfig({ cwd, homeDir: home, environment: { GUARDME_SESSION_POLICY: sessionPolicy } });
  const ruling = async (toolName, input) => {
    const mapped = await mapToolCallToPolicyRequest({ toolName, input }, cwd, home);
    assert.ok("request" in mapped);
    const decision = evaluatePolicyRequest({ policy: config, ...mapped });
    return decision.outcome === "deny" ? decision.matchedRules[0]?.category : decision.outcome;
  };
  assert.equal(await ruling("write", { path: "run/guard-session.yaml", content: "version: 1\n" }), "readOnlyPaths");
  assert.equal(await ruling("bash", { command: "echo 'allowPaths: []' >> run/guard-session.yaml" }), "readOnlyPaths");
  assert.equal(await ruling("bash", { command: "rm run/guard-session.yaml" }), "readOnlyPaths");
  assert.equal(await ruling("read", { path: "run/guard-session.yaml" }), "allow");
  assert.equal(await ruling("write", { path: "run/other.yaml", content: "a: 1\n" }), "allow");
  const plain = await loadGuardMeConfig({ cwd, homeDir: home, environment: {} });
  const mapped = await mapToolCallToPolicyRequest({ toolName: "write", input: { path: "run/guard-session.yaml", content: "x" } }, cwd, home);
  assert.equal(evaluatePolicyRequest({ policy: plain.config, ...mapped }).outcome, "allow");
});
