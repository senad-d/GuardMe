import assert from "node:assert/strict";
import { mkdir, writeFile } from "node:fs/promises";
import { join } from "node:path";
import test from "node:test";

import { mergePolicyConfigs, sourcePolicyConfig } from "../src/config/merge-policy.ts";
import { createBuiltInDefaultPolicy } from "../src/config/schema.ts";
import { mapToolCallToPolicyRequest } from "../src/events/register-guard.ts";
import { evaluatePolicyRequest } from "../src/policy/evaluate.ts";
import { utilityEffects } from "../src/policy/utility-access.ts";
import { outsideRoot } from "./support/outside-root.mjs";

const effects = (command) => {
  const [name, ...args] = command.split(" ");
  return utilityEffects(name, args)?.map(({ action, rawPath }) => `${action} ${rawPath}`);
};
const every = (commands, verdict) => Object.fromEntries(commands.map((command) => [command, verdict]));

async function rulingsIn(label, extra = {}) {
  const root = outsideRoot(`guardme-git-restore-${label}-`);
  const [home, cwd] = [join(root, "home"), join(root, "project")];
  await Promise.all([join(cwd, "src"), join(cwd, "docs"), join(cwd, ".pi", "agent"), join(cwd, ".pi", "notes"), home].map((path) => mkdir(path, { recursive: true })));
  await Promise.all([["README.md", "a\n"], ["src/a.ts", "a\n"], ["docs/a.md", "a\n"], [".pi/scratch.txt", "a\n"], ["package-lock.json", "{}\n"]].map(([name, text]) => writeFile(join(cwd, name), text)));
  const defaults = createBuiltInDefaultPolicy();
  const policy = mergePolicyConfigs([sourcePolicyConfig("builtin", { ...defaults, readOnlyPaths: [...defaults.readOnlyPaths, ...(extra.readOnlyPaths ?? [])] })]).config;
  return async (commands) => Object.fromEntries(await Promise.all(commands.map(async (command) => {
    const mapped = await mapToolCallToPolicyRequest({ toolName: "bash", input: { command } }, cwd, home);
    assert.ok("request" in mapped, command);
    const decision = evaluatePolicyRequest({ policy, ...mapped });
    return [command, decision.outcome === "deny" ? decision.matchedRules[0]?.category ?? "outside" : decision.outcome];
  })));
}

test("git restore G1: a restore of a .pi folder names the policy file in it", () => {
  assert.deepEqual(effects("git restore .pi"), ["write .pi", "write .pi/guardme.yaml"]);
  assert.deepEqual(effects("git checkout HEAD -- a/.pi/"), ["write a/.pi/", "write a/.pi/guardme.yaml"]);
  assert.deepEqual(effects("git restore /x/.pi"), ["write /x/.pi", "write /x/.pi/guardme.yaml"]);
  assert.deepEqual(effects("git restore .pi/*"), ["write .pi/*", "write .pi/guardme.yaml"]);
  assert.deepEqual(effects("git checkout .pi/settings.json"), ["write .pi/settings.json"]);
  assert.deepEqual(effects("git restore src docs/a.md .pi/notes"), ["write src", "write docs/a.md", "write .pi/notes"]);
  assert.deepEqual(effects("git restore :!.pi"), ["write :!.pi"]);
  for (const command of ["git checkout main", "git checkout .", "git checkout README.md", "git checkout .github/ci.yml", "git checkout -b .pi", "git restore --staged .pi"]) assert.deepEqual(effects(command), [], command);
});

test("git restore G2: a restore of a .pi folder is refused in every spelling", async () => {
  const rulings = await rulingsIn("refused");
  const refused = [
    "git restore .pi", "git restore --source=HEAD .pi", "git restore -s HEAD -- .pi/", "git restore --staged --worktree .pi", "git restore src .pi", "git restore .pi/agent", "git restore .pi/extensions", "git restore docs/.pi",
    "git checkout HEAD -- .pi", "git checkout topic .pi", "git checkout -f HEAD .pi", "git checkout -- .pi", "git checkout .pi", "git checkout .pi/guardme.yaml",
    "git -C .pi restore .", "cd .pi && git restore .", "cd .pi && git restore '*'", "cd .pi && git checkout HEAD -- .", "bash -c 'git restore .pi'",
    "git restore ./.pi", "git restore src/../.pi", "git restore :/.pi", "git restore ':(top).pi'", "git restore '.pi/*'", "git restore '.pi/**'", "git restore '.pi/guard*'", "git restore '.pi/[g]uardme.yaml'", "git restore '.p*'", "git restore '[.]pi'",
  ];
  assert.deepEqual(await rulings(refused), every(refused, "readOnlyPaths"));
});

test("git restore G3: other restores, branch changes and reads run", async () => {
  const rulings = await rulingsIn("runs");
  const allowed = [
    "git restore .", "git restore src", "git restore README.md src/a.ts", "git restore :/", "git restore '*.ts'", "git restore 'src/*.ts'", "git restore . ':!.pi'", "git restore . ':(exclude).pi'", "cd src && git restore .", "git -C src restore .",
    "git restore --staged .pi", "git restore .pi/scratch.txt", "git restore .pi/notes", "git restore '.pi/notes/*'", "git restore package-lock.json", "git checkout -- package-lock.json",
    "git checkout main", "git checkout -", "git checkout HEAD~1", "git checkout -- .", "git checkout .", "git checkout README.md", "git checkout HEAD -- src", "git checkout -b x", "git checkout -b x origin/main",
    "git stash pop", "git pull", "git diff .pi", "git add .pi", "git log -- .pi", "git show HEAD:.pi/x", "git status .pi",
  ];
  assert.deepEqual(await rulings(allowed), every(allowed, "allow"));
});

test("git restore G4: a rule of the user holds for its own folder, not for a folder far above it", async () => {
  const rulings = await rulingsIn("own-rule", { readOnlyPaths: [{ pattern: "docs/**" }, { pattern: "src/generated/deep/*.ts" }] });
  assert.deepEqual(await rulings(["git restore docs", "git checkout HEAD -- docs", "git restore src", "git restore ."]),
    { "git restore docs": "readOnlyPaths", "git checkout HEAD -- docs": "readOnlyPaths", "git restore src": "allow", "git restore .": "allow" });
});

test("git restore G5: a move and a removal of a .pi folder are refused, others run", async () => {
  const rulings = await rulingsIn("moves");
  const refused = [
    "git mv .pi x", "git mv own .pi", "git mv -k own .pi/", "git mv own/guardme.yaml .pi/", "git mv README.md own .pi",
    "git rm -r .pi", "git rm -rf '.pi/*'", "git rm -r docs/.pi", "cd .pi && git rm -rf .", "D=.pi; git mv own $D", "D=.pi; git rm -r $D", "D=.pi; git restore $D", "D=.pi; git checkout HEAD -- \"$D\"",
  ];
  assert.deepEqual(await rulings(refused), every(refused, "readOnlyPaths"));
  const allowed = [
    "git mv README.md docs.md", "git mv src lib", "git mv src/a.ts .", "git mv notes .pi/notes", "git rm -r src", "git rm -rf .", "git rm package-lock.json", "git rm .pi/scratch.txt",
    "git rm -r --cached .pi", "git rm -r -n .pi", "D=src; git mv $D lib", "D=src; git rm -r $D",
  ];
  assert.deepEqual(await rulings(allowed), every(allowed, "allow"));
});
