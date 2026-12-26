import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { existsSync } from "node:fs";
import { mkdir, symlink, writeFile } from "node:fs/promises";
import { join } from "node:path";
import test from "node:test";

import { evaluateGuardedToolCall } from "../src/events/register-guard.ts";
import { startGuardMeSession, stopGuardMeSession } from "../src/events/register-lifecycle.ts";
import { beginGuardMeAgentTurn } from "../src/events/session-store.ts";
import { outsideRoot } from "./support/outside-root.mjs";

const posixOnly = { skip: process.platform === "win32" };
const POLICY = [
  "version: 1", "denyPaths:", '  - pattern: "closed/**"', "    reason: closed to agents", '  - pattern: "frozen/**"', "    actions: [write, edit]", "    reason: frozen for changes",
  "noDeletePaths:", '  - pattern: "kept/**"', "    reason: kept for good", "",
].join("\n");

async function projectIn(label) {
  const root = outsideRoot(`guardme-known-folders-${label}-`);
  const [home, cwd] = [join(root, "home"), join(root, "work", "team", "project")];
  const folders = ["src", "lib", "a/b", "docs/deep", "closed", "frozen", "kept", ".pi", ".git/hooks", "../beside"].map((name) => join(cwd, name));
  await Promise.all([...folders, join(home, ".ssh"), join(home, ".pi", "agent")].map((path) => mkdir(path, { recursive: true })));
  await Promise.all([
    ["README.md", "a\n"], ["src/a.ts", "a\n"], ["package.json", '{"scripts":{"test":"echo ok"}}'], ["src/package.json", '{"scripts":{"test":"echo ok"}}'], [".env", "A=b\n"], [".env.example", "A=\n"],
    ["client_secret.json", "{}\n"], ["closed/a.txt", "a\n"], ["frozen/a.txt", "a\n"], ["kept/a.txt", "a\n"], [".git/config", "[core]\n"], ["../beside/file.txt", "a\n"],
  ].map(([name, text]) => writeFile(join(cwd, name), text)));
  await writeFile(join(home, ".ssh", "id_test"), "a\n");
  await writeFile(join(home, ".pi", "agent", "guardme.yaml"), POLICY);
  await symlink("../beside", join(cwd, "outside-link"));
  return { cwd, home };
}

async function sessionIn(label) {
  const { cwd, home } = await projectIn(label);
  const answers = async (toolName, input, turns = 2) => {
    const ctx = { cwd, hasUI: false, mode: "print", isProjectTrusted: () => true, ui: { setStatus() {}, notify() {} } };
    await startGuardMeSession(ctx, { homeDir: home, environment: { GUARDME_APPROVAL_MODE: "agent" } });
    const reasons = [];
    try {
      while (reasons.length < turns) {
        const refused = await evaluateGuardedToolCall({ toolName, input }, ctx);
        if (!refused) break;
        reasons.push(refused.reason);
        beginGuardMeAgentTurn();
      }
    } finally {
      stopGuardMeSession(ctx);
    }
    return reasons;
  };
  const outcomes = async (commands) => {
    const found = {};
    for (const command of commands) found[command] = ["runs", "asks once", "refused"][(await answers("bash", { command })).length];
    return found;
  };
  return { cwd, answers, outcomes };
}

const every = (commands, outcome) => Object.fromEntries(commands.map((command) => [command, outcome]));

test("known folders N1: a cd back into the project runs when the call says where it starts", posixOnly, async () => {
  const { outcomes } = await sessionIn("back");
  const commands = [
    "cd src && ls && cd .. && ls", "cd a/b && ls && cd ../.. && ls", "cd a/b && cd .. && cd .. && ls", "(cd src && ls && cd .. && ls)", "cd src && cd ../lib && ls", "cd docs/deep && cd ../../src && ls",
    "cd src/ && cd ../ && ls", "cd src && cd -- .. && ls", "cd src && cd .. && npm test", "cd src && npm test && cd .. && npm test", "mkdir -p out/x && cd out/x && ls && cd ../.. && ls",
    "cd src && ls && cd -", "cd src && ls && cd - && ls", "cd src && ls | wc -l && cd .. && ls", "cd src && npm test 2>&1 | tail -5 && cd .. && ls",
  ];
  assert.deepEqual(await outcomes(commands), every(commands, "runs"));
});

test("known folders N2: a file behind such a cd counts from the project", posixOnly, async () => {
  const { outcomes } = await sessionIn("files");
  const commands = ["cd src && cd .. && echo x > new.txt", "cd src && test -f a.ts && cd .. && echo x >> README.md", "cd src && cd .. && touch new.txt", "cd src && cd - && echo x > new.txt", "cd src && cd ../lib && echo x > new.txt"];
  assert.deepEqual(await outcomes(commands), every(commands, "runs"));
});

test("known folders N3: a cd that leaves the project, or can leave it, still asks", posixOnly, async () => {
  const { outcomes } = await sessionIn("leaves");
  const commands = [
    "cd ..", "cd .. && ls", "cd src && cd ../..", "cd src && cd .. && cd ..", "cd src; cd ../..", "cd src; cd ..", "cd src; cd .. && ls", "cd src && npm test; cd ..", "cd src || true; cd ..", "cd nothere; cd .. && ls",
    "(cd src) && cd ..", "cd src & cd .. && ls", "cd src && cd ../../beside && ls", "cd outside-link && ls", "cd src && cd ../outside-link && ls", 'cd "$X" && cd ..', 'cd src && cd "$X" && cd ..',
    "cd - && ls", "cd ../beside && cd - && ls", "cd src && OLDPWD=/etc && cd -", 'cd src && eval "cd /" && cd ..', "ln -s ../beside l && cd l && cd .. && ls", "CDPATH=.. && cd src && cd .. && ls",
    "cd() { builtin cd /; }; cd src && cd ..",
  ];
  assert.deepEqual(await outcomes(commands), every(commands, "asks once"));
});

test("known folders N4: protected files and outside writes stay refused behind such a cd", posixOnly, async () => {
  const { outcomes } = await sessionIn("protected");
  const commands = [
    "cd src && cd .. && cat .env", "cd src && cd .. && cat < .env", "cd src && cd - && cat .env", "cd src && cd ../.pi && echo x > guardme.yaml", "cd src && cd .. && cd .pi && echo x > guardme.yaml", "cd .pi && cd - && echo x > .pi/guardme.yaml",
    "cd src && cd ../.git && echo x > config", "cd src && cd ../.git/hooks && echo x > pre-commit", "cd src && cd .. && cat closed/a.txt", "cd src && cd ../closed && cat a.txt", "cd src && cd .. && sudo ls",
    "cd src && cd .. && echo x > ../beside/z", "cd src && cd ../.. > ../../o.txt", "cd src && cd ../.. && echo x > beside/h", "cd src && cd ../outside-link && echo x > f", "(cd src && ls) > ../o.txt",
    "ls() { cd ../..; } && cd src && ls && cd .. && echo x > new.txt",
  ];
  assert.deepEqual(await outcomes(commands), every(commands, "refused"));
});

test("known folders N9: a change of ../file behind cd src && counts from src", posixOnly, async () => {
  const { outcomes } = await sessionIn("climbs");
  const runs = [
    "cd src && echo x > ../new.txt", "cd src && cp a.ts ../b.ts", "cd src && touch ../new.txt", "cd src && mkdir -p ../out/x", "cd src && sed -i.bak s/a/b/ ../README.md", "cd a/b && echo x > ../../new.txt",
    "cd src && ls && echo x | tee ../new.txt", "cd src && mv a.ts ../lib/a.ts", "(cd src && echo x > ../new.txt)", "cd src && cd .. > ../o.txt",
    "cd src && npm test 2>&1 | tee ../new.log", "cd src && ls | wc -l && cd .. && echo x > new.txt",
  ];
  assert.deepEqual(await outcomes(runs), every(runs, "runs"));
  const refused = [
    "cd src && echo x > ../../o.txt", "cd src; echo x > ../new.txt", "cd src || true; echo x > ../new.txt", "echo x > ../new.txt", "cd src && ls; echo x > ../new.txt", "(cd src && ls) && echo x > ../new.txt",
    "cd src && echo x > ../.env", "cd src && echo x > ../.pi/guardme.yaml", "cd src && echo x > ../.git/config", "cd src && cat ../.env", "cd src && cat ../closed/a.txt", "cd src && rm ../kept/a.txt", "cd src && echo x > ../outside-link/f",
    "cd src && echo x > ../new.txt; echo x > ../new.txt", "cd outside-link && echo x > ../new.txt", "cd src & echo x > ../new.txt", "tar -C src -cf ../o.tgz .", "cd nothere; cp README.md ../o.txt",
    "ls() { cd ../..; } && cd src && ls && echo x > ../new.txt", "ln -s ../beside l && cd l && echo x > ../new.txt",
    "cd src | cat && echo x > ../new.txt", "echo x | cd src && echo x > ../new.txt", "cd src && ls | tee ../../o.txt", "cd src && ls | wc -l; echo x > ../new.txt", "(cd src && ls) | tee ../o.txt", "cd src && cat a.ts | tee ../.env", "cd src && cp a.ts ../../b.ts",
    "cd src && cp a.ts ../.env", "cd src; cp a.ts ../b.ts",
  ];
  assert.deepEqual(await outcomes(refused), every(refused, "refused"));
});

const GIT = "/usr/bin/git";

test("known folders N10: a call behind cd src && gets the answer of the same call from the project", { skip: process.platform === "win32" || !existsSync(GIT) }, async () => {
  const { cwd, outcomes } = await sessionIn("same");
  await Promise.all([["good.sh", "ls\n"], ["bad.sh", "sudo ls\n"], ["lib/a.ts", "a\n"], ["dist.js", "a\n"], [".gitignore", "out\n"]].map(([name, text]) => writeFile(join(cwd, name), text)));
  await mkdir(join(cwd, "out"));
  await writeFile(join(cwd, "out", "a.js"), "a\n");
  execFileSync("/bin/rm", ["-r", join(cwd, ".git")]);
  for (const args of [["init", "-q"], ["add", "lib", "src", ".gitignore"]]) execFileSync(GIT, args, { cwd, stdio: "ignore" });
  const pairs = {
    "rm -rf lib": "rm -rf ../lib", "rm -rf out": "rm -rf ../out", "rm lib/a.ts": "rm ../lib/a.ts", "rm -rf .": "rm -rf ..", "mv lib old": "mv ../lib ../old", "mv lib/a.ts lib/b.ts": "mv ../lib/a.ts ../lib/b.ts", "cp -r lib lib2": "cp -r ../lib ../lib2",
    "mv kept/a.txt k": "mv ../kept/a.txt ../k", "echo x > frozen/a.txt": "echo x > ../frozen/a.txt", "cp good.sh frozen/a.txt": "cp ../good.sh ../frozen/a.txt", "bash bad.sh": "bash ../bad.sh", "bash good.sh": "bash ../good.sh", "cat client_secret.json": "cat ../client_secret.json",
    "cp .env x": "cp ../.env ../x", "mv .env x": "mv ../.env ../x", "rm -rf .git": "rm -rf ../.git", "cp good.sh outside-link/f": "cp ../good.sh ../outside-link/f", "find . -name '*.ts' -delete": "find .. -name '*.ts' -delete", "find lib -delete": "find ../lib -delete",
    "tar -czf a.tgz .": "tar -czf ../a.tgz ..", "sed -i.bak s/a/b/ .git/config": "sed -i.bak s/a/b/ ../.git/config", "truncate -s 0 lib/a.ts": "truncate -s 0 ../lib/a.ts", "rsync -a --delete lib/ out/": "rsync -a --delete ../lib/ ../out/", "install good.sh .git/hooks/x": "install ../good.sh ../.git/hooks/x",
  };
  const direct = await outcomes(Object.keys(pairs));
  const behind = await outcomes(Object.values(pairs).map((command) => `cd src && ${command}`));
  assert.equal(direct["rm -rf lib"], "asks once");
  assert.equal(direct["mv lib/a.ts lib/b.ts"], "runs");
  assert.deepEqual(behind, Object.fromEntries(Object.entries(pairs).map(([typed, command]) => [`cd src && ${command}`, direct[typed]])));
});

const nextStep = (reason) => /Next step: (?<step>.*)$/su.exec(reason)?.groups.step ?? "";
const NOT_ANOTHER_TOOL = /guarded built-in tool/u;

test("advice N5: a refusal of an env file names ways that pass", posixOnly, async () => {
  const { answers } = await sessionIn("env-advice");
  for (const [toolName, input] of [["read", { path: ".env" }], ["write", { path: ".env", content: "A=c\n" }], ["edit", { path: ".env", edits: [{ oldText: "A", newText: "B" }] }], ["bash", { command: "cat .env" }], ["bash", { command: "cp .env a.txt" }]]) {
    const reasons = await answers(toolName, input);
    assert.equal(reasons.length, 2, toolName);
    assert.match(reasons[0], /this refusal is final/u);
    assert.doesNotMatch(nextStep(reasons[0]), NOT_ANOTHER_TOOL);
    assert.match(nextStep(reasons[0]), /\.env\.example can be read\. If a setting is missing, say so in your answer\.$/u);
  }
  for (const [toolName, input] of [["read", { path: ".env.example" }], ["bash", { command: "npm test" }]]) assert.deepEqual(await answers(toolName, input), []);
});

test("advice N6: a refusal of another closed path does not send the agent to the next tool", posixOnly, async () => {
  const { answers } = await sessionIn("closed-advice");
  for (const [toolName, input] of [
    ["read", { path: "~/.ssh/id_test" }], ["ls", { path: "~/.ssh" }], ["bash", { command: "cat ~/.ssh/id_test" }], ["read", { path: "client_secret.json" }], ["bash", { command: "cat client_secret.json" }], ["read", { path: "closed/a.txt" }], ["bash", { command: "cat closed/a.txt" }],
  ]) {
    const [reason = ""] = await answers(toolName, input);
    assert.equal(nextStep(reason), "Another tool is refused for this path too. Work without it, and say in your answer which step needs it.", JSON.stringify(input));
  }
});

test("advice N7: a path that is only closed for changes says that it can be read", posixOnly, async () => {
  const { answers } = await sessionIn("read-only-advice");
  const edits = [{ oldText: "a", newText: "b" }];
  for (const path of [".pi/guardme.yaml", ".git/config", "frozen/a.txt"]) {
    const [reason = ""] = await answers("edit", { path, edits });
    assert.match(nextStep(reason), /^You can read this path but not change it this way\./u, path);
  }
  for (const path of [".git/config", "frozen/a.txt"]) assert.deepEqual(await answers("read", { path }), [], path);
  const [kept = ""] = await answers("bash", { command: "mv kept/a.txt b.txt" });
  assert.match(nextStep(kept), /^Leave this path where it is/u);
});

test("advice N8: every other refusal keeps its text", posixOnly, async () => {
  const { answers } = await sessionIn("other-advice");
  const [sudo = ""] = await answers("bash", { command: "sudo ls" });
  assert.equal(nextStep(sudo), "Reach the goal another way: a guarded built-in tool (read, edit, write) or a narrower command inside the project.");
  const [outside = ""] = await answers("write", { path: "../beside/x", content: "x" });
  assert.equal(nextStep(outside), "Keep files in the project, or put scratch under the run's TMPDIR (as $TMPDIR or its literal path).");
  const [unknown = ""] = await answers("bash", { command: "cowsay hello" });
  assert.match(unknown, /No allowCommands rule matches shell segment 'cowsay hello'[\s\S]*GuardMe coaching: Use a guarded built-in tool \(read, edit, write\) or a command that is allowed\./u);
});
