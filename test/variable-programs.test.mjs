import assert from "node:assert/strict";
import { mkdir, writeFile } from "node:fs/promises";
import { join } from "node:path";
import test from "node:test";

import { mergePolicyConfigs, sourcePolicyConfig } from "../src/config/merge-policy.ts";
import { createBuiltInDefaultPolicy } from "../src/config/schema.ts";
import { evaluateGuardedToolCall } from "../src/events/register-guard.ts";
import { startGuardMeSession, stopGuardMeSession } from "../src/events/register-lifecycle.ts";
import { beginGuardMeAgentTurn } from "../src/events/session-store.ts";
import { classifyShellCommand } from "../src/policy/commands.ts";
import { evaluatePolicyRequest } from "../src/policy/evaluate.ts";
import { outsideRoot } from "./support/outside-root.mjs";

const policy = mergePolicyConfigs([sourcePolicyConfig("builtin", createBuiltInDefaultPolicy())]).config;

function decide(command, extra = policy) {
  const classified = classifyShellCommand(command);
  const request = { toolName: "bash", action: classified.primaryAction, cwd: "/work/project", command, targets: [], riskHint: classified.risk };
  return evaluatePolicyRequest({ policy: extra, request, commandClassification: classified });
}
const outcomes = (commands, extra) => Object.fromEntries(commands.map((command) => [command, decide(command, extra).outcome]));
const every = (commands, verdict) => Object.fromEntries(commands.map((command) => [command, verdict]));

const SETS_SUDO = [
  "S=sudo; $S ls", 'S=sudo; "$S" ls', "S=sudo && ${S} ls", "S=sudo\n$S ls", "export S=sudo; $S ls", "declare -r S=sudo; $S ls", 'S="sudo -n"; $S ls', "A=sudo; B=$A; $B ls", "A=su; ${A}do ls",
  "S=; [ -x /usr/bin/sudo ] && S=sudo; $S ls", "if true; then S=sudo; else S=; fi; $S ls", "S=ls; S=sudo; $S x", "S=sud; S+=o; $S ls",
  "${S:-sudo} ls", '"${S-sudo}" ls', "S=${T:-sudo}; $S ls", "S=x; ${S:+sudo} ls", "S=sudo; ${S:+$S} ls",
  '"$(echo sudo)" ls', "`echo sudo` ls", "$(printf sudo) ls", "$(printf '%s' sudo) ls", "$(which sudo) ls", "$(type -P sudo) ls", "S=$(command -v sudo); $S ls",
  "for c in sudo; do $c ls; done", 'for c in ls sudo; do "$c" x; done', "read -r S <<< sudo; $S ls", 'a=(sudo ls); "${a[@]}"', 'a=(sudo ls); "${a[0]}" x',
];
const IN_OTHER_PLACES = [
  "S=sudo; timeout 5 $S ls", "S=sudo; env $S ls", "S=sudo; nohup $S ls &", "S=sudo; echo x | $S tee a", "S=sudo; ( $S ls )", "S=sudo; x=$($S ls)", "S=sudo; if $S ls; then echo a; fi",
  String.raw`S=sudo; find . -name x -exec $S rm {} \;`, "S=sudo; ls | xargs $S rm", "S=sudo; f() { $S ls; }; f", 'S=sudo; sh -c "$S ls"', "S=sudo sh -c '$S ls'", 'S=sudo; eval "$S ls"',
  'X="sudo ls"; $X', 'X="cd a && sudo ls"; eval "$X"', 'X="cd a && sudo ls"; sh -c "$X"', 'X="sudo ls"; bash <<< "$X"', 'X="sudo ls"; echo "$X" | sh', "T=timeout; S=sudo; $T 5 $S ls",
  'S=sudo; git rebase --exec "$S ls" HEAD~1', 'S=sudo; tmux new -d "$S ls"', "git rebase --exec 'S=sudo; $S ls' HEAD~1",
];

test("variable programs V1: a deny rule holds for a program that the call puts into a variable or a substitution", () => {
  assert.deepEqual(outcomes(SETS_SUDO), every(SETS_SUDO, "deny"));
  assert.match(decide("S=sudo; $S ls").reason, /Privilege escalation/u);
  const own = mergePolicyConfigs([sourcePolicyConfig("builtin", { ...createBuiltInDefaultPolicy(), denyCommands: [{ pattern: "make deploy*", reason: "Use CI" }] })]).config;
  assert.deepEqual([decide('M=make; "$M" deploy prod', own).reason, decide('M="make deploy"; $M prod', own).outcome, decide('M=make; "$M" test', own).outcome === "deny"], ["Use CI", "deny", false]);
});

test("variable programs V2: the place of the variable makes no difference", () => {
  assert.deepEqual(outcomes(IN_OTHER_PLACES), every(IN_OTHER_PLACES, "deny"));
});

test("variable programs V3: a hard refusal holds too, and the reason names the cause", () => {
  const refused = ["S=aws; $S s3 ls", "$(echo aws) sts get-caller-identity", "`echo aws` sts get-caller-identity", "$(echo gcloud) auth list", 'for c in az; do "$c" login; done', "P=ps; $P e", "T=cat; $T ~/.aws/credentials"];
  assert.deepEqual(outcomes(refused), every(refused, "deny"));
  assert.match(decide("S=aws; $S s3 ls").reason, /variable or a substitution.*Cloud CLI 'aws'/u);
});

test("variable programs V4: a program that only the shell knows, or an allowed one, still asks and is not refused", () => {
  const asks = [
    '"$TOOL" --version', "T=node; $T --version", "T=git; [ -x x ] && T=hub; $T status", 'for t in node npm git; do "$t" --version; done', "SUDO=; $SUDO ls", "T=$(command -v node); $T -v", "T=terraform; $T destroy",
    'D="docker compose"; $D ps', "A=$B; B=$A; $A x", 'T=node; $T -e "console.log(1)"', 'M="a; sudo b"; T=echo; $T "$M"', 'a=(git commit -m "x; sudo y"); "${a[@]}"', "S=sudo; T=node; $T x.js",
  ];
  const got = outcomes(asks);
  assert.deepEqual(Object.keys(got).filter((command) => got[command] === "deny" || got[command] === "allow"), []);
  for (const command of ["S=sudo; echo \"$S\"", "for t in node sudo git; do command -v \"$t\"; done", "S=sudo; echo \"use $S here\"", "S=sudo; [ -n \"$S\" ] && echo set"]) assert.equal(decide(command).outcome, "allow", command);
});

test("variable programs V5: many values and long chains end quickly", () => {
  const chain = Array.from({ length: 200 }, (_, index) => `A${index + 1}=$A${index}$A${index}`).join("; ");
  const many = Array.from({ length: 300 }, (_, index) => `S=t${index}`).join("; ");
  const start = performance.now();
  for (const command of [`A0=x; ${chain}; $A200 ls`, `${many}; $S$S$S ls`, `S=${"$S".repeat(500)}; $S ls`, `${"$(echo ".repeat(50)}ls${")".repeat(50)}`]) decide(command);
  assert.ok(performance.now() - start < 3000);
});

test("variable programs V6: in agent mode no retry releases the call, and one retry still releases a program that is only unknown", { skip: process.platform === "win32" }, async () => {
  const root = outsideRoot("guardme-variable-programs-");
  const cwd = join(root, "project");
  await mkdir(join(root, "home"), { recursive: true });
  await mkdir(cwd, { recursive: true });
  await writeFile(join(cwd, "tool.py"), "print(1)\n");
  await writeFile(join(cwd, "up.sh"), "S=sudo\n$S ls\n");
  await writeFile(join(cwd, "root.sh"), "sudo ls\n");
  await writeFile(join(cwd, "ask.sh"), "npm publish\n");
  const stops = async (command) => {
    const ctx = { cwd, hasUI: false, mode: "print", isProjectTrusted: () => true, ui: { setStatus() {}, notify() {} } };
    await startGuardMeSession(ctx, { homeDir: join(root, "home"), environment: { GUARDME_APPROVAL_MODE: "agent" } });
    try {
      let count = 0;
      while (count < 4 && await evaluateGuardedToolCall({ toolName: "bash", input: { command } }, ctx)) {
        count += 1;
        beginGuardMeAgentTurn();
      }
      return count;
    } finally {
      stopGuardMeSession(ctx);
    }
  };
  for (const command of ["S=sudo; $S ls", '"$(echo sudo)" ls', "sh up.sh", "B=sh; $B root.sh", "D=../out; C=cp; $C tool.py $D"]) assert.equal(await stops(command), 4, command);
  for (const command of ['"$TOOL" --version', "P=python3; $P tool.py", "B=sh; $B ask.sh", "T=terraform; $T destroy", "R=rm; $R tool.py"]) assert.equal(await stops(command), 1, command);
});
