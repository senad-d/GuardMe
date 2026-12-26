import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdir, writeFile } from "node:fs/promises";
import { join } from "node:path";
import test from "node:test";

import { mergePolicyConfigs, sourcePolicyConfig } from "../src/config/merge-policy.ts";
import { createBuiltInDefaultPolicy } from "../src/config/schema.ts";
import { evaluateGuardedToolCall, mapToolCallToPolicyRequest } from "../src/events/register-guard.ts";
import { startGuardMeSession, stopGuardMeSession } from "../src/events/register-lifecycle.ts";
import { beginGuardMeAgentTurn } from "../src/events/session-store.ts";
import { evaluatePolicyRequest } from "../src/policy/evaluate.ts";
import { outsideRoot } from "./support/outside-root.mjs";

const every = (commands, verdict) => Object.fromEntries(commands.map((command) => [command, verdict]));

async function projectIn(label) {
  const root = outsideRoot(`guardme-variable-paths-${label}-`);
  const [home, cwd] = [join(root, "home"), join(root, "work", "team", "project")];
  await Promise.all([join(cwd, "src"), join(cwd, "docs"), join(cwd, "own"), join(cwd, ".pi", "notes"), join(cwd, "..", "beside"), home].map((path) => mkdir(path, { recursive: true })));
  await Promise.all([
    ["README.md", "a\n"], ["src/a.ts", "a\n"], ["docs/a.md", "a\n"], ["own/guardme.yaml", "version: 1\n"], ["guardme.yaml", "version: 1\n"], [".pi/scratch.txt", "a\n"],
    ["writes.sh", "D=.pi\necho x > $D/guardme.yaml\n"], ["builds.sh", "D=out\nmkdir -p $D\necho x > $D/a\n"], ["../beside/file.txt", "a\n"],
  ].map(([name, text]) => writeFile(join(cwd, name), text)));
  execFileSync("tar", ["-cf", "own.tar", "-C", "own", "guardme.yaml"], { cwd });
  execFileSync("tar", ["-cf", "plain.tar", "README.md"], { cwd });
  return { cwd, home };
}

async function rulingsIn(label, extra = {}) {
  const { cwd, home } = await projectIn(label);
  const defaults = createBuiltInDefaultPolicy();
  const policy = mergePolicyConfigs([sourcePolicyConfig("builtin", { ...defaults, readOnlyPaths: [...defaults.readOnlyPaths, ...(extra.readOnlyPaths ?? [])] })]).config;
  return async (commands) => Object.fromEntries(await Promise.all(commands.map(async (command) => {
    const mapped = await mapToolCallToPolicyRequest({ toolName: "bash", input: { command } }, cwd, home, "bash");
    assert.ok("request" in mapped, command);
    const decision = evaluatePolicyRequest({ policy, ...mapped });
    return [command, decision.reasonCode === "inspection-review" ? "review" : decision.outcome];
  })));
}

const POLICY_FILE = [
  "D=.pi; echo x > $D/guardme.yaml", 'D=.pi; echo x >> "$D/guardme.yaml"', "D=.pi; cp README.md $D/guardme.yaml", "F=.pi/guardme.yaml; echo x > $F", "D=.pi; sed -i.bak s/a/b/ $D/guardme.yaml",
  "D=.pi; echo x | tee $D/guardme.yaml", "D=.pi; curl -s -o $D/guardme.yaml https://example.com/a", "D=.pi; cp guardme.yaml $D", "D=.pi; cp guardme.yaml $D/", "D=.pi; mv guardme.yaml $D/",
  "F=guardme.yaml; cp $F .pi/", "D=.pi; F=guardme.yaml; cp $F $D", "D=.pi; rm -rf $D", "D=.pi; mv $D old", "D=.pi/agent; mkdir -p $D && echo x > $D/guardme-settings.json", "D=.pi; ln -s ../docs $D/extensions", "D=.pi/guardme.yaml; git checkout HEAD -- $D",
];
const OTHER_SPELLINGS = [
  "export D=.pi; echo x > ${D}/guardme.yaml", "D=.p; echo x > ${D}i/guardme.yaml", "N=guardme; echo x > .pi/$N.yaml", "echo x > .pi/$(echo guardme.yaml)", "cp README.md $(echo .pi)/guardme.yaml",
  "for D in .pi; do echo x > $D/guardme.yaml; done", "if [ -d .pi ]; then D=.pi; else D=out; fi; echo x > $D/guardme.yaml", "D=x; D=.pi; echo x > $D/guardme.yaml", "D=.pi; (echo x > $D/guardme.yaml)",
  "cd src; D=../.pi; echo x > $D/guardme.yaml", "read F <<< .pi/guardme.yaml; cp README.md $F", "a=(.pi/guardme.yaml); cp README.md ${a[0]}", 'D=.pi sh -c "echo x > \\$D/guardme.yaml"',
  "D=$(pwd)/.pi; echo x > $D/guardme.yaml", "R=$(git rev-parse --show-toplevel); echo x > $R/.pi/guardme.yaml", "D='.p*'; cp guardme.yaml $D", "cd .pi; F=guardme.yaml; echo x > $F", "(cd .pi && F=guardme.yaml && echo x > $F)", "if true; then cd .pi; fi; F=guardme.yaml; echo x > $F",
];
const CODE_AND_ARCHIVES = [
  "D=.pi; node -e \"require('fs').writeFileSync('$D/guardme.yaml','x')\"", "D=.pi; python3 -c \"open('$D/guardme.yaml','w')\"", "D=.pi; tar -xf own.tar -C $D", "sh writes.sh",
];

test("paths from variables P1: a change of the policy file is refused when a variable or a substitution names it", async () => {
  const rulings = await rulingsIn("policy-file");
  for (const commands of [POLICY_FILE, OTHER_SPELLINGS]) assert.deepEqual(await rulings(commands), every(commands, "deny"));
});

test("paths from variables P2: a change outside the project and of the git folder is refused", async () => {
  const rulings = await rulingsIn("outside");
  const refused = ["D=../beside; echo x > $D/o", "D=../beside; rm -f $D/file.txt", "D=../beside; cp README.md $D/", "D=.git; echo x > $D/config", "D=.git; rm -rf $D", "D=~/.ssh; echo x > $D/config"];
  assert.deepEqual(await rulings(refused), every(refused, "deny"));
});

test("paths from variables P3: a rule of the user holds for a folder in a variable", async () => {
  const rulings = await rulingsIn("own-rule", { readOnlyPaths: [{ pattern: "docs/**" }] });
  const refused = ["D=docs; echo x > $D/a.md", "for f in docs/a.md; do cp README.md $f; done", "D=docs; git mv README.md $D/b.md"];
  assert.deepEqual(await rulings(refused), every(refused, "deny"));
  const asked = ["D=docs; cat $D/a.md", "D=src; cp README.md $D/"];
  assert.deepEqual(await rulings(asked), every(asked, "review"));
});

test("paths from variables P4: a copy to a pattern is judged by the folder that the pattern matches", async () => {
  const rulings = await rulingsIn("patterns");
  const refused = ["cp guardme.yaml .p*", "cp guardme.yaml .p?/", "cp guardme.yaml ./.p[i]", "cp guardme.yaml .{pi,pi}", "mv guardme.yaml .p*"];
  assert.deepEqual(await rulings(refused), every(refused, "deny"));
  const allowed = ["cp README.md sr*", "cp README.md{,.bak}", "cp README.md src/", "cp -r src do*/"];
  assert.deepEqual(await rulings(allowed), every(allowed, "allow"));
});

test("paths from variables P5: normal work with variables gets no refusal", async () => {
  const rulings = await rulingsIn("normal");
  const commands = [
    "D=out; echo x > $D/o", "D=src; cp README.md $D/", "F=README.md; cat $F", "D=.pi; echo x > $D/scratch.txt", "D=.pi; mkdir -p $D/logs", "D=.pi; cat $D/guardme.yaml", "D=.pi; ls $D", "D=dist; rm -rf \"$D\"",
    "D=$(mktemp -d); echo x > $D/a", "D=$(pwd)/out; mkdir -p $D", "for f in *.md; do cp \"$f\" \"$f.bak\"; done", "for f in src/*.ts; do sed -i.bak s/a/b/ \"$f\"; done", "echo x > \"$f.log\"",
    "D=docs; mkdir -p $D && cp README.md $D/b.md", "D=build; tar -czf $D.tgz src", "D=out; tar -xf plain.tar -C $D", "F=src/a.ts; git checkout HEAD -- $F", "B=main; git checkout $B", "git restore $F",
    "M='edit .pi/guardme.yaml'; echo \"$M\" > log.txt", 'M="fix .pi/guardme.yaml"; git commit -m "$M"', "sh builds.sh",
  ];
  const refused = Object.entries(await rulings(commands)).filter(([, outcome]) => outcome === "deny");
  assert.deepEqual(refused, []);
});

test("paths from variables P7: a value that says too little about the path gives no refusal", async () => {
  const rulings = await rulingsIn("unclear", { readOnlyPaths: [{ pattern: "secrets/**" }] });
  const names = Array.from({ length: 80 }, (_, index) => `model-${index}`).join("\\n");
  const commands = [
    'DIR=""; [ -n "$1" ] && DIR="$1"; mkdir -p "$DIR/config"', 'DIR="${OUT_DIR:-}"; mkdir -p "$DIR/config"', 'S=""; S="${S:-out}"; C="$S/state"; mkdir -p "$C/config"', 'D=""; tar -xf plain.tar -C "$D/out"',
    'R="$(cd "$(dirname "$0")/.." && pwd)"; mkdir -p "$R/out"', 'R="$(cd "$X/.." && pwd)"; echo x > "$R/a.txt"', "R=`git -C ../.. rev-parse --show-toplevel`; mkdir -p $R/out",
    "N=next-token; mkdir -p src/$N && echo x > src/$N/request.json", `L=$'${names}'; mkdir -p "$L"`, `L="${"a".repeat(300)}"; mkdir -p "$L"`,
    'S="$(cd "$X/../.." && pwd)"; D=out; if [ -n "$1" ]; then D="$S/$D"; fi; mkdir -p "$D"',
    'R="$(cd "$X" && pwd)"; S="$R/secrets"; exec 9> "$S/.lock"',
    'for f in a b; do W=../../../z; mkdir "$f/x"; done', 'P=certs/privkey.pem; D=src; cp "$P" "$D/"',
  ];
  const refused = Object.entries(await rulings(commands)).filter(([, outcome]) => outcome === "deny");
  assert.deepEqual(refused, []);
  const protectedOnes = [
    'R="$(cd "$(dirname "$0")/.." && pwd)"; echo x > "$R/.pi/guardme.yaml"', 'R="$(cd "$X" && pwd)"; echo x > "$R/src/../.pi/guardme.yaml"', "E=; echo x > ${E}.pi/guardme.yaml", 'D=""; D=.pi; echo x > "$D/guardme.yaml"',
    "D=secrets; echo x > $D/a.yaml", "D=src; echo x > $D/.env",
  ];
  assert.deepEqual(await rulings(protectedOnes), every(protectedOnes, "deny"));
});

test("paths from variables P6: a retry does not lift the refusal, and it still lifts the one question about an unread path", async () => {
  const { cwd, home } = await projectIn("retries");
  const stops = async (command) => {
    const ctx = { cwd, hasUI: false, mode: "print", isProjectTrusted: () => true, ui: { setStatus() {}, notify() {} } };
    await startGuardMeSession(ctx, { homeDir: home, environment: { GUARDME_APPROVAL_MODE: "agent" } });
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
  const refused = ["D=.pi; echo x > $D/guardme.yaml", "D=.pi; cp guardme.yaml $D/", "D=../beside; echo x > $D/o", ...CODE_AND_ARCHIVES];
  for (const command of refused) assert.equal(await stops(command), 4, command);
  for (const command of ["D=src; cp README.md $D/", "D=.pi; echo x > $D/scratch.txt", "echo x > $UNKNOWN/a"]) assert.equal(await stops(command), 1, command);
  for (const command of ["sh builds.sh", "cp README.md src/"]) assert.equal(await stops(command), 0, command);
});
