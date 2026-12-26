import assert from "node:assert/strict";
import { mkdir, writeFile } from "node:fs/promises";
import { join } from "node:path";
import test from "node:test";

import { mergePolicyConfigs, sourcePolicyConfig } from "../src/config/merge-policy.ts";
import { createBuiltInDefaultPolicy } from "../src/config/schema.ts";
import { takeEnvironmentListing } from "../src/events/environment-listings.ts";
import { evaluateGuardedToolCall, mapToolCallToPolicyRequest } from "../src/events/register-guard.ts";
import { startGuardMeSession, stopGuardMeSession } from "../src/events/register-lifecycle.ts";
import { AWK_COMPUTED_COMMAND, AWK_COMPUTED_FILE, AWK_OWN_INPUT, AWK_UNREADABLE, AWK_UNREAD_CODE, readAwkCall, readAwkProgram, readAwkPrograms } from "../src/policy/awk-program.ts";
import { evaluatePolicyRequest } from "../src/policy/evaluate.ts";
import { outsideRoot } from "./support/outside-root.mjs";

const found = (program) => {
  const { commands, reads, writes, includes, unknown } = readAwkProgram(program);
  return { ...(commands.length ? { commands } : {}), ...(reads.length ? { reads } : {}), ...(writes.length ? { writes } : {}), ...(includes.length ? { includes } : {}), ...(unknown ? { unknown } : {}) };
};

test("awk A1: the commands and files of a program are read from its text", () => {
  assert.deepEqual(found('BEGIN { system("date"); "id -u" | getline u; print u | "sort -u" }'), { commands: ["date", "id -u", "sort -u"] });
  assert.deepEqual(found('BEGIN { system("./a" ".sh"); ("ls " "docs") | getline x; "wc " "-l" | getline n }'), { commands: ["./a.sh", "ls docs", "wc -l"] });
  assert.deepEqual(found('{ print $1 | "sort | uniq -c" } END { close("sort | uniq -c") }'), { commands: ["sort | uniq -c"] });
  assert.deepEqual(found('{ printf "%s\\n", $1 |& "nc" }'), { commands: ["nc"] });
  assert.deepEqual(found('BEGIN { while ((getline l < "list.txt") > 0) n++; getline < ("a" ".txt"); getline x < "-" }'), { reads: ["list.txt", "a.txt"] });
  assert.deepEqual(found('{ print $1, $2 > "out.txt"; printf("%s\\n", $1) >> "log.txt"; print > ("a" ".md"); print "e" > "/dev/stderr" }'), { writes: ["out.txt", "log.txt", "a.md"] });
  assert.deepEqual(found('@include "lib.awk"\n@namespace "x"\nBEGIN { f() }'), { includes: ["lib.awk"] });
  const plain = [
    "{ print $1 }", "$1 > 5 {print $2}", '{print $1 "|" $2}', '/a|b/ {n++} END {print n}', "{ if ($1 > max) max = $1 } END { print max }", "NR==FNR{a[$1];next} $1 in a",
    "NR<=30 {print} /^---$/ && NR>1 {exit}", '{ sub(/x/, "y"); print }', "{ while ((getline line) > 0) print line }", '{ print ($1 > 5) ? "big" : "small" }', "{ print $1/2, $2 / 3 }",
    "{ x = $1 / $2 / 2; print x }", "$0 ~ /a\\/b|c[/]d/ { print }", 'BEGIN { printf "a|b>c\\n" }', '# system("x") | getline > "f"\n{ print }', "{ if (a || b) print; if (a && b) print }",
    '{ gsub(/[|>]/, ""); print }', "BEGIN { for (i = 1; i < ARGC; i++) print ARGV[i] }", "BEGIN { print ARGV[1], ARGV[2] }", '{ a[$1] = a[$1] ? a[$1] "," $2 : $2 } END { for (k in a) print k, a[k] }',
    "{ n += $3 } END { printf \"%d\\n\", n / NR }", "$3 ~ @/^x/ { print }", "{ print > \"/dev/stdout\" }",
  ];
  for (const program of plain) assert.deepEqual(found(program), {}, program);
});

test("awk A2: a command, a file name or an input list that the program puts together is not read", () => {
  const computed = [
    ['BEGIN { c = "ls"; system(c) }', AWK_COMPUTED_COMMAND], ['BEGIN { system("ls " dir) }', AWK_COMPUTED_COMMAND], ["{ print | cmd }", AWK_COMPUTED_COMMAND], ["{ cmd | getline x }", AWK_COMPUTED_COMMAND],
    ['{ ("cat " $1) | getline x }', AWK_COMPUTED_COMMAND], ['{ print | "sort " flags }', AWK_COMPUTED_COMMAND], ['{ sprintf("ls %s", $1) | getline x }', AWK_COMPUTED_COMMAND],
    ['BEGIN { f = "a.txt"; while ((getline l < f) > 0) n++ }', AWK_COMPUTED_FILE], ["BEGIN { getline l < ARGV[1] }", AWK_COMPUTED_FILE], ['{ getline x < ("a" $1) }', AWK_COMPUTED_FILE],
    ['{ print > FILENAME ".bak" }', AWK_COMPUTED_FILE], ["{ print $1 > $2 }", AWK_COMPUTED_FILE], ['{ print >> out }', AWK_COMPUTED_FILE], ['{ print > "a" ".md" }', AWK_COMPUTED_FILE],
    ['BEGIN { ARGV[1] = "x"; ARGC = 2 }', AWK_OWN_INPUT], ["BEGIN { ARGC++ }", AWK_OWN_INPUT], ["BEGIN { delete ARGV[1] }", AWK_OWN_INPUT], ['BEGIN { split("a b", ARGV) }', AWK_OWN_INPUT],
    ['@load "filefuncs"\nBEGIN { }', AWK_UNREAD_CODE], ['BEGIN { f = "system"; @f("id") }', AWK_UNREAD_CODE],
    ['{ print "unterminated }', AWK_UNREADABLE], ["$0 ~ /unterminated { print }", AWK_UNREADABLE],
  ];
  for (const [program, reason] of computed) assert.equal(readAwkProgram(program).unknown, reason, program);
});

test("awk A3: the program of a call is found behind its options", () => {
  assert.deepEqual(readAwkCall(["-F:", "-v", "x=1", "{print $1}", "data.txt"]), { programs: ["{print $1}"], files: [] });
  assert.deepEqual(readAwkCall(["-F", ":", "--assign", "x=1", "--", "{print}", "x"]), { programs: ["{print}"], files: [] });
  assert.deepEqual(readAwkCall(["-f", "a.awk", "--file=b.awk", "-fc.awk", "data.txt"]), { programs: [], files: ["a.awk", "b.awk", "c.awk"] });
  assert.deepEqual(readAwkCall(["-e", "BEGIN{}", "--source=END{}", "data.txt"]), { programs: ["BEGIN{}", "END{}"], files: [] });
  assert.deepEqual(readAwkCall(["-E", "run.awk", "-f", "arg"]), { programs: [], files: ["run.awk"] });
  for (const option of [["-l", "filefuncs"], ["-i", "inplace"], ["--load=x"], ["--include", "lib"], ["-d"], ["--dump-variables=v.out"], ["-p"], ["--profile"], ["-o"], ["--pretty-print=x"], ["-D"]]) {
    assert.equal(readAwkCall([...option, "{print}"]).unread, AWK_UNREAD_CODE, option.join(" "));
  }
  assert.deepEqual(readAwkPrograms(["-f", "a.awk", "-e", '@include "b.awk"\nBEGIN { system("id") }']), { commands: ["id"], reads: [], writes: [], includes: ["a.awk", "b.awk"] });
});

async function fixture() {
  const root = outsideRoot("guardme-awk-");
  const cwd = join(root, "project");
  const home = join(root, "home");
  await Promise.all([join(cwd, "docs"), join(cwd, "closed"), join(cwd, ".pi"), home].map((path) => mkdir(path, { recursive: true })));
  const files = {
    ".pi/guardme.yaml": 'version: 1\ndenyPaths:\n  - pattern: "closed/**"\n    reason: "Synthetic closed folder"\nreadOnlyPaths:\n  - pattern: "docs/**"\n    reason: "Synthetic fixed docs"\n',
    "docs/a.md": "a 1\n", "closed/one.txt": "a\n", "one.txt": "a\n", ".env": "A=1\n",
    "runs.awk": 'BEGIN { system("cat closed/one.txt") }\n', "reads.awk": 'BEGIN { while ((getline l < "closed/one.txt") > 0) print l }\n',
    "builds.awk": 'BEGIN { f = "closed/" "one.txt"; while ((getline l < f) > 0) print l }\n', "writes.awk": '{ print > "docs/a.md" }\n',
    "env.awk": 'BEGIN { print ENVIRON["HOME"] }\n', "envbuilds.awk": 'BEGIN { f = ENVIRON["HOME"] "/one.txt"; while ((getline l < f) > 0) print l }\n', "includes.awk": '@include "runs.awk"\n{ print }\n', "plain.awk": '# counts\n$2 > 0 { n++ }\nEND { print n | "sort -n" }\n',
    "saves.awk": '{ print > "out.txt" }\n',
  };
  await Promise.all(Object.entries(files).map(([name, text]) => writeFile(join(cwd, name), text)));
  const defaults = createBuiltInDefaultPolicy();
  const policy = mergePolicyConfigs([sourcePolicyConfig("builtin", {
    ...defaults, denyPaths: [...defaults.denyPaths, { pattern: "closed/**", reason: "Synthetic closed folder" }],
    readOnlyPaths: [...defaults.readOnlyPaths, { pattern: "docs/**", reason: "Synthetic fixed docs" }],
  })]).config;
  const decide = async (command) => {
    const mapped = await mapToolCallToPolicyRequest({ toolName: "bash", input: { command } }, cwd, home, "bash");
    assert.ok("request" in mapped, command);
    return evaluatePolicyRequest({ policy, ...mapped });
  };
  return { cwd, home, decide };
}

test("awk A4: an awk call is judged by what its program runs, reads and writes", { skip: process.platform === "win32" }, async () => {
  const { decide, cwd, home } = await fixture();
  const outcome = async (command) => {
    const decision = await decide(command);
    return decision.reasonCode === "inspection-review" ? "review" : decision.outcome;
  };
  const allowed = [
    "awk '{ print $1 }' docs/a.md", "awk -F: '$1 > 5 { print $2 }' docs/a.md", "awk '/a|b/ { n++ } END { print n }' docs/a.md", "awk '{ print $1 | \"sort -u\" }' docs/a.md",
    "awk 'BEGIN { \"date\" | getline d; print d }'", "awk 'BEGIN { while ((getline l < \"one.txt\") > 0) n++; print n }'", "awk '{ print > \"out.txt\" }' docs/a.md",
    "awk 'NR<=30 {print} /^---$/ && NR>1 {exit}' docs/a.md", "awk -v p=\"$pat\" '$0 ~ p { print }' docs/a.md", "awk 'END { print NR > \"/dev/stderr\" }' docs/a.md",
    "awk 'BEGIN { print ENVIRON[\"HOME\"] }'",
  ];
  for (const command of allowed) assert.equal(await outcome(command), "allow", command);
  const asked = [
    "awk 'BEGIN { c = \"ls\"; system(c) }'", "awk -v c=ls 'BEGIN { system(c) }'", "awk '{ print | cmd }' docs/a.md", "awk 'BEGIN { f = \"one.txt\"; getline l < f }'",
    "awk '{ print > FILENAME \".bak\" }' one.txt", "awk '{ print $1 > $2 }' one.txt", "awk 'BEGIN { ARGV[1] = \"one.txt\"; ARGC = 2 } { print }'", "awk \"/$pat/ { print }\" docs/a.md",
    "awk \"$prog\" docs/a.md", "awk -e \"$prog\" docs/a.md", "awk '@load \"filefuncs\"; BEGIN { }'",
  ];
  for (const command of asked) assert.equal(await outcome(command), "review", command);
  const askedAndListed = [
    "awk 'BEGIN { f = ENVIRON[\"HOME\"] \"/one.txt\"; while ((getline l < f) > 0) print l }'", "awk 'BEGIN { c = ENVIRON[\"TOOL\"]; system(c) }'",
    "awk '{ print ENVIRON[\"HOME\"] | cmd }' docs/a.md", "awk \"/$pat/ { print ENVIRON[1] }\" docs/a.md",
  ];
  for (const command of askedAndListed) {
    const mapped = await mapToolCallToPolicyRequest({ toolName: "bash", input: { command } }, cwd, home, "bash");
    assert.deepEqual([await outcome(command), mapped.commandClassification?.listsEnvironment], ["review", true], command);
  }
  const refused = [
    ["awk 'BEGIN { while ((getline l < \"closed/one.txt\") > 0) print l }'", /Synthetic closed folder/u],
    ["awk 'BEGIN { while ((getline l < (\"closed/\" \"one.txt\")) > 0) print l }'", /Synthetic closed folder/u],
    ["awk 'BEGIN { while ((getline l < (\".e\" \"nv\")) > 0) print l }'", /\.env/u],
    ["awk 'BEGIN { system(\"cat closed/one.txt\") }'", /Synthetic closed folder/u],
    ["awk 'BEGIN { system(\"cat clo\" \"sed/one.txt\") }'", /Synthetic closed folder/u],
    ["awk 'BEGIN { (\"cat .e\" \"nv\") | getline l; print l }'", /\.env|Credential/u],
    ["awk '{ print > \"docs/a.md\" }' one.txt", /Synthetic fixed docs/u],
    ["awk '{ print > (\"docs/\" \"a.md\") }' one.txt", /Synthetic fixed docs/u],
    ["awk 'BEGIN { print \"printenv\" | \"sh\" }'", /Executable stdin|inspectable/u],
  ];
  for (const [command, reason] of refused) {
    const decision = await decide(command);
    assert.notEqual(decision.outcome, "allow", command);
    assert.match(decision.reason, reason, command);
  }
});

test("awk A5: a program file is inspected before awk runs it", { skip: process.platform === "win32" }, async () => {
  const { cwd, home } = await fixture();
  const ctx = { cwd, hasUI: false, mode: "print", isProjectTrusted: () => true, ui: { setStatus() {}, notify() {} } };
  await startGuardMeSession(ctx, { homeDir: home, environment: {} });
  const call = (command) => evaluateGuardedToolCall({ toolName: "bash", input: { command } }, ctx);
  try {
    const refused = [
      ["awk -f runs.awk docs/a.md", /closed/u], ["awk -fruns.awk docs/a.md", /closed/u], ["awk --file=runs.awk docs/a.md", /closed/u], ["awk -f plain.awk -f runs.awk docs/a.md", /closed/u],
      ["awk -f reads.awk", /closed/u], ["awk -f builds.awk", /puts together/u], ["awk -f envbuilds.awk", /puts together/u], ["awk -f writes.awk one.txt", /docs/u], ["awk -f includes.awk docs/a.md", /closed/u],
      ["awk '@include \"runs.awk\"' docs/a.md", /closed/u], ["awk -f missing.awk docs/a.md", /could not be inspected/u], ["cd docs && awk -f ../runs.awk a.md", /closed/u],
      ["git rebase --exec 'awk -f runs.awk docs/a.md' HEAD~1", /closed/u], ["PAGER='awk -f runs.awk' git log", /closed/u],
    ];
    for (const [command, reason] of refused) assert.match((await call(command))?.reason ?? "", reason, command);
    for (const command of ["awk -f plain.awk docs/a.md", "awk -f saves.awk docs/a.md", "awk '@include \"plain.awk\"' docs/a.md", "awk -F: -f plain.awk docs/a.md", "awk -f env.awk"]) {
      assert.equal((await call(command))?.reason, undefined, command);
    }
    const listed = async (command) => {
      assert.equal(await evaluateGuardedToolCall({ toolName: "bash", input: { command }, toolCallId: command }, ctx), undefined, command);
      return takeEnvironmentListing(command);
    };
    assert.deepEqual([await listed("awk -f env.awk"), await listed("awk 'BEGIN { print ENVIRON[\"HOME\"] }'"), await listed("awk -f plain.awk docs/a.md")], [true, true, false]);
  } finally {
    stopGuardMeSession(ctx);
  }
});
