import assert from "node:assert/strict";
import { mkdir, writeFile } from "node:fs/promises";
import { join } from "node:path";
import test from "node:test";

import { mergePolicyConfigs, sourcePolicyConfig } from "../src/config/merge-policy.ts";
import { createBuiltInDefaultPolicy } from "../src/config/schema.ts";
import { evaluateGuardedToolCall, mapToolCallToPolicyRequest } from "../src/events/register-guard.ts";
import { startGuardMeSession, stopGuardMeSession } from "../src/events/register-lifecycle.ts";
import { evaluatePolicyRequest, isAgentAutomaticApprovalEligible } from "../src/policy/evaluate.ts";
import { readSedCall, readSedScript, sedInvocation } from "../src/policy/sed-script.ts";
import { outsideRoot } from "./support/outside-root.mjs";

const effects = (script) => {
  const { reads, writes, commands, runsInput, unknown } = readSedScript(script);
  return { ...(reads.length ? { reads } : {}), ...(writes.length ? { writes } : {}), ...(commands.length ? { commands } : {}), ...(runsInput ? { runsInput } : {}), ...(unknown ? { unknown: true } : {}) };
};

test("sed script S1: the files a script writes and reads are found behind every kind of address", () => {
  assert.deepEqual(effects("w out.txt"), { writes: ["out.txt"] });
  assert.deepEqual(effects("/x/w out.txt"), { writes: ["out.txt"] });
  assert.deepEqual(effects("1,5w out.txt"), { writes: ["out.txt"] });
  assert.deepEqual(effects("$!w out.txt"), { writes: ["out.txt"] });
  assert.deepEqual(effects("\\,/usr/lib,w out.txt"), { writes: ["out.txt"] });
  assert.deepEqual(effects("/a/I,+3 W first.txt"), { writes: ["first.txt"] });
  assert.deepEqual(effects("s/a/b/w out.txt"), { writes: ["out.txt"] });
  assert.deepEqual(effects("s/a/b/gpw out.txt"), { writes: ["out.txt"] });
  assert.deepEqual(effects("s/a/b/\nw one.txt\n/x/{\n  p\n  w two.txt\n}"), { writes: ["one.txt", "two.txt"] });
  assert.deepEqual(effects("p;w out.txt"), { writes: ["out.txt"] });
  assert.deepEqual(effects("w out.txt; p"), { writes: ["out.txt; p"] });
  assert.deepEqual(effects("r in.txt"), { reads: ["in.txt"] });
  assert.deepEqual(effects("1r in.txt\n$R more.txt"), { reads: ["in.txt", "more.txt"] });
  assert.deepEqual(effects("/x/{r in.txt\nw out.txt\n}"), { reads: ["in.txt"], writes: ["out.txt"] });
});

test("sed script S2: a command the script runs is found, and one it takes from its input is marked", () => {
  assert.deepEqual(effects("1e date"), { commands: ["date"] });
  assert.deepEqual(effects("e echo hi"), { commands: ["echo hi"] });
  assert.deepEqual(effects("/x/e git status"), { commands: ["git status"] });
  assert.deepEqual(effects("$!{e ls -l\n}"), { commands: ["ls -l"] });
  for (const script of ["e", "1e", "/x/e", "s/a/b/e", "s/a/b/ge", "s#a#b#e", "p;e", "$!{e\n}"]) {
    assert.deepEqual(effects(script), { runsInput: true }, script);
  }
});

test("sed script S3: a letter inside a pattern, a text or a label is no command", () => {
  const plain = [
    "s/a/b/", "s/a/b/g", "s/w x/y/", "s/a/w b/", "s#a#w#", "s|/usr/w|x|g", "s/a\\/w/b/", "s/[/]w/x/", "/w file/d", "/e cmd/p", "\\#r file#d", "y/abc/xyz/", "y/a\\/b/c\\/d/",
    "1,20p", "$=", "2q", "$!N", "n;d", "1d", "/^$/d", "/start/,/end/{/x/!d}", "1,/end/{s/a/b/;p}", "0~3d", "s/x/y/2", "s/x/y/Ig", "s/a/\\n/", "=;l 5", "x;G;h",
    ":a;N;$!ba;s/\\n/ /g", "b end\n:end", "t\ns/a/b/", "T skip\n:skip", ": w file", "b w", "1i\\\nhello w file", "$a\\\ntext e cmd", "a w not a command", "i e not a command", "c\\\nline one\\\nline two w x",
    "# w file\np", "s/a/b/ # e cmd", "s/a/b/;s/c/d/g;p", "  /x/ { p ; }  ", "s/a/b/w /dev/stdout", "w /dev/stderr", "", "p\n\n\np", "s/[[:space:]]*$//", "s/\\(a\\)\\(b\\)/\\2\\1/", "/[w]/!d", "s/a/b/;ta;s/c/d/;:a",
  ];
  for (const script of plain) assert.deepEqual(effects(script), {}, JSON.stringify(script));
});

test("sed text commands continue only after an odd number of trailing backslashes", () => {
  assert.deepEqual(effects("a\\\ntext\\\nw literal.txt\nw actual.txt"), { writes: ["actual.txt"] });
  assert.deepEqual(effects("a\\\ntext\\\\\nw actual.txt"), { writes: ["actual.txt"] });
  assert.deepEqual(effects(`a\\\n${"text ".repeat(10_000)}\nw actual.txt`), { writes: ["actual.txt"] });
});

test("sed script S4: a value of the shell stands where it is, and a script that is only a value is unknown", () => {
  const call = (value, raw) => {
    const { reads, writes, commands, runsInput, unknown } = readSedCall([{ value, dynamic: true, ...(raw ? { raw } : {}) }, { value: "file.txt", dynamic: false }]);
    return { ...(reads.length ? { reads } : {}), ...(writes.length ? { writes } : {}), ...(commands.length ? { commands } : {}), ...(runsInput ? { runsInput } : {}), ...(unknown ? { unknown: true } : {}) };
  };
  for (const script of ["${a},${b}p", "$start,${end}p", "s/$a/$b/", "s/${a}/$(date)/g", "/$pattern/d", "s#$HOME#~#", "${n}q", "$(( n + 1 ))p", "${line}s/a/b/", "s/a/`date`/"]) {
    assert.deepEqual(call(script), {}, script);
    assert.deepEqual(call(script, `"${script}"`), {}, script);
  }
  for (const script of ["$x", "${script}", "$(cat script.sed)", "s/a/b/$flags"]) {
    assert.deepEqual(call(script), { unknown: true }, script);
    assert.deepEqual(call(script, `"${script}"`), { unknown: true }, script);
  }
  assert.deepEqual(call("/$start/,$p", '"/$start/,\\$p"'), {});
  assert.deepEqual(call("${n}p;$d", '"${n}p;"\'$d\''), {});
  assert.deepEqual(call("/$start/,$w out.txt", '"/$start/,\\$w out.txt"'), { writes: ["out.txt"] });
  assert.deepEqual(call("/$start/,$w out.txt"), { writes: ["out.txt"], unknown: true });
  assert.deepEqual(call("w $out"), { writes: ["$out"] });
  assert.deepEqual(call("1e $tool --flag"), { commands: ["$tool --flag"] });
  for (const script of ["k", "s/a/b", "/unterminated", "{p", "s/a/b/z", "w", "r", "y/ab/c/", "}", "5"]) {
    assert.deepEqual(effects(script), { unknown: true }, script);
  }
  assert.deepEqual(effects("${p}"), {});
  assert.deepEqual(effects("$!{$!N}"), {});
});

test("sed script S5: the scripts and script files of a call are found among its options", () => {
  const found = (...args) => { const { scripts, files, sandbox } = sedInvocation(args); return { scripts, files, ...(sandbox ? { sandbox } : {}) }; };
  assert.deepEqual(found("s/a/b/", "file.txt"), { scripts: ["s/a/b/"], files: [] });
  assert.deepEqual(found("-n", "1,5p", "file.txt"), { scripts: ["1,5p"], files: [] });
  assert.deepEqual(found("-e", "p", "--expression=d", "-es/a/b/", "file.txt"), { scripts: ["p", "d", "s/a/b/"], files: [] });
  assert.deepEqual(found("-f", "a.sed", "--file=b.sed", "file.txt"), { scripts: [], files: ["a.sed", "b.sed"] });
  assert.deepEqual(found("-ne", "p", "file.txt"), { scripts: ["p"], files: [] });
  assert.deepEqual(found("-nep\nd", "file.txt"), { scripts: ["p\nd"], files: [] });
  assert.deepEqual(found("-nf", "a.sed", "file.txt"), { scripts: [], files: ["a.sed"] });
  assert.deepEqual(found("-i", "", "s/a/b/", "file.txt"), { scripts: ["s/a/b/"], files: [] });
  assert.deepEqual(found("-i", ".bak", "s/a/b/", "file.txt"), { scripts: ["s/a/b/"], files: [] });
  assert.deepEqual(found("-i.bak", "s/a/b/", "file.txt"), { scripts: ["s/a/b/"], files: [] });
  assert.deepEqual(found("-i", "s/a/b/", "file.txt"), { scripts: ["s/a/b/"], files: [] });
  assert.deepEqual(found("-E", "-l", "80", "--line-length=80", "p", "file.txt"), { scripts: ["p"], files: [] });
  assert.deepEqual(found("--sandbox", "1e date", "file.txt"), { scripts: ["1e date"], files: [], sandbox: true });
  assert.deepEqual(found("--version"), { scripts: [], files: [] });
});

async function fixture() {
  const root = outsideRoot("guardme-sed-script-");
  const home = join(root, "home");
  const cwd = join(root, "project");
  await Promise.all([join(cwd, "docs"), join(cwd, "closed"), join(cwd, ".pi"), join(cwd, "sub"), home].map((path) => mkdir(path, { recursive: true })));
  await Promise.all([
    ["README.md", "a\n"], ["docs/a.md", "a\n"], ["closed/one.txt", "a\n"], [".pi/guardme.yaml", "version: 1\n"],
    ["ok.sed", "s/a/b/\n/^$/d\n:a;N;$!ba\n"], ["write.sed", "s/a/b/\nw .pi/guardme.yaml\n"], ["read.sed", "1r closed/one.txt\n"], ["run.sed", "1e sudo ls\n"],
    ["input.sed", "s/a/b/e\n"], ["odd.sed", "k\n"], ["sub/write.sed", "w ../docs/a.md\n"],
  ].map(([name, text]) => writeFile(join(cwd, name), text)));
  const defaults = createBuiltInDefaultPolicy();
  const rules = { readOnlyPaths: [...defaults.readOnlyPaths, { pattern: "docs/**" }], denyPaths: [...defaults.denyPaths, { pattern: "closed/**" }] };
  const policy = mergePolicyConfigs([sourcePolicyConfig("builtin", { ...defaults, ...rules })]).config;
  const decide = async (command, warned = false) => {
    const mapped = await mapToolCallToPolicyRequest({ toolName: "bash", input: { command } }, cwd, home);
    assert.ok("request" in mapped, command);
    const first = evaluatePolicyRequest({ policy, ...mapped });
    return warned && first.outcome === "coach" ? evaluatePolicyRequest({ policy, ...mapped, warnedFingerprints: new Set([first.fingerprint]) }) : first;
  };
  const ruling = async (command) => {
    const decision = await decide(command);
    return decision.outcome === "deny" ? decision.matchedRules[0]?.category ?? "outside" : decision.outcome;
  };
  const localPolicy = 'version: 1\nreadOnlyPaths:\n  - pattern: "docs/**"\ndenyPaths:\n  - pattern: "closed/**"\n';
  return { root, home, cwd, decide, ruling, localPolicy };
}

test("sed script S6: a file that a script writes or reads goes through the path rules", async () => {
  const { ruling } = await fixture();
  const expected = {
    "sed -n 'w .pi/guardme.yaml' README.md": "readOnlyPaths", "sed -n 'w /etc/guardme-test' README.md": "outside", "sed -n 'w ../guardme-test' README.md": "outside",
    "sed 's/a/b/w docs/a.md' README.md": "readOnlyPaths", "sed --expression='w docs/a.md' README.md": "readOnlyPaths", "sed -e p -e 'w docs/a.md' README.md": "readOnlyPaths",
    "sed -n '/x/w closed/out.txt' README.md": "denyPaths", "sed -n 'W docs/a.md' README.md": "readOnlyPaths", "git log | sed -n 'w docs/a.md'": "readOnlyPaths",
    "sed -i 's/a/b/w docs/a.md' README.md": "readOnlyPaths", "sed 'r closed/one.txt' README.md": "denyPaths", "sed '1r closed/one.txt' README.md": "denyPaths",
    "sed '$R closed/one.txt' README.md": "denyPaths", "sed 'r /proc/self/environ' README.md": "hardDeny", "cd docs && sed -n 'w a.md' ../README.md": "readOnlyPaths",
  };
  for (const [command, verdict] of Object.entries(expected)) assert.equal(await ruling(command), verdict, command);
  for (const command of ["sed -n 'w out.txt' README.md", "sed -n 'w /tmp/guardme-sed-out.txt' README.md", "sed -n 'w /dev/stderr' README.md", "sed 'r docs/a.md' README.md", "sed 's/a/b/w out.txt' README.md"]) {
    assert.equal(await ruling(command), "allow", command);
  }
});

test("sed script S7: a command that a script runs meets the deny rules, and one from its input needs a person", async () => {
  const { decide, ruling } = await fixture();
  assert.equal(await ruling("sed '1e sudo ls' README.md"), "denyCommands");
  assert.equal(await ruling("sed -e p -e '$e sudo ls' README.md"), "denyCommands");
  assert.equal(await ruling("sed '1e aws s3 ls' README.md"), "hardDeny");
  assert.equal(await ruling("git log | sed '1e ps e'"), "hardDeny");
  assert.equal(await ruling("git log | sed '1e export -p'"), "allow");
  assert.equal(await ruling("sed '1e date' README.md"), "allow");
  for (const command of ["echo 'sudo ls' | sed e", "sed 's/x/y/e' README.md", "sed -n '1e' README.md", "sed '1e pi -p hi' README.md", 'sed -n "$script" README.md', "sed 'k' README.md"]) {
    const first = await decide(command);
    assert.deepEqual([first.outcome, first.reasonCode], ["coach", "inspection-review"], command);
    const asked = await decide(command, true);
    assert.deepEqual([asked.outcome, asked.choices], ["needs-user-decision", ["allow-once", "deny-once"]], command);
    assert.equal(isAgentAutomaticApprovalEligible(asked), false, command);
  }
  assert.equal(await ruling("sed --sandbox '1e sudo ls' README.md"), "allow");
});

test("sed script S8: the scripts agents write every day run as before", async () => {
  const { ruling } = await fixture();
  for (const command of [
    "sed -n '1,20p' README.md", "sed 's/a/b/g' README.md", "sed -i 's/a/b/' README.md", "sed -i '' 's/a/b/' README.md", "sed -i.bak 's/a/b/' README.md", "sed 1d README.md",
    'sed -n "${a},${b}p" README.md', 'sed "s/$a/$b/" README.md', "sed -E 's#^(a|b)#x#; /^$/d' README.md", "sed ':a;N;$!ba;s/\\n/ /g' README.md", "sed '/w file/d' README.md",
    "sed 's/w x/y/' README.md", "git log --oneline | sed 's/^/  /'", "sed -n '$=' README.md", "sed '1,/end/{s/a/b/;p}' README.md", "sed -e 's/a/b/' -e 's/c/d/' README.md",
    "sed -n '/^## /p' README.md | head -5", "sed 's/[[:space:]]*$//' README.md", "sed '$a\\\nlast line' README.md", "sed --version", "sed -n 2p docs/a.md",
  ]) {
    assert.equal(await ruling(command), "allow", command);
  }
});

test("sed script S9: a script file is read before it runs", async () => {
  const { cwd, home, localPolicy } = await fixture();
  await writeFile(join(cwd, ".pi", "guardme.yaml"), localPolicy);
  const ctx = { cwd, hasUI: false, mode: "print", isProjectTrusted: () => true, ui: { setStatus() {}, notify() {} } };
  await startGuardMeSession(ctx, { homeDir: home, environment: {} });
  const call = async (command) => evaluateGuardedToolCall({ toolName: "bash", input: { command } }, ctx);
  try {
    const refused = {
      "sed -f write.sed README.md": /would write '\.pi\/guardme\.yaml'/u,
      "sed --file=write.sed README.md": /would write '\.pi\/guardme\.yaml'/u,
      "sed -nf write.sed README.md": /would write '\.pi\/guardme\.yaml'/u,
      "sed -f read.sed README.md": /would read 'closed\/one\.txt'/u,
      "sed -f run.sed README.md": /Privilege escalation/u,
      "sed -f input.sed README.md": /runs its input as a command/u,
      "sed -f odd.sed README.md": /cannot read this sed script/u,
      "sed -f missing.sed README.md": /could not be inspected/u,
      "cd sub && sed -f write.sed ../README.md": /would write '\.\.\/docs\/a\.md'/u,
      "git log | sed -f run.sed": /Privilege escalation/u,
    };
    for (const [command, reason] of Object.entries(refused)) {
      assert.match((await call(command))?.reason ?? "", reason, command);
    }
    for (const command of ["sed -f ok.sed README.md", "sed -n -f ok.sed README.md", "sed -e p README.md"]) {
      assert.equal(await call(command), undefined, command);
    }
  } finally {
    stopGuardMeSession(ctx);
  }
});
