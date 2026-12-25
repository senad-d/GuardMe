import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdir, mkdtemp, realpath, rm, symlink, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";

import { writeOutReadPatterns } from "../src/policy/shell-patterns.ts";

test("writeOutReadPatterns names every file that bash finds", { skip: process.platform === "win32" }, async (t) => {
  const folder = await realpath(await mkdtemp(join(tmpdir(), "guardme-patterns-")));
  t.after(() => rm(folder, { recursive: true, force: true }));
  await Promise.all(["sub/deep", ".hidden", "real"].map((path) => mkdir(join(folder, path), { recursive: true })));
  const files = [
    ".env", "a.ts", "C.TS", "b.ts", "x[1].ts", "x1.ts", "{a,b}.ts", "{b}.ts", "sp ace.ts", "é.ts", "e\u0301.md", "q'uote.ts", "a^b.ts", "a-b.ts", "]c.ts", "[d.ts",
    "sub/k.ts", "sub/.env", "sub/deep/z.ts", ".hidden/h.ts", "real/r.ts", "1.log", "2.log", "10.log", "01.log", "02.log",
  ];
  await Promise.all(files.map((path) => writeFile(join(folder, path), "")));
  await Promise.all([symlink("real", join(folder, "link")), symlink("nowhere", join(folder, "dangling.ts"))]);
  const patterns = [
    "*", "*.ts", "*.TS", "?.ts", "??.ts", "?????", ".*", ".e*", "*/", "*/*.ts", "*/.e*", "**/*.ts", "**", "sub/**", "sub/**/*.ts", "**/.e*", "sub//*.ts", "./*.ts", "sub/../*.ts", "*/../a.ts", "l*/r.ts", "*/*/*.ts",
    "{b,a}.ts", "{a,{b,x1}}.ts", "{a,sub/k}*", "{,x1}*.ts", "{a,{b}}.ts", "{{a,b}.ts,x1.ts}", "{b}.ts", "{1..2}.log", "{2..1}.log", "{01..02}.log", "{a..b}.ts", "{a,b}{.ts,-b.ts}",
    "x[1].ts", "x[[]1].ts", "[[:alpha:]].ts", "[[=a=]].ts", "[^a-z]*", "[!a-z]*.ts", "[]x]*", "[!]x]*", "[a-]*", "a[b^-]b.ts", "a[-^]b.ts", "[^A-Z].ts", "[[]d.ts", "[a[b].ts", "[d.*",
    `${folder}/*.ts`, `${folder}/{sub,real}/*`, "~/*.ts", "{~/a,b}*.ts", '"sp ace".*', "'a'*",
  ];
  const passed = (commands) => {
    const script = commands.map((command) => `${command.replace(/^cat /u, "printf '%s\\0' ")}; printf '\\0'`).join("\n");
    const output = execFileSync("/bin/bash", ["-c", script], { cwd: folder, env: { HOME: folder }, encoding: "utf8" });
    return output.split("\0\0").slice(0, -1).map((names) => names.split("\0"));
  };
  const typed = patterns.map((pattern) => `cat ${pattern}`);
  const written = await Promise.all(typed.map(async (command) => {
    const { command: text, error } = await writeOutReadPatterns(command, folder, folder);
    assert.equal(error, undefined, command);
    return text;
  }));
  const [found, checked] = [passed(typed), passed(written)];
  for (const [index, pattern] of patterns.entries()) {
    assert.ok(found[index].length > 0 && found[index][0] !== "", pattern);
    for (const name of found[index]) assert.ok(checked[index].includes(name), `${pattern}: ${name} is not in ${written[index]}`);
  }
  const logs = (pattern) => checked[patterns.indexOf(pattern)].filter((name) => name.endsWith(".log"));
  assert.deepEqual(logs("{1..2}.log"), ["1.log", "2.log"]);
  // bash 4 and later read `{01..02}` as `01 02`, bash 3.2 as `1 2`.
  assert.deepEqual(logs("{01..02}.log"), ["01.log", "02.log", "1.log", "10.log", "2.log"]);
  assert.match((await writeOutReadPatterns("cat {a,b}.ts", folder, folder)).command, /'\{a,b\}\.ts'/u);
});
