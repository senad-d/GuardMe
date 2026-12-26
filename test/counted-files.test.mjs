import assert from "node:assert/strict";
import test from "node:test";

import { classifyShellCommand } from "../src/policy/commands.ts";

const reviewOf = (command) => classifyShellCommand(command).review?.reason;

test("counted files C1: wc takes file names from a listing without a review", () => {
  const commands = [
    "find src -exec wc -l {} +", String.raw`find src -print -exec wc -l -c '{}' \;`, "find src | xargs wc", "find src -print0 | sort -z | xargs -0 wc -l --total=never",
    "find src | grep -v x | uniq | tail -n 3 | xargs -n 1 wc --lines -- known.txt", "git ls-files src | xargs wc -l", "git diff --name-only main | xargs wc -l",
    "rg --files | xargs wc -l", "rg -g '*.ts' -t js --glob '!x' -il foo | xargs wc -l", "grep -r --include='*.ts' -l foo src | xargs wc -l", "grep foo -rl src | xargs wc -l",
    "ls -a src | xargs -I% wc -l src/%", "x=$(git ls-files | xargs wc -l)", "sh -c 'git ls-files | xargs wc -l'", "git ls-files | xargs wc -l 2>/dev/null > out.txt",
    "{ git ls-files | xargs wc -l; } | tail -1", "for i in 1 2; do git ls-files \\\n  | sort | \\\n  xargs wc -l; done", "git ls-files | LC_ALL=C xargs wc -l",
  ];
  for (const command of commands) assert.equal(reviewOf(command), undefined, command);
});

test("counted files C2: wc keeps the review when any text can reach it as an option", () => {
  const commands = [
    "cat list.txt | xargs wc -l", "xargs wc -l < list.txt", "ls | xargs wc -l < list.txt", "ls | xargs -a list.txt wc -l", "ls | xargs --arg-file=list.txt wc -l",
    "ls | sed s/a/b/ | xargs wc -l", "ls | grep -o a | xargs wc -l", "cat < list.txt | sort | xargs wc -l", "find src -printf '%p' | xargs wc -l", String.raw`find src -exec echo x \; | xargs wc -l`,
    "git ls-files --format=x | xargs wc -l", "git ls-files $OPTS | xargs wc -l", "git diff --name-only --line-prefix=x | xargs wc -l", "git log | xargs wc -l",
    "grep -e -l list.txt | xargs wc -l", "grep -el list.txt | xargs wc -l", "grep foo list.txt | xargs wc -l", "rg -L foo | xargs wc -l", "rg foo -r --files | xargs wc -l", "ls --time-style=+x -l | xargs wc -l",
    "{ cat list.txt; git ls-files; } | xargs wc -l", "(cat list.txt; ls) | xargs wc -l", "if true; then cat list.txt; ls; fi | xargs wc -l", "git ls-files | { xargs wc -l; } < list.txt",
    "git ls-files | xargs wc -l <<< list.txt", "git ls-files | xargs wc -l <&3", "git ls-files | xargs wc -l 0>&3", "git ls-files |& xargs wc -l", "ls() { cat list.txt; }; ls | xargs wc -l", "find -files0-from list.txt | xargs wc -l",
    "find src | xargs -I{} wc --files0-from={}", "find src -exec wc --files0-from={} +", 'find src -exec wc -l "$X" {} +',
  ];
  for (const command of commands) assert.notEqual(reviewOf(command), undefined, command);
});

test("counted files C3: a wc call releases no other part of the call", () => {
  for (const command of ["git ls-files | xargs wc -l; ls | xargs cat", "find src -exec cat {} + -exec wc -l {} +", "ls | xargs cat | wc -l", "git ls-files | xargs rm && git ls-files | xargs wc -l"]) {
    assert.notEqual(reviewOf(command), undefined, command);
    assert.equal(classifyShellCommand(command).uncheckedRuntimeOperands, true, command);
  }
});
