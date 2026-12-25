import assert from "node:assert/strict";
import { mkdir, mkdtemp, realpath, rm, symlink, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";

import { mergePolicyConfigs, sourcePolicyConfig } from "../src/config/merge-policy.ts";
import { createBuiltInDefaultPolicy } from "../src/config/schema.ts";
import { evaluatePolicyRequest } from "../src/policy/evaluate.ts";
import { expandStableShellVariables, matchPolicyPathPattern, normalizePolicyPath, pathTargetFromNormalizedPath } from "../src/policy/paths.ts";
import { stripTrailingSlashes } from "../src/policy/text-utils.ts";

test("path suffix trimming removes only trailing forward slashes", () => {
  assert.equal(stripTrailingSlashes(""), "");
  assert.equal(stripTrailingSlashes("///"), "");
  assert.equal(stripTrailingSlashes("/one//two///"), "/one//two");
  assert.equal(stripTrailingSlashes("note/\n"), "note/\n");
  assert.equal(stripTrailingSlashes("name\\/"), "name\\");
});

async function pathIdentityTree(t) {
  const scratch = await mkdtemp(join(tmpdir(), "guardme-path-identity-"));
  t.after(() => rm(scratch, { recursive: true, force: true }));
  const root = await realpath(scratch);
  const cwd = join(root, "project");
  const outside = join(root, "outside");
  const child = join(outside, "child");
  await mkdir(cwd);
  await mkdir(child, { recursive: true });
  await writeFile(join(outside, "notes.txt"), "sample\n");
  await symlink(child, join(cwd, "linked"));
  return { root, cwd, outside, child };
}

function pathFacts(path) {
  const { canonicalPath, exists, nearestExistingParent, isInsideProject, projectRelativePath } = path;
  return { canonicalPath, exists, nearestExistingParent, isInsideProject, projectRelativePath };
}

test("path identity: a link is followed before its parent component", async (t) => {
  const { cwd, outside } = await pathIdentityTree(t);
  const raw = "linked/../notes.txt";
  const checked = await normalizePolicyPath(raw, { cwd });

  assert.equal(checked.rawPath, raw);
  assert.equal(checked.projectRoot, cwd);
  assert.equal(checked.hadTraversal, true);
  assert.deepEqual(pathFacts(checked), {
    canonicalPath: join(outside, "notes.txt"),
    exists: true,
    nearestExistingParent: undefined,
    isInsideProject: false,
    projectRelativePath: undefined,
  });
});

test("path identity: linked bases and home expansion retain component order and project root", async (t) => {
  const { root, cwd, outside, child } = await pathIdentityTree(t);
  const linkedBase = join(root, "base");
  await symlink(child, linkedBase);
  await writeFile(join(child, "notes.txt"), "child sample\n");

  const cases = [
    { raw: "notes.txt", options: { cwd, baseDirectory: linkedBase }, parent: child, project: cwd, inside: false },
    { raw: "notes.txt", options: { cwd, baseDirectory: linkedBase + "/.." }, parent: outside, project: cwd, inside: false },
    { raw: "~/base/../notes.txt", options: { cwd, homeDir: root, baseDirectory: linkedBase }, parent: outside, project: cwd, inside: false },
    { raw: "notes.txt", options: { cwd: linkedBase + "/.." }, parent: outside, project: outside, inside: true },
  ];
  const actual = await Promise.all(cases.map(async ({ raw, options }) => {
    const path = await normalizePolicyPath(raw, options);
    return [path.rawPath, path.canonicalPath, path.projectRoot, path.isInsideProject, path.exists];
  }));
  assert.deepEqual(actual, cases.map(({ raw, parent, project, inside }) => [raw, join(parent, "notes.txt"), project, inside, true]));
});

test("path identity: unprovable path components are rejected", async (t) => {
  const { cwd } = await pathIdentityTree(t);
  await symlink("missing-destination", join(cwd, "dangling"));
  await symlink("loop", join(cwd, "loop"));
  await writeFile(join(cwd, "plain.txt"), "sample\n");

  const paths = ["dangling", "loop/../notes.txt", "plain.txt/../notes.txt", "missing/../notes.txt"];
  const results = await Promise.allSettled(paths.map((raw) => normalizePolicyPath(raw, { cwd })));
  assert.deepEqual(
    results.map(({ status }, index) => [paths[index], status]),
    paths.map((raw) => [raw, "rejected"]),
  );
});

test("path identity: new destinations keep their nearest real parent and creation policy", async (t) => {
  const { cwd } = await pathIdentityTree(t);
  const physical = join(cwd, "physical");
  const child = join(physical, "child");
  await mkdir(child, { recursive: true });
  await symlink(child, join(cwd, "inside-link"));
  const policy = mergePolicyConfigs([sourcePolicyConfig("builtin", createBuiltInDefaultPolicy())]).config;

  const cases = [
    ["inside-link/../new.txt", "physical/new.txt"],
    ["physical/new/note.txt", "physical/new/note.txt"],
  ];
  const results = await Promise.all(cases.map(async ([raw]) => {
    const path = await normalizePolicyPath(raw, { cwd });
    const request = { toolName: "write", action: "write", cwd, targets: [pathTargetFromNormalizedPath(path)] };
    return { ...pathFacts(path), outcome: evaluatePolicyRequest({ policy, request }).outcome };
  }));
  assert.deepEqual(results, cases.map(([, relative]) => ({
    canonicalPath: join(cwd, relative),
    exists: false,
    nearestExistingParent: physical,
    isInsideProject: true,
    projectRelativePath: relative,
    outcome: "allow",
  })));
});

test("path identity: Pi projection preserves names and process identity checks are pure", async (t) => {
  const { cwd, child } = await pathIdentityTree(t);
  await writeFile(join(child, "notes.txt"), "sample\n");
  const raw = "@linked/notes.txt";
  const checked = await normalizePolicyPath(raw, { cwd });
  const target = pathTargetFromNormalizedPath(checked);
  assert.deepEqual([checked.rawPath, checked.inputPath, target.raw, target.absolutePath, target.canonicalPath], [
    raw, "linked/notes.txt", raw, join(cwd, "linked", "notes.txt"), join(child, "notes.txt"),
  ]);

  const { isProcessEnvironmentPath } = await import("../src/policy/paths.ts");
  assert.equal(typeof isProcessEnvironmentPath, "function", "the shared string-only process identity predicate is missing");
  assert.deepEqual([
    "/proc/314159/environ", "/proc/self/environ", "/proc/thread-self/environ", "/proc/314159/task/271828/environ",
    "/proc/self/status", "/sample/environ", "/proc/self/environ.txt",
  ].map(isProcessEnvironmentPath), [true, true, true, true, false, false, false]);
});

test("path normalization strips Pi @ prefix and resolves relative paths against cwd", async () => {
  const cwd = await mkdtemp(join(tmpdir(), "guardme-path-relative-"));
  await mkdir(join(cwd, "src"), { recursive: true });
  await writeFile(join(cwd, "src", "index.ts"), "export {};\n", "utf8");

  const normalized = await normalizePolicyPath("@src/index.ts", { cwd });

  assert.equal(normalized.inputPath, "src/index.ts");
  assert.equal(normalized.exists, true);
  assert.equal(normalized.isInsideProject, true);
  assert.equal(normalized.projectRelativePath, "src/index.ts");
});

test("path normalization expands home paths and marks them outside the project", async () => {
  const root = await mkdtemp(join(tmpdir(), "guardme-path-home-"));
  const homeDir = join(root, "home");
  const cwd = join(root, "project");
  await mkdir(join(homeDir, ".ssh"), { recursive: true });
  await mkdir(cwd, { recursive: true });
  await writeFile(join(homeDir, ".ssh", "id_rsa"), "redacted", "utf8");

  const normalized = await normalizePolicyPath("~/.ssh/id_rsa", { cwd, homeDir });

  assert.equal(normalized.exists, true);
  assert.equal(normalized.isInsideProject, false);
  assert.equal(normalized.projectRelativePath, undefined);
  assert.equal(matchPolicyPathPattern("~/.ssh/**", normalized, { homeDir }).matched, true);
});

test("missing paths are resolved lexically through the nearest existing parent", async () => {
  const cwd = await mkdtemp(join(tmpdir(), "guardme-path-missing-"));
  await mkdir(join(cwd, "src"), { recursive: true });

  const normalized = await normalizePolicyPath("src/new/file.ts", { cwd });

  assert.equal(normalized.exists, false);
  assert.equal(normalized.isInsideProject, true);
  assert.equal(normalized.projectRelativePath, "src/new/file.ts");
  assert.equal(normalized.nearestExistingParent, await realpath(join(cwd, "src")));
});

test("traversal attempts are detected and resolved conservatively", async () => {
  const root = await mkdtemp(join(tmpdir(), "guardme-path-traversal-"));
  const cwd = join(root, "project");
  await mkdir(cwd, { recursive: true });
  await writeFile(join(root, "outside.txt"), "outside", "utf8");

  const normalized = await normalizePolicyPath("../outside.txt", { cwd });

  assert.equal(normalized.hadTraversal, true);
  assert.equal(normalized.exists, true);
  assert.equal(normalized.isInsideProject, false);
});

test("existing symlink targets are canonicalized before project-boundary checks", async () => {
  const root = await mkdtemp(join(tmpdir(), "guardme-path-symlink-"));
  const cwd = join(root, "project");
  const outside = join(root, "outside");
  await mkdir(cwd, { recursive: true });
  await mkdir(outside, { recursive: true });
  await writeFile(join(outside, "secret.txt"), "secret", "utf8");
  await symlink(outside, join(cwd, "linked-outside"));

  const normalized = await normalizePolicyPath("linked-outside/secret.txt", { cwd });

  assert.equal(normalized.exists, true);
  assert.equal(normalized.isInsideProject, false);
  assert.equal(normalized.projectRelativePath, undefined);
});

test("glob matching supports project-relative, absolute, and protected patterns", async () => {
  const cwd = await mkdtemp(join(tmpdir(), "guardme-path-glob-"));
  await mkdir(join(cwd, "src"), { recursive: true });
  await writeFile(join(cwd, "src", ".env.local"), "SECRET=redacted\n", "utf8");

  const normalized = await normalizePolicyPath("src/.env.local", { cwd });

  assert.equal(matchPolicyPathPattern("src/**", normalized).matched, true);
  assert.equal(matchPolicyPathPattern(`${normalized.projectRoot}/src/**`, normalized).matched, true);
  assert.equal(matchPolicyPathPattern("**/.env*", normalized).matched, true);
  assert.equal(matchPolicyPathPattern("docs/**", normalized).matched, false);
});

test("stable shell variables expand to literal paths only where the shell would use the agent's value", () => {
  const variables = { HOME: "/home/a", TMPDIR: "/tmp/mission/p/1/", PWD: "/work/p" };
  for (const [command, expected] of [
    ['mkdir -p "$TMPDIR/x" && cp a "${TMPDIR}/x/"', 'mkdir -p "/tmp/mission/p/1//x" && cp a "/tmp/mission/p/1//x/"'],
    ['cat "$PWD/a" $HOME/b', 'cat "/work/p/a" /home/a/b'],
    ["rm -f '$TMPDIR/a' \\$HOME/b", "rm -f '$TMPDIR/a' \\$HOME/b"],
    ['TMPDIR=/etc; rm -f "$TMPDIR/passwd"', 'TMPDIR=/etc; rm -f "$TMPDIR/passwd"'],
    ['cd /tmp && rm -rf "$PWD/x"', 'cd /tmp && rm -rf "$PWD/x"'],
    ['cat "$TMPDIRX/a" "${TMPDIR:-/x}/b"', 'cat "$TMPDIRX/a" "${TMPDIR:-/x}/b"'],
    ["python3 - <<'PY'\nopen('$TMPDIR/a')\nPY", "python3 - <<'PY'\nopen('$TMPDIR/a')\nPY"],
  ]) {
    assert.equal(expandStableShellVariables(command, variables), expected, command);
  }
  assert.equal(expandStableShellVariables('rm -f "$TMPDIR/a"', { TMPDIR: "relative dir" }), 'rm -f "$TMPDIR/a"');
});

test("stable shell expansion preserves trailing separators and ignores other environment values", () => {
  const variables = { TMPDIR: "/tmp/run/", PWD: "/stale", OTHER: "/etc" };
  assert.equal(expandStableShellVariables('cat "${TMPDIR}file"', variables), 'cat "/tmp/run/file"');
  assert.equal(expandStableShellVariables('cat "$PWD/file"', variables, "/work/project"), 'cat "/work/project/file"');
  assert.equal(expandStableShellVariables('cat "$OTHER/file"', variables), 'cat "$OTHER/file"');
  assert.equal(expandStableShellVariables('cat "$HOME/file"', variables), 'cat "$HOME/file"');
  assert.equal(expandStableShellVariables('cat "${TMPDIR}file"', { TMPDIR: "/" }), 'cat "/file"');
  assert.equal(expandStableShellVariables('cat "$TMPDIR/file"', { TMPDIR: "/tmp/unsafe path" }), 'cat "$TMPDIR/file"');
  const longValue = `/tmp/${"/".repeat(20_000)}suffix/`;
  assert.equal(expandStableShellVariables('cat "${TMPDIR}file"', { TMPDIR: longValue }), `cat "${longValue}file"`);
});

test("a pattern that can match a process environment counts as one, read from its text alone", async () => {
  const { mayBeProcessEnvironmentPath } = await import("../src/policy/paths.ts");
  const matching = [
    "/proc/self/environ", "/proc/1/environ", "/proc/thread-self/environ", "/proc/1/task/2/environ", "/proc/*/environ", "/proc/[0-9]*/environ", "/proc/[1-9][0-9][0-9][0-9][0-9]/environ",
    "/proc/s?lf/environ", "/proc/self/env*", "/proc/self/e?viron", "/proc/4242*/environ", "/proc/*/task/*/environ", "/proc/1/task/[0-9]*/environ", "/pro?/1/environ", "/*/1/environ",
    "/proc/*/e*", "/proc/**/environ", "/**/environ", "/proc/[!a-z]*/environ", "/proc/thread-*/environ", "/proc/./self/environ",
  ];
  const other = [
    "/proc/cpuinfo", "/proc/self/status", "/proc/*/status", "/proc/self/environment", "/proc/x*/environ", "/proc/[a-r]*/environ", "/process/1/environ", "/data/proc/1/environ",
    "proc/1/environ", "/proc/1/task/x*/environ", "/proc/1/fd/*", "/proc/*/cmdline", "/proc/1/environ/more", "/home/*/environ", "/proc", "/proc/*",
  ];
  assert.deepEqual(matching.filter((path) => !mayBeProcessEnvironmentPath(path)), []);
  assert.deepEqual(other.filter(mayBeProcessEnvironmentPath), []);
});
