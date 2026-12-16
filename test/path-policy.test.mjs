import assert from "node:assert/strict";
import fs, { mkdir, mkdtemp, realpath, rm, symlink, writeFile } from "node:fs/promises";
import { syncBuiltinESMExports } from "node:module";
import { tmpdir } from "node:os";
import { isAbsolute, join } from "node:path";
import test from "node:test";

import { mergePolicyConfigs, sourcePolicyConfig } from "../src/config/merge-policy.ts";
import { createBuiltInDefaultPolicy, createEmptyPolicyConfig } from "../src/config/schema.ts";
import { mapToolCallToPolicyRequest } from "../src/events/register-guard.ts";
import { classifyShellCommand } from "../src/policy/commands.ts";
import { evaluatePolicyRequest } from "../src/policy/evaluate.ts";
import { expandStableShellVariables, matchPolicyPathPattern, normalizePolicyPath, pathTargetFromNormalizedPath } from "../src/policy/paths.ts";

async function pathIdentityTree(t) {
  const scratch = await mkdtemp(join(tmpdir(), "guardme-path-identity-"));
  t.after(() => rm(scratch, { recursive: true, force: true }));
  const root = await realpath(scratch);
  const cwd = join(root, "project");
  const physical = join(cwd, "physical");
  await mkdir(join(physical, "child"), { recursive: true });
  await symlink(join(physical, "child"), join(cwd, "linked"));
  return { root, cwd, physical };
}

test("path-identity: link then parent selects the physical existing file", async (t) => {
  const { cwd, physical } = await pathIdentityTree(t);
  await writeFile(join(cwd, "note.txt"), "lexical\n");
  await writeFile(join(physical, "note.txt"), "physical\n");

  const normalized = await normalizePolicyPath("@linked/../note.txt", { cwd });
  assert.deepEqual({
    canonical: normalized.canonicalPath,
    raw: normalized.rawPath,
    input: normalized.inputPath,
    traversal: normalized.hadTraversal,
    exists: normalized.exists,
    inside: normalized.isInsideProject,
    relative: normalized.projectRelativePath,
  }, {
    canonical: join(physical, "note.txt"),
    raw: "@linked/../note.txt",
    input: "linked/../note.txt",
    traversal: true,
    exists: true,
    inside: true,
    relative: "physical/note.txt",
  });
  assert.equal(isAbsolute(normalized.absolutePath), true);
});

test("path-identity: missing leaf and suffix use the physical parent and retain writes", async (t) => {
  const { cwd, physical } = await pathIdentityTree(t);
  const policy = mergePolicyConfigs([sourcePolicyConfig("builtin", createBuiltInDefaultPolicy())]).config;

  const results = await Promise.all(["new.txt", "new/sub/file.txt"].map(async (suffix) => {
    const path = await normalizePolicyPath(`linked/../${suffix}`, { cwd });
    const decision = evaluatePolicyRequest({
      policy,
      request: { toolName: "write", action: "write", cwd, targets: [pathTargetFromNormalizedPath(path)] },
    });
    return [path.exists, path.nearestExistingParent, path.canonicalPath, path.projectRelativePath, decision.outcome];
  }));
  assert.deepEqual(results, [
    [false, physical, join(physical, "new.txt"), "physical/new.txt", "allow"],
    [false, physical, join(physical, "new/sub/file.txt"), "physical/new/sub/file.txt", "allow"],
  ]);
});

test("path-identity: linked cwd, base and home preserve physical targets and denial spellings", async (t) => {
  const { root, cwd } = await pathIdentityTree(t);
  const shared = join(root, "shared");
  const linkedCwd = join(root, "project-link");
  const baseDirectory = join(root, "base-link");
  const homeDir = join(root, "home-link");
  const actual = join(shared, "note.txt");
  await mkdir(join(shared, "child"), { recursive: true });
  await writeFile(actual, "ordinary text\n");
  await symlink(cwd, linkedCwd);
  await symlink(join(shared, "child"), baseDirectory);
  await symlink(join(shared, "child"), homeDir);

  const operands = [
    [`${baseDirectory}/../note.txt`, { cwd: linkedCwd }],
    ["../shared/note.txt", { cwd: linkedCwd }],
    ["@../note.txt", { cwd: linkedCwd, baseDirectory }],
    ["~/../note.txt", { cwd: linkedCwd, homeDir }],
  ];
  const results = await Promise.all(operands.map(async ([raw, options]) => {
    const path = await normalizePolicyPath(raw, options);
    const { candidates } = matchPolicyPathPattern(actual, path, { homeDir });
    return [path.canonicalPath, path.projectRoot, path.isInsideProject, path.projectRelativePath,
      path.rawPath, path.inputPath, path.hadTraversal, candidates.includes(path.inputPath), candidates.includes(actual)];
  }));
  assert.deepEqual(results, operands.map(([raw]) => [
    actual, cwd, false, undefined, raw, raw.replace(/^@/u, ""), true, true, true,
  ]));
});

test("path-identity: an anchored physical-base alias is deny-only", async (t) => {
  const { root, cwd } = await pathIdentityTree(t);
  const linkedCwd = join(root, "project-link");
  const shared = join(root, "shared");
  await mkdir(shared);
  await writeFile(join(shared, "note.txt"), "ordinary text\n");
  await symlink(shared, join(cwd, "alias"));
  await symlink(cwd, linkedCwd);
  const mapped = await mapToolCallToPolicyRequest({ toolName: "write", input: { path: "alias/note.txt" } }, linkedCwd);
  assert.ok("request" in mapped);
  const path = mapped.request.targets[0];
  assert.equal(path.absolutePath, join(linkedCwd, "alias", "note.txt"));
  assert.equal(path.canonicalPath, join(shared, "note.txt"));

  const alias = { pattern: join(cwd, "alias", "note.txt"), actions: ["write"] };
  const canonical = { ...alias, pattern: path.canonicalPath };
  const decide = (rules) => evaluatePolicyRequest({
    policy: mergePolicyConfigs([sourcePolicyConfig("local", { ...createEmptyPolicyConfig(), ...rules })]).config,
    ...mapped,
  });
  assert.match(decide({ denyPaths: [alias], allowPaths: [canonical] }).reason, /Path denied/);
  assert.notEqual(decide({ allowPaths: [alias] }).outcome, "allow");
  assert.equal(decide({ allowPaths: [canonical] }).outcome, "allow");
});

test("path-identity: built-in and configured file tools reject a different lexical destination, unlike shell operands", async (t) => {
  const { cwd, physical } = await pathIdentityTree(t);
  await writeFile(join(cwd, "note.txt"), "lexical\n");
  await writeFile(join(physical, "note.txt"), "physical\n");

  const fileTools = [
    ...["read", "write", "edit"].map((toolName) => ({ toolName, contract: toolName, argument: "path" })),
    { toolName: "file_put", contract: "write", argument: "filePath" },
  ];
  for (const { toolName, contract, argument } of fileTools) {
    const map = (path) => mapToolCallToPolicyRequest({ toolName, input: { [argument]: path } }, cwd, undefined, contract);
    const mismatched = await map("linked/../note.txt");
    assert.match(mismatched.error ?? "", /could not safely resolve/, toolName);
    const matching = await map("physical/child/../note.txt");
    assert.equal(matching.request?.targets[0]?.canonicalPath, join(physical, "note.txt"), toolName);
    const newLeaf = await map("physical/new.txt");
    assert.equal(newLeaf.request?.targets[0]?.exists, false, toolName);
    assert.equal(newLeaf.request?.targets[0]?.canonicalPath, join(physical, "new.txt"), toolName);
  }
  const shell = await mapToolCallToPolicyRequest({ toolName: "bash", input: { command: "cat linked/../note.txt" } }, cwd);
  assert.equal(shell.request?.targets[0]?.canonicalPath, join(physical, "note.txt"));
});

test("path-identity: Pi file tools reject Windows drive-relative destinations before accepting a missing leaf", async (t) => {
  const scratch = await mkdtemp(join(tmpdir(), "guardme-drive-path-"));
  t.after(() => rm(scratch, { recursive: true, force: true }));
  const cwd = await realpath(scratch);
  const existing = join(cwd, "existing.txt");
  await writeFile(existing, "ordinary text\n");
  const mapWrite = (path) => mapToolCallToPolicyRequest({ toolName: "write", input: { path } }, cwd);

  // Exercise the Win32 spelling gate on the CI host without a Windows drive.
  const platform = Object.getOwnPropertyDescriptor(process, "platform");
  Object.defineProperty(process, "platform", { value: "win32" });
  try {
    for (const path of ["C:existing.txt", "C:new.txt", "C:"]) {
      const mapped = await mapWrite(path);
      assert.match(mapped.error ?? "", /could not safely resolve/, path);
    }
  } finally {
    Object.defineProperty(process, "platform", platform);
  }

  for (const path of ["existing.txt", existing]) {
    const mapped = await mapWrite(path);
    assert.equal(mapped.request?.targets[0]?.canonicalPath, existing, path);
    assert.equal(mapped.request?.targets[0]?.exists, true, path);
  }
  const missing = await mapWrite("new.txt");
  assert.equal(missing.request?.targets[0]?.canonicalPath, join(cwd, "new.txt"));
  assert.equal(missing.request?.targets[0]?.exists, false);
});

test("path-identity: Pi read refuses an ambiguous missing spelling instead of selecting a fallback", async (t) => {
  const { cwd } = await pathIdentityTree(t);
  await writeFile(join(cwd, "report’s draft.txt"), "alternate spelling\n");
  const read = (path) => mapToolCallToPolicyRequest({ toolName: "read", input: { path } }, cwd);
  const fallback = await read("report's draft.txt");
  assert.match(fallback.error ?? "", /could not safely resolve/);
  const exact = await read("report’s draft.txt");
  assert.equal(exact.request?.targets[0]?.canonicalPath, join(cwd, "report’s draft.txt"));
});

test("path-identity: ambiguous transitions fail instead of becoming new leaves", async (t) => {
  const { cwd, physical } = await pathIdentityTree(t);
  await writeFile(join(cwd, "regular.txt"), "ordinary text\n");
  await symlink("absent", join(cwd, "dangling"));
  await symlink("cyclic", join(cwd, "cyclic"));

  const ambiguous = [
    ["dangling", { cwd }],
    ["cyclic/../new.txt", { cwd }],
    ["regular.txt/../new.txt", { cwd }],
    ["absent/../new.txt", { cwd }],
    ["new.txt", { cwd, baseDirectory: join(cwd, "absent") }],
    ["new.txt", { cwd: join(cwd, "absent") }],
  ];
  const results = await Promise.allSettled(ambiguous.map(([raw, options]) => normalizePolicyPath(raw, options)));
  const ordinary = await normalizePolicyPath("physical", { cwd });
  assert.equal(ordinary.canonicalPath, physical);
  assert.equal(ordinary.exists, true);
  assert.deepEqual(results.map(({ status }, i) => [ambiguous[i][0], status]),
    ambiguous.map(([raw]) => [raw, "rejected"]));
});

test("path-identity: parent steps inside symlink destinations keep filesystem order", async (t) => {
  const { cwd, physical } = await pathIdentityTree(t);
  await mkdir(join(physical, "destination"));
  await mkdir(join(cwd, "destination"));
  await symlink("linked/../destination", join(cwd, "relative-link"));

  const normalized = await normalizePolicyPath("relative-link/../new.txt", { cwd });
  assert.equal(normalized.canonicalPath, join(physical, "new.txt"));
  assert.equal(normalized.nearestExistingParent, physical);
});

test("path-identity: a lookup alias without exact stored spelling fails closed", async (t) => {
  const { cwd } = await pathIdentityTree(t);
  const storedPath = join(cwd, "Report.txt");
  await writeFile(storedPath, "ordinary data");
  const { lstat } = fs;
  t.mock.method(fs, "lstat", (path, ...args) => lstat(path === join(cwd, "report.txt") ? storedPath : path, ...args));
  syncBuiltinESMExports();
  t.after(() => {
    t.mock.restoreAll();
    syncBuiltinESMExports();
  });

  await assert.rejects(normalizePolicyPath("report.txt", { cwd }), /verify the exact spelling/);
  const ordinary = await normalizePolicyPath("Report.txt", { cwd });
  assert.equal(ordinary.canonicalPath, storedPath);
});

test("path-identity: synthetic non-enumerable thread status reaches ordinary read policy", async (t) => {
  const cwd = "/mock/workspace";
  const procRoot = "/proc";
  const leader = "987654321";
  const thread = "987654322";
  const paths = new Map([["/", ["mock", "proc"]], ["/mock", ["workspace"]], [procRoot, [leader]],
    [`${procRoot}/${leader}`, ["status", "environ"]], [`${procRoot}/${thread}`, ["status", "environ"]]]);
  const files = new Set([leader, thread].flatMap((id) => [`${procRoot}/${id}/status`, `${procRoot}/${id}/environ`]));
  let fsType = 0x9fa0; // Linux procfs magic.
  let threadDevice = 2;
  t.mock.method(fs, "lstat", async (path) => {
    const directory = paths.has(path) || path === cwd;
    assert.ok(directory || files.has(path), `Unexpected lookup: ${path}`);
    let dev = path === procRoot || path.startsWith(`${procRoot}/`) ? 2 : 1;
    if (path === `${procRoot}/${thread}`) dev = threadDevice;
    return { dev, isDirectory: () => directory, isSymbolicLink: () => false };
  });
  t.mock.method(fs, "readdir", async (path) => {
    assert.ok(paths.has(path), `Unexpected listing: ${path}`);
    return paths.get(path);
  });
  t.mock.method(fs, "statfs", async (path) => {
    assert.equal(path, procRoot);
    return { type: fsType };
  });
  for (const method of ["open", "readFile", "readlink", "realpath", "stat"]) {
    t.mock.method(fs, method, () => assert.fail(`Unexpected filesystem operation: ${method}`));
  }
  syncBuiltinESMExports();
  t.after(() => {
    t.mock.restoreAll();
    syncBuiltinESMExports();
  });

  const defaults = createBuiltInDefaultPolicy();
  const policy = mergePolicyConfigs([sourcePolicyConfig("builtin", defaults), sourcePolicyConfig("local", {
    ...defaults, allowPaths: [{ pattern: `${procRoot}/**`, actions: ["read"] }],
  })]).config;
  const decide = async (targetPath) => {
    const path = await normalizePolicyPath(targetPath, { cwd, homeDir: cwd });
    const decision = evaluatePolicyRequest({ policy, request: {
      toolName: "read", action: "read", cwd, targets: [pathTargetFromNormalizedPath(path)],
    } });
    assert.equal(path.absolutePath, targetPath);
    assert.equal(path.canonicalPath, targetPath);
    assert.equal(path.exists, true);
    return decision;
  };
  for (const id of [leader, thread]) {
    assert.equal((await decide(`${procRoot}/${id}/status`)).outcome, "allow");
    const denied = await decide(`${procRoot}/${id}/environ`);
    assert.deepEqual([denied.outcome, denied.hard, denied.block, Boolean(denied.prompt)], ["deny", true, true, false]);
  }
  const threadStatus = `${procRoot}/${thread}/status`;
  fsType = 0;
  await assert.rejects(normalizePolicyPath(threadStatus, { cwd, homeDir: cwd }), /verify the exact spelling/);
  fsType = 0x9fa0;
  threadDevice = 3;
  await assert.rejects(normalizePolicyPath(threadStatus, { cwd, homeDir: cwd }), /verify the exact spelling/);
});

test("path-identity: a quoted read resolves its exact protected alias", async (t) => {
  const { cwd } = await pathIdentityTree(t);
  const ordinary = join(cwd, "sample.txt");
  const alias = join(cwd, "sample.txt ");
  const virtualIdentity = "/proc/987654321/environ";
  await writeFile(ordinary, "ordinary data");
  const file = await fs.stat(ordinary);
  const directory = await fs.stat(cwd);
  const { lstat, readdir, readlink, stat } = fs;
  const isVirtual = (path) => typeof path === "string" && (path === "/proc" || path.startsWith("/proc/"));
  const virtualEntries = new Map([["/proc", ["987654321"]], ["/proc/987654321", ["environ"]]]);
  t.mock.method(fs, "readdir", async (path) => {
    if (isVirtual(path)) return virtualEntries.get(path) ?? [];
    const entries = await readdir(path);
    if (path === cwd) entries.push("sample.txt ");
    return entries;
  });
  t.mock.method(fs, "lstat", (path, ...args) => {
    if (path === alias) return Promise.resolve({ isSymbolicLink: () => true });
    if (isVirtual(path)) return Promise.resolve(path === virtualIdentity ? file : directory);
    return lstat(path, ...args);
  });
  t.mock.method(fs, "stat", (path, ...args) => {
    if (path === alias || path === virtualIdentity) return Promise.resolve(file);
    return isVirtual(path) ? Promise.resolve(directory) : stat(path, ...args);
  });
  t.mock.method(fs, "readlink", (path, ...args) => {
    if (path === alias) return Promise.resolve(virtualIdentity);
    if (isVirtual(path)) return Promise.reject(new TypeError("Unexpected readlink in virtual procfs"));
    return readlink(path, ...args);
  });
  syncBuiltinESMExports();
  t.after(() => {
    t.mock.restoreAll();
    syncBuiltinESMExports();
  });

  const command = 'cat "sample.txt "';
  const commandClassification = classifyShellCommand(command);
  const [access] = commandClassification.pathAccesses;
  assert.equal(access.rawPath, "sample.txt ");
  const path = await normalizePolicyPath(access.rawPath, { cwd, shellExpansion: true });
  const policy = mergePolicyConfigs([sourcePolicyConfig("builtin", createBuiltInDefaultPolicy())]).config;
  const decision = evaluatePolicyRequest({ policy, commandClassification, request: {
    toolName: "bash", action: "read", cwd, command, targets: [{ ...pathTargetFromNormalizedPath(path), action: "read" }],
  } });
  assert.deepEqual([path.inputPath, path.canonicalPath, decision.outcome, decision.hard], ["sample.txt ", virtualIdentity, "deny", true]);
  assert.match(decision.reason, /blocks reads of process and thread environment files/);
});

test("path-identity: pure process-environment predicate distinguishes identity and metadata", async () => {
  const { isProcessEnvironmentPath } = await import("../src/policy/paths.ts");
  assert.equal(typeof isProcessEnvironmentPath, "function", "paths.ts exports the process identity predicate");
  const protectedNames = [
    "/proc/987654321/environ", "/proc/self/environ", "/proc/thread-self/environ",
    "/proc/987654321/task/987654322/environ", "/proc/self/task/987654322/environ",
    "//proc//self/./environ", "/./proc/987654321/task//./987654322/environ",
  ];
  const ordinaryNames = [
    "/proc/987654321/status", "/proc/self/environ.txt", "/proc/similar/environ",
    "/proc/987654321/task/987654322/status", "/work/proc/self/environ", "/work/environ",
  ];
  assert.deepEqual(protectedNames.map(isProcessEnvironmentPath), protectedNames.map(() => true));
  assert.deepEqual(ordinaryNames.map(isProcessEnvironmentPath), ordinaryNames.map(() => false));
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
