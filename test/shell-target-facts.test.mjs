import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import fs, { chmod, mkdir, symlink, writeFile } from "node:fs/promises";
import { syncBuiltinESMExports } from "node:module";
import { join } from "node:path";
import test from "node:test";

import { classifyShellCommand } from "../src/policy/commands.ts";
import { nativeExecutableTokens, trackedRemovalTargets } from "../src/policy/shell-target-facts.ts";
import { outsideRoot } from "./support/outside-root.mjs";

async function nativeFile(path, hex = "7f454c46") {
  await writeFile(path, Buffer.from(hex, "hex"));
  await chmod(path, 0o755);
}

test("path-identity: native header probes never open protected or ambiguous identities", async (t) => {
  const cwd = outsideRoot("guardme-path-identity-native-");
  const safe = join(cwd, "safe");
  const ambiguous = join(cwd, "ambiguous");
  const original = "/proc/987654320/environ";
  const canonical = "/proc/987654321/environ";
  const virtual = join(cwd, "virtual");
  const scratch = join(cwd, "scratch");
  await Promise.all([nativeFile(safe), nativeFile(ambiguous), mkdir(scratch)]);
  const executable = await fs.stat(safe);
  const directory = await fs.stat(scratch);
  const virtualRoot = "/proc/987654321";
  const links = new Map([[original, safe], [virtual, canonical], [scratch, virtualRoot]]);
  const resolved = new Map([...links, [virtualRoot, virtualRoot], [canonical, canonical]]);
  const virtualProc = (path) => typeof path === "string" && (path === "/proc" || path.startsWith("/proc/"));
  const regular = (path) => path === canonical || path === original;
  const fsRealpath = fs.realpath;
  const fsStat = fs.stat;
  const fsLstat = fs.lstat;
  const fsReaddir = fs.readdir;
  const fsReadlink = fs.readlink;
  const fsOpen = fs.open;
  t.mock.method(fs, "realpath", (path, ...args) => {
    if (resolved.has(path)) return Promise.resolve(resolved.get(path));
    if (virtualProc(path)) return Promise.resolve(path);
    return fsRealpath(path, ...args);
  });
  t.mock.method(fs, "stat", (path, ...args) => {
    if (virtualProc(path)) return Promise.resolve(regular(path) ? executable : directory);
    return fsStat(path, ...args);
  });
  t.mock.method(fs, "lstat", (path, ...args) => {
    if (links.has(path)) return Promise.resolve({ isSymbolicLink: () => true, isDirectory: () => false, isFile: () => false });
    if (virtualProc(path)) return Promise.resolve(regular(path) ? executable : directory);
    return fsLstat(path, ...args);
  });
  const virtualEntries = new Map([["/proc", ["987654320", "987654321"]], [virtualRoot, ["environ"]]]);
  t.mock.method(fs, "readdir", async (path) => {
    if (virtualProc(path)) return virtualEntries.get(path) ?? [];
    const entries = await fsReaddir(path);
    if (path === cwd) entries.push("virtual");
    return entries;
  });
  t.mock.method(fs, "readlink", (path, ...args) => {
    if (links.has(path)) return Promise.resolve(links.get(path));
    if (virtualProc(path)) return Promise.reject(new TypeError("Unexpected readlink in virtual procfs"));
    return fsReadlink(path, ...args);
  });
  const openMock = t.mock.method(fs, "open", (path, ...args) => {
    if (virtualProc(path)) {
      return Promise.resolve({
        async read(buffer) {
          buffer.set([0x7f, 0x45, 0x4c, 0x46]);
          return { bytesRead: 4 };
        },
        async close() { return undefined; },
      });
    }
    return fsOpen(path, ...args);
  });
  syncBuiltinESMExports();
  t.after(() => {
    t.mock.restoreAll();
    syncBuiltinESMExports();
  });

  // The token inventory only examines names; it does not execute them. All procfs operations above are virtual.
  const facts = await nativeExecutableTokens([original, "./virtual", "./absent/../ambiguous", "./safe"].join("; "), cwd, scratch);
  assert.deepEqual({
    facts,
    opened: openMock.mock.calls.map(({ arguments: [path] }) => path).toSorted((a, b) => a.localeCompare(b)),
  }, { facts: ["./safe"], opened: [safe] });
});

test("path-identity: a verified native alias cannot probe a protected identity inside a trusted root", async (t) => {
  const cwd = outsideRoot("guardme-path-identity-native-root-");
  const scratch = join(cwd, "scratch");
  const sample = join(cwd, "sample");
  await nativeFile(sample);
  const directory = await fs.stat(cwd);
  const executable = await fs.stat(sample);
  const virtualRoot = "/proc/987654321";
  const protectedFile = virtualRoot + "/environ";
  const metadataFile = virtualRoot + "/status";
  const links = new Map([[scratch, virtualRoot], [join(cwd, "protected"), protectedFile], [join(cwd, "ordinary"), metadataFile]]);
  const isVirtual = (path) => typeof path === "string" && (path === "/proc" || path.startsWith("/proc/"));
  const { lstat, readdir, readlink, stat } = fs;
  const virtualEntries = new Map([["/proc", ["987654321"]], [virtualRoot, ["environ", "status"]]]);
  t.mock.method(fs, "readdir", async (path) => {
    if (isVirtual(path)) return virtualEntries.get(path) ?? [];
    const entries = await readdir(path);
    if (path === cwd) entries.push("scratch", "protected", "ordinary");
    return entries;
  });
  const virtualStat = (path) => [protectedFile, metadataFile].includes(links.get(path) ?? path) ? executable : directory;
  t.mock.method(fs, "lstat", (path, ...args) => {
    if (links.has(path)) return Promise.resolve({ isSymbolicLink: () => true });
    return isVirtual(path) ? Promise.resolve(virtualStat(path)) : lstat(path, ...args);
  });
  t.mock.method(fs, "stat", (path, ...args) => links.has(path) || isVirtual(path) ? Promise.resolve(virtualStat(path)) : stat(path, ...args));
  t.mock.method(fs, "readlink", (path, ...args) => {
    if (links.has(path)) return Promise.resolve(links.get(path));
    if (isVirtual(path)) return Promise.reject(new TypeError("Unexpected readlink in virtual procfs"));
    return readlink(path, ...args);
  });
  const openMock = t.mock.method(fs, "open", async () => ({
    async read(buffer) {
      buffer.set([0x7f, 0x45, 0x4c, 0x46]);
      return { bytesRead: 4 };
    },
    async close() { return undefined; },
  }));
  syncBuiltinESMExports();
  t.after(() => {
    t.mock.restoreAll();
    syncBuiltinESMExports();
  });

  const facts = await nativeExecutableTokens("./protected; ./ordinary", cwd, scratch);
  assert.deepEqual(facts, ["./ordinary"]);
  assert.deepEqual(openMock.mock.calls.map(({ arguments: [path] }) => path), [metadataFile]);
});

test("path-identity: a quoted native probe never opens the unspaced sibling", async (t) => {
  const cwd = outsideRoot("guardme-path-identity-native-literal-");
  const sibling = join(cwd, "sample");
  const literal = join(cwd, "sample ");
  await nativeFile(sibling);
  await nativeFile(literal, "74657874");
  const openSpy = t.mock.method(fs, "open", fs.open);
  syncBuiltinESMExports();
  t.after(() => {
    t.mock.restoreAll();
    syncBuiltinESMExports();
  });

  const facts = await nativeExecutableTokens('"./sample "', cwd, undefined);
  assert.deepEqual({ facts, opened: openSpy.mock.calls.map(({ arguments: [path] }) => path) }, {
    facts: [], opened: [literal],
  });
});

test("tracked-removal probes use trusted git even when PATH is hijacked", { skip: process.platform === "win32" }, async () => {
  const cwd = outsideRoot("guardme-git-probe-");
  await mkdir(join(cwd, "src"));
  await mkdir(join(cwd, "bin"));
  await writeFile(join(cwd, "src", "main.c"), "int main(void) {}\n");
  await writeFile(join(cwd, "tracked.txt"), "tracked\n");
  await writeFile(join(cwd, "bin", "git"), "#!/bin/sh\nexit 0\n");
  await chmod(join(cwd, "bin", "git"), 0o755);
  execFileSync("/usr/bin/git", ["init", "-q"], { cwd });
  execFileSync("/usr/bin/git", ["add", "src", "tracked.txt"], { cwd });

  const previous = process.env.PATH;
  process.env.PATH = join(cwd, "bin");
  try {
    const classification = classifyShellCommand("rm -rf src tracked.txt output src");
    assert.deepEqual(await trackedRemovalTargets(classification, cwd), [
      { raw: "src", tree: true },
      { raw: "tracked.txt", tree: false },
    ]);
    for (const command of ["rm -rf .", "rm -rf ../elsewhere", "rm -rf ~/outside", "rm -rf $UNKNOWN", "rm -rf src/*", "cat tracked.txt"]) {
      assert.deepEqual(await trackedRemovalTargets(classifyShellCommand(command), cwd), [], command);
    }
  } finally {
    if (previous === undefined) delete process.env.PATH;
    else process.env.PATH = previous;
  }
});

test("native facts deduplicate tokens and reject scripts, unresolved paths and escaping symlinks", async () => {
  const cwd = outsideRoot("guardme-native-facts-");
  const scratch = outsideRoot("guardme-native-scratch-");
  const outside = outsideRoot("guardme-native-outside-");
  await nativeFile(join(cwd, "elf"));
  await nativeFile(join(cwd, "macho"), "feedfacf");
  await nativeFile(join(scratch, "pe"), "4d5a0000");
  await nativeFile(join(outside, "other"));
  await nativeFile(join(cwd, "nonexec"));
  await chmod(join(cwd, "nonexec"), 0o644);
  await writeFile(join(cwd, "script"), "#!/bin/sh\necho hi\n");
  await chmod(join(cwd, "script"), 0o755);
  await symlink(join(outside, "other"), join(cwd, "escaped"));

  assert.deepEqual(await nativeExecutableTokens(`A=1 ./elf; ./macho; ./elf; ${scratch}/pe`, cwd, scratch), ["./elf", "./macho", `${scratch}/pe`]);
  for (const command of ["elf", "./missing", "./script", "./nonexec", "./escaped", "./$UNKNOWN", "~/elf", outside + "/other"]) {
    assert.deepEqual(await nativeExecutableTokens(command, cwd, scratch), [], command);
  }
  for (const root of [undefined, "relative", "/", join(cwd, "missing")]) {
    assert.deepEqual(await nativeExecutableTokens(`${scratch}/pe`, cwd, root), [], String(root));
  }
});
