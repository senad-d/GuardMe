import assert from "node:assert/strict";
import { mkdir, writeFile } from "node:fs/promises";
import { homedir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { outsideRoot } from "./support/outside-root.mjs";

import { createBuiltInDefaultPolicy } from "../src/config/schema.ts";
import { mergePolicyConfigs, sourcePolicyConfig } from "../src/config/merge-policy.ts";
import { mapToolCallToPolicyRequest } from "../src/events/register-guard.ts";
import { evaluatePolicyRequest } from "../src/policy/evaluate.ts";

const defaults = createBuiltInDefaultPolicy();

function policyWith(extra = {}) {
  return mergePolicyConfigs([sourcePolicyConfig("builtin", { ...defaults, ...extra })]).config;
}

async function evaluate(toolName, input, cwd, policy = policyWith()) {
  const mapped = await mapToolCallToPolicyRequest({ toolName, input }, cwd);
  assert.ok("request" in mapped, JSON.stringify(mapped));
  return evaluatePolicyRequest({ policy, ...mapped });
}

const shell = (command, cwd, policy) => evaluate("bash", { command }, cwd, policy);

// This string never reaches the mapper or the filesystem. Only the evaluator sees it.
const protectedIdentity = "/proc/thread-self/environ";

function substituteIdentity(request, raw, canonicalPath) {
  assert.ok(request.targets.some((target) => target.kind === "path" && target.raw === raw), raw);
  return {
    ...request,
    targets: request.targets.map((target) => target.kind === "path" && target.raw === raw
      ? { ...target, canonicalPath, projectRelativePath: undefined, isInsideProject: false }
      : target),
  };
}

async function identityMap(cwd, toolName, input, contract) {
  const mapped = await mapToolCallToPolicyRequest({ toolName, input }, cwd, undefined, contract);
  assert.ok("request" in mapped, JSON.stringify(mapped));
  return mapped;
}

test("path identity: mapped reads and input redirects hard-block the whole request under defaults", async () => {
  const cwd = outsideRoot("guardme-identity-map-");
  await writeFile(join(cwd, "notes.txt"), "sample\n");
  const policy = policyWith({ guardedTools: { sample_peek: "read" } });
  assert.equal(policy.guardedTools.sample_peek, "read");
  const cases = [
    { tool: "read", input: { path: "notes.txt" } },
    { tool: "sample_peek", input: { filePath: "notes.txt" } },
    { tool: "grep", input: { path: "notes.txt", pattern: "sample" } },
    { tool: "bash", input: { command: "cat notes.txt > generated.txt" } },
    { tool: "bash", input: { command: "cat < notes.txt > generated.txt" } },
  ];
  const results = await Promise.all(cases.map(async ({ tool, input }) => {
    const mapped = await identityMap(cwd, tool, input, policy.guardedTools[tool]);
    const read = mapped.request.targets.find((target) => target.raw === "notes.txt");
    assert.equal(read?.action ?? mapped.request.action, "read", tool);
    if (tool === "bash") {
      assert.ok(mapped.request.targets.some((target) => target.raw === "generated.txt" && target.action === "write"), input.command);
    }
    const clean = evaluatePolicyRequest({ policy, ...mapped }).outcome;
    const request = substituteIdentity(mapped.request, "notes.txt", protectedIdentity);
    const { outcome, hard, block, risk } = evaluatePolicyRequest({ policy, ...mapped, request });
    return { label: input.command ?? tool, clean, outcome, hard, block, risk };
  }));
  assert.deepEqual(results, cases.map(({ tool, input }) => ({
    label: input.command ?? tool, clean: "allow", outcome: "deny", hard: true, block: true, risk: "hard-denied",
  })));
});

test("path identity: ordinary names and metadata remain allowed without opening process files", async () => {
  const cwd = outsideRoot("guardme-identity-controls-");
  await writeFile(join(cwd, "notes.txt"), "sample\n");
  const policy = policyWith();
  const read = await identityMap(cwd, "read", { path: "notes.txt" });
  const list = await identityMap(cwd, "ls", { path: "." });
  const exists = await identityMap(cwd, "bash", { command: "test -e notes.txt" });
  assert.equal(list.request.action, "list");
  assert.equal(exists.request.targets.find((target) => target.raw === "notes.txt")?.existenceCheck, true);

  const checks = [
    [read, "notes.txt", "/proc/314159/status"],
    [read, "notes.txt", "/mock-other/environ"],
    [list, ".", protectedIdentity],
    [exists, "notes.txt", protectedIdentity],
  ];
  for (const [mapped, raw, identity] of checks) {
    const request = substituteIdentity(mapped.request, raw, identity);
    assert.equal(evaluatePolicyRequest({ policy, ...mapped, request }).outcome, "allow", mapped.request.toolName + ": " + identity);
  }
  assert.equal(evaluatePolicyRequest({ policy, ...read }).outcome, "allow");
  const write = await identityMap(cwd, "write", { path: "new.txt", content: "sample" });
  assert.equal(evaluatePolicyRequest({ policy, ...write }).outcome, "allow");
  const restricted = policyWith({ zeroAccessPaths: [{ pattern: join(cwd, "notes.txt") }] });
  assert.equal(evaluatePolicyRequest({ policy: restricted, ...read }).hard, true);

  const request = substituteIdentity(read.request, "notes.txt", protectedIdentity);
  const { outcome, hard, block, risk } = evaluatePolicyRequest({ policy, ...read, request });
  assert.deepEqual({ outcome, hard, block, risk }, { outcome: "deny", hard: true, block: true, risk: "hard-denied" });
});

test("reads and listings work across the system while writes stay in the project and temp", async () => {
  const root = outsideRoot("guardme-system-read-");
  const cwd = join(root, "project");
  const other = join(root, "other");
  await mkdir(cwd, { recursive: true });
  await mkdir(other, { recursive: true });
  await writeFile(join(other, "notes.txt"), "notes\n", "utf8");

  for (const command of [`cat ${other}/notes.txt`, `ls ${other}`, `find ${other} -name '*.txt'`, `cp ${other}/notes.txt ./notes.txt`, `cat ${other}/notes.txt > /tmp/guardme-notes.txt`]) {
    assert.equal((await shell(command, cwd)).outcome, "allow", command);
  }
  assert.equal((await evaluate("read", { path: join(other, "notes.txt") }, cwd)).outcome, "allow");
  for (const command of [`echo x > ${other}/notes.txt`, `cp notes.txt ${other}/`, `rm ${other}/notes.txt`, `cd ${other} && echo x > notes.txt`, "cat $UNKNOWN/notes.txt"]) {
    assert.equal((await shell(command, cwd)).outcome, "deny", command);
  }
  assert.equal((await evaluate("write", { path: join(other, "x.txt"), content: "x" }, cwd)).outcome, "deny");
});

test("token stores, keychains, browser profiles and shell histories stay unreadable", async () => {
  const cwd = outsideRoot("guardme-system-secrets-");
  for (const path of ["~/.config/gh/hosts.yml", "~/.git-credentials", "~/.zsh_history", "~/Library/Keychains/login.keychain-db", "~/.pi/agent/litellm.json", "~/.ssh/id_rsa"]) {
    assert.equal((await shell(`cat ${path}`, cwd)).outcome, "deny", path);
  }
});

test("recursive content searches outside the project are gated when they would pass protected files", async () => {
  const root = outsideRoot("guardme-system-search-");
  const cwd = join(root, "project");
  const clean = join(root, "clean");
  const leaky = join(root, "leaky");
  const vault = join(root, "vault");
  await mkdir(cwd, { recursive: true });
  await mkdir(join(clean, "sub"), { recursive: true });
  await mkdir(join(leaky, "sub"), { recursive: true });
  await mkdir(join(vault, "tokens"), { recursive: true });
  await writeFile(join(clean, "sub", "a.txt"), "a\n", "utf8");
  await writeFile(join(leaky, ".env"), "SECRET=x\n", "utf8");
  await writeFile(join(leaky, "sub", "secrets.yaml"), "k: v\n", "utf8");
  const policy = policyWith({ protectedCredentialPaths: [...defaults.protectedCredentialPaths, { pattern: `${vault}/tokens/**` }] });

  for (const command of [`rg -n foo ${clean}`, `grep -rn foo ${clean}`, `grep -n foo ${leaky}/sub/a.txt`]) {
    assert.equal((await shell(command, cwd, policy)).outcome, "allow", command);
  }
  for (const command of [`grep -rn foo ${leaky}`, `rg -n foo ${leaky}`, `rg -n foo ${vault}`]) {
    assert.notEqual((await shell(command, cwd, policy)).outcome, "allow", command);
  }
  assert.equal((await evaluate("grep", { path: clean, pattern: "foo" }, cwd, policy)).outcome, "allow");
  assert.notEqual((await evaluate("grep", { path: leaky, pattern: "foo" }, cwd, policy)).outcome, "allow");
  assert.notEqual((await shell(`rg -n foo ${homedir()}`, cwd, policy)).outcome, "allow");
});
