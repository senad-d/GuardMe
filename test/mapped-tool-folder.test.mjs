import assert from "node:assert/strict";
import { mkdir, writeFile } from "node:fs/promises";
import { join } from "node:path";
import test from "node:test";

import { mergePolicyConfigs, sourcePolicyConfig } from "../src/config/merge-policy.ts";
import { createBuiltInDefaultPolicy } from "../src/config/schema.ts";
import { mapToolCallToPolicyRequest } from "../src/events/register-guard.ts";
import { evaluatePolicyRequest } from "../src/policy/evaluate.ts";
import { outsideRoot } from "./support/outside-root.mjs";

async function fixture() {
  const root = outsideRoot("guardme-tool-folder-");
  const cwd = join(root, "project");
  await Promise.all([join(cwd, "closed"), join(cwd, "src"), join(cwd, ".pi"), join(root, "other")].map((path) => mkdir(path, { recursive: true })));
  await Promise.all([["one.txt", "a\n"], ["closed/one.txt", "a\n"], ["src/x.ts", "a\n"], ["src/run.sh", "#!/bin/sh\nsudo ls\n"], ["run.sh", "#!/bin/sh\necho ok\n"]]
    .map(([name, text]) => writeFile(join(cwd, name), text)));
  const defaults = createBuiltInDefaultPolicy();
  const policy = mergePolicyConfigs([sourcePolicyConfig("builtin", { ...defaults, denyPaths: [...defaults.denyPaths, { pattern: "closed/**" }] })]).config;
  const decide = async (toolName, input) => {
    const mapped = await mapToolCallToPolicyRequest({ toolName, input }, cwd, join(root, "home"), "bash");
    assert.ok("request" in mapped, JSON.stringify(input));
    return { decision: evaluatePolicyRequest({ policy, ...mapped }), request: mapped.request };
  };
  return { root, cwd, decide };
}

test("mapped tool folder M1: a relative name counts from the folder the tool starts its command in", async () => {
  const { root, decide } = await fixture();
  const outcome = async (input) => (await decide("terminal_start", input)).decision.outcome;
  assert.equal(await outcome({ command: "cat one.txt", cwd: "closed" }), "deny");
  assert.equal(await outcome({ command: "echo x > guardme.yaml", cwd: ".pi" }), "deny");
  assert.equal(await outcome({ command: "rm -rf data", cwd: join(root, "other") }), "deny");
  assert.equal(await outcome({ command: "echo x > new.txt", cwd: join(root, "other") }), "deny");
  for (const key of ["workdir", "workingDirectory", "working_directory"]) {
    assert.equal(await outcome({ command: "cat one.txt", [key]: "closed" }), "deny", key);
  }
  assert.equal(await outcome({ command: "cat x.ts", cwd: "src" }), "allow");
  assert.equal(await outcome({ command: "cat one.txt" }), "allow");
  assert.equal(await outcome({ command: "echo x > new.txt", cwd: "/tmp" }), "allow");
  assert.equal(await outcome({ command: "ls", cwd: "it's" }), "allow");
});

test("mapped tool folder M2: the input of the tool stays as it is, and Pi's own bash tool takes no folder", async () => {
  const { decide } = await fixture();
  const input = { command: "cat one.txt", cwd: "closed" };
  const { request } = await decide("terminal_start", input);
  assert.deepEqual(input, { command: "cat one.txt", cwd: "closed" });
  assert.equal(request.command, "cd 'closed' && cat one.txt");
  const { decision, request: plain } = await decide("bash", { command: "cat one.txt", cwd: "closed" });
  assert.deepEqual([decision.outcome, plain.command], ["allow", "cat one.txt"]);
});
