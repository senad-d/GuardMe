import assert from "node:assert/strict";
import test from "node:test";

import { mergePolicyConfigs, sourcePolicyConfig } from "../src/config/merge-policy.ts";
import { createBuiltInDefaultPolicy } from "../src/config/schema.ts";
import { mapToolCallToPolicyRequest } from "../src/events/register-guard.ts";
import { evaluatePolicyRequest } from "../src/policy/evaluate.ts";
import { commandArguments, overwritingPush, ruleSpellings } from "../src/policy/global-options.ts";
import { outsideRoot } from "./support/outside-root.mjs";

const cwd = outsideRoot("guardme-global-options-");
const builtin = createBuiltInDefaultPolicy();
const policyWith = (extra = {}) => mergePolicyConfigs([sourcePolicyConfig("builtin", { ...builtin, ...extra })]).config;
const decide = async (command, policy = policyWith()) => {
  const mapped = await mapToolCallToPolicyRequest({ toolName: "bash", input: { command } }, cwd);
  return evaluatePolicyRequest({ policy, ...mapped });
};
const outcomes = async (commands, policy) => Object.fromEntries(await Promise.all(commands.map(async (command) => [command, (await decide(command, policy)).outcome])));
const every = (commands, outcome) => Object.fromEntries(commands.map((command) => [command, outcome]));

test("global options O1: an option before the subcommand does not hide a dangerous command from its rule", async () => {
  const dangerous = [
    "terraform -chdir=infra apply -auto-approve", "terraform -chdir=infra destroy", "terraform -chdir=infra state push x", "terraform -chdir=$D apply", "tofu -chdir=infra destroy",
    "env A=1 terraform -chdir=infra apply", "timeout 5 terraform -chdir=infra apply", "bash -c 'terraform -chdir=infra apply'", "ls && terraform -chdir=infra apply",
    "terragrunt --working-dir infra apply", "terragrunt run apply", "terragrunt run --all apply", "terragrunt run --all -- destroy", "terragrunt stack run apply", "terragrunt --working-dir infra run-all destroy",
    "git -C sub push --force", "git --no-pager push --force", "git -c a.b=c push -f", "git --git-dir x push --force", "git -C sub push origin :main", "git -C sub push --delete origin main",
    "git -C sub reset --hard", "git -C sub clean -fd", "git -C sub clean -xdf", "git -C sub apply x.diff",
    "gh -R a/b release delete v1", "gh release -R a/b delete v1", "gh secret --repo a/b set NAME", "gh --repo=a/b release delete v1",
    "helm -n x uninstall y", "helm --kube-context c upgrade y z", "docker --context x push image", "docker -c x system prune -af", "docker compose -f x.yml push",
    "npm --prefix x publish", "npm --registry https://registry.example.test publish", "npm --prefix x unpublish y", "npm --prefix x pkg set a=b", "npm owner --registry https://registry.example.test add me pkg",
    "pnpm -C x publish", "pnpm --filter x publish", "pnpm -w publish", "yarn --cwd x publish", "yarn --cwd x npm publish", "bun --cwd x publish", "cargo +nightly publish", "cargo +nightly yank x", "cargo --config a yank x",
  ];
  const found = await outcomes(dangerous);
  assert.deepEqual(Object.entries(found).filter(([, outcome]) => outcome !== "coach"), []);
});

test("global options O2: the same options in front of an ordinary subcommand stop nothing", async () => {
  const ordinary = [
    "terraform -chdir=infra plan", "terraform -chdir=infra fmt", "terraform -chdir=infra state list", "terragrunt --working-dir infra plan", "terragrunt run --all plan", "terragrunt run -- plan",
    "git -C sub status", "git -C sub push", "git -C sub push origin main", "git --no-pager log --oneline -5", "git -C sub log --grep push", "git -C sub clean -n", "git -C sub reset HEAD~1", "git --no-pager diff push",
    "gh -R a/b release list", "gh pr -R a/b view 1", "helm -n x list", "docker --context x ps", "docker compose -f x.yml up -d", "npm --prefix x run build", "npm --silent run publish", "npm --prefix x publish --dry-run",
    "pnpm -C x test", "yarn --cwd x build", "cargo +nightly build",
  ];
  assert.deepEqual(await outcomes(ordinary), every(ordinary, "allow"));
});

test("global options O3: a push that overwrites or deletes on the remote needs approval in each spelling", async () => {
  const dangerous = [
    "git push origin +main", "git push origin +HEAD:main", "git push origin main +refs/heads/x", "git push -d origin main", "git push origin -d main", "git push -qd origin x", "git push -uf origin x", "git push --prune origin",
    "git -C sub push origin +main", "git push -o ci.skip origin +main",
  ];
  assert.deepEqual(await outcomes(dangerous), every(dangerous, "coach"));
  assert.match((await decide("git push origin +main")).reason, /rewrites remote history/u);
  assert.match((await decide("git push -d origin main")).reason, /Deletes a branch or tag/u);
  const ordinary = ["git push", "git push origin main", "git push -u origin x", "git push origin HEAD:refs/heads/x", "git push -o deploy origin x", "git push -odeploy origin x", "git push --push-option +x origin x", "git push origin -o +x main", "git push origin -uo +x main", "git push --tags", "git push -n origin +main", "git push --dry-run -d origin x", "git push --follow-tags origin x"];
  assert.deepEqual(await outcomes(ordinary), every(ordinary, "allow"));
});

test("push flags are recognized before but not inside an attached push-option value", () => {
  const push = (option) => overwritingPush(["push", option, "origin", "main"]);
  assert.equal(push("-odeploy"), undefined);
  assert.equal(push("-ofast"), undefined);
  assert.match(push("-fonotify"), /rewrites remote history/u);
  assert.match(push("-donotify"), /Deletes a branch or tag/u);
  assert.equal(push("-nfonotify"), undefined);
});

test("global options O4: a rule of a policy file holds behind an option too, and an exact allow rule still releases the call", async () => {
  const denied = policyWith({ denyCommands: [...builtin.denyCommands, { pattern: "git push *", reason: "No push from an agent." }] });
  const refusal = await decide("git -C sub push origin main", denied);
  assert.deepEqual([refusal.outcome, refusal.reason], ["deny", "No push from an agent."]);
  const released = policyWith({ allowCommands: [...builtin.allowCommands, { pattern: "terraform -chdir=infra apply" }] });
  assert.deepEqual(await outcomes(["terraform -chdir=infra apply", "terraform -chdir=other apply"], released), { "terraform -chdir=infra apply": "allow", "terraform -chdir=other apply": "coach" });
  const allowOnly = policyWith({ allowCommands: [{ pattern: "git status*" }] });
  assert.equal((await decide("git -C sub status", allowOnly)).outcome, "coach");
});

test("global options O5: the words behind the options of a tool are found, and an unknown tool keeps its words", () => {
  assert.deepEqual(commandArguments("git", ["-C", "sub", "--no-pager", "-c", "a=b", "push", "-f"]), ["push", "-f"]);
  assert.deepEqual(commandArguments("git", ["-C"]), []);
  assert.deepEqual(commandArguments("cargo", ["+nightly", "--config", "x", "yank"]), ["yank"]);
  assert.deepEqual(commandArguments("make", ["-C", "sub", "clean"]), ["-C", "sub", "clean"]);
  assert.deepEqual(ruleSpellings("git", ["push", "-f"]), []);
  assert.deepEqual(ruleSpellings("make", ["-C", "sub", "clean"]), []);
  assert.deepEqual(ruleSpellings("docker", ["--context", "x", "compose", "-f", "y.yml", "push"]), [["compose", "-f", "y.yml", "push"], ["compose", "push"]]);
  assert.deepEqual(ruleSpellings("terragrunt", ["run", "--all", "--", "apply", "-x"]).at(-1), ["apply", "-x"]);
});
